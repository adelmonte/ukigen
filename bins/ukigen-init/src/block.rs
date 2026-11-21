//! Block device pipeline: probe, symlink, unlock/assemble, mount root. Port of booster's
//! addBlockDevice / processBlkInfo and friends.

use std::process::Command;
use std::time::{Duration, Instant};

use crate::blkinfo::{read_blk_info, BlkData, BlkInfo, ProbeError, GPT_ATTR_DO_NOT_AUTOMOUNT, GPT_ATTR_READ_ONLY};
use crate::devref::{dev_path_for_partition, DeviceRef};
use crate::log::{debug, info, warning};
use crate::state::{st, NEW_ROOT};
use crate::sync::WaitGroup;
use crate::{hwpath, luks, modules, sys};

impl BlkInfo {
    pub fn matches(&self, r: Option<&DeviceRef>) -> bool {
        match r {
            None => false,
            Some(DeviceRef::Path(p)) => *p == self.path || self.symlinks.contains(p),
            Some(DeviceRef::FsUuid(u)) => *u == self.uuid,
            Some(DeviceRef::FsLabel(l)) => *l == self.label,
            Some(DeviceRef::HwPath(h)) => !self.hw_path.is_empty() && *h == self.hw_path,
            Some(DeviceRef::WwId(w)) => self.wwid.contains(w),
            _ => false,
        }
    }

    /// Rewrite a GPT-dependent reference into a concrete partition path.
    /// `auto` = root autodiscovery mode; GPT attributes can add read-only to `flags`.
    pub fn resolve_gpt_ref(&self, d: &mut Option<DeviceRef>, auto: bool, flags: &mut libc::c_ulong) {
        let Some(r) = d.as_mut() else { return };
        if !r.depends_on_gpt() {
            return;
        }
        let BlkData::Gpt(parts) = &self.data else { return };
        for p in parts {
            let path = dev_path_for_partition(&self.path, p.num);
            let new = match &*r {
                DeviceRef::GptType(t) if *t == p.type_guid => {
                    if auto {
                        info!("autodiscovery: partition {path} matches root");
                        if p.attributes & GPT_ATTR_DO_NOT_AUTOMOUNT != 0 {
                            info!("autodiscovery: partition {path} has 'do not mount' GPT attribute, skip it");
                            continue;
                        }
                        if p.attributes & GPT_ATTR_READ_ONLY != 0 {
                            info!("autodiscovery: partition {path} has 'read-only' GPT attribute");
                            *flags |= libc::MS_RDONLY;
                        }
                    }
                    Some(path)
                }
                DeviceRef::GptUuid(u) if *u == p.uuid => Some(path),
                DeviceRef::GptUuidPartoff(u, off) if *u == p.uuid => Some(dev_path_for_partition(&self.path, p.num + off)),
                DeviceRef::GptLabel(l) if *l == p.name => Some(path),
                _ => None,
            };
            if let Some(n) = new {
                *r = DeviceRef::Path(n);
            }
        }
        let part_suffix = |id: &str, r: &str| -> Option<String> {
            let n: i64 = r.strip_prefix(&format!("{id}-part"))?.parse().ok()?;
            Some(dev_path_for_partition(&self.path, n - 1))
        };
        let new = match &*r {
            DeviceRef::WwId(w) => self.wwid.iter().find_map(|id| part_suffix(id, w)),
            DeviceRef::HwPath(h) if !self.hw_path.is_empty() => part_suffix(&self.hw_path, h),
            _ => None,
        };
        if let Some(n) = new {
            *r = DeviceRef::Path(n);
        }
    }
}

pub fn wait_for_device_to_process(dev: &str) {
    let wg = {
        let mut d = st().devices();
        d.processing
            .entry(dev.to_string())
            .or_insert_with(|| {
                let w = WaitGroup::new();
                w.add(1);
                w
            })
            .clone()
    };
    wg.wait();
}

fn mark_processed(dev: &str) {
    if let Some(w) = st().devices().processing.get(dev) {
        w.done();
    }
}

/// Block until a device matching `r` has been probed (or the timeout expires).
pub fn wait_for_device_ref(r: &DeviceRef, timeout: Duration) -> Result<BlkInfo, String> {
    let deadline = (!timeout.is_zero()).then(|| Instant::now() + timeout);
    let s = st();
    let mut d = s.devices();
    loop {
        if let Some(b) = d.processed.iter().find(|b| b.matches(Some(r))) {
            return Ok(b.clone());
        }
        match deadline {
            Some(dl) => {
                let now = Instant::now();
                if now >= dl {
                    return Err("timeout waiting for device".into());
                }
                d = s.device_ready.wait_timeout(d, dl - now).unwrap().0;
            }
            None => d = s.device_ready.wait(d).unwrap(),
        }
    }
}

fn disk_symlink(typ: &str, old: &str, new: &str) -> Result<(), String> {
    let name = format!("/dev/disk/by-{typ}/{new}");
    match std::os::unix::fs::symlink(old, &name) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            debug!("symlink {name}: {e}");
            Ok(())
        }
        Err(e) => Err(format!("symlink {name}: {e}")),
    }
}

pub fn add_block_device(devpath: &str, is_device: bool, symlinks: Vec<String>) -> Result<(), String> {
    {
        let mut d = st().devices();
        if !d.seen.insert(devpath.to_string()) {
            return Ok(());
        }
        d.processing.entry(devpath.to_string()).or_insert_with(|| {
            let w = WaitGroup::new();
            w.add(1);
            w
        });
    }
    struct Done<'a>(&'a str);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            mark_processed(self.0);
        }
    }
    let _done = Done(devpath);

    info!("found a new device {devpath}");
    let mut blk = match read_blk_info(devpath) {
        Ok(b) => b,
        Err(ProbeError::Unknown) => BlkInfo { path: devpath.to_string(), ..Default::default() },
        Err(ProbeError::Io(e)) => return Err(format!("{devpath}: {e}")),
    };
    blk.symlinks = symlinks;
    if is_device {
        // by-path / by-id need sysfs lookups; done before publishing so refs can match them
        blk.hw_path = hwpath::hw_path(devpath).unwrap_or_else(|e| {
            debug!("hwpath {devpath}: {e}");
            String::new()
        });
        blk.wwid = hwpath::wwid(devpath).unwrap_or_default();
    }
    {
        st().devices().processed.push(blk.clone());
        st().device_ready.notify_all();
    }
    if !blk.uuid.is_empty() {
        disk_symlink("uuid", devpath, &blk.uuid.to_string())?;
    }
    if is_device
        && let Err(e) = setup_disk_symlinks(&blk) {
            info!("setupDiskSymlinks: {e}");
        }
    process_blk_info(blk)
}

fn setup_disk_symlinks(blk: &BlkInfo) -> Result<(), String> {
    for id in &blk.wwid {
        if disk_symlink("id", &blk.path, id).is_err() {
            continue;
        }
        if let BlkData::Gpt(parts) = &blk.data {
            for p in parts {
                let _ = disk_symlink("id", &dev_path_for_partition(&blk.path, p.num), &format!("{id}-part{}", p.num + 1));
            }
        }
    }
    if !blk.hw_path.is_empty() {
        disk_symlink("path", &blk.path, &blk.hw_path)?;
        if let BlkData::Gpt(parts) = &blk.data {
            for p in parts {
                let _ = disk_symlink("path", &dev_path_for_partition(&blk.path, p.num), &format!("{}-part{}", blk.hw_path, p.num + 1));
            }
        }
    }
    Ok(())
}

pub fn retry_pending() {
    let pending = std::mem::take(&mut *st().pending.lock().unwrap());
    for b in pending {
        let path = b.path.clone();
        if let Err(e) = process_blk_info(b) {
            warning!("retry pending device {path}: {e}");
        }
    }
}

pub fn process_blk_info(mut blk: BlkInfo) -> Result<(), String> {
    let s = st();
    let mappings = s.luks.lock().unwrap().clone();
    if mappings.iter().any(|m| m.header_ref.is_none() && m.header == blk.path) {
        retry_pending();
        return Ok(());
    }
    if mappings.iter().any(|m| m.header_ref.is_some() && blk.matches(m.header_ref.as_ref())) {
        retry_pending();
    }
    match blk.format.as_str() {
        "luks" => return luks::handle_block_device(&blk),
        "lvm" => return handle_lvm(&blk),
        "mdraid" => return handle_mdraid(&blk),
        "gpt" => return handle_gpt(&blk),
        _ => {}
    }
    if blk.format.is_empty() {
        // maybe a LUKS device with a detached header
        for m in mappings.iter().filter(|m| !m.header.is_empty()) {
            if blk.matches(Some(&m.dref)) {
                blk.format = "luks".into();
                return luks::handle_block_device(&blk);
            }
            let hdr = if m.header_ref.is_some() {
                luks::probe_header_on_device(m)
            } else {
                crate::blkinfo::probe_luks_header(&m.header)
            };
            if let Some(h) = hdr
                && h.matches(Some(&m.dref)) {
                    blk.format = "luks".into();
                    blk.uuid = h.uuid;
                    return luks::handle_block_device(&blk);
                }
        }
        s.pending.lock().unwrap().push(blk.clone());
    }
    let (resume, root) = {
        let r = s.root.lock().unwrap();
        (r.resume.clone(), r.root.clone())
    };
    if blk.matches(resume.as_ref()) {
        resume_from(&blk.path)?;
    }
    if blk.matches(root.as_ref()) {
        let fstype = &s.cmd().rootfstype;
        if blk.format.is_empty() && !fstype.is_empty() {
            blk.format = fstype.clone();
            blk.is_fs = true;
        }
        if blk.format.is_empty() {
            return Err(format!(
                "unable to detect filesystem type for device {} and no 'rootfstype' boot parameter specified",
                blk.path
            ));
        }
        if !blk.is_fs {
            return Err(format!("specified root {} has type {} and cannot be mounted as a filesystem", blk.path, blk.format));
        }
        return mount_root(&blk.path, &blk.format);
    }
    Ok(())
}

fn handle_gpt(blk: &BlkInfo) -> Result<(), String> {
    let BlkData::Gpt(parts) = &blk.data else { return Ok(()) };
    {
        // resolve in place under the lock: other devices read root= concurrently and must
        // never observe it missing
        let mut guard = st().root.lock().unwrap();
        let r = &mut *guard;
        let auto = r.autodiscovery;
        let resolve_root = if auto {
            let has = parts.iter().any(|p| Some(&p.uuid) == r.active_esp.as_ref());
            if has {
                info!("{} table contains active ESP, use it to discover root", blk.path);
            }
            has
        } else {
            true
        };
        let mut flags = r.autodiscovery_flags;
        if resolve_root {
            blk.resolve_gpt_ref(&mut r.root, auto, &mut flags);
        }
        blk.resolve_gpt_ref(&mut r.resume, false, &mut flags);
        r.autodiscovery_flags = flags;
    }
    {
        let mut l = st().luks.lock().unwrap();
        let mut unused = 0;
        for m in l.iter_mut() {
            let mut d = Some(m.dref.clone());
            blk.resolve_gpt_ref(&mut d, false, &mut unused);
            if let Some(d) = d {
                m.dref = d;
            }
        }
    }
    for p in parts {
        disk_symlink("partuuid", &dev_path_for_partition(&blk.path, p.num), &p.uuid.to_string())?;
    }
    Ok(())
}

fn exec_err(cmd: &mut Command) -> Result<std::process::Output, String> {
    let out = cmd.output().map_err(|e| format!("{:?}: {e}", cmd.get_program()))?;
    if !out.status.success() {
        return Err(format!("exit status {}: {}", out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr)));
    }
    Ok(out)
}

fn handle_mdraid(blk: &BlkInfo) -> Result<(), String> {
    if !st().config.enablemdraid {
        info!("MdRaid support is disabled, ignoring mdraid device {}", blk.path);
        return Ok(());
    }
    info!("trying to assemble mdraid array {}", blk.uuid);
    let BlkData::Mdraid { level } = blk.data else { return Ok(()) };
    let module = match level {
        0xfffffffc => "multipath",
        0xffffffff => "linear",
        0 => "raid0",
        1 => "raid1",
        4..=6 => "raid456",
        10 => "raid10",
        _ => return Err(format!("unknown raid level for device {}", blk.path)),
    };
    modules::load(&[module]).wait();
    let out = exec_err(Command::new("mdadm").args(["--export", "--incremental", &blk.path]))?;
    let props = crate::util::parse_properties(&String::from_utf8_lossy(&out.stdout));
    let Some(name) = props.get("MD_DEVNAME") else {
        return Err(format!("mdraid array at {} does not have a MD_DEVNAME property", blk.uuid));
    };
    if props.get("MD_STARTED").map(String::as_str) != Some("yes") {
        info!("mdraid array {name} is not complete, ignore it");
        return Ok(());
    }
    // register under the kernel name (/dev/md127) so partition uevents, which wait for
    // their parent by kernel name, find it; /dev/md/<name> stays a matching symlink
    let link = format!("/dev/md/{name}");
    let real = std::fs::canonicalize(&link).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| link.clone());
    let links = if real != link { vec![link] } else { vec![] };
    add_block_device(&real, false, links)
}

fn handle_lvm(blk: &BlkInfo) -> Result<(), String> {
    if !st().config.enablelvm {
        info!("LVM support is disabled, ignoring lvm physical volume {}", blk.path);
        return Ok(());
    }
    info!("scanning lvm physical volume {}", blk.path);
    exec_err(Command::new("lvm").args(["pvscan", "--cache", "-aay", &blk.path])).map(|_| ())
}

fn resume_from(devpath: &str) -> Result<(), String> {
    let st_ = sys::stat(std::path::Path::new(devpath)).map_err(|e| format!("stat {devpath}: {e}"))?;
    let (ma, mi) = (sys::major(st_.st_rdev), sys::minor(st_.st_rdev));
    info!("resuming device {devpath}, devno=({ma},{mi})");
    std::fs::write("/sys/power/resume", format!("{ma}:{mi}")).map_err(|e| format!("/sys/power/resume: {e}"))
}

fn fsck(dev: &str) -> Result<(), String> {
    if !std::path::Path::new("/usr/bin/fsck").exists() {
        return Ok(());
    }
    let out = Command::new("/usr/bin/fsck").args(["-y", dev]).output().map_err(|e| format!("fsck for {dev}: unknown error {e}"))?;
    let code = out.status.code().unwrap_or(0);
    // 0 = clean, 1 = errors corrected
    if code & !1 != 0 {
        return Err(format!("exit status {code}: {}", String::from_utf8_lossy(&out.stderr)));
    }
    Ok(())
}

pub fn mount_flags() -> (libc::c_ulong, String) {
    let s = st();
    let base = s.root.lock().unwrap().autodiscovery_flags;
    let (mut flags, opts) = sunder_mount_flags(&s.cmd().rootflags, base);
    match s.cmd().read_only {
        Some(true) => flags |= libc::MS_RDONLY,
        Some(false) => flags &= !libc::MS_RDONLY,
        None => {}
    }
    (flags, opts)
}

pub fn sunder_mount_flags(options: &str, mut flags: libc::c_ulong) -> (libc::c_ulong, String) {
    use libc::*;
    let mut out = Vec::new();
    for o in options.split(',') {
        match o {
            "dirsync" => flags |= MS_DIRSYNC,
            "lazytime" => flags |= MS_LAZYTIME,
            "nolazytime" => flags &= !MS_LAZYTIME,
            "noatime" => flags |= MS_NOATIME,
            "atime" => flags &= !MS_NOATIME,
            "nodev" => flags |= MS_NODEV,
            "dev" => flags &= !MS_NODEV,
            "nodiratime" => flags |= MS_NODIRATIME,
            "diratime" => flags &= !MS_NODIRATIME,
            "noexec" => flags |= MS_NOEXEC,
            "exec" => flags &= !MS_NOEXEC,
            "nosuid" => flags |= MS_NOSUID,
            "suid" => flags &= !MS_NOSUID,
            "ro" => flags |= MS_RDONLY,
            "rw" => flags &= !MS_RDONLY,
            "relatime" => flags |= MS_RELATIME,
            "norelatime" => flags &= !MS_RELATIME,
            "silent" => flags |= MS_SILENT,
            "strictatime" => flags |= MS_STRICTATIME,
            "nostrictatime" => flags &= !MS_STRICTATIME,
            "sync" => flags |= MS_SYNCHRONOUS,
            "async" => flags &= !MS_SYNCHRONOUS,
            "nosymfollow" => flags |= 256, // MS_NOSYMFOLLOW
            _ => out.push(o),
        }
    }
    (flags, out.join(","))
}

fn wait_btrfs_ready(dev: &str) -> Result<(), String> {
    #[repr(C)]
    struct VolArgs {
        fd: i64,
        name: [u8; 4088],
    }
    let ctl = std::fs::OpenOptions::new().read(true).write(true).open("/dev/btrfs-control").map_err(|e| format!("/dev/btrfs-control: {e}"))?;
    let mut a = VolArgs { fd: 0, name: [0; 4088] };
    let n = dev.len().min(4087);
    a.name[..n].copy_from_slice(&dev.as_bytes()[..n]);
    let req = sys::ior(0x94, 39, std::mem::size_of::<VolArgs>() as u64);
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(600) {
        let r = sys::ioctl_ptr(&ctl, req, &mut a).map_err(|e| format!("ioctl(BTRFS_IOC_DEVICES_READY): {e}"))?;
        let el = start.elapsed();
        if r == 0 {
            if el > Duration::from_secs(1) {
                info!("Multi-device btrfs at {dev} became fully assembled");
            } else {
                debug!("Btrfs at {dev} is ready without wait");
            }
            return Ok(());
        }
        info!("Waiting for multi-device btrfs at {dev} to become fully assembled, waited {el:?}");
        std::thread::sleep(Duration::from_secs(1));
    }
    Err(format!("Timeout waiting for multi-device btrfs at {dev} to become fully assembled"))
}

pub fn mount_dir(source: &str, target: &str, fstype: &str, flags: libc::c_ulong, opts: &str) -> Result<(), String> {
    std::fs::create_dir_all(target).map_err(|e| format!("mkdir {target}: {e}"))?;
    sys::mount(source, target, fstype, flags, opts).map_err(|e| format!("mount({source}): {e}"))
}

fn mount_root(dev: &str, fstype: &str) -> Result<(), String> {
    let module = if fstype == "iso9660" { "isofs" } else { fstype };
    modules::load(&[module]).wait();
    if fstype == "btrfs" {
        wait_btrfs_ready(dev)?;
    }
    let _g = st().root_mounting.lock().unwrap();
    if st().root_mounted.is_set() {
        return Ok(());
    }
    fsck(dev)?;
    let (flags, opts) = mount_flags();
    info!("mounting {dev}->{NEW_ROOT}, fs={fstype}, flags={flags:#x}, options={opts}");
    mount_dir(dev, NEW_ROOT, fstype, flags, &opts)?;
    st().root_mounted.set();
    Ok(())
}
