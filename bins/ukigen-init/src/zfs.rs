//! ZFS root (booster's mountZfsRoot): import the pool, load keys, mount datasets.

use std::process::{Command, Stdio};

use crate::block::{mount_dir, mount_flags};
use crate::log::{debug, warning};
use crate::state::{st, NEW_ROOT};
use crate::modules;

fn output(cmd: &mut Command) -> Result<String, String> {
    let o = cmd.output().map_err(|e| format!("{:?}: {e}", cmd.get_program()))?;
    if !o.status.success() {
        return Err(format!("{:?}: exit status {}: {}", cmd.get_program(), o.status.code().unwrap_or(-1), String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn prop(property: &str, dataset: &str) -> Result<String, String> {
    output(Command::new("zfs").args(["get", "-H", "-o", "value", property, dataset]))
}

fn load_key(root: &str) {
    loop {
        let st = Command::new("zfs").args(["load-key", root]).stdin(Stdio::inherit()).stdout(Stdio::inherit()).stderr(Stdio::inherit()).status();
        match st {
            Ok(s) if s.success() => return,
            Ok(_) => warning!("zfs load-key {root} failed, try again"),
            Err(e) => {
                warning!("running `zfs load-key`: {e}");
                return;
            }
        }
    }
}

pub fn mount_root() -> Result<(), String> {
    modules::load(&["zfs"]).wait();
    let dataset = st().cmd().zfs.clone();
    if dataset.is_empty() {
        return Err("ZFS is enabled but no zfs= boot parameter was given".into());
    }
    let pool = dataset.split('/').next().unwrap_or("").to_string();
    debug!("importing zfs pool {pool}");
    let mut import = Command::new("zpool");
    import.args(["import", "-c", "/etc/zfs/zpool.cache", "-N"]);
    import.args(st().config.zfsimportparams.split_whitespace());
    import.arg(&pool);
    output(&mut import)?;
    let list = output(Command::new("zfs").args(["list", "-H", "-o", "name", "-t", "filesystem", "-r", &dataset]))?;
    let (flags, opts) = mount_flags();
    let opts = if opts.is_empty() { "zfsutil".to_string() } else { format!("zfsutil,{opts}") };
    for ds in list.lines().filter(|l| !l.is_empty()) {
        let enc = prop("encryptionroot", ds)?;
        if enc != "-" && prop("keystatus", &enc)? == "unavailable" {
            load_key(&enc);
        }
        let mp = prop("mountpoint", ds)?;
        match mp.as_str() {
            "none" => continue,
            // legacy datasets: the root dataset is mounted at the new root, others by fstab later
            "legacy" if ds == dataset => mount_dir(ds, NEW_ROOT, "zfs", flags, &opts)?,
            "legacy" => continue,
            m => mount_dir(ds, &format!("{NEW_ROOT}{m}"), "zfs", flags, &opts)?,
        }
    }
    st().root_mounted.set();
    Ok(())
}
