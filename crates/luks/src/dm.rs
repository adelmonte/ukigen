//! Minimal device-mapper ioctl client (create + load table + resume).

use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;

use crate::Error;

const DM_IOCTL_SIZE: usize = 312;
const DM_SECURE_DATA_FLAG: u32 = 1 << 15;

const fn iowr(nr: u64) -> libc::c_ulong {
    ((3u64 << 30) | ((DM_IOCTL_SIZE as u64) << 16) | (0xfd << 8) | nr) as libc::c_ulong
}
const DM_VERSION: libc::c_ulong = iowr(0);
const DM_DEV_CREATE: libc::c_ulong = iowr(3);
const DM_DEV_REMOVE: libc::c_ulong = iowr(4);
const DM_DEV_SUSPEND: libc::c_ulong = iowr(6);
const DM_TABLE_LOAD: libc::c_ulong = iowr(9);

/// Build a dm_ioctl buffer: header + optional payload.
fn buf(name: &str, uuid: &str, flags: u32, event_nr: u32, payload: &[u8], target_count: u32) -> Vec<u8> {
    let total = DM_IOCTL_SIZE + payload.len() + 16384;
    let mut b = vec![0u8; total];
    b[0..4].copy_from_slice(&4u32.to_ne_bytes()); // version 4.0.0
    b[12..16].copy_from_slice(&(total as u32).to_ne_bytes()); // data_size
    b[16..20].copy_from_slice(&(DM_IOCTL_SIZE as u32).to_ne_bytes()); // data_start
    b[20..24].copy_from_slice(&target_count.to_ne_bytes());
    b[28..32].copy_from_slice(&flags.to_ne_bytes());
    b[32..36].copy_from_slice(&event_nr.to_ne_bytes());
    let n = name.len().min(127);
    b[48..48 + n].copy_from_slice(&name.as_bytes()[..n]);
    let u = uuid.len().min(128);
    b[176..176 + u].copy_from_slice(&uuid.as_bytes()[..u]);
    b[DM_IOCTL_SIZE..DM_IOCTL_SIZE + payload.len()].copy_from_slice(payload);
    b
}

fn ioctl(ctl: &File, req: libc::c_ulong, b: &mut [u8]) -> io::Result<()> {
    // SAFETY: b is at least DM_IOCTL_SIZE bytes and data_size describes its full length.
    let r = unsafe { libc::ioctl(ctl.as_raw_fd(), req as _, b.as_mut_ptr()) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

fn dev_of(b: &[u8]) -> u64 {
    u64::from_ne_bytes(b[40..48].try_into().unwrap())
}

fn control() -> Result<File, Error> {
    let _ = std::fs::create_dir_all("/dev/mapper");
    if !std::path::Path::new("/dev/mapper/control").exists() {
        // devtmpfs normally creates it once dm_mod is loaded
        let c = std::ffi::CString::new("/dev/mapper/control").unwrap();
        // SAFETY: mknod with a valid path; misc device 10:236.
        unsafe { libc::mknod(c.as_ptr(), libc::S_IFCHR | 0o600, libc::makedev(10, 236)) };
    }
    std::fs::OpenOptions::new().read(true).write(true).open("/dev/mapper/control").map_err(|e| Error::Io(format!("/dev/mapper/control: {e}")))
}

/// Create a dm-crypt device. `params` holds the key: buffers are wiped by the kernel (secure flag)
/// and ours are zeroed before return.
pub fn create_crypt(name: &str, uuid: &str, length: u64, params: &str, cookie: u32) -> Result<u64, Error> {
    let ctl = control()?;
    let mut v = buf("", "", 0, 0, &[], 0);
    ioctl(&ctl, DM_VERSION, &mut v).map_err(|e| Error::Io(format!("DM_VERSION: {e}")))?;

    let mut c = buf(name, uuid, 0, 0, &[], 0);
    ioctl(&ctl, DM_DEV_CREATE, &mut c).map_err(|e| Error::Io(format!("DM_DEV_CREATE {name}: {e}")))?;

    // dm_target_spec { u64 sector_start; u64 length; i32 status; u32 next; char type[16]; } + params
    let mut spec = Vec::with_capacity(40 + params.len() + 8);
    spec.extend_from_slice(&0u64.to_ne_bytes());
    spec.extend_from_slice(&length.to_ne_bytes());
    spec.extend_from_slice(&0i32.to_ne_bytes());
    let plen = (40 + params.len() + 1).div_ceil(8) * 8;
    spec.extend_from_slice(&(plen as u32).to_ne_bytes());
    let mut ty = [0u8; 16];
    ty[..5].copy_from_slice(b"crypt");
    spec.extend_from_slice(&ty);
    spec.extend_from_slice(params.as_bytes());
    spec.resize(plen, 0);
    let mut t = buf(name, "", DM_SECURE_DATA_FLAG, 0, &spec, 1);
    let res = ioctl(&ctl, DM_TABLE_LOAD, &mut t);
    t.iter_mut().for_each(|b| *b = 0);
    spec.iter_mut().for_each(|b| *b = 0);
    if let Err(e) = res {
        let mut r = buf(name, "", 0, 0, &[], 0);
        let _ = ioctl(&ctl, DM_DEV_REMOVE, &mut r);
        return Err(Error::Io(format!("DM_TABLE_LOAD {name}: {e}")));
    }
    // resume = activate; event_nr carries the udev cookie into the uevent (DM_COOKIE)
    let mut s = buf(name, "", DM_SECURE_DATA_FLAG, cookie, &[], 0);
    if let Err(e) = ioctl(&ctl, DM_DEV_SUSPEND, &mut s) {
        let mut r = buf(name, "", 0, 0, &[], 0);
        let _ = ioctl(&ctl, DM_DEV_REMOVE, &mut r);
        return Err(Error::Io(format!("DM_DEV_SUSPEND(resume) {name}: {e}")));
    }
    Ok(dev_of(&s))
}

/// Size in bytes of a block device (or regular file).
pub fn block_size(f: &File) -> io::Result<u64> {
    let md = f.metadata()?;
    if md.is_file() {
        return Ok(md.len());
    }
    // BLKGETSIZE64 = _IOR(0x12, 114, size_t): the size field depends on the pointer width
    const BLKGETSIZE64: u64 = (2 << 30) | ((std::mem::size_of::<usize>() as u64) << 16) | (0x12 << 8) | 114;
    let mut sz: u64 = 0;
    // SAFETY: BLKGETSIZE64 writes a u64.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), BLKGETSIZE64 as _, &mut sz) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(sz) }
}
