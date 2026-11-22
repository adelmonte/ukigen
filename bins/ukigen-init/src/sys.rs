//! Thin, safe wrappers over the syscalls PID 1 needs.

use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

fn nul_err() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "string contains a NUL byte")
}

fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| nul_err())
}

fn pcstr(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| nul_err())
}

fn check(r: libc::c_int) -> io::Result<()> {
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub fn mount(source: &str, target: &str, fstype: &str, flags: libc::c_ulong, data: &str) -> io::Result<()> {
    let (s, t, f, d) = (cstr(source)?, cstr(target)?, cstr(fstype)?, cstr(data)?);
    let fp = if fstype.is_empty() { std::ptr::null() } else { f.as_ptr() };
    let dp = if data.is_empty() { std::ptr::null() } else { d.as_ptr() as *const libc::c_void };
    // SAFETY: all pointers are valid NUL-terminated strings or null.
    check(unsafe { libc::mount(s.as_ptr(), t.as_ptr(), fp, flags, dp) })
}

pub fn umount(target: &str, flags: libc::c_int) -> io::Result<()> {
    let t = cstr(target)?;
    // SAFETY: valid C string.
    check(unsafe { libc::umount2(t.as_ptr(), flags) })
}

pub fn finit_module(fd: &impl AsRawFd, params: &str) -> io::Result<()> {
    let p = cstr(params)?;
    // SAFETY: finit_module(fd, params, flags)
    let r = unsafe { libc::syscall(libc::SYS_finit_module, fd.as_raw_fd(), p.as_ptr(), 0) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

pub fn chroot(p: &str) -> io::Result<()> {
    let c = cstr(p)?;
    // SAFETY: valid C string.
    check(unsafe { libc::chroot(c.as_ptr()) })
}

pub fn reboot(cmd: libc::c_int) {
    // SAFETY: sync and reboot have no memory-safety preconditions.
    unsafe {
        libc::sync();
        libc::reboot(cmd);
    }
}

pub fn getpid() -> i32 {
    // SAFETY: trivial syscall.
    unsafe { libc::getpid() }
}

pub fn statfs_type(p: &str) -> io::Result<u32> {
    let c = cstr(p)?;
    // SAFETY: zeroed statfs is a valid output buffer.
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    check(unsafe { libc::statfs(c.as_ptr(), &mut s) })?;
    // f_type is signed on some ABIs; the magic numbers are 32-bit
    Ok(s.f_type as u32)
}

pub fn lstat(p: &Path) -> io::Result<libc::stat> {
    let c = pcstr(p)?;
    // SAFETY: zeroed stat is a valid output buffer.
    let mut s: libc::stat = unsafe { std::mem::zeroed() };
    check(unsafe { libc::lstat(c.as_ptr(), &mut s) })?;
    Ok(s)
}

pub fn stat(p: &Path) -> io::Result<libc::stat> {
    let c = pcstr(p)?;
    // SAFETY: zeroed stat is a valid output buffer.
    let mut s: libc::stat = unsafe { std::mem::zeroed() };
    check(unsafe { libc::stat(c.as_ptr(), &mut s) })?;
    Ok(s)
}

pub fn major(dev: u64) -> u32 {
    libc::major(dev as libc::dev_t)
}
pub fn minor(dev: u64) -> u32 {
    libc::minor(dev as libc::dev_t)
}


pub fn memfd(name: &str) -> io::Result<OwnedFd> {
    let c = cstr(name)?;
    // SAFETY: memfd_create returns a new fd we own.
    let fd = unsafe { libc::memfd_create(c.as_ptr(), 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a freshly created, owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn execv(path: &str, args: &[String]) -> io::Error {
    let Ok(p) = cstr(path) else { return nul_err() };
    let Ok(cargs) = args.iter().map(|a| cstr(a)).collect::<io::Result<Vec<CString>>>() else { return nul_err() };
    let mut ptrs: Vec<*const libc::c_char> = cargs.iter().map(|a| a.as_ptr()).collect();
    ptrs.push(std::ptr::null());
    let env: [*const libc::c_char; 1] = [std::ptr::null()];
    // SAFETY: argv/envp are NULL-terminated arrays of valid C strings.
    unsafe { libc::execve(p.as_ptr(), ptrs.as_ptr(), env.as_ptr()) };
    io::Error::last_os_error()
}

pub fn ioctl_ptr<T>(fd: &impl AsRawFd, req: libc::c_ulong, arg: *mut T) -> io::Result<libc::c_int> {
    // SAFETY: caller provides a pointer matching the ioctl request.
    let r = unsafe { libc::ioctl(fd.as_raw_fd(), req as _, arg) };
    if r < 0 { Err(io::Error::last_os_error()) } else { Ok(r) }
}

pub fn clock_us(clock: libc::clockid_t) -> u64 {
    // SAFETY: zeroed timespec is a valid output buffer.
    let mut t: libc::timespec = unsafe { std::mem::zeroed() };
    unsafe { libc::clock_gettime(clock, &mut t) };
    t.tv_sec as u64 * 1_000_000 + t.tv_nsec as u64 / 1000
}

pub fn uname_release() -> String {
    // SAFETY: zeroed utsname is a valid output buffer.
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    unsafe { libc::uname(&mut u) };
    // SAFETY: release is NUL-terminated by the kernel.
    unsafe { CStr::from_ptr(u.release.as_ptr()) }.to_string_lossy().into_owned()
}

/// ioctl request number encoding (asm-generic).
pub const fn ioc(dir: u64, ty: u64, nr: u64, size: u64) -> libc::c_ulong {
    ((dir << 30) | (size << 16) | (ty << 8) | nr) as libc::c_ulong
}

pub const fn ior(ty: u64, nr: u64, size: u64) -> libc::c_ulong {
    ioc(2, ty, nr, size)
}

/// Set or clear ECHO on stdin.
/// Password entry: no echo and byte-at-a-time reads (ICANON off), or back to a normal line.
pub fn set_password_mode(on: bool) -> io::Result<()> {
    // SAFETY: termios is a plain C struct; tcgetattr fills it.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    check(unsafe { libc::tcgetattr(0, &mut t) })?;
    if on {
        t.c_lflag &= !(libc::ECHO | libc::ICANON);
        t.c_cc[libc::VMIN] = 1;
        t.c_cc[libc::VTIME] = 0;
    } else {
        t.c_lflag |= libc::ECHO | libc::ICANON;
    }
    check(unsafe { libc::tcsetattr(0, libc::TCSANOW, &t) })
}

pub fn set_echo(on: bool) -> io::Result<()> {
    // SAFETY: termios is a plain C struct; tcgetattr fills it.
    let mut t: libc::termios = unsafe { std::mem::zeroed() };
    check(unsafe { libc::tcgetattr(0, &mut t) })?;
    if on {
        t.c_lflag |= libc::ECHO;
    } else {
        t.c_lflag &= !libc::ECHO;
    }
    check(unsafe { libc::tcsetattr(0, libc::TCSANOW, &t) })
}
