//! Test /init: load uhid, start softfido in the background, then exec ukigen-init as PID 1.
use std::os::fd::AsRawFd;

fn main() {
    // SAFETY: plain syscalls with valid C strings.
    unsafe {
        libc::mount(c"dev".as_ptr(), c"/dev".as_ptr(), c"devtmpfs".as_ptr(), 0, std::ptr::null());
    }
    for m in ["/usr/lib/modules/uhid.ko"] {
        if let Ok(f) = std::fs::File::open(m) {
            // SAFETY: finit_module on an open module file.
            unsafe { libc::syscall(libc::SYS_finit_module, f.as_raw_fd(), c"".as_ptr(), 0) };
        }
    }
    // SAFETY: fork/exec in a fresh PID 1.
    unsafe {
        if libc::fork() == 0 {
            let args = [c"/usr/bin/softfido".as_ptr(), std::ptr::null()];
            libc::execv(args[0], args.as_ptr());
            libc::_exit(1);
        }
        // wait (max 3 s) until softfido has opened /dev/uhid and created its device,
        // then give /dev back: ukigen-init mounts its own devtmpfs there
        libc::mount(c"sys".as_ptr(), c"/sys".as_ptr(), c"sysfs".as_ptr(), 0, std::ptr::null());
        for _ in 0..60 {
            if std::fs::read_dir("/sys/class/hidraw").is_ok_and(|mut d| d.next().is_some())
                || std::fs::read_dir("/sys/devices/virtual/misc/uhid").is_ok_and(|_| std::path::Path::new("/sys/bus/hid/devices").read_dir().is_ok_and(|mut d| d.next().is_some()))
            {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        libc::umount2(c"/sys".as_ptr(), libc::MNT_DETACH);
        libc::umount2(c"/dev".as_ptr(), libc::MNT_DETACH);
        let args = [c"/init".as_ptr(), std::ptr::null()];
        libc::execv(c"/usr/bin/ukigen-init".as_ptr(), args.as_ptr());
    }
}
