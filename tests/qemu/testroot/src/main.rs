//! /sbin/init for QEMU test root filesystems: report what the initramfs handed over, power off.
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mounts = std::fs::read_to_string("/proc/self/mounts").unwrap_or_else(|_| {
        let _ = std::fs::create_dir_all("/proc");
        // SAFETY: plain mount syscall with static C strings.
        unsafe { libc::mount(c"proc".as_ptr(), c"/proc".as_ptr(), c"proc".as_ptr(), 0, std::ptr::null()) };
        std::fs::read_to_string("/proc/self/mounts").unwrap_or_default()
    });
    let root = mounts.lines().find(|l| l.split(' ').nth(1) == Some("/")).unwrap_or("?").to_string();
    let leftovers = ["/init", "/etc/booster.init.yaml", "/booster.root"].iter().filter(|p| std::path::Path::new(p).exists()).count();
    println!("UKIGEN-ROOT-OK pid={} args={:?} root=[{}] initramfs_leftovers={}", std::process::id(), args, root, leftovers);
    // SAFETY: sync + power off; we are PID 1 in a throwaway VM.
    unsafe {
        libc::sync();
        libc::reboot(libc::LINUX_REBOOT_CMD_POWER_OFF);
    }
}
