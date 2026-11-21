//! Kernel uevents over NETLINK_KOBJECT_UEVENT.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

#[derive(Debug, Default, Clone)]
pub struct UEvent {
    pub action: String,
    pub kobj: String,
    pub env: HashMap<String, String>,
}

impl UEvent {
    pub fn get(&self, k: &str) -> &str {
        self.env.get(k).map(String::as_str).unwrap_or("")
    }
}

pub fn parse(buf: &[u8]) -> Option<UEvent> {
    let mut parts = buf.split(|&b| b == 0).filter(|p| !p.is_empty());
    let head = std::str::from_utf8(parts.next()?).ok()?;
    let (action, kobj) = head.split_once('@')?;
    let mut ev = UEvent { action: action.into(), kobj: kobj.into(), env: HashMap::new() };
    for p in parts {
        if let Ok(s) = std::str::from_utf8(p)
            && let Some((k, v)) = s.split_once('=') {
                ev.env.insert(k.into(), v.into());
            }
    }
    Some(ev)
}

pub struct Socket(OwnedFd);

impl Socket {
    pub fn open() -> io::Result<Socket> {
        // SAFETY: plain socket/bind syscalls on a fresh fd.
        unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, libc::NETLINK_KOBJECT_UEVENT);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let sock = Socket(OwnedFd::from_raw_fd(fd));
            let bufsz: libc::c_int = 8 << 20;
            libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &bufsz as *const _ as *const libc::c_void, 4);
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            addr.nl_family = libc::AF_NETLINK as u16;
            addr.nl_groups = 1; // kernel events
            if libc::bind(fd, &addr as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(sock)
        }
    }

    /// Receive one uevent; messages not sent by the kernel (nl_pid != 0) are dropped.
    pub fn recv(&self) -> io::Result<Option<UEvent>> {
        let mut buf = vec![0u8; 16384];
        // SAFETY: zeroed sockaddr_nl/msghdr are valid; iov points at buf for the call.
        unsafe {
            let mut addr: libc::sockaddr_nl = std::mem::zeroed();
            let mut iov = libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: buf.len() };
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_name = &mut addr as *mut _ as *mut libc::c_void;
            msg.msg_namelen = std::mem::size_of::<libc::sockaddr_nl>() as u32;
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            let n = libc::recvmsg(self.0.as_raw_fd(), &mut msg, 0);
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if addr.nl_pid != 0 {
                return Ok(None);
            }
            let ev = parse(&buf[..n as usize]);
            // DEVNAME becomes a /dev path: refuse anything that could escape /dev
            Ok(ev.filter(|e| e.env.get("DEVNAME").is_none_or(|d| !d.split('/').any(|c| c == ".." || c.is_empty()))))
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses() {
        let ev = super::parse(b"add@/devices/pci0000:00/x/block/vda\0ACTION=add\0DEVNAME=vda\0SUBSYSTEM=block\0DEVTYPE=disk\0").unwrap();
        assert_eq!(ev.action, "add");
        assert_eq!(ev.get("DEVNAME"), "vda");
        assert_eq!(ev.get("MISSING"), "");
    }
}
