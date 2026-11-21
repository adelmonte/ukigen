//! Early-boot networking (booster's network.go): link up, DHCPv4 or static address,
//! default route, resolv.conf. rtnetlink and DHCP are implemented directly.

use std::collections::HashSet;
use std::io;
use std::net::{IpAddr, Ipv4Addr, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::log::{debug, info};
use crate::state::st;

static INITIALIZED: Mutex<Vec<String>> = Mutex::new(Vec::new());
/// Addresses we configured, removed again before switch_root: (ifindex, ip, prefix).
static ADDED: Mutex<Vec<(u32, IpAddr, u8)>> = Mutex::new(Vec::new());
static SEEN: Mutex<Option<HashSet<String>>> = Mutex::new(None);

fn ifindex(name: &str) -> io::Result<u32> {
    let s = std::fs::read_to_string(format!("/sys/class/net/{name}/ifindex"))?;
    s.trim().parse().map_err(|_| io::Error::other("bad ifindex"))
}

fn mac(name: &str) -> Option<[u8; 6]> {
    let s = std::fs::read_to_string(format!("/sys/class/net/{name}/address")).ok()?;
    let v: Vec<u8> = s.trim().split(':').filter_map(|p| u8::from_str_radix(p, 16).ok()).collect();
    v.try_into().ok()
}

fn fmt_mac(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

// ---- rtnetlink ----

struct Rtnl(OwnedFd);

const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_EXCL: u16 = 0x200;
const RTM_NEWLINK: u16 = 16;
const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;
const RTM_NEWROUTE: u16 = 24;
const IFA_LOCAL: u16 = 2;
const IFA_ADDRESS: u16 = 1;
const RTA_GATEWAY: u16 = 5;
const RTA_OIF: u16 = 4;

fn attr(buf: &mut Vec<u8>, ty: u16, data: &[u8]) {
    let len = 4 + data.len();
    buf.extend_from_slice(&(len as u16).to_ne_bytes());
    buf.extend_from_slice(&ty.to_ne_bytes());
    buf.extend_from_slice(data);
    buf.resize(buf.len().div_ceil(4) * 4, 0);
}

fn ip_bytes(ip: &IpAddr) -> (u8, Vec<u8>) {
    match ip {
        IpAddr::V4(a) => (libc::AF_INET as u8, a.octets().to_vec()),
        IpAddr::V6(a) => (libc::AF_INET6 as u8, a.octets().to_vec()),
    }
}

impl Rtnl {
    fn open() -> io::Result<Rtnl> {
        // SAFETY: plain socket/bind on a fresh fd.
        unsafe {
            let fd = libc::socket(libc::AF_NETLINK, libc::SOCK_RAW | libc::SOCK_CLOEXEC, libc::NETLINK_ROUTE);
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let s = Rtnl(OwnedFd::from_raw_fd(fd));
            let mut a: libc::sockaddr_nl = std::mem::zeroed();
            a.nl_family = libc::AF_NETLINK as u16;
            if libc::bind(fd, &a as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_nl>() as u32) < 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(s)
        }
    }

    /// Send one request with NLM_F_ACK and wait for the kernel's answer.
    fn request(&self, ty: u16, flags: u16, payload: &[u8]) -> io::Result<()> {
        let mut msg = Vec::with_capacity(16 + payload.len());
        msg.extend_from_slice(&((16 + payload.len()) as u32).to_ne_bytes());
        msg.extend_from_slice(&ty.to_ne_bytes());
        msg.extend_from_slice(&(flags | NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        msg.extend_from_slice(&1u32.to_ne_bytes()); // seq
        msg.extend_from_slice(&0u32.to_ne_bytes()); // pid
        msg.extend_from_slice(payload);
        // SAFETY: msg is a valid buffer for the duration of the call.
        if unsafe { libc::send(self.0.as_raw_fd(), msg.as_ptr() as *const libc::c_void, msg.len(), 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buf = [0u8; 4096];
        // SAFETY: buf is writable.
        let n = unsafe { libc::recv(self.0.as_raw_fd(), buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n < 20 {
            return Err(io::Error::last_os_error());
        }
        let mtype = u16::from_ne_bytes([buf[4], buf[5]]);
        if mtype == libc::NLMSG_ERROR as u16 {
            let err = i32::from_ne_bytes(buf[16..20].try_into().unwrap());
            if err != 0 {
                return Err(io::Error::from_raw_os_error(-err));
            }
        }
        Ok(())
    }

    fn link_up(&self, idx: u32, up: bool) -> io::Result<()> {
        // struct ifinfomsg { u8 family, pad; u16 type; i32 index; u32 flags; u32 change; }
        let mut p = vec![0u8; 16];
        p[4..8].copy_from_slice(&(idx as i32).to_ne_bytes());
        p[8..12].copy_from_slice(&(if up { libc::IFF_UP as u32 } else { 0 }).to_ne_bytes());
        p[12..16].copy_from_slice(&(libc::IFF_UP as u32).to_ne_bytes());
        self.request(RTM_NEWLINK, 0, &p)
    }

    fn addr(&self, idx: u32, ip: &IpAddr, prefix: u8, add: bool) -> io::Result<()> {
        let (family, b) = ip_bytes(ip);
        // struct ifaddrmsg { u8 family, prefixlen, flags, scope; u32 index; }
        let mut p = vec![family, prefix, 0, 0];
        p.extend_from_slice(&idx.to_ne_bytes());
        attr(&mut p, IFA_LOCAL, &b);
        attr(&mut p, IFA_ADDRESS, &b);
        if add {
            self.request(RTM_NEWADDR, NLM_F_CREATE | NLM_F_EXCL, &p)
        } else {
            self.request(RTM_DELADDR, 0, &p)
        }
    }

    fn default_route(&self, idx: u32, gw: &IpAddr) -> io::Result<()> {
        let (family, b) = ip_bytes(gw);
        // struct rtmsg { family, dst_len, src_len, tos, table, protocol, scope, type; u32 flags }
        let mut p = vec![family, 0, 0, 0, libc::RT_TABLE_MAIN, libc::RTPROT_BOOT, libc::RT_SCOPE_UNIVERSE, libc::RTN_UNICAST];
        p.extend_from_slice(&0u32.to_ne_bytes());
        attr(&mut p, RTA_GATEWAY, &b);
        attr(&mut p, RTA_OIF, &idx.to_ne_bytes());
        self.request(RTM_NEWROUTE, NLM_F_CREATE | NLM_F_EXCL, &p)
    }
}

/// "10.0.2.15/24" or "fd00::5/64"
pub fn parse_cidr(s: &str) -> Result<(IpAddr, u8), String> {
    let (ip, prefix) = s.split_once('/').ok_or_else(|| format!("invalid CIDR address: {s}"))?;
    let ip: IpAddr = ip.parse().map_err(|_| format!("invalid CIDR address: {s}"))?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let p: u8 = prefix.parse().ok().filter(|p| *p <= max).ok_or_else(|| format!("invalid CIDR address: {s}"))?;
    Ok((ip, p))
}

fn write_resolv_conf(servers: &[IpAddr]) -> io::Result<()> {
    let mut s = String::new();
    for ip in servers {
        s.push_str(&format!("nameserver {ip}\n"));
    }
    s.push_str("search .\n");
    std::fs::write("/etc/resolv.conf", s)
}

// ---- DHCPv4 ----

pub struct Lease {
    pub ip: Ipv4Addr,
    pub prefix: u8,
    pub router: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}

const MAGIC: [u8; 4] = [99, 130, 83, 99];

fn dhcp_packet(xid: u32, mac: &[u8; 6], msg_type: u8, requested: Option<(Ipv4Addr, Ipv4Addr)>) -> Vec<u8> {
    let mut p = vec![0u8; 236];
    p[0] = 1; // BOOTREQUEST
    p[1] = 1; // ethernet
    p[2] = 6;
    p[4..8].copy_from_slice(&xid.to_be_bytes());
    p[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast replies: we have no address yet
    p[28..34].copy_from_slice(mac);
    p.extend_from_slice(&MAGIC);
    p.extend_from_slice(&[53, 1, msg_type]);
    let mut cid = vec![61, 7, 1];
    cid.extend_from_slice(mac);
    p.extend_from_slice(&cid);
    if let Some((ip, server)) = requested {
        p.extend_from_slice(&[50, 4]);
        p.extend_from_slice(&ip.octets());
        p.extend_from_slice(&[54, 4]);
        p.extend_from_slice(&server.octets());
    }
    p.extend_from_slice(&[55, 3, 1, 3, 6, 255]); // ask for netmask, router, dns
    p.resize(p.len().max(300), 0);
    p
}

#[derive(Debug)]
pub struct Reply {
    pub xid: u32,
    pub msg_type: u8,
    pub yiaddr: Ipv4Addr,
    pub server: Option<Ipv4Addr>,
    pub mask: Option<Ipv4Addr>,
    pub router: Option<Ipv4Addr>,
    pub dns: Vec<Ipv4Addr>,
}


pub fn parse_reply(b: &[u8]) -> Option<Reply> {
    if b.len() < 240 || b[0] != 2 || b[236..240] != MAGIC {
        return None;
    }
    let ip4 = |s: &[u8]| Ipv4Addr::new(s[0], s[1], s[2], s[3]);
    let mut r = Reply {
        xid: u32::from_be_bytes(b[4..8].try_into().ok()?),
        msg_type: 0,
        yiaddr: ip4(&b[16..20]),
        server: None,
        mask: None,
        router: None,
        dns: Vec::new(),
    };
    let mut i = 240;
    while i < b.len() {
        let code = b[i];
        if code == 255 {
            break;
        }
        if code == 0 {
            i += 1;
            continue;
        }
        let len = *b.get(i + 1)? as usize;
        let v = b.get(i + 2..i + 2 + len)?;
        match code {
            53 if len == 1 => r.msg_type = v[0],
            54 if len == 4 => r.server = Some(ip4(v)),
            1 if len == 4 => r.mask = Some(ip4(v)),
            3 if len >= 4 => r.router = Some(ip4(v)),
            6 => r.dns = v.as_chunks::<4>().0.iter().map(|c| ip4(c)).collect(),
            _ => {}
        }
        i += 2 + len;
    }
    Some(r)
}

fn dhcp_socket(ifname: &str) -> io::Result<UdpSocket> {
    // SAFETY: socket setup on a fresh fd; option values are valid for their sizes.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let sock = UdpSocket::from_raw_fd(fd);
        let one: libc::c_int = 1;
        let sz = std::mem::size_of::<libc::c_int>() as u32;
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_REUSEADDR, &one as *const _ as *const libc::c_void, sz);
        libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_BROADCAST, &one as *const _ as *const libc::c_void, sz);
        if libc::setsockopt(fd, libc::SOL_SOCKET, libc::SO_BINDTODEVICE, ifname.as_ptr() as *const libc::c_void, ifname.len() as u32) < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut a: libc::sockaddr_in = std::mem::zeroed();
        a.sin_family = libc::AF_INET as u16;
        a.sin_port = 68u16.to_be();
        if libc::bind(fd, &a as *const _ as *const libc::sockaddr, std::mem::size_of::<libc::sockaddr_in>() as u32) < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(sock)
    }
}

fn exchange(sock: &UdpSocket, xid: u32, pkt: &[u8], want: u8) -> io::Result<Reply> {
    sock.send_to(pkt, "255.255.255.255:67")?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut buf = [0u8; 1500];
    while Instant::now() < deadline {
        sock.set_read_timeout(Some(deadline.saturating_duration_since(Instant::now()).max(Duration::from_millis(10))))?;
        let Ok(n) = sock.recv(&mut buf) else { break };
        if let Some(r) = parse_reply(&buf[..n]) {
            if r.xid == xid && r.msg_type == want {
                return Ok(r);
            }
            if r.xid == xid && r.msg_type == 6 {
                return Err(io::Error::other("DHCPNAK"));
            }
        }
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "no DHCP reply"))
}

fn dhcp(ifname: &str, mac: &[u8; 6]) -> Result<Lease, String> {
    let sock = dhcp_socket(ifname).map_err(|e| format!("{ifname}: dhcp socket: {e}"))?;
    let mut last = String::new();
    for _ in 0..13 {
        let xid = (crate::sys::clock_us(libc::CLOCK_MONOTONIC) as u32) ^ u32::from_be_bytes([mac[2], mac[3], mac[4], mac[5]]);
        let r = exchange(&sock, xid, &dhcp_packet(xid, mac, 1, None), 2).and_then(|offer| {
            let server = offer.server.ok_or_else(|| io::Error::other("offer without server id"))?;
            exchange(&sock, xid, &dhcp_packet(xid, mac, 3, Some((offer.yiaddr, server))), 5)
        });
        match r {
            Ok(ack) => {
                let prefix = ack.mask.map_or(24, |m| u32::from(m).count_ones() as u8);
                return Ok(Lease { ip: ack.yiaddr, prefix, router: ack.router, dns: ack.dns });
            }
            Err(e) => {
                debug!("{ifname} got error from DHCP exchange: {e}");
                last = e.to_string();
            }
        }
    }
    Err(format!("{ifname}: no DHCP ACK received ({last})"))
}

// ---- interface setup ----

pub fn initialize_interface(ifname: &str) -> Result<(), String> {
    let Some(c) = st().config.network.clone() else {
        info!("network is disabled, skipping interface {ifname}");
        return Ok(());
    };
    if ifname == "lo" {
        return Ok(());
    }
    if !SEEN.lock().unwrap().get_or_insert_with(HashSet::new).insert(ifname.to_string()) {
        return Ok(());
    }
    let idx = ifindex(ifname).map_err(|e| format!("{ifname}: {e}"))?;
    let mac = mac(ifname).ok_or_else(|| format!("{ifname}: no hardware address"))?;
    debug!("detected network interface {ifname} ({})", fmt_mac(&mac));
    if !c.interfaces.is_empty() && !c.interfaces.iter().any(|m| m.as_slice() == mac) {
        info!("interface {ifname} ({}) is not in 'active' list, skipping it", fmt_mac(&mac));
        return Ok(());
    }
    let rt = Rtnl::open().map_err(|e| format!("rtnetlink: {e}"))?;
    rt.link_up(idx, true).map_err(|e| format!("{ifname}: link up: {e}"))?;
    INITIALIZED.lock().unwrap().push(ifname.to_string());
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let flags = std::fs::read_to_string(format!("/sys/class/net/{ifname}/flags")).unwrap_or_default();
        let up = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).unwrap_or(0) & libc::IFF_UP as u32 != 0;
        if up {
            break;
        }
        if Instant::now() > deadline {
            return Err(format!("Unable to setup network link {ifname}: timeout"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    debug!("{ifname}: interface is UP");
    if c.dhcp {
        debug!("{ifname}: run DHCP");
        let l = dhcp(ifname, &mac)?;
        info!("{ifname}: DHCP lease {}/{} router {:?}", l.ip, l.prefix, l.router);
        rt.addr(idx, &IpAddr::V4(l.ip), l.prefix, true).map_err(|e| format!("{ifname}: add address: {e}"))?;
        ADDED.lock().unwrap().push((idx, IpAddr::V4(l.ip), l.prefix));
        if let Some(gw) = l.router {
            rt.default_route(idx, &IpAddr::V4(gw)).map_err(|e| format!("{ifname}: add route: {e}"))?;
        }
        if !l.dns.is_empty() {
            let v: Vec<IpAddr> = l.dns.iter().map(|a| IpAddr::V4(*a)).collect();
            write_resolv_conf(&v).map_err(|e| format!("resolv.conf: {e}"))?;
        }
    } else {
        if !c.ip.is_empty() {
            let (ip, p) = parse_cidr(&c.ip)?;
            rt.addr(idx, &ip, p, true).map_err(|e| format!("{ifname}: add address: {e}"))?;
            ADDED.lock().unwrap().push((idx, ip, p));
        }
        if !c.gateway.is_empty() {
            let gw: IpAddr = c.gateway.parse().map_err(|_| format!("network.gateway: unable to parse ip address {}", c.gateway))?;
            rt.default_route(idx, &gw).map_err(|e| format!("{ifname}: add route: {e}"))?;
        }
        if !c.dns_servers.is_empty() {
            let mut v = Vec::new();
            for s in c.dns_servers.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                v.push(s.parse::<IpAddr>().map_err(|_| format!("Unable to parse IP address for DNS server: {s}"))?);
            }
            write_resolv_conf(&v).map_err(|e| format!("resolv.conf: {e}"))?;
        }
    }
    info!("{ifname}: network configured");
    NET_READY.set();
    Ok(())
}

/// Set once any interface got an address (clevis/tang and SSH wait on it).
pub static NET_READY: std::sync::LazyLock<crate::sync::Event> = std::sync::LazyLock::new(crate::sync::Event::new);

/// Interfaces that exist before our uevent listener started.
pub fn scan_existing() {
    if st().config.network.is_none() {
        return;
    }
    if let Ok(rd) = std::fs::read_dir("/sys/class/net") {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            crate::sync::go(move || initialize_interface(&n));
        }
    }
}

/// Undo our configuration so the real system starts from a clean slate
/// (deleting an address also drops the routes through it).
pub fn shutdown() {
    let Ok(rt) = Rtnl::open() else { return };
    for (idx, ip, p) in ADDED.lock().unwrap().drain(..) {
        let _ = rt.addr(idx, &ip, p, false);
    }
    for ifname in INITIALIZED.lock().unwrap().iter() {
        debug!("shutting down network interface {ifname}");
        if let Ok(idx) = ifindex(ifname) {
            let _ = rt.link_up(idx, false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr() {
        assert_eq!(parse_cidr("10.0.2.15/24").unwrap(), ("10.0.2.15".parse().unwrap(), 24));
        assert!(parse_cidr("10.0.2.15").is_err());
        assert!(parse_cidr("10.0.2.15/33").is_err());
        assert_eq!(parse_cidr("fd00::5/64").unwrap().1, 64);
    }

    #[test]
    fn dhcp_roundtrip() {
        let mac = [0x52, 0x54, 0, 0x12, 0x34, 0x56];
        let p = dhcp_packet(0xdeadbeef, &mac, 1, None);
        assert_eq!(&p[236..240], &MAGIC);
        assert_eq!(&p[28..34], &mac);
        // fake an ACK
        let mut r = vec![0u8; 240];
        r[0] = 2;
        r[4..8].copy_from_slice(&0xdeadbeefu32.to_be_bytes());
        r[16..20].copy_from_slice(&[10, 0, 2, 15]);
        r[236..240].copy_from_slice(&MAGIC);
        r.extend_from_slice(&[53, 1, 5, 1, 4, 255, 255, 255, 0, 3, 4, 10, 0, 2, 2, 6, 8, 10, 0, 2, 3, 1, 1, 1, 1, 255]);
        let a = parse_reply(&r).unwrap();
        assert_eq!((a.msg_type, a.yiaddr, a.router), (5, Ipv4Addr::new(10, 0, 2, 15), Some(Ipv4Addr::new(10, 0, 2, 2))));
        assert_eq!(a.mask.map(|m| u32::from(m).count_ones()), Some(24));
        assert_eq!(a.dns.len(), 2);
        assert!(parse_reply(&r[..100]).is_none());
    }
}
