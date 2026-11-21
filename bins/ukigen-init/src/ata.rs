//! ATA IDENTIFY DEVICE via SG_IO (ATA PASS-THROUGH 16), for /dev/disk/by-id/ata-* names.

use std::os::fd::AsRawFd;

pub struct Identify {
    pub model: String,
    pub serial: String,
    pub wwn: u64,
}

#[repr(C)]
struct SgIoHdr {
    interface_id: i32,
    dxfer_direction: i32,
    cmd_len: u8,
    mx_sb_len: u8,
    iovec_count: u16,
    dxfer_len: u32,
    dxferp: *mut u8,
    cmdp: *const u8,
    sbp: *mut u8,
    timeout: u32,
    flags: u32,
    pack_id: i32,
    usr_ptr: *mut u8,
    status: u8,
    masked_status: u8,
    msg_status: u8,
    sb_len_wr: u8,
    host_status: u16,
    driver_status: u16,
    resid: i32,
    duration: u32,
    info: u32,
}

fn ata_string(words: &[u8]) -> String {
    // ATA strings are byte-swapped per 16-bit word
    let mut b = Vec::with_capacity(words.len());
    for w in words.as_chunks::<2>().0 {
        b.push(w[1]);
        b.push(w[0]);
    }
    String::from_utf8_lossy(&b).trim().to_string()
}

pub fn identify(dev: String) -> Option<Identify> {
    let f = std::fs::File::open(&dev).ok()?;
    let mut buf = [0u8; 512];
    let mut sense = [0u8; 32];
    // ATA PASS-THROUGH(16): protocol PIO data-in, t_dir=1, byt_blok=1, t_length=2; command 0xEC
    let cdb: [u8; 16] = [0x85, 4 << 1, 0x0e, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0xec, 0];
    let mut h = SgIoHdr {
        interface_id: b'S' as i32,
        dxfer_direction: -3, // SG_DXFER_FROM_DEV
        cmd_len: 16,
        mx_sb_len: sense.len() as u8,
        iovec_count: 0,
        dxfer_len: 512,
        dxferp: buf.as_mut_ptr(),
        cmdp: cdb.as_ptr(),
        sbp: sense.as_mut_ptr(),
        timeout: 5000,
        flags: 0,
        pack_id: 0,
        usr_ptr: std::ptr::null_mut(),
        status: 0,
        masked_status: 0,
        msg_status: 0,
        sb_len_wr: 0,
        host_status: 0,
        driver_status: 0,
        resid: 0,
        duration: 0,
        info: 0,
    };
    // SAFETY: SG_IO with a correctly sized header and buffers that outlive the call.
    let r = unsafe { libc::ioctl(f.as_raw_fd(), 0x2285, &mut h) };
    if r < 0 || h.status != 0 && h.status != 2 {
        return None;
    }
    let w = |i: usize| u16::from_le_bytes([buf[i * 2], buf[i * 2 + 1]]) as u64;
    let wwn = (w(108) << 48) | (w(109) << 32) | (w(110) << 16) | w(111);
    Some(Identify { serial: ata_string(&buf[20..40]), model: ata_string(&buf[54..94]), wwn })
}
