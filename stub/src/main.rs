//! ukigen-stub: a minimal UEFI stub for unified kernel images, without systemd.
//!
//! The UKI is this binary with sections appended by `ukigen`/`eukify build`. At boot it:
//!   1. finds its own `.linux`, `.initrd`, `.ucode`, `.cmdline` and `.dtb` sections in memory
//!      (for multi-profile UKIs: the base sections plus the first profile);
//!   2. picks the kernel command line: `.cmdline`, unless the boot loader passed options and
//!      Secure Boot is off (with Secure Boot on, the signed `.cmdline` always wins);
//!   3. serves `.ucode` + `.initrd` to the kernel through the LINUX_EFI_INITRD_MEDIA LoadFile2
//!      protocol (Linux >= 5.8 EFI stub);
//!   4. installs `.dtb` as the devicetree configuration table, if present;
//!   5. draws `.splash` (an uncompressed 24- or 32-bit BMP) centred on a black screen, if present;
//!   6. loads the embedded kernel from memory and starts it. With Secure Boot on, the
//!      firmware's Security2 check is bypassed for exactly that buffer: it is part of this
//!      already-verified, signed image.
//!
//! Not done (systemd-stub features): TPM measurements, credentials/sysexts/confexts,
//! .dtbauto/.hwids matching, profile selection, systemd EFI variables.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::ptr::null_mut;
use core::sync::atomic::{AtomicUsize, Ordering};

use r_efi::efi;
use r_efi::protocols::graphics_output::{self, BltPixel};
use r_efi::protocols::{device_path, load_file, load_file2, loaded_image};

// ---- .sbat (merged/replaced by ukify; revocation metadata for shim) ----

const SBAT_TEXT: &[u8] = b"sbat,1,SBAT Version,sbat,1,https://github.com/rhboot/shim/blob/main/SBAT.md\nukigen-stub,1,ukigen,ukigen-stub,0.1.2,-\n";
#[used]
#[unsafe(link_section = ".sbat")]
static SBAT: [u8; SBAT_TEXT.len()] = {
    let mut a = [0u8; SBAT_TEXT.len()];
    let mut i = 0;
    while i < a.len() {
        a[i] = SBAT_TEXT[i];
        i += 1;
    }
    a
};

/// Advertised for the host side's feature check: this stub understands a `.ucode` section.
#[used]
static FEATURES: [u8; 22] = *b"ukigen-stub:.ucode;v1;";

// ---- GUIDs not in r-efi ----

const GLOBAL_VARIABLE: efi::Guid = efi::Guid::from_fields(0x8be4df61, 0x93ca, 0x11d2, 0xaa, 0x0d, &[0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c]);
const SECURITY2_ARCH: efi::Guid = efi::Guid::from_fields(0x94ab2f58, 0x1438, 0x4ef1, 0x91, 0x52, &[0x18, 0x94, 0x1a, 0x3a, 0x0e, 0x68]);

/// Device path the Linux EFI stub looks up for its initrd: VenMedia(LINUX_EFI_INITRD_MEDIA_GUID)/End.
/// GUID 5568e427-68fc-4f3d-ac74-ca555231cc68, little-endian fields.
#[repr(C, align(4))]
struct InitrdPath([u8; 24]);
static INITRD_DEVICE_PATH: InitrdPath = InitrdPath([
    device_path::TYPE_MEDIA, device_path::Media::SUBTYPE_VENDOR, 20, 0, //
    0x27, 0xe4, 0x68, 0x55, 0xfc, 0x68, 0x3d, 0x4f, 0xac, 0x74, 0xca, 0x55, 0x52, 0x31, 0xcc, 0x68, //
    device_path::TYPE_END, device_path::End::SUBTYPE_ENTIRE, 4, 0,
]);

// ---- global state (single-threaded boot services environment) ----

static SYSTEM_TABLE: AtomicUsize = AtomicUsize::new(0);
static INITRD_ADDR: AtomicUsize = AtomicUsize::new(0);
static INITRD_LEN: AtomicUsize = AtomicUsize::new(0);
static KERNEL_ADDR: AtomicUsize = AtomicUsize::new(0);
static KERNEL_LEN: AtomicUsize = AtomicUsize::new(0);
static ORIG_SECURITY2: AtomicUsize = AtomicUsize::new(0);

fn st() -> &'static efi::SystemTable {
    // SAFETY: set once at entry from the firmware-provided pointer, valid until ExitBootServices
    unsafe { &*(SYSTEM_TABLE.load(Ordering::Relaxed) as *const efi::SystemTable) }
}

fn bs() -> &'static efi::BootServices {
    // SAFETY: boot services table from the system table, valid while we run
    unsafe { &*st().boot_services }
}

// ---- console ----

fn print(s: &str) {
    let out = st().con_out;
    if out.is_null() {
        return;
    }
    let mut buf = [0u16; 128];
    let mut n = 0;
    let flush = |buf: &mut [u16; 128], n: &mut usize| {
        buf[*n] = 0;
        // SAFETY: NUL-terminated UTF-16 buffer; con_out checked non-null above
        unsafe { ((*out).output_string)(out, buf.as_mut_ptr()) };
        *n = 0;
    };
    for c in s.chars() {
        if n + 3 >= buf.len() {
            flush(&mut buf, &mut n);
        }
        if c == '\n' {
            buf[n] = b'\r' as u16;
            n += 1;
        }
        let mut u = [0u16; 2];
        for unit in c.encode_utf16(&mut u) {
            buf[n] = *unit;
            n += 1;
        }
    }
    flush(&mut buf, &mut n);
}

fn print_hex(v: usize) {
    let mut s = [0u8; 18];
    s[0] = b'0';
    s[1] = b'x';
    for i in 0..16 {
        let d = ((v >> ((15 - i) * 4)) & 0xf) as u8;
        s[2 + i] = if d < 10 { b'0' + d } else { b'a' + d - 10 };
    }
    // only ASCII was written
    print(core::str::from_utf8(&s).unwrap_or("?"));
}

fn fail(msg: &str, status: efi::Status) -> efi::Status {
    print("ukigen-stub: ");
    print(msg);
    if status.is_error() {
        print(": EFI status ");
        print_hex(status.as_usize());
    }
    print("\n");
    // leave the message on screen for a moment before the firmware moves on
    let _ = (bs().stall)(5_000_000);
    if status.is_error() { status } else { efi::Status::LOAD_ERROR }
}

// ---- own PE sections ----

#[derive(Default, Clone, Copy)]
struct Sections {
    linux: Option<&'static [u8]>,
    initrd: Option<&'static [u8]>,
    ucode: Option<&'static [u8]>,
    cmdline: Option<&'static [u8]>,
    dtb: Option<&'static [u8]>,
    splash: Option<&'static [u8]>,
}

fn rd16(b: &[u8], o: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?) as usize)
}
fn rd32(b: &[u8], o: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?) as usize)
}

/// Parse the section table of the loaded image. Sections live at ImageBase + VirtualAddress
/// with VirtualSize bytes of content (ukify sets VirtualSize to the exact payload size).
fn find_sections(image: &'static [u8]) -> Option<Sections> {
    let pe = rd32(image, 0x3c)?;
    if image.get(pe..pe + 4)? != b"PE\0\0" {
        return None;
    }
    let nsec = rd16(image, pe + 6)?;
    let opt = rd16(image, pe + 20)?;
    let table = pe + 24 + opt;
    let mut s = Sections::default();
    let mut profile = -1i32; // -1 = base sections, 0 = first profile, ...
    for i in 0..nsec {
        let e = table + i * 40;
        let name = image.get(e..e + 8)?;
        let vsize = rd32(image, e + 8)?;
        let va = rd32(image, e + 12)?;
        let data: &'static [u8] = image.get(va..va.checked_add(vsize)?)?;
        let name = &name[..name.iter().position(|&c| c == 0).unwrap_or(8)];
        if name == b".profile" {
            profile += 1;
            continue;
        }
        if profile > 0 {
            break; // only the default (first) profile is booted
        }
        match name {
            b".linux" => s.linux = Some(data),
            b".initrd" => s.initrd = Some(data),
            b".ucode" => s.ucode = Some(data),
            b".cmdline" => s.cmdline = Some(data),
            b".dtb" => s.dtb = Some(data),
            b".splash" => s.splash = Some(data),
            _ => {}
        }
    }
    Some(s)
}

// ---- helpers ----

fn secure_boot() -> bool {
    let mut name: [u16; 11] = [0; 11];
    for (d, c) in name.iter_mut().zip("SecureBoot".encode_utf16()) {
        *d = c;
    }
    let mut guid = GLOBAL_VARIABLE;
    let mut v = 0u8;
    let mut size = 1usize;
    // SAFETY: valid buffers sized as passed
    let r = unsafe {
        ((*st().runtime_services).get_variable)(name.as_mut_ptr(), &mut guid, null_mut(), &mut size, (&raw mut v).cast())
    };
    !r.is_error() && size == 1 && v == 1
}

fn alloc_pages(len: usize, kind: efi::MemoryType) -> Result<*mut u8, efi::Status> {
    let mut addr: efi::PhysicalAddress = 0;
    let r = (bs().allocate_pages)(efi::ALLOCATE_ANY_PAGES, kind, len.div_ceil(4096).max(1), &mut addr);
    if r.is_error() { Err(r) } else { Ok(addr as usize as *mut u8) }
}

/// Boot loader options as UTF-16, if they look like a command line (some firmware passes
/// binary junk in LoadOptions for plain Boot#### entries).
fn loader_options(li: &loaded_image::Protocol) -> Option<(*mut c_void, u32)> {
    let size = li.load_options_size as usize;
    if li.load_options.is_null() || size < 2 || !size.is_multiple_of(2) || !(li.load_options as usize).is_multiple_of(2) {
        return None;
    }
    // SAFETY: firmware-provided buffer of `size` bytes, u16-aligned (checked above)
    let chars = unsafe { core::slice::from_raw_parts(li.load_options as *const u16, size / 2) };
    let end = chars.iter().position(|&c| c == 0).unwrap_or(chars.len());
    let text = &chars[..end];
    if text.iter().any(|&c| c < 0x20 && c != b'\t' as u16) || text.iter().all(|&c| c == b' ' as u16 || c == b'\t' as u16) {
        return None;
    }
    Some((li.load_options, li.load_options_size))
}

/// `.cmdline` (UTF-8) -> NUL-terminated UTF-16 in pool memory.
fn utf16_cmdline(text: &[u8]) -> Result<(*mut c_void, u32), efi::Status> {
    let s = core::str::from_utf8(text).map_err(|_| efi::Status::INVALID_PARAMETER)?;
    let s = s.trim_end_matches(['\0', '\n', ' ', '\t', '\r']);
    let units = s.encode_utf16().count() + 1;
    let bytes = units * 2;
    let mut p: *mut c_void = null_mut();
    let r = (bs().allocate_pool)(efi::LOADER_DATA, bytes, &mut p);
    if r.is_error() {
        return Err(r);
    }
    // SAFETY: freshly allocated pool of `bytes` bytes; pool memory is 8-byte aligned
    let out = unsafe { core::slice::from_raw_parts_mut(p as *mut u16, units) };
    for (d, c) in out.iter_mut().zip(s.encode_utf16().chain(core::iter::once(0))) {
        *d = c;
    }
    Ok((p, u32::try_from(bytes).map_err(|_| efi::Status::INVALID_PARAMETER)?))
}

// ---- splash ----

fn channel(px: u32, mask: u32) -> u8 {
    if mask == 0 {
        return 0;
    }
    let v = (px & mask) >> mask.trailing_zeros();
    let bits = mask.count_ones();
    (if bits >= 8 { v >> (bits - 8) } else { v << (8 - bits) }) as u8
}

/// Draw a BMP centred on a black screen, as systemd-stub does. Cropped if larger than the
/// screen. Anything unexpected (no GOP, other BMP formats) just skips the splash.
fn show_splash(bmp: &[u8]) -> Option<()> {
    if bmp.get(..2)? != b"BM" {
        return None;
    }
    let off = rd32(bmp, 10)?;
    let w = rd32(bmp, 18)? as i32;
    let h = rd32(bmp, 22)? as i32;
    let bpp = rd16(bmp, 28)?;
    let masks = match (bpp, rd32(bmp, 30)?) {
        (24 | 32, 0) => [0xff0000, 0xff00, 0xff],
        (32, 3) => [rd32(bmp, 54)? as u32, rd32(bmp, 58)? as u32, rd32(bmp, 62)? as u32],
        _ => return None,
    };
    let top_down = h < 0;
    let (w, h) = (usize::try_from(w).ok()?, h.unsigned_abs() as usize);
    if w == 0 || h == 0 {
        return None;
    }
    let stride = (w * bpp).div_ceil(32) * 4;
    let pixels = bmp.get(off..off.checked_add(stride.checked_mul(h)?)?)?;

    let mut guid = graphics_output::PROTOCOL_GUID;
    let mut p: *mut c_void = null_mut();
    let r = (bs().locate_protocol)(&mut guid, null_mut(), &mut p);
    if r.is_error() || p.is_null() {
        return None;
    }
    let gop = p as *mut graphics_output::Protocol;
    // SAFETY: firmware GOP instance; mode and info describe the current video mode
    let (hres, vres) = unsafe {
        let mode = (*gop).mode;
        if mode.is_null() || (*mode).info.is_null() {
            return None;
        }
        let info = &*(*mode).info;
        (info.horizontal_resolution as usize, info.vertical_resolution as usize)
    };
    let (cw, ch) = (w.min(hres), h.min(vres));
    let bytes = cw * ch * 4;
    let buf = alloc_pages(bytes, efi::LOADER_DATA).ok()? as *mut BltPixel;
    // SAFETY: page allocation of at least cw * ch pixels
    let out = unsafe { core::slice::from_raw_parts_mut(buf, cw * ch) };
    let step = bpp / 8;
    for y in 0..ch {
        let row = &pixels[(if top_down { y } else { h - 1 - y }) * stride..];
        for x in 0..cw {
            let px = &row[x * step..x * step + step];
            let v = u32::from_le_bytes([px[0], px[1], px[2], if step == 4 { px[3] } else { 0 }]);
            out[y * cw + x] = BltPixel { blue: channel(v, masks[2]), green: channel(v, masks[1]), red: channel(v, masks[0]), reserved: 0 };
        }
    }
    let mut black = BltPixel { blue: 0, green: 0, red: 0, reserved: 0 };
    // SAFETY: GOP Blt with a one-pixel fill colour, then our buffer of cw x ch pixels
    unsafe {
        let _ = ((*gop).blt)(gop, &mut black, graphics_output::BLT_VIDEO_FILL, 0, 0, 0, 0, hres, vres, 0);
        let _ = ((*gop).blt)(gop, buf, graphics_output::BLT_BUFFER_TO_VIDEO, 0, 0, (hres - cw) / 2, (vres - ch) / 2, cw, ch, 0);
    }
    let _ = (bs().free_pages)(buf as usize as efi::PhysicalAddress, bytes.div_ceil(4096).max(1));
    Some(())
}

// ---- initrd via LoadFile2 ----

extern "efiapi" fn initrd_load_file(
    _this: *mut load_file::Protocol,
    _path: *mut device_path::Protocol,
    boot_policy: efi::Boolean,
    size: *mut usize,
    buffer: *mut c_void,
) -> efi::Status {
    if bool::from(boot_policy) {
        return efi::Status::UNSUPPORTED;
    }
    if size.is_null() {
        return efi::Status::INVALID_PARAMETER;
    }
    let len = INITRD_LEN.load(Ordering::Relaxed);
    // SAFETY: caller-provided size pointer, checked non-null
    unsafe {
        if buffer.is_null() || *size < len {
            *size = len;
            return efi::Status::BUFFER_TOO_SMALL;
        }
        core::ptr::copy_nonoverlapping(INITRD_ADDR.load(Ordering::Relaxed) as *const u8, buffer as *mut u8, len);
        *size = len;
    }
    efi::Status::SUCCESS
}

static INITRD_LOADER: load_file::Protocol = load_file::Protocol { load_file: initrd_load_file };

/// Make `.ucode` + `.initrd` available; returns the handle carrying the protocols.
fn install_initrd(s: &Sections) -> Result<Option<efi::Handle>, efi::Status> {
    let (addr, len) = match (s.ucode, s.initrd) {
        (None, None) => return Ok(None),
        (None, Some(i)) | (Some(i), None) => (i.as_ptr() as usize, i.len()),
        (Some(u), Some(i)) => {
            // microcode must come first; each piece 4-byte aligned like ukify's concatenation
            let ul = u.len().div_ceil(4) * 4;
            let total = ul + i.len();
            let p = alloc_pages(total, efi::LOADER_DATA)?;
            // SAFETY: p has room for `total` bytes; sources are our own sections
            unsafe {
                core::ptr::copy_nonoverlapping(u.as_ptr(), p, u.len());
                core::ptr::write_bytes(p.add(u.len()), 0, ul - u.len());
                core::ptr::copy_nonoverlapping(i.as_ptr(), p.add(ul), i.len());
            }
            (p as usize, total)
        }
    };
    INITRD_ADDR.store(addr, Ordering::Relaxed);
    INITRD_LEN.store(len, Ordering::Relaxed);
    let mut handle: efi::Handle = null_mut();
    let mut dp_guid = device_path::PROTOCOL_GUID;
    let mut lf_guid = load_file2::PROTOCOL_GUID;
    // the firmware only reads these interfaces
    let r = (bs().install_protocol_interface)(&mut handle, &mut dp_guid, efi::NATIVE_INTERFACE, (&raw const INITRD_DEVICE_PATH) as *mut c_void);
    if r.is_error() {
        return Err(r);
    }
    let r = (bs().install_protocol_interface)(&mut handle, &mut lf_guid, efi::NATIVE_INTERFACE, (&raw const INITRD_LOADER) as *mut c_void);
    if r.is_error() {
        uninstall_initrd(handle, false);
        return Err(r);
    }
    Ok(Some(handle))
}

fn uninstall_initrd(handle: efi::Handle, with_loader: bool) {
    let mut dp_guid = device_path::PROTOCOL_GUID;
    let mut lf_guid = load_file2::PROTOCOL_GUID;
    if with_loader {
        let _ = (bs().uninstall_protocol_interface)(handle, &mut lf_guid, (&raw const INITRD_LOADER) as *mut c_void);
    }
    let _ = (bs().uninstall_protocol_interface)(handle, &mut dp_guid, (&raw const INITRD_DEVICE_PATH) as *mut c_void);
}

// ---- Secure Boot: let LoadImage accept the embedded (unsigned) kernel ----

type FileAuthentication = extern "efiapi" fn(*const Security2, *const device_path::Protocol, *mut c_void, usize, efi::Boolean) -> efi::Status;

#[repr(C)]
struct Security2 {
    file_authentication: FileAuthentication,
}

extern "efiapi" fn security2_hook(
    this: *const Security2,
    path: *const device_path::Protocol,
    buffer: *mut c_void,
    size: usize,
    boot_policy: efi::Boolean,
) -> efi::Status {
    if !buffer.is_null() && buffer as usize == KERNEL_ADDR.load(Ordering::Relaxed) && size == KERNEL_LEN.load(Ordering::Relaxed) {
        return efi::Status::SUCCESS;
    }
    let orig = ORIG_SECURITY2.load(Ordering::Relaxed);
    // SAFETY: the firmware's original handler, saved before we replaced it
    let f = unsafe { core::mem::transmute::<usize, FileAuthentication>(orig) };
    f(this, path, buffer, size, boot_policy)
}

/// Swap in our Security2 handler; returns the protocol to restore afterwards.
fn security_override() -> Option<*mut Security2> {
    let mut guid = SECURITY2_ARCH;
    let mut p: *mut c_void = null_mut();
    let r = (bs().locate_protocol)(&mut guid, null_mut(), &mut p);
    if r.is_error() || p.is_null() {
        return None;
    }
    let sec = p as *mut Security2;
    // SAFETY: firmware protocol instance; we restore the pointer right after LoadImage
    unsafe {
        ORIG_SECURITY2.store((*sec).file_authentication as usize, Ordering::Relaxed);
        (*sec).file_authentication = security2_hook;
    }
    Some(sec)
}

fn security_restore(sec: Option<*mut Security2>) {
    if let Some(sec) = sec {
        let orig = ORIG_SECURITY2.load(Ordering::Relaxed);
        // SAFETY: putting back the firmware's own handler saved by security_override
        unsafe { (*sec).file_authentication = core::mem::transmute::<usize, FileAuthentication>(orig) };
    }
}

// ---- entry ----

#[unsafe(no_mangle)]
pub extern "efiapi" fn efi_main(image: efi::Handle, system_table: *mut efi::SystemTable) -> efi::Status {
    SYSTEM_TABLE.store(system_table as usize, Ordering::Relaxed);
    // keep the feature marker in the binary (the linker drops unreferenced data)
    core::hint::black_box(&FEATURES);

    let mut li_guid = loaded_image::PROTOCOL_GUID;
    let mut li: *mut c_void = null_mut();
    let r = (bs().handle_protocol)(image, &mut li_guid, &mut li);
    if r.is_error() || li.is_null() {
        return fail("cannot get own LoadedImage protocol", r);
    }
    // SAFETY: protocol instance returned by the firmware for our image
    let li = unsafe { &*(li as *const loaded_image::Protocol) };
    // SAFETY: the firmware mapped our whole image (all sections) at image_base
    let own: &'static [u8] = unsafe { core::slice::from_raw_parts(li.image_base as *const u8, li.image_size as usize) };
    let Some(s) = find_sections(own) else {
        return fail("cannot parse own PE headers", efi::Status::LOAD_ERROR);
    };
    let Some(linux) = s.linux else {
        return fail("no .linux section: this stub must be built into a UKI (ukigen / eukify build)", efi::Status::NOT_FOUND);
    };

    if let Some(splash) = s.splash {
        let _ = show_splash(splash);
    }

    let sb = secure_boot();
    let cmdline = match (loader_options(li), s.cmdline) {
        (Some(lo), None) => Some(lo),
        (Some(lo), Some(_)) if !sb => Some(lo), // editing the cmdline is allowed without Secure Boot
        (_, Some(c)) => match utf16_cmdline(c) {
            Ok(v) => Some(v),
            Err(e) => return fail("invalid .cmdline", e),
        },
        (None, None) => None,
    };

    if let Some(dtb) = s.dtb {
        match alloc_pages(dtb.len(), efi::ACPI_RECLAIM_MEMORY) {
            Ok(p) => {
                // SAFETY: allocation holds dtb.len() bytes
                unsafe { core::ptr::copy_nonoverlapping(dtb.as_ptr(), p, dtb.len()) };
                let mut g = efi::DTB_TABLE_GUID;
                let r = (bs().install_configuration_table)(&mut g, p as *mut c_void);
                if r.is_error() {
                    return fail("installing the devicetree failed", r);
                }
            }
            Err(e) => return fail("allocating memory for the devicetree failed", e),
        }
    }

    let initrd = match install_initrd(&s) {
        Ok(h) => h,
        Err(e) => return fail("registering the initrd failed", e),
    };

    KERNEL_ADDR.store(linux.as_ptr() as usize, Ordering::Relaxed);
    KERNEL_LEN.store(linux.len(), Ordering::Relaxed);
    let sec = if sb { security_override() } else { None };
    let mut kernel: efi::Handle = null_mut();
    let r = (bs().load_image)(efi::Boolean::FALSE, image, null_mut(), linux.as_ptr() as *mut c_void, linux.len(), &mut kernel);
    security_restore(sec);
    if r.is_error() {
        if let Some(h) = initrd {
            uninstall_initrd(h, true);
        }
        return fail("loading the embedded kernel failed", r);
    }

    let mut kli: *mut c_void = null_mut();
    let r = (bs().handle_protocol)(kernel, &mut li_guid, &mut kli);
    if r.is_error() || kli.is_null() {
        let _ = (bs().unload_image)(kernel);
        return fail("cannot get the kernel's LoadedImage protocol", r);
    }
    if let Some((p, n)) = cmdline {
        // SAFETY: the kernel image's LoadedImage, before it starts
        unsafe {
            let kli = &mut *(kli as *mut loaded_image::Protocol);
            kli.load_options = p;
            kli.load_options_size = n;
        }
    }

    let r = (bs().start_image)(kernel, null_mut(), null_mut());
    // only reached if the kernel's EFI stub returned (e.g. it failed early)
    let _ = (bs().unload_image)(kernel);
    if let Some(h) = initrd {
        uninstall_initrd(h, true);
    }
    fail("the kernel returned", r)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    if SYSTEM_TABLE.load(Ordering::Relaxed) != 0 {
        print("ukigen-stub: internal error\n");
    }
    loop {
        core::hint::spin_loop();
    }
}
