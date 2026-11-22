//! Test helper: encrypt a plaintext image into the data area of an existing LUKS container,
//! using a volume key dumped by `cryptsetup luksDump --dump-volume-key --volume-key-file`.
//! usage: encrypt LUKS_IMG VOLUME_KEY_FILE PLAINTEXT_IMG CIPHER OFFSET_BYTES [SECTOR_SIZE]
use std::io::{Read, Seek, SeekFrom, Write};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let key = std::fs::read(&a[2]).unwrap();
    let mut plain = Vec::new();
    std::fs::File::open(&a[3]).unwrap().read_to_end(&mut plain).unwrap();
    let off: u64 = a[5].parse().unwrap();
    let ss: usize = a.get(6).map(|s| s.parse().unwrap()).unwrap_or(512);
    plain.resize(plain.len().div_ceil(ss) * ss, 0);
    // LUKS2 IVs count 512-byte sectors, also with larger encryption sectors
    for (i, chunk) in plain.chunks_mut(ss).enumerate() {
        let iv_sector = (i * (ss / 512)) as u64;
        ukigen_luks::crypto::crypt_sectors(&a[4], &key, chunk, ss, iv_sector, true).unwrap();
    }
    let mut f = std::fs::OpenOptions::new().write(true).open(&a[1]).unwrap();
    f.seek(SeekFrom::Start(off)).unwrap();
    f.write_all(&plain).unwrap();
}
