//! Test helper: unlock DEVICE with the passphrase in KEYFILE and map it as NAME.
//! usage: open DEVICE KEYFILE NAME [DM_FLAG...]
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let pass = std::fs::read(&a[2]).unwrap();
    let d = ukigen_luks::Device::open_with_header(&a[1], None).unwrap();
    let v = d.slots().into_iter().find_map(|s| d.unseal(s, &pass).ok()).expect("no keyslot unlocked");
    let devno = v.setup_mapper(&a[3], &a[4..], 0).unwrap();
    println!("mapped {} ({}:{})", a[3], devno >> 8, devno & 0xff);
}
