//! Unlock images created by the real cryptsetup and compare the volume key.
//! Skipped when cryptsetup is not installed.
use std::process::Command;

fn have_cryptsetup() -> bool {
    Command::new("cryptsetup").arg("--version").output().is_ok_and(|o| o.status.success())
}

fn make(dir: &std::path::Path, name: &str, args: &[&str]) -> (String, Vec<u8>) {
    let img = dir.join(format!("{name}.img"));
    let pass = dir.join("pass");
    std::fs::write(&pass, b"correct horse").unwrap();
    std::fs::write(&img, vec![0u8; 20 << 20]).unwrap();
    let st = Command::new("cryptsetup")
        .args(["luksFormat", "--batch-mode", "--key-file"])
        .arg(&pass)
        .args(args)
        .arg(&img)
        .status()
        .unwrap();
    assert!(st.success(), "luksFormat {name}");
    let vk = dir.join(format!("{name}.vk"));
    let st = Command::new("cryptsetup")
        .args(["luksDump", "--batch-mode", "--dump-volume-key", "--key-file"])
        .arg(&pass)
        .arg("--volume-key-file")
        .arg(&vk)
        .arg(&img)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(st.success(), "luksDump {name}");
    (img.to_string_lossy().into_owned(), std::fs::read(vk).unwrap())
}

#[test]
fn unlock_cryptsetup_images() {
    if !have_cryptsetup() {
        eprintln!("cryptsetup not found, skipping");
        return;
    }
    let dir = std::env::temp_dir().join(format!("ukigen-luks-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cases: &[(&str, &[&str])] = &[
        ("luks1", &["--type", "luks1", "--iter-time", "10"]),
        ("luks1-cbc", &["--type", "luks1", "--cipher", "aes-cbc-essiv:sha256", "--key-size", "256", "--iter-time", "10"]),
        ("luks2-pbkdf2", &["--type", "luks2", "--pbkdf", "pbkdf2", "--iter-time", "10"]),
        ("luks2-argon2id", &["--type", "luks2", "--pbkdf", "argon2id", "--pbkdf-memory", "65536", "--pbkdf-force-iterations", "4", "--pbkdf-parallel", "4"]),
        ("luks2-argon2i", &["--type", "luks2", "--pbkdf", "argon2i", "--pbkdf-memory", "32768", "--pbkdf-force-iterations", "4"]),
        ("luks2-xts128", &["--type", "luks2", "--key-size", "256", "--pbkdf", "pbkdf2", "--iter-time", "10", "--sector-size", "4096"]),
        ("luks2-sha512", &["--type", "luks2", "--hash", "sha512", "--pbkdf", "pbkdf2", "--iter-time", "10", "--label", "mylabel"]),
    ];
    for (name, args) in cases {
        let (img, vk) = make(&dir, name, args);
        let d = ukigen_luks::Device::open(&img).unwrap();
        let slots = d.slots();
        assert_eq!(slots, vec![0], "{name}");
        assert!(matches!(d.unseal(0, b"wrong"), Err(ukigen_luks::Error::PassphraseMismatch)), "{name}");
        let v = d.unseal(0, b"correct horse").unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(&v.key[..], &vk[..], "{name}: volume key differs from cryptsetup's");
        if *name == "luks2-xts128" {
            assert_eq!(v.sector_size, 4096);
        }
        if *name == "luks2-sha512" {
            assert_eq!(d.label, "mylabel");
        }
        eprintln!("ok {name}: {} offset={} sectors", v.encryption, v.offset_sectors);
    }
    std::fs::remove_dir_all(dir).unwrap();
}
