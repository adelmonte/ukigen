//! crypttab, virtual console and plymouth support (ports of booster's crypttab.go,
//! console.go and plymouth.go).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::path::Path;
use std::process::Command;

use crate::image::{Image, join};
use crate::initcfg::VirtualConsole;
use crate::log::{debug, warning};
use crate::{Error, cpio, strerror};

fn is_keyfile_on_device(kf: &str) -> bool {
    match kf.split_once(':') {
        Some((_, r)) => ["UUID=", "LABEL=", "PARTUUID=", "PARTLABEL="]
            .iter()
            .any(|p| r.starts_with(p)),
        None => false,
    }
}

/// Copy x-initrd.attach entries of crypttab into the image. Returns whether any uses FIDO2.
pub fn append_crypttab<W: Write>(img: &mut Image<W>, path: &str) -> Result<bool, std::io::Error> {
    let content = std::fs::read_to_string(path)?;
    struct Entry {
        line: String,
        keyfile: String,
        opts: String,
    }
    let mut kept = Vec::new();
    for line in content.split('\n') {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = t.split_whitespace().collect();
        if fields.len() < 2 {
            continue;
        }
        let keyfile = fields.get(2).copied().unwrap_or("").to_string();
        let opt_str = fields.get(3).copied().unwrap_or("");
        let mut has_x = false;
        let mut clean = Vec::new();
        for o in opt_str.split(',').map(str::trim).filter(|o| !o.is_empty()) {
            if o == "x-initrd.attach" {
                has_x = true;
            } else {
                clean.push(o);
            }
        }
        if !has_x {
            continue;
        }
        let clean_str = clean.join(",");
        let mut out = vec![fields[0], fields[1]];
        if fields.len() >= 3 {
            out.push(fields[2]);
        }
        if !clean_str.is_empty() {
            out.push(&clean_str);
        }
        kept.push(Entry {
            line: out.join("\t"),
            keyfile,
            opts: clean_str.clone(),
        });
    }
    if kept.is_empty() {
        return Ok(false);
    }
    let mut buf = String::new();
    for e in &kept {
        buf.push_str(&e.line);
        buf.push('\n');
    }
    let to_io = |e: Error| std::io::Error::other(e.0);
    img.append_content("/etc/crypttab", 0o600, buf.as_bytes())
        .map_err(to_io)?;
    let mut has_fido2 = false;
    for e in &kept {
        let mut skip = false;
        for o in e.opts.split(',').map(str::trim) {
            if matches!(o, "noauto" | "swap" | "tmp" | "plain" | "bitlk" | "tcrypt") {
                skip = true;
                break;
            }
            if o.starts_with("fido2-device=") {
                has_fido2 = true;
            }
        }
        if skip {
            continue;
        }
        let kf = &e.keyfile;
        if !kf.is_empty()
            && kf != "none"
            && kf != "-"
            && kf.starts_with('/')
            && !kf.starts_with("/dev/") // raw-device keyfiles are read at boot, never copied
            && !is_keyfile_on_device(kf)
        {
            img.append_file(kf).map_err(|err| {
                std::io::Error::other(format!("crypttab: keyfile {kf}: {}", err.0))
            })?;
        }
        for o in e.opts.split(',').map(str::trim) {
            let Some(hdr) = o.strip_prefix("header=") else {
                continue;
            };
            if hdr.is_empty()
                || !hdr.starts_with('/')
                || is_keyfile_on_device(hdr)
                || hdr.starts_with("/dev/")
            {
                break;
            }
            img.append_file(hdr).map_err(|err| {
                std::io::Error::other(format!("crypttab: header {hdr}: {}", err.0))
            })?;
            break;
        }
    }
    Ok(has_fido2)
}

/// booster's parseProperties: `(\w+)=\s*(\S+)\s*`, optional quote stripping.
pub fn parse_properties(data: &str, strip: bool) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let b = data.as_bytes();
    let isw = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut i = 0;
    while i < b.len() {
        if !isw(b[i]) {
            i += 1;
            continue;
        }
        let ks = i;
        while i < b.len() && isw(b[i]) {
            i += 1;
        }
        if i >= b.len() || b[i] != b'=' {
            continue;
        }
        let key = &data[ks..i];
        i += 1;
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        let vs = i;
        while i < b.len() && !b[i].is_ascii_whitespace() {
            i += 1;
        }
        if vs == i {
            continue;
        }
        let mut v = data[vs..i].to_string();
        if strip {
            let t = v.trim();
            v = if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
                t[1..t.len() - 1].to_string()
            } else {
                t.to_string()
            };
        }
        out.insert(key.to_string(), v);
    }
    out
}

fn kbd_base() -> String {
    for d in ["/usr/share/kbd", "/usr/lib/kbd"] {
        if Path::new(d).join("consolefonts").exists() {
            return d.into();
        }
    }
    "/usr/share/kbd".into()
}

fn find_kbd_file(dir: &str, name: &str, suffixes: &[&str]) -> Result<Vec<u8>, Error> {
    for s in suffixes {
        for comp in ["", ".gz"] {
            let p = join(dir, &format!("{name}{s}{comp}"));
            let Ok(blob) = std::fs::read(&p) else {
                continue;
            };
            debug(&format!("kbd file '{name}' matched to {p}"));
            if comp.is_empty() {
                return Ok(blob);
            }
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(&blob[..])
                .read_to_end(&mut out)
                .map_err(|e| Error::msg(e.to_string()))?;
            return Ok(out);
        }
    }
    Err(Error::msg(format!(
        "unable to find file for specified font '{name}'"
    )))
}

fn load_keymap(keymap: &str, toggle: &str, utf: bool) -> Result<Vec<u8>, Error> {
    let mut cmd = Command::new("loadkeys");
    cmd.args(["-q", "-b"]);
    if utf {
        cmd.arg("-u");
    }
    cmd.arg(keymap);
    if !toggle.is_empty() {
        cmd.arg(toggle);
    }
    let out = cmd
        .output()
        .map_err(|e| Error::msg(format!("exec: \"loadkeys\": {e}")))?;
    if !out.status.success() {
        return Err(Error::msg(format!(
            "exit status {}: {}",
            out.status.code().unwrap_or(-1),
            String::from_utf8_lossy(&out.stderr)
        )));
    }
    Ok(out.stdout)
}

pub fn enable_virtual_console<W: Write>(
    img: &mut Image<W>,
    vconsole_path: &str,
    locale_path: &str,
) -> Result<VirtualConsole, Error> {
    debug("enabling virtual console");
    let mut conf = VirtualConsole::default();
    let vconf = std::fs::read_to_string(vconsole_path)
        .map_err(|e| Error::msg(format!("open {vconsole_path}: {}", strerror(&e))))?;
    let vprop = parse_properties(&vconf, true);
    let base = kbd_base();
    if let Some(keymap) = vprop.get("KEYMAP") {
        match std::fs::read_to_string(locale_path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => conf.utf = true,
            Err(e) => return Err(Error::msg(format!("open {locale_path}: {}", strerror(&e)))),
            Ok(l) => {
                let lang = parse_properties(&l, true)
                    .get("LANG")
                    .cloned()
                    .unwrap_or_default();
                debug(&format!("detected language - '{lang}'"));
                conf.utf = lang.to_lowercase().ends_with("utf-8");
            }
        }
        conf.keymap_file = "/console/keymap".into();
        conf.keymap = keymap.clone();
        let blob = load_keymap(
            keymap,
            vprop.get("KEYMAP_TOGGLE").map(String::as_str).unwrap_or(""),
            conf.utf,
        )?;
        img.append_content(&conf.keymap_file, 0o644, &blob)?;
    } else {
        warning(&format!(
            "vconsole is enabled but {vconsole_path} does not contain KEYMAP property"
        ));
    }
    if let Some(font) = vprop.get("FONT") {
        img.append_extra_files(&["setfont"])?;
        let blob = find_kbd_file(
            &format!("{base}/consolefonts"),
            font,
            &["", ".psfu", ".psf", ".cp", ".fnt"],
        )?;
        conf.font_file = "/console/font".into();
        img.append_content(&conf.font_file, 0o644, &blob)?;
        if let Some(m) = vprop.get("FONT_MAP") {
            let blob = find_kbd_file(
                &format!("{base}/consoletrans"),
                m,
                &["", ".trans", "_to_uni.trans", ".acm"],
            )?;
            conf.font_map_file = "/console/font.map".into();
            img.append_content(&conf.font_map_file, 0o644, &blob)?;
        }
        if let Some(u) = vprop.get("FONT_UNIMAP") {
            let blob = find_kbd_file(&format!("{base}/unimaps"), u, &["", ".uni", ".sfm"])?;
            conf.font_unicode_file = "/console/font.unimap".into();
            img.append_content(&conf.font_unicode_file, 0o644, &blob)?;
        }
    } else {
        debug(&format!(
            "{vconsole_path} does not provide FONT settings, skip vconsole font configuration"
        ));
    }
    Ok(conf)
}

fn cmd_output(prog: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(prog).args(args).output().ok()?;
    if !o.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn pkg_config(var: &str) -> String {
    cmd_output(
        "pkg-config",
        &[&format!("--variable={var}"), "ply-splash-core"],
    )
    .unwrap_or_default()
}

fn ignore_not_found(r: Result<(), Error>, what: &str) -> Result<(), Error> {
    match r {
        Err(e) if e.0.contains("no such file or directory") => {
            debug(&format!("{what} not found, skipping"));
            Ok(())
        }
        other => other,
    }
}

pub fn detect_host_gpu_modules() -> Vec<String> {
    let mut out = Vec::new();
    let Ok(rd) = std::fs::read_dir("/sys/class/drm") else {
        return out;
    };
    let mut cards: Vec<_> = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| {
            n.starts_with("card")
                && n[4..].starts_with(|c: char| c.is_ascii_digit())
                && !n.contains('-')
        })
        .collect();
    cards.sort();
    for c in cards {
        let dev = format!("/sys/class/drm/{c}/device/driver");
        let Ok(drv) = std::fs::read_link(&dev) else {
            continue;
        };
        if drv.file_name().is_some_and(|n| n == "simple-framebuffer") {
            continue;
        }
        let Ok(m) = std::fs::read_link(format!("{dev}/module")) else {
            continue;
        };
        if let Some(n) = m.file_name() {
            out.push(n.to_string_lossy().into_owned());
        }
    }
    out
}

fn parse_theme_key(file: &str, key: &str) -> Vec<String> {
    let Ok(d) = std::fs::read_to_string(file) else {
        return vec![];
    };
    d.lines()
        .filter_map(|l| l.trim().strip_prefix(key).map(String::from))
        .collect()
}

fn extract_font_family(desc: &str) -> String {
    let styles = [
        "Bold",
        "Italic",
        "Light",
        "Medium",
        "Thin",
        "Black",
        "ExtraBold",
        "SemiBold",
        "ExtraLight",
        "Regular",
        "Condensed",
        "Heavy",
        "Oblique",
        "Ultra-Bold",
        "Semi-Bold",
    ];
    let mut parts: Vec<&str> = desc.split_whitespace().collect();
    while parts.len() > 1 && parts.last().unwrap().parse::<f64>().is_ok() {
        parts.pop();
    }
    while parts.len() > 1 && styles.contains(parts.last().unwrap()) {
        parts.pop();
    }
    parts.join(" ")
}

pub fn add_plymouth_support<W: Write>(img: &mut Image<W>) -> Result<(), Error> {
    debug("adding plymouth support to the image");
    let mut plugin_dir = pkg_config("pluginsdir");
    if plugin_dir.is_empty() {
        for c in ["/usr/lib/plymouth", "/usr/lib64/plymouth"] {
            if Path::new(c).exists() {
                plugin_dir = c.into();
                break;
            }
        }
    }
    let themes_dir = Some(pkg_config("themesdir"))
        .filter(|s| !s.is_empty())
        .unwrap_or("/usr/share/plymouth/themes".into());
    let conf_dir = Some(pkg_config("confdir"))
        .filter(|s| !s.is_empty())
        .unwrap_or("/etc/plymouth".into());
    let policy_dir = Some(pkg_config("policydir"))
        .filter(|s| !s.is_empty())
        .unwrap_or("/usr/share/plymouth".into());
    debug(&format!(
        "plymouth paths: plugins={plugin_dir} themes={themes_dir} conf={conf_dir} policy={policy_dir}"
    ));

    img.append_extra_files(&["plymouthd"])
        .map_err(|e| Error::msg(format!("plymouth binaries: {e}")))?;
    let escrow = join(&plugin_dir, "plymouthd-fd-escrow");
    if Path::new(&escrow).exists() {
        img.append_file(&escrow)
            .map_err(|e| Error::msg(format!("plymouth fd-escrow: {e}")))?;
    }
    let mut sos: Vec<String> = std::fs::read_dir(&plugin_dir)
        .map_err(|e| {
            Error::msg(format!(
                "reading plymouth plugin dir: open {plugin_dir}: {}",
                strerror(&e)
            ))
        })?
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".so"))
        .collect();
    sos.sort();
    for so in sos {
        img.append_file(&join(&plugin_dir, &so))
            .map_err(|e| Error::msg(format!("plymouth plugin {so}: {e}")))?;
    }
    img.append_file(&join(&plugin_dir, "renderers"))
        .map_err(|e| Error::msg(format!("plymouth renderers: {e}")))?;
    for f in [
        join(&conf_dir, "plymouthd.conf"),
        join(&policy_dir, "plymouthd.defaults"),
    ] {
        let r = img.append_file(&f);
        ignore_not_found(r, &format!("plymouth config {f}"))
            .map_err(|e| Error::msg(format!("plymouth config {f}: {e}")))?;
    }
    ignore_not_found(img.append_file("/etc/os-release"), "os-release")?;

    let theme = cmd_output("plymouth-set-default-theme", &[])
        .filter(|s| !s.is_empty())
        .unwrap_or("details".into());
    debug(&format!("plymouth default theme: {theme}"));
    for t in [theme.as_str(), "details", "text"] {
        let d = join(&themes_dir, t);
        if Path::new(&d).exists() {
            img.append_file(&d)
                .map_err(|e| Error::msg(format!("plymouth theme {t}: {e}")))?;
        } else {
            debug(&format!("plymouth theme {t} not found, skipping"));
        }
    }
    let theme_file = join(&themes_dir, &format!("{theme}/{theme}.plymouth"));
    if let Some(image_dir) = parse_theme_key(&theme_file, "ImageDir=").into_iter().next()
        && crate::image::clean(&image_dir) != join(&themes_dir, &theme)
        && Path::new(&image_dir).exists()
    {
        img.append_file(&image_dir)
            .map_err(|e| Error::msg(format!("plymouth theme image dir {image_dir}: {e}")))?;
    }
    let default_ply = join(&themes_dir, "default.plymouth");
    if std::fs::symlink_metadata(&default_ply).is_ok() {
        img.append_file(&default_ply)
            .map_err(|e| Error::msg(format!("default.plymouth: {e}")))?;
    } else {
        let target = format!("{theme}/{theme}.plymouth");
        debug(&format!("synthesizing default.plymouth -> {target}"));
        img.append_entry(&default_ply, cpio::TYPE_SYMLINK | 0o777, target.as_bytes())?;
    }

    let mut families = Vec::new();
    for v in parse_theme_key(&theme_file, "Font=")
        .into_iter()
        .chain(parse_theme_key(&theme_file, "TitleFont="))
    {
        let f = extract_font_family(&v);
        if !f.is_empty() && !families.contains(&f) {
            families.push(f);
        }
    }
    let family = families.first().cloned().unwrap_or("Sans".into());
    for (pattern, dest) in [
        (family.clone(), "/usr/share/fonts/Plymouth.ttf"),
        (
            format!("{family}:style=Bold"),
            "/usr/share/fonts/Plymouth-bold.ttf",
        ),
        (
            "monospace".into(),
            "/usr/share/fonts/Plymouth-monospace.ttf",
        ),
        (
            "monospace:style=Bold".into(),
            "/usr/share/fonts/Plymouth-monospace-bold.ttf",
        ),
    ] {
        let Some(path) =
            cmd_output("fc-match", &["-f", "%{file}", &pattern]).filter(|p| p.starts_with('/'))
        else {
            debug(&format!(
                "plymouth: fc-match could not resolve {pattern:?}, skipping {dest}"
            ));
            continue;
        };
        if let Ok(c) = std::fs::read(&path)
            && let Err(e) = img.append_content(dest, 0o644, &c)
        {
            debug(&format!("plymouth: failed to add font {dest}: {e}"));
        }
    }
    ignore_not_found(
        img.append_file("/etc/vconsole.conf"),
        "plymouth: /etc/vconsole.conf",
    )?;
    match ["/usr/share/X11/xkb", "/usr/share/xkb"]
        .into_iter()
        .find(|d| Path::new(d).exists())
    {
        Some(d) => img
            .append_file(d)
            .map_err(|e| Error::msg(format!("xkb data: {e}")))?,
        None => warning(
            "plymouth: XKB data directory not found (/usr/share/X11/xkb or /usr/share/xkb) — keyboard input may not work",
        ),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn properties() {
        let p = parse_properties(
            "KEYMAP=us\nFONT=\"ter-v16n\"\n# x\nLANG = en_US.UTF-8\n",
            true,
        );
        assert_eq!(p["KEYMAP"], "us");
        assert_eq!(p["FONT"], "ter-v16n");
        assert_eq!(p.get("LANG"), None); // booster requires KEY= without leading space before '='
    }

    #[test]
    fn font_family() {
        assert_eq!(extract_font_family("Cantarell Bold 12"), "Cantarell");
        assert_eq!(
            extract_font_family("DejaVu Sans Mono 10"),
            "DejaVu Sans Mono"
        );
    }
}
