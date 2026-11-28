//! /etc/booster.init.yaml: the config the init binary reads. Emitted in yaml.v3's style
//! (lowercased field names, struct field order, omitempty, 4-space indent).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

#[derive(Debug, Default, Clone)]
pub struct InitNetwork {
    pub interfaces: Vec<[u8; 6]>,
    pub dhcp: bool,
    pub ip: String,
    pub gateway: String,
    pub dns_servers: String,
    pub ssh_host_key: String,
    pub ssh_authorized_keys: String,
    pub ssh_listen: String,
}

#[derive(Debug, Default, Clone)]
pub struct VirtualConsole {
    pub keymap_file: String,
    /// KEYMAP name from vconsole.conf; not emitted, only feeds password_layout.
    pub keymap: String,
    pub utf: bool,
    pub font_file: String,
    pub font_map_file: String,
    pub font_unicode_file: String,
}

#[derive(Debug, Default, Clone)]
pub struct InitConfig {
    pub network: Option<InitNetwork>,
    pub module_dependencies: BTreeMap<String, Vec<String>>,
    pub module_post_dependencies: BTreeMap<String, Vec<String>>,
    pub modules_force_load: Vec<String>,
    pub modprobe_options: BTreeMap<String, String>,
    pub builtin_modules: BTreeSet<String>,
    pub kernel: String,
    pub mount_timeout: i64,
    pub virtual_console: Option<VirtualConsole>,
    pub enable_lvm: bool,
    pub enable_mdraid: bool,
    pub enable_zfs: bool,
    pub zfs_import_params: String,
    pub enable_plymouth: bool,
    pub serialize_tokens: bool,
    pub token_timeout: i64,
    pub pin_delay: i64,
    pub clevis_timeout: i64,
    pub tpm2_timeout: i64,
    pub fido2_timeout: i64,
    pub password_echo: String,
    pub prompt_after_force_load: bool,
    pub password_prompt: String,
    pub password_caps_warning: bool,
    pub password_layout: String,
    pub password_lockout: u32,
    pub password_lockout_time: i64,
}

/// Would yaml.v3 resolve this plain scalar as an int or float?
fn resolves_to_number(s: &str) -> bool {
    let t = s.strip_prefix(['-', '+']).unwrap_or(s);
    if t.is_empty() {
        return false;
    }
    let all = |b: &str, f: fn(char) -> bool| {
        !b.is_empty() && b.chars().all(|c| f(c) || c == '_') && !b.starts_with('_')
    };
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        return all(h, |c| c.is_ascii_hexdigit());
    }
    if let Some(o) = t.strip_prefix("0o").or_else(|| t.strip_prefix("0O")) {
        return all(o, |c| ('0'..='7').contains(&c));
    }
    if let Some(b) = t.strip_prefix("0b").or_else(|| t.strip_prefix("0B")) {
        return all(b, |c| c == '0' || c == '1');
    }
    if all(t, |c| c.is_ascii_digit()) {
        return true;
    }
    // ^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$
    let (mant, exp) = match t.find(['e', 'E']) {
        Some(i) => (&t[..i], Some(&t[i + 1..])),
        None => (t, None),
    };
    let mant_ok = match mant.split_once('.') {
        Some((a, b)) => {
            (a.is_empty() && !b.is_empty() || !a.is_empty())
                && a.chars().all(|c| c.is_ascii_digit())
                && b.chars().all(|c| c.is_ascii_digit())
        }
        None => !mant.is_empty() && mant.chars().all(|c| c.is_ascii_digit()),
    };
    let exp_ok = match exp {
        None => true,
        Some(e) => {
            let e = e.strip_prefix(['-', '+']).unwrap_or(e);
            !e.is_empty() && e.chars().all(|c| c.is_ascii_digit())
        }
    };
    mant_ok && exp_ok
}

/// Quote a scalar if YAML would otherwise read it as something other than a plain string.
pub fn scalar(s: &str) -> String {
    let lower = s.to_ascii_lowercase();
    let reserved = matches!(
        lower.as_str(),
        "" | "~"
            | "null"
            | "true"
            | "false"
            | "yes"
            | "no"
            | "on"
            | "off"
            | "y"
            | "n"
            | ".inf"
            | "-.inf"
            | "+.inf"
            | ".nan"
    );
    let numeric = resolves_to_number(s);
    let special_start = s.starts_with([
        '-', '?', ':', ',', '[', ']', '{', '}', '#', '&', '*', '!', '|', '>', '\'', '"', '%', '@',
        '`', ' ',
    ]);
    let bad_inside = s.contains(": ")
        || s.contains(" #")
        || s.ends_with(':')
        || s.ends_with(' ')
        // any non-ASCII char could be a YAML line break (U+0085, U+2028, U+2029)
        || s.chars().any(|c| c.is_control() || !c.is_ascii());
    if reserved || numeric || special_start || bad_inside {
        let mut o = String::from("\"");
        for c in s.chars() {
            match c {
                '"' => o.push_str("\\\""),
                '\\' => o.push_str("\\\\"),
                '\n' => o.push_str("\\n"),
                '\t' => o.push_str("\\t"),
                '\r' => o.push_str("\\r"),
                c if c.is_control() || c == '\u{2028}' || c == '\u{2029}' => {
                    let _ = write!(o, "\\u{:04X}", c as u32);
                }
                c => o.push(c),
            }
        }
        o.push('"');
        o
    } else {
        s.to_string()
    }
}

/// yaml.v3's map key ordering (sorter.go keyList.Less) for string keys.
pub fn yaml_key_less(a: &str, b: &str) -> bool {
    let ar: Vec<char> = a.chars().collect();
    let br: Vec<char> = b.chars().collect();
    let mut digits = false;
    let n = ar.len().min(br.len());
    for i in 0..n {
        if ar[i] == br[i] {
            digits = ar[i].is_numeric();
            continue;
        }
        let al = ar[i].is_alphabetic();
        let bl = br[i].is_alphabetic();
        if al && bl {
            return ar[i] < br[i];
        }
        if al || bl {
            return if digits { al } else { bl };
        }
        let (mut an, mut bn): (i64, i64) = (0, 0);
        if ar[i] == '0' || br[i] == '0' {
            let mut j = i as isize - 1;
            while j >= 0 && ar[j as usize].is_numeric() {
                if ar[j as usize] != '0' {
                    an = 1;
                    bn = 1;
                    break;
                }
                j -= 1;
            }
        }
        let mut ai = i;
        while ai < ar.len() && ar[ai].is_ascii_digit() {
            an = an.wrapping_mul(10).wrapping_add(ar[ai] as i64 - '0' as i64);
            ai += 1;
        }
        let mut bi = i;
        while bi < br.len() && br[bi].is_ascii_digit() {
            bn = bn.wrapping_mul(10).wrapping_add(br[bi] as i64 - '0' as i64);
            bi += 1;
        }
        if an != bn {
            return an < bn;
        }
        if ai != bi {
            return ai < bi;
        }
        return ar[i] < br[i];
    }
    ar.len() < br.len()
}

fn sorted_keys<'a, I: Iterator<Item = &'a String>>(it: I) -> Vec<&'a String> {
    let mut v: Vec<&String> = it.collect();
    v.sort_by(|a, b| {
        if yaml_key_less(a, b) {
            std::cmp::Ordering::Less
        } else if yaml_key_less(b, a) {
            std::cmp::Ordering::Greater
        } else {
            std::cmp::Ordering::Equal
        }
    });
    v
}

fn kv(out: &mut String, indent: usize, k: &str, v: &str) {
    let _ = writeln!(out, "{:indent$}{k}: {}", "", scalar(v));
}

fn list(out: &mut String, indent: usize, items: &[String]) {
    for i in items {
        let _ = writeln!(out, "{:indent$}- {}", "", scalar(i));
    }
}

impl InitConfig {
    pub fn to_yaml(&self) -> String {
        let mut o = String::new();
        if let Some(n) = &self.network {
            o.push_str("network:\n");
            if !n.interfaces.is_empty() {
                o.push_str("    interfaces:\n");
                for mac in &n.interfaces {
                    for (i, b) in mac.iter().enumerate() {
                        let prefix = if i == 0 {
                            "        - - "
                        } else {
                            "          - "
                        };
                        let _ = writeln!(o, "{prefix}{b}");
                    }
                }
            }
            if n.dhcp {
                o.push_str("    dhcp: true\n");
            }
            for (k, v) in [
                ("ip", &n.ip),
                ("gateway", &n.gateway),
                ("dns_servers", &n.dns_servers),
                ("ssh_host_key", &n.ssh_host_key),
                ("ssh_authorized_keys", &n.ssh_authorized_keys),
                ("ssh_listen", &n.ssh_listen),
            ] {
                if !v.is_empty() {
                    kv(&mut o, 4, k, v);
                }
            }
            if o.ends_with("network:\n") {
                // yaml.v3 writes an empty struct as {}
                o.truncate(o.len() - 1);
                o.push_str(" {}\n");
            }
        }
        for (name, m) in [
            ("moduledependencies", &self.module_dependencies),
            ("modulepostdependencies", &self.module_post_dependencies),
        ] {
            if m.is_empty() {
                continue;
            }
            let _ = writeln!(o, "{name}:");
            for k in sorted_keys(m.keys()) {
                let _ = writeln!(o, "    {}:", scalar(k));
                list(&mut o, 8, &m[k]);
            }
        }
        if !self.modules_force_load.is_empty() {
            o.push_str("modulesforceload:\n");
            list(&mut o, 4, &self.modules_force_load);
        }
        if !self.modprobe_options.is_empty() {
            o.push_str("modprobeoptions:\n");
            for k in sorted_keys(self.modprobe_options.keys()) {
                let _ = writeln!(
                    o,
                    "    {}: {}",
                    scalar(k),
                    scalar(&self.modprobe_options[k])
                );
            }
        }
        if !self.builtin_modules.is_empty() {
            o.push_str("builtinmodules:\n");
            for k in sorted_keys(self.builtin_modules.iter()) {
                let _ = writeln!(o, "    {}: true", scalar(k));
            }
        }
        if !self.kernel.is_empty() {
            kv(&mut o, 0, "kernel", &self.kernel);
        }
        if self.mount_timeout != 0 {
            let _ = writeln!(o, "mounttimeout: {}", self.mount_timeout);
        }
        if let Some(vc) = &self.virtual_console {
            let start = o.len();
            o.push_str("virtualconsole:\n");
            if !vc.keymap_file.is_empty() {
                kv(&mut o, 4, "keymapfile", &vc.keymap_file);
            }
            if vc.utf {
                o.push_str("    utf: true\n");
            }
            for (k, v) in [
                ("fontfile", &vc.font_file),
                ("fontmapfile", &vc.font_map_file),
                ("fontunicodefile", &vc.font_unicode_file),
            ] {
                if !v.is_empty() {
                    kv(&mut o, 4, k, v);
                }
            }
            if o.len() == start + "virtualconsole:\n".len() {
                o.truncate(o.len() - 1);
                o.push_str(" {}\n");
            }
        }
        for (k, v) in [
            ("enablelvm", self.enable_lvm),
            ("enablemdraid", self.enable_mdraid),
            ("enablezfs", self.enable_zfs),
        ] {
            if v {
                let _ = writeln!(o, "{k}: true");
            }
        }
        if !self.zfs_import_params.is_empty() {
            kv(&mut o, 0, "zfsimportparams", &self.zfs_import_params);
        }
        if self.enable_plymouth {
            o.push_str("enableplymouth: true\n");
        }
        if self.serialize_tokens {
            o.push_str("serializetokens: true\n");
        }
        for (k, v) in [
            ("tokentimeout", self.token_timeout),
            ("pindelay", self.pin_delay),
            ("clevistimeout", self.clevis_timeout),
            ("tpm2timeout", self.tpm2_timeout),
            ("fido2timeout", self.fido2_timeout),
        ] {
            if v != 0 {
                let _ = writeln!(o, "{k}: {v}");
            }
        }
        if !self.password_echo.is_empty() {
            kv(&mut o, 0, "password_echo", &self.password_echo);
        }
        if self.prompt_after_force_load {
            o.push_str("prompt_after_force_load: true\n");
        }
        if !self.password_prompt.is_empty() {
            kv(&mut o, 0, "password_prompt", &self.password_prompt);
        }
        if self.password_caps_warning {
            o.push_str("password_caps_warning: true\n");
        }
        if !self.password_layout.is_empty() {
            kv(&mut o, 0, "password_layout", &self.password_layout);
        }
        if self.password_lockout != 0 {
            let _ = writeln!(o, "password_lockout: {}", self.password_lockout);
            let _ = writeln!(o, "password_lockout_time: {}", self.password_lockout_time);
        }
        if o.is_empty() {
            o.push_str("{}\n");
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(scalar("8250"), "\"8250\"");
        assert_eq!(scalar("8250_base"), "8250_base");
        assert_eq!(scalar("7.3.5-arch1-1"), "7.3.5-arch1-1");
        assert_eq!(scalar("yes"), "\"yes\"");
        assert_eq!(scalar("a: b"), "\"a: b\"");
        assert_eq!(scalar("line\nline"), "\"line\\nline\"");
        assert_eq!(scalar("10.0.2.2"), "10.0.2.2");
        assert_eq!(scalar("1.5"), "\"1.5\"");
        assert_eq!(scalar("0x1f"), "\"0x1f\"");
        // Unicode line separators must not split the scalar into a new key
        assert_eq!(scalar("x\u{2028}enablelvm: true"), "\"x\\u2028enablelvm: true\"");
    }

    #[test]
    fn layout_matches_booster() {
        let mut c = InitConfig {
            network: Some(InitNetwork {
                interfaces: vec![[0, 17, 34, 51, 68, 85]],
                dhcp: true,
                ..Default::default()
            }),
            ..Default::default()
        };
        c.module_dependencies
            .insert("sr_mod".into(), vec!["cdrom".into()]);
        c.modules_force_load = vec!["nvme".into()];
        c.kernel = "7.3.5-arch1-1".into();
        c.mount_timeout = 30;
        c.serialize_tokens = true;
        let y = c.to_yaml();
        assert_eq!(
            y,
            "network:\n    interfaces:\n        - - 0\n          - 17\n          - 34\n          - 51\n          - 68\n          - 85\n    dhcp: true\nmoduledependencies:\n    sr_mod:\n        - cdrom\nmodulesforceload:\n    - nvme\nkernel: 7.3.5-arch1-1\nmounttimeout: 30\nserializetokens: true\n"
        );
    }

    #[test]
    fn password_prompt_options() {
        let c = InitConfig {
            password_prompt: "Unlock:".into(),
            password_caps_warning: true,
            password_layout: "de".into(),
            password_lockout: 3,
            password_lockout_time: 30,
            ..Default::default()
        };
        assert_eq!(
            c.to_yaml(),
            "password_prompt: \"Unlock:\"\npassword_caps_warning: true\npassword_layout: de\npassword_lockout: 3\npassword_lockout_time: 30\n"
        );
    }
}
