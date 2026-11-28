//! /etc/booster.yaml (booster's UserConfig) parsing.

use serde::Deserialize;
use serde::de::{self, Deserializer};

use crate::Error;

fn lenient_bool<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Lenient {
        Bool(bool),
        Str(String),
        #[allow(dead_code)]
        N(Option<()>),
    }
    match Lenient::deserialize(d)? {
        Lenient::Bool(b) => Ok(b),
        Lenient::N(_) => Ok(false),
        Lenient::Str(s) => match s.to_ascii_lowercase().as_str() {
            "y" | "yes" | "on" | "true" => Ok(true),
            "n" | "no" | "off" | "false" | "" => Ok(false),
            _ => Err(de::Error::custom(format!(
                "cannot unmarshal !!str `{s}` into bool"
            ))),
        },
    }
}

fn lenient_string<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Scalar {
        Str(String),
        I(i64),
        F(f64),
        B(bool),
        #[allow(dead_code)]
        N(Option<()>),
    }
    Ok(match Scalar::deserialize(d)? {
        Scalar::Str(s) => s,
        Scalar::I(i) => i.to_string(),
        Scalar::F(f) => f.to_string(),
        Scalar::B(b) => b.to_string(),
        Scalar::N(_) => String::new(),
    })
}

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(default)]
pub struct NetworkConfig {
    #[serde(deserialize_with = "lenient_string")]
    pub interfaces: String,
    #[serde(deserialize_with = "lenient_bool")]
    pub dhcp: bool,
    #[serde(deserialize_with = "lenient_string")]
    pub ip: String,
    #[serde(deserialize_with = "lenient_string")]
    pub gateway: String,
    #[serde(deserialize_with = "lenient_string")]
    pub dns_servers: String,
    #[serde(deserialize_with = "lenient_string")]
    pub ssh_host_key: String,
    #[serde(deserialize_with = "lenient_string")]
    pub ssh_authorized_keys: String,
    #[serde(deserialize_with = "lenient_string")]
    pub ssh_listen: String,
}

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(default)]
pub struct SerializeTokens {
    #[serde(deserialize_with = "lenient_bool")]
    pub enabled: bool,
    #[serde(deserialize_with = "lenient_string")]
    pub clevis_timeout: String,
    #[serde(deserialize_with = "lenient_string")]
    pub tpm2_timeout: String,
    #[serde(deserialize_with = "lenient_string")]
    pub fido2_timeout: String,
}

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(default)]
pub struct UserConfig {
    pub network: Option<NetworkConfig>,
    #[serde(deserialize_with = "lenient_bool")]
    pub universal: bool,
    #[serde(deserialize_with = "lenient_string")]
    pub modules: String,
    #[serde(deserialize_with = "lenient_string")]
    pub modules_force_load: String,
    #[serde(deserialize_with = "lenient_bool")]
    pub append_all_modaliases: bool,
    #[serde(deserialize_with = "lenient_string")]
    pub compression: String,
    #[serde(deserialize_with = "lenient_string")]
    pub mount_timeout: String,
    #[serde(deserialize_with = "lenient_string")]
    pub extra_files: String,
    #[serde(deserialize_with = "lenient_bool", rename = "strip")]
    pub strip_binaries: bool,
    #[serde(deserialize_with = "lenient_bool", rename = "vconsole")]
    pub enable_virtual_console: bool,
    #[serde(deserialize_with = "lenient_bool")]
    pub enable_lvm: bool,
    #[serde(deserialize_with = "lenient_bool")]
    pub enable_mdraid: bool,
    #[serde(deserialize_with = "lenient_string")]
    pub mdraid_config_path: String,
    #[serde(deserialize_with = "lenient_bool")]
    pub enable_zfs: bool,
    #[serde(deserialize_with = "lenient_string")]
    pub zfs_import_params: String,
    #[serde(deserialize_with = "lenient_string")]
    pub zfs_cache_path: String,
    #[serde(deserialize_with = "lenient_bool")]
    pub enable_plymouth: bool,
    #[serde(deserialize_with = "lenient_string")]
    pub crypttab_path: String,
    #[serde(deserialize_with = "lenient_bool")]
    pub enable_fido2: bool,
    #[serde(deserialize_with = "lenient_string")]
    pub token_timeout: String,
    #[serde(deserialize_with = "lenient_string")]
    pub pin_delay: String,
    #[serde(deserialize_with = "lenient_string")]
    pub password_echo: String,
    #[serde(deserialize_with = "lenient_bool")]
    pub prompt_after_force_load: bool,
    #[serde(deserialize_with = "lenient_string")]
    pub password_prompt: String,
    #[serde(deserialize_with = "lenient_bool")]
    pub password_caps_warning: bool,
    #[serde(deserialize_with = "lenient_bool")]
    pub password_layout: bool,
    #[serde(deserialize_with = "lenient_string")]
    pub password_lockout: String,
    #[serde(deserialize_with = "lenient_string")]
    pub password_lockout_time: String,
    #[serde(deserialize_with = "lenient_string")]
    pub firmware: String,
    pub serialize_tokens: Option<SerializeTokens>,
}

impl UserConfig {
    pub fn parse(text: &str) -> Result<UserConfig, Error> {
        if text.trim().is_empty() {
            return Ok(UserConfig::default());
        }
        // An all-comment document parses as null.
        let v: serde_yaml_ng::Value =
            serde_yaml_ng::from_str(text).map_err(|e| Error::msg(format!("yaml: {e}")))?;
        if v.is_null() {
            return Ok(UserConfig::default());
        }
        serde_yaml_ng::from_value(v)
            .map_err(|e| Error::msg(format!("yaml: unmarshal errors:\n  {e}")))
    }
}

pub fn parse_comma_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

/// Go's time.ParseDuration, returning nanoseconds.
pub fn parse_duration(s: &str) -> Result<i128, String> {
    let orig = s;
    let bad = || format!("time: invalid duration \"{orig}\"");
    let mut s = s;
    let mut neg = false;
    if let Some(r) = s.strip_prefix('-') {
        neg = true;
        s = r;
    } else if let Some(r) = s.strip_prefix('+') {
        s = r;
    }
    if s == "0" {
        return Ok(0);
    }
    if s.is_empty() {
        return Err(bad());
    }
    let mut total: f64 = 0.0;
    while !s.is_empty() {
        let n = s
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(s.len());
        if n == 0 {
            return Err(bad());
        }
        let num: f64 = s[..n].parse().map_err(|_| bad())?;
        s = &s[n..];
        let u = s
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(s.len());
        let unit = &s[..u];
        s = &s[u..];
        let mult: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" | "μs" => 1e3,
            "ms" => 1e6,
            "s" => 1e9,
            "m" => 60e9,
            "h" => 3600e9,
            "" => return Err(format!("time: missing unit in duration \"{orig}\"")),
            _ => {
                return Err(format!(
                    "time: unknown unit \"{unit}\" in duration \"{orig}\""
                ));
            }
        };
        total += num * mult;
    }
    let ns = total.round() as i128;
    Ok(if neg { -ns } else { ns })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_booster_yaml() {
        let c = UserConfig::parse(
            "network:\n  interfaces: enp0s31f6\n  dhcp: on\nuniversal: false\nmodules: nvme,-ahci\ncompression: lz4\nmount_timeout: 1m30s\nstrip: true\nvconsole: true\nenable_lvm: true\nserialize_tokens:\n  enabled: true\n",
        )
        .unwrap();
        assert!(c.network.as_ref().unwrap().dhcp);
        assert_eq!(parse_comma_list(&c.modules), ["nvme", "-ahci"]);
        assert!(c.strip_binaries && c.enable_virtual_console && c.enable_lvm);
        assert!(c.serialize_tokens.unwrap().enabled);
        assert!(UserConfig::parse("# only comments\n").is_ok());
        assert!(UserConfig::parse("").is_ok());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("30s").unwrap(), 30_000_000_000);
        assert_eq!(parse_duration("1m30s").unwrap(), 90_000_000_000);
        assert_eq!(parse_duration("1.5h").unwrap(), 5_400_000_000_000);
        assert_eq!(parse_duration("0").unwrap(), 0);
        assert!(parse_duration("10").is_err());
        assert!(parse_duration("x").is_err());
    }
}
