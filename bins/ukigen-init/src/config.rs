//! /etc/booster.init.yaml, written by the generator (same format booster uses).

use std::collections::{HashMap, HashSet};

use serde::Deserialize;

pub const PATH: &str = "/etc/booster.init.yaml";

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(default)]
pub struct Network {
    pub interfaces: Vec<Vec<u8>>,
    pub dhcp: bool,
    pub ip: String,
    pub gateway: String,
    pub dns_servers: String,
    pub ssh_host_key: String,
    pub ssh_authorized_keys: String,
    pub ssh_listen: String,
}

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(default)]
pub struct VirtualConsole {
    pub keymapfile: String,
    pub utf: bool,
    pub fontfile: String,
    pub fontmapfile: String,
    pub fontunicodefile: String,
}

#[derive(Debug, Default, Deserialize, Clone)]
#[serde(default)]
pub struct Config {
    pub network: Option<Network>,
    pub moduledependencies: HashMap<String, Vec<String>>,
    pub modulepostdependencies: HashMap<String, Vec<String>>,
    pub modulesforceload: Vec<String>,
    pub modprobeoptions: HashMap<String, String>,
    pub builtinmodules: HashMap<String, bool>,
    pub kernel: String,
    pub mounttimeout: u64,
    pub virtualconsole: Option<VirtualConsole>,
    pub enablelvm: bool,
    pub enablemdraid: bool,
    pub enablezfs: bool,
    pub zfsimportparams: String,
    pub enableplymouth: bool,
    pub serializetokens: bool,
    pub tokentimeout: u64,
    pub pindelay: u64,
    pub clevistimeout: u64,
    pub tpm2timeout: u64,
    pub fido2timeout: u64,
}

impl Config {
    pub fn parse(text: &str) -> Result<Config, String> {
        if text.trim().is_empty() || text.trim() == "{}" {
            return Ok(Config::default());
        }
        serde_yaml_ng::from_str(text).map_err(|e| format!("{PATH}: {e}"))
    }
    pub fn builtin(&self) -> HashSet<&str> {
        self.builtinmodules.iter().filter(|(_, v)| **v).map(|(k, _)| k.as_str()).collect()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn parses_generator_output() {
        let y = "network:\n    interfaces:\n        - - 0\n          - 17\n          - 34\n          - 51\n          - 68\n          - 85\n    dhcp: true\nmoduledependencies:\n    sr_mod:\n        - cdrom\nmodulesforceload:\n    - nvme\nbuiltinmodules:\n    \"8250\": true\nkernel: 7.3.5-arch1-1\nmounttimeout: 30\n";
        let c = super::Config::parse(y).unwrap();
        assert_eq!(c.network.unwrap().interfaces[0], [0, 17, 34, 51, 68, 85]);
        assert_eq!(c.moduledependencies["sr_mod"], ["cdrom"]);
        assert!(c.builtinmodules["8250"]);
        assert_eq!(c.mounttimeout, 30);
    }
}
