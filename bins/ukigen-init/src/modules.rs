//! Kernel module loading with dependency ordering, a port of booster's module.go.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;

use crate::log::{debug, info, warning};
use crate::state::st;
use crate::sync::WaitGroup;

pub const MODULES_DIR: &str = "/usr/lib/modules";

/// modules_force_load in flight, set when prompt_after_force_load is on; the passphrase prompt
/// waits on it so a DRM driver taking over the framebuffer doesn't blank the prompt mid-typing.
pub static FORCE_LOADED: std::sync::OnceLock<WaitGroup> = std::sync::OnceLock::new();

#[derive(Default)]
pub struct ModState {
    loaded: HashSet<String>,
    loading: HashMap<String, Vec<WaitGroup>>,
}

pub struct Modules {
    pub state: Mutex<ModState>,
    pub total: WaitGroup,
    pub missing: Mutex<HashSet<String>>,
    pub aliases: Vec<(String, String)>,
    processed_aliases: Mutex<HashSet<String>>,
}

impl Modules {
    pub fn new(aliases: Vec<(String, String)>) -> Self {
        Modules {
            state: Mutex::new(ModState::default()),
            total: WaitGroup::new(),
            missing: Mutex::new(HashSet::new()),
            aliases,
            processed_aliases: Mutex::new(HashSet::new()),
        }
    }
}

pub fn read_aliases() -> Result<Vec<(String, String)>, String> {
    let p = format!("{MODULES_DIR}/booster.alias");
    let text = std::fs::read_to_string(&p).map_err(|e| format!("open {p}: {e}"))?;
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f.len() {
            0 => continue,
            2 => out.push((f[0].to_string(), f[1].to_string())),
            _ => return Err("invalid alias line".into()),
        }
    }
    Ok(out)
}

pub fn match_alias(needle: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (pattern, module) in &st().modules.aliases {
        match crate::glob::matches(pattern, needle) {
            Ok(true) => {
                debug!("modalias {needle} matched module {module}");
                out.push(module.clone());
            }
            Ok(false) => {}
            Err(_) => warning!("unable to use modalias {pattern}"),
        }
    }
    out
}

pub fn load_modalias(alias: &str) -> Result<(), String> {
    if !st().modules.processed_aliases.lock().unwrap().insert(alias.to_string()) {
        return Ok(());
    }
    let mods = match_alias(alias);
    if mods.is_empty() {
        debug!("no match found for alias {alias}");
        return Ok(());
    }
    let _ = load(&mods);
    Ok(())
}

fn finit(module: &str) -> std::io::Result<()> {
    let f = std::fs::File::open(format!("{MODULES_DIR}/{module}.ko"))?;
    let s = st();
    let mut opts: Vec<String> = Vec::new();
    if let Some(v) = s.config.modprobeoptions.get(module) {
        opts.push(v.clone());
    }
    if let Some(p) = s.cmd().module_params.get(module) {
        opts.extend(p.iter().cloned());
    }
    let params = opts.join(" ");
    if params.is_empty() {
        debug!("loading module {module}");
    } else {
        debug!("loading module {module} params=\"{params}\"");
    }
    crate::sys::finit_module(&f, &params)
}

fn load_unlocked(ms: &mut ModState, wg: &WaitGroup, modules: &[String]) {
    let s = st();
    for module in modules {
        if ms.loaded.contains(module) || s.config.builtinmodules.get(module).copied().unwrap_or(false) {
            continue;
        }
        let already = ms.loading.contains_key(module);
        wg.add(1);
        ms.loading.entry(module.clone()).or_default().push(wg.clone());
        if already {
            continue;
        }
        let deps_wg = WaitGroup::new();
        if let Some(deps) = s.config.moduledependencies.get(module) {
            load_unlocked(ms, &deps_wg, deps);
        }
        s.modules.total.add(1);
        let module = module.clone();
        std::thread::spawn(move || {
            deps_wg.wait();
            if let Err(e) = finit(&module) {
                // EEXIST: already loaded (e.g. by the kernel itself)
                if e.raw_os_error() != Some(libc::EEXIST) {
                    info!("finit({module}): {e}");
                }
                if e.kind() == std::io::ErrorKind::NotFound {
                    st().modules.missing.lock().unwrap().insert(module.clone());
                }
            }
            let s = st();
            let mut ms = s.modules.state.lock().unwrap();
            for w in ms.loading.remove(&module).unwrap_or_default() {
                w.done();
            }
            ms.loaded.insert(module.clone());
            if let Some(post) = s.config.modulepostdependencies.get(&module) {
                let post_wg = WaitGroup::new();
                load_unlocked(&mut ms, &post_wg, post);
            }
            drop(ms);
            s.modules.total.done();
        });
    }
}

/// Start loading `modules` (and their dependencies). Wait on the returned group if needed.
pub fn load<S: AsRef<str>>(modules: &[S]) -> WaitGroup {
    let wg = WaitGroup::new();
    let mods: Vec<String> = modules.iter().map(|m| m.as_ref().to_string()).collect();
    let mut ms = st().modules.state.lock().unwrap();
    load_unlocked(&mut ms, &wg, &mods);
    wg
}

pub fn print_missing() {
    let m = st().modules.missing.lock().unwrap();
    if m.is_empty() {
        return;
    }
    let mut v: Vec<&String> = m.iter().collect();
    v.sort();
    warning!(
        "Following modules were requested by kernel but not present in the image: [{}]. Please check the list and see if any of the modules required to detect your root filesystem.",
        v.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" ")
    );
}
