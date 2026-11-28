//! Kernel module resolution, a faithful port of booster's generator/kmod.go.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::path::{Path, PathBuf};

use crate::Error;
use crate::elf::Elf;
use crate::glob;
use crate::log::{debug, warning};

pub type Set = HashSet<String>;

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Alias {
    pub pattern: String,
    pub module: String,
}

#[derive(Default)]
pub struct Bimap {
    pub forward: HashMap<String, String>,
    pub reverse: HashMap<String, String>,
}

impl Bimap {
    pub fn add(&mut self, key: &str, value: &str, aliases: &[String]) -> Result<(), String> {
        if let Some(v) = self.forward.get(key)
            && v != value
        {
            return Err(format!("key {key} maps to multiple values ({v},{value})"));
        }
        self.forward.insert(key.to_string(), value.to_string());
        if let Some(k) = self.reverse.get(value)
            && k != key
        {
            return Err(format!(
                "multiple keys ({k},{key}) map to the same value {value}"
            ));
        }
        self.reverse.insert(value.to_string(), key.to_string());
        for a in aliases {
            if let Some(k) = self.reverse.get(a)
                && k != key
            {
                return Err(format!(
                    "multiple keys ({k},{key}) map to the same alias {a}"
                ));
            }
            self.reverse.insert(a.clone(), key.to_string());
        }
        Ok(())
    }
}

pub fn normalize(m: &str) -> String {
    m.replace('-', "_")
}

pub struct Kmod {
    pub universal: bool,
    pub kernel_version: String,
    pub host_modules_dir: PathBuf,
    pub name_to_path: Bimap,
    pub builtin: Set,
    pub required: Set,
    pub dependencies: HashMap<String, Vec<String>>,
    pub post_dependencies: HashMap<String, Vec<String>>,
    pub modprobe_options: HashMap<String, String>,
    pub aliases: Vec<Alias>,
    pub extra_dep: HashMap<String, Vec<String>>,
    pub host_modules: Set,
}

pub struct HostInfo {
    pub host_modules: Set,
    pub modprobe_options: HashMap<String, String>,
}

impl Kmod {
    pub fn new(
        universal: bool,
        kernel_version: &str,
        modules_dir: &Path,
        host: HostInfo,
    ) -> Result<Kmod, Error> {
        let mut k = Kmod {
            universal,
            kernel_version: kernel_version.to_string(),
            host_modules_dir: modules_dir.to_path_buf(),
            name_to_path: Bimap::default(),
            builtin: Set::new(),
            required: Set::new(),
            dependencies: HashMap::new(),
            post_dependencies: HashMap::new(),
            modprobe_options: host.modprobe_options,
            aliases: Vec::new(),
            extra_dep: HashMap::new(),
            host_modules: host.host_modules,
        };
        k.scan_modules_dir()?;
        k.read_module_builtin()?;
        k.read_kernel_aliases()?;
        Ok(k)
    }

    fn set_required(&mut self, m: &str, activate: bool) {
        if activate {
            if self.required.insert(m.to_string()) {
                debug(&format!("activate module {m}"));
            }
        } else if self.required.remove(m) {
            debug(&format!("deactivate module {m}"));
        }
    }

    pub fn activate_modules<S: AsRef<str>>(
        &mut self,
        filter: bool,
        fail_if_missing: bool,
        mods: &[S],
    ) -> Result<(), Error> {
        let filter = filter && !self.universal;
        for m in mods {
            let mut m = m.as_ref().trim();
            if m.is_empty() {
                return Err(Error::msg("invalid empty module name or pattern"));
            }
            let mut activate = true;
            if let Some(rest) = m.strip_prefix('-') {
                m = rest;
                activate = false;
            }
            if m.is_empty() {
                return Err(Error::msg(format!("invalid modules pattern {m}")));
            }
            if m == "*" || m.ends_with('/') {
                let matched: Vec<String> = self
                    .name_to_path
                    .forward
                    .iter()
                    .filter(|(mod_, _)| !filter || self.host_modules.contains(*mod_))
                    .filter(|(_, path)| m == "*" || path.starts_with(m))
                    .map(|(mod_, _)| mod_.clone())
                    .collect();
                for mod_ in matched {
                    self.set_required(&mod_, activate);
                }
            } else {
                if filter && !self.host_modules.contains(m) {
                    continue;
                }
                let mut found: Vec<String> = Vec::new();
                if self.name_to_path.forward.contains_key(m) {
                    found.push(m.to_string());
                } else if let Some(name) = self.name_to_path.reverse.get(m) {
                    found.push(name.clone());
                } else {
                    let al = match_alias(m, &self.aliases)?;
                    if al.is_empty() {
                        debug(&format!("requested module {m} is missing"));
                        if fail_if_missing {
                            return Err(Error::msg(format!("module {m} does not exist")));
                        }
                        continue;
                    }
                    found.extend(al.into_iter().map(|a| a.module.clone()));
                }
                for mod_ in found {
                    self.set_required(&mod_, activate);
                }
            }
        }
        Ok(())
    }

    pub fn resolve_dependencies(&mut self) -> Result<(), Error> {
        let modules_dep = self.read_modules_dep()?;
        let (soft_pre, soft_post) = self.read_modules_softdep()?;

        let mut to_visit: VecDeque<String> = self.required.iter().cloned().collect();
        self.dependencies.clear();
        self.post_dependencies.clear();
        let mut visited = Set::new();
        while let Some(name) = to_visit.pop_front() {
            if !visited.insert(name.clone()) {
                continue;
            }
            self.required.insert(name.clone());
            let mut deps: Vec<String> = Vec::new();
            if let Some(d) = modules_dep.get(&name) {
                deps.extend(d.iter().cloned());
            }
            if let Some(d) = soft_pre.get(&name) {
                if self.universal {
                    deps.extend(d.iter().cloned());
                } else {
                    deps.extend(d.iter().filter(|x| self.host_modules.contains(*x)).cloned());
                }
            }
            if let Some(d) = self.extra_dep.get(&name) {
                deps.extend(d.iter().cloned());
            }
            if !deps.is_empty() {
                to_visit.extend(deps.iter().cloned());
                self.dependencies.insert(name.clone(), deps);
            }
            if let Some(d) = soft_post.get(&name) {
                for x in d {
                    if !self.universal && !self.host_modules.contains(x) {
                        continue;
                    }
                    self.post_dependencies
                        .entry(name.clone())
                        .or_default()
                        .push(x.clone());
                    to_visit.push_back(x.clone());
                }
            }
        }
        Ok(())
    }

    fn read_kernel_aliases(&mut self) -> Result<(), Error> {
        let p = self.host_modules_dir.join("modules.alias");
        let text = std::fs::read_to_string(&p).map_err(|e| Error::io(&p, e))?;
        for line in text.lines() {
            let Some(line) = line.strip_prefix("alias ") else {
                continue;
            };
            let idx = line
                .rfind(' ')
                .ok_or_else(|| Error::msg(format!("modules.alias line has no space: {line:?}")))?;
            self.aliases.push(Alias {
                pattern: normalize(&line[..idx]),
                module: normalize(&line[idx + 1..]),
            });
        }
        Ok(())
    }

    /// Walk the modules dir in Go's filepath.Walk order (lexical, depth-first).
    /// When a module name exists twice (e.g. a DKMS build in updates/ next to the in-tree
    /// one), the copy modules.dep references wins: that is what depmod resolved, and
    /// anything else would make the dependency lookup fail.
    fn scan_modules_dir(&mut self) -> Result<(), Error> {
        let root = self.host_modules_dir.clone();
        let dep_paths: HashSet<String> = std::fs::read_to_string(root.join("modules.dep"))
            .map(|t| t.lines().filter_map(|l| l.split(':').next()).map(String::from).collect())
            .unwrap_or_default();
        let mut entries: Vec<(String, String, Vec<String>)> = Vec::new();
        fn walk(dir: &Path, root: &Path, out: &mut Vec<(String, String, Vec<String>)>) -> Result<(), Error> {
            let rd = std::fs::read_dir(dir).map_err(|e| Error::io(dir, e))?;
            let mut ents: Vec<_> = rd.filter_map(|e| e.ok()).collect();
            ents.sort_by_key(|e| e.file_name());
            for e in ents {
                let path = e.path();
                let ft = e.file_type().map_err(|err| Error::io(&path, err))?;
                let name = e.file_name().to_string_lossy().into_owned();
                if ft.is_dir() {
                    if !(name == "build" && dir == root) {
                        walk(&path, root, out)?;
                    }
                    continue;
                }
                let parts: Vec<&str> = name.split('.').collect();
                if parts.len() < 2 || parts.len() > 3 || parts[1] != "ko" {
                    continue;
                }
                let rel = path.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                let aliases = if parts.len() == 3 {
                    vec![rel.strip_suffix(&format!(".{}", parts[2])).unwrap().to_string()]
                } else {
                    vec![]
                };
                out.push((normalize(parts[0]), rel, aliases));
            }
            Ok(())
        }
        walk(&root, &root, &mut entries)?;
        for (m, rel, al) in entries {
            if let Some(old) = self.name_to_path.forward.get(&m).cloned()
                && old != rel
                && dep_paths.contains(&rel)
                && !dep_paths.contains(&old)
            {
                debug(&format!("module {m}: using {rel} (referenced by modules.dep) instead of {old}"));
                self.name_to_path.forward.remove(&m);
                self.name_to_path.reverse.retain(|_, v| *v != m);
            }
            if let Err(e) = self.name_to_path.add(&m, &rel, &al) {
                warning(&e);
            }
        }
        Ok(())
    }

    fn read_module_builtin(&mut self) -> Result<(), Error> {
        let p = self.host_modules_dir.join("modules.builtin");
        let text = std::fs::read_to_string(&p).map_err(|e| Error::io(&p, e))?;
        for filename in text.lines() {
            let base = filename.rsplit('/').next().unwrap_or(filename);
            let Some(stem) = base.strip_suffix(".ko") else {
                return Err(Error::msg(format!(
                    "modules.builtin contains module filename that does not have *.ko extension: {filename}"
                )));
            };
            let m = normalize(stem);
            self.builtin.insert(m.clone());
            if let Err(e) = self.name_to_path.add(&m, filename, &[]) {
                warning(&e);
            }
        }
        Ok(())
    }

    fn read_modules_dep(&self) -> Result<HashMap<String, Vec<String>>, Error> {
        let p = self.host_modules_dir.join("modules.dep");
        let text = std::fs::read_to_string(&p).map_err(|e| Error::io(&p, e))?;
        let mut out = HashMap::new();
        for line in text.lines() {
            let idx = line.find(':').ok_or_else(|| {
                Error::msg(format!("Cannot parse a line from modules.dep file: {line}"))
            })?;
            let ko = &line[..idx];
            let name = self.name_to_path.reverse.get(ko).ok_or_else(|| {
                Error::msg(format!(
                    "modules.dep: unable to resolve module name for {ko}"
                ))
            })?;
            if idx != line.len() - 1 {
                let mut deps = Vec::new();
                for d in line[idx + 2..].split(' ') {
                    let m = self.name_to_path.reverse.get(d).ok_or_else(|| {
                        Error::msg(format!(
                            "modules.dep: unable to resolve module name for {d}"
                        ))
                    })?;
                    deps.push(m.clone());
                }
                out.insert(name.clone(), deps);
            }
        }
        Ok(out)
    }

    fn resolve_modname(&self, name: &str) -> Option<String> {
        if self.name_to_path.forward.contains_key(name) {
            return Some(name.to_string());
        }
        let n = normalize(name);
        if self.name_to_path.forward.contains_key(&n) {
            return Some(n);
        }
        debug(&format!("unable to resolve module name {name}"));
        None
    }

    #[allow(clippy::type_complexity)]
    fn read_modules_softdep(
        &self,
    ) -> Result<(HashMap<String, Vec<String>>, HashMap<String, Vec<String>>), Error> {
        let p = self.host_modules_dir.join("modules.softdep");
        let text = std::fs::read_to_string(&p).map_err(|e| Error::io(&p, e))?;
        let mut pre: HashMap<String, Vec<String>> = HashMap::new();
        let mut post: HashMap<String, Vec<String>> = HashMap::new();
        for line in text.lines() {
            if line.starts_with('#') || line.is_empty() {
                continue;
            }
            let parts: Vec<&str> = line.split(' ').collect();
            if parts[0] != "softdep" {
                return Err(Error::msg(format!("Invalid softdep line: {line}")));
            }
            let Some(modname) = parts.get(1).and_then(|m| self.resolve_modname(m)) else {
                return Err(Error::msg(format!(
                    "unable to resolve modname {}",
                    parts.get(1).unwrap_or(&"")
                )));
            };
            let (mut is_pre, mut is_post) = (true, false);
            for d in &parts[2..] {
                if *d == "pre:" {
                    (is_pre, is_post) = (true, false);
                    continue;
                }
                if *d == "post:" {
                    (is_pre, is_post) = (false, true);
                    continue;
                }
                let al = match_alias(d, &self.aliases)?;
                let deps: Vec<String> = if !al.is_empty() {
                    al.into_iter().map(|a| a.module.clone()).collect()
                } else {
                    match self.resolve_modname(d) {
                        Some(x) => vec![x],
                        None => continue,
                    }
                };
                if is_pre {
                    pre.entry(modname.clone()).or_default().extend(deps);
                } else if is_post {
                    post.entry(modname.clone()).or_default().extend(deps);
                }
            }
        }
        Ok((pre, post))
    }

    pub fn filter_aliases_for_required(&self, dev_aliases: &Set) -> Result<Vec<Alias>, Error> {
        let filtered: Vec<Alias> = self
            .aliases
            .iter()
            .filter(|a| self.required.contains(&a.module) || a.pattern.starts_with("crypto_"))
            .cloned()
            .collect();
        if self.universal {
            return Ok(filtered);
        }
        let mut uniq: HashSet<Alias> = HashSet::new();
        for a in dev_aliases {
            let m = match_alias(a, &filtered)?;
            if m.is_empty() {
                debug(&format!("no matches found for a device alias '{a}'"));
                continue;
            }
            uniq.extend(m.into_iter().cloned());
        }
        uniq.extend(
            filtered
                .iter()
                .filter(|a| a.pattern.starts_with("crypto_"))
                .cloned(),
        );
        for m in ["mmc_block", "uas"] {
            if !self.required.contains(m) {
                continue;
            }
            uniq.extend(filtered.iter().filter(|a| a.module == m).cloned());
        }
        Ok(uniq.into_iter().collect())
    }

    pub fn add_extra_dep(&mut self, m: &str, deps: &[&str]) {
        let nb = self.select_non_builtin(deps);
        self.extra_dep.entry(m.to_string()).or_default().extend(nb);
    }

    pub fn select_non_builtin<S: AsRef<str>>(&self, mods: &[S]) -> Vec<String> {
        mods.iter()
            .map(|m| m.as_ref())
            .filter(|m| !self.builtin.contains(*m))
            .map(String::from)
            .collect()
    }

    pub fn filter_modprobe_for_required(&mut self) {
        let req = &self.required;
        self.modprobe_options.retain(|m, _| req.contains(m));
    }

    /// Firmware files required by builtin modules, from modules.builtin.modinfo.
    pub fn builtin_firmware(&self) -> Result<HashMap<String, Vec<String>>, Error> {
        let p = self.host_modules_dir.join("modules.builtin.modinfo");
        let data = std::fs::read(&p).map_err(|e| Error::io(&p, e))?;
        let mut out: HashMap<String, Vec<String>> = HashMap::new();
        for entry in data.split(|&b| b == 0) {
            let Ok(s) = std::str::from_utf8(entry) else {
                continue;
            };
            let Some(i) = s.find(".firmware=") else {
                continue;
            };
            let name = &s[..i];
            // regex `(\w*?).firmware=`: the captured name is the \w-suffix before the dot
            let start = name
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map_or(0, |p| p + 1);
            out.entry(name[start..].to_string())
                .or_default()
                .push(s[i + 10..].to_string());
        }
        Ok(out)
    }

    /// Read and decompress a loadable module, returning its content and firmware list.
    pub fn read_module(&self, name: &str) -> Result<(Vec<u8>, Vec<String>), Error> {
        let p = self
            .name_to_path
            .forward
            .get(name)
            .ok_or_else(|| Error::msg(format!("unable to find module file for {name}")))?;
        let path = self.host_modules_dir.join(p);
        let raw = std::fs::read(&path)
            .map_err(|e| Error::msg(format!("{}: {}", path.display(), crate::strerror(&e))))?;
        let ext = Path::new(p)
            .extension()
            .map(|e| e.to_string_lossy().into_owned())
            .unwrap_or_default();
        let unpack_err = |e: std::io::Error| Error::msg(format!("unpacking module {name}: {e}"));
        let content = match ext.as_str() {
            "ko" => raw,
            "xz" => {
                let mut v = Vec::with_capacity(raw.len() * 4);
                xz2::read::XzDecoder::new(&raw[..])
                    .read_to_end(&mut v)
                    .map_err(unpack_err)?;
                v
            }
            "zst" => {
                let mut v = Vec::with_capacity(raw.len() * 4);
                zstd::stream::read::Decoder::new(&raw[..])
                    .map_err(unpack_err)?
                    .read_to_end(&mut v)
                    .map_err(unpack_err)?;
                v
            }
            "gz" => {
                let mut v = Vec::with_capacity(raw.len() * 4);
                flate2::read::GzDecoder::new(&raw[..])
                    .read_to_end(&mut v)
                    .map_err(unpack_err)?;
                v
            }
            "lz4" => {
                let mut v = Vec::with_capacity(raw.len() * 4);
                lz4_flex::frame::FrameDecoder::new(&raw[..])
                    .read_to_end(&mut v)
                    .map_err(unpack_err)?;
                v
            }
            other => {
                return Err(Error::msg(format!(
                    "unpacking module {name}: unknown module compression format: .{other}"
                )));
            }
        };
        let fws = match Elf::parse(&content) {
            Ok(Some(e)) => e.modinfo("firmware"),
            Ok(None) => return Err(Error::msg("bad magic number in module")),
            Err(e) => return Err(Error::msg(e)),
        };
        Ok((content, fws))
    }
}

pub fn match_alias<'a>(needle: &str, aliases: &'a [Alias]) -> Result<Vec<&'a Alias>, Error> {
    let mut out = Vec::new();
    for a in aliases {
        if glob::matches(&a.pattern, needle).map_err(|e| Error::msg(e.to_string()))? {
            out.push(a);
        }
    }
    Ok(out)
}

/// Modalias strings of the current host's devices.
pub fn read_device_aliases() -> Result<Set, Error> {
    let mut out = Set::new();
    let mut stack = vec![PathBuf::from("/sys/devices")];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for e in rd.flatten() {
            let Ok(ft) = e.file_type() else { continue };
            if ft.is_dir() {
                stack.push(e.path());
            } else if ft.is_file()
                && e.file_name() == "modalias"
                && let Ok(s) = std::fs::read_to_string(e.path())
            {
                let a = normalize(s.trim());
                if !a.is_empty() {
                    out.insert(a);
                }
            }
        }
    }
    Ok(out)
}

fn read_compiled_in(kernel_version: &str) -> Option<Set> {
    let candidates = [
        format!("/boot/config-{kernel_version}"),
        format!("/lib/modules/{kernel_version}/config"),
        "/proc/config".to_string(),
    ];
    let mut text = None;
    for c in &candidates {
        if let Ok(t) = std::fs::read_to_string(c) {
            debug(&format!("reading {c}"));
            text = Some(t);
            break;
        }
    }
    if text.is_none()
        && let Ok(raw) = std::fs::read("/proc/config.gz")
    {
        debug("reading /proc/config.gz");
        let mut s = String::new();
        if flate2::read::GzDecoder::new(&raw[..])
            .read_to_string(&mut s)
            .is_ok()
        {
            text = Some(s);
        }
    }
    let text = text?;
    Some(
        text.lines()
            .filter_map(|l| l.strip_suffix("=y"))
            .filter(|l| l.starts_with("CONFIG_"))
            .map(String::from)
            .collect(),
    )
}

pub fn read_host_modules(kernel_version: &str) -> Result<Set, Error> {
    let rd =
        std::fs::read_dir("/sys/module").map_err(|e| Error::io(Path::new("/sys/module"), e))?;
    let mut result: Set = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    let mut modules: Vec<String> = result.iter().cloned().collect();
    let compiled = read_compiled_in(kernel_version);
    if compiled.is_none() {
        debug("unable to find a config for the kernel");
    }
    for (opt, m) in [("CONFIG_EXT4_FS", "ext4")] {
        if result.contains(m) {
            continue;
        }
        if let Some(c) = &compiled
            && !c.contains(opt)
        {
            continue;
        }
        result.insert(m.to_string());
        modules.push(format!("config:{m}"));
    }
    debug(&format!("active host modules: {modules:?}"));
    Ok(result)
}

pub fn parse_modprobe(
    content: &str,
    options: &mut HashMap<String, Vec<String>>,
) -> Result<(), String> {
    let mut multi = false;
    let mut buf = String::new();
    for raw in content.lines() {
        let mut line = raw.trim().to_string();
        if line.is_empty() || line.starts_with('#') {
            if multi {
                return Err("multiline directive contains an empty or comment line".into());
            }
            continue;
        }
        if line.ends_with('\\') {
            multi = true;
            buf.push_str(&line[..line.len() - 1]);
            buf.push(' ');
            continue;
        }
        if multi {
            buf.push_str(&line);
            line = std::mem::take(&mut buf);
            multi = false;
        }
        let Some(rest) = line.strip_prefix("options ") else {
            continue;
        };
        let Some((m, params)) = rest.split_once(' ') else {
            return Err(format!(
                "invalid line: '{rest}'. It needs to be 'options modname params'"
            ));
        };
        options
            .entry(normalize(m))
            .or_default()
            .push(params.to_string());
    }
    Ok(())
}

pub fn read_modprobe_options() -> Result<HashMap<String, String>, Error> {
    let mut options: HashMap<String, Vec<String>> = HashMap::new();
    for d in ["/lib/modprobe.d/", "/etc/modprobe.d/", "/run/modprobe.d/"] {
        let rd = match std::fs::read_dir(d) {
            Ok(r) => r,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(Error::io(Path::new(d), e)),
        };
        let mut ents: Vec<_> = rd.flatten().collect();
        ents.sort_by_key(|e| e.file_name());
        for e in ents {
            let p = e.path();
            // modprobe(8) reads only *.conf; backups like foo.conf.bak are ignored
            if p.extension().is_none_or(|x| x != "conf") {
                continue;
            }
            let content = std::fs::read_to_string(&p).map_err(|err| Error::io(&p, err))?;
            parse_modprobe(&content, &mut options)
                .map_err(|err| Error::msg(format!("{}: {err}", p.display())))?;
        }
    }
    Ok(options.into_iter().map(|(k, v)| (k, v.join(" "))).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modprobe_parsing() {
        let mut o = HashMap::new();
        parse_modprobe(
            "# c\noptions snd-hda-intel power_save=1\noptions i915 \\\n enable_guc=2\n",
            &mut o,
        )
        .unwrap();
        assert_eq!(o["snd_hda_intel"], ["power_save=1"]);
        assert_eq!(o["i915"], [" enable_guc=2"]); // same as booster (strings.Cut)
    }

    #[test]
    fn bimap_conflicts() {
        let mut b = Bimap::default();
        b.add("a", "x.ko", &[]).unwrap();
        assert!(b.add("a", "y.ko", &[]).is_err());
        assert!(b.add("b", "x.ko", &[]).is_err());
    }
}
