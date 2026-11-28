mod run;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::exit;

use ukigen_core::ukify;

const USAGE: &str = "usage: ukigen [command] [options]

commands:
  (none) | run       build initramfs + UKI for every installed kernel (see /etc/ukigen.toml)
  list               show installed kernels and where their UKIs go
  hook               pacman hook entry point (reads targets on stdin)
  remove [--finish|--now]
                     record (pre-transaction) / delete (post-transaction) UKIs of removed
                     kernels; reads targets on stdin. Images an installed kernel still
                     builds (e.g. same pkgbase after an upgrade) are never deleted.
  build ...          build one UKI (ukify-compatible flags)
  inspect FILE       show UKI sections
  ukify ...          full ukify/eukify command line
  booster ...        full booster command line (build, ls, cat, unpack)
  microcode IN OUT   write the Intel microcode image IN cut down to this CPU's updates

run/list/hook/remove options:
  -k, --kernel NAME  only this pkgbase or kernel version (repeatable)
  -n, --dry-run      show what would be done
  -v, --verbose      more output
  -c, --config FILE  config file (default /etc/ukigen.toml)

Symlink the binary as `ukify`, `eukify` or `booster` for drop-in use.
";

fn main() {
    let mut args = std::env::args();
    let argv0 = args.next().unwrap_or_default();
    let prog = Path::new(&argv0)
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let rest: Vec<String> = args.collect();
    let code = match prog.as_str() {
        "ukify" | "eukify" => ukify::main(&prog, &rest),
        "booster" => ukigen_initrd::booster_cli::main(&rest),
        _ => ukigen_main(&rest),
    };
    exit(code);
}

fn parse_run_opts(args: &[String]) -> Result<run::RunOpts, String> {
    let mut o = run::RunOpts {
        config: PathBuf::from(run::CONFIG_PATH),
        config_explicit: false,
        kernels: vec![],
        dry_run: false,
        verbose: false,
        modules_root: PathBuf::from(
            std::env::var("UKIGEN_MODULES_ROOT").unwrap_or("/usr/lib/modules".into()),
        ),
    };
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let (name, inline) = match a.split_once('=') {
            Some((n, v)) if n.starts_with("--") => (n, Some(v.to_string())),
            _ => (a.as_str(), None),
        };
        let mut val = || {
            inline
                .clone()
                .or_else(|| it.next().cloned())
                .ok_or(format!("{name} needs a value"))
        };
        match name {
            "-k" | "--kernel" => o.kernels.push(val()?),
            "-c" | "--config" => {
                o.config = PathBuf::from(val()?);
                o.config_explicit = true;
            }
            "-n" | "--dry-run" => o.dry_run = true,
            "-v" | "--verbose" => o.verbose = true,
            _ => return Err(format!("unknown option {a}\n\n{USAGE}")),
        }
    }
    ukigen_initrd::log::set_verbose(o.verbose);
    Ok(o)
}

fn host_microcode(input: &Path, output: &Path) -> Result<(), String> {
    let img = std::fs::read(input).map_err(|e| format!("{}: {e}", input.display()))?;
    let sig = ukigen_initrd::ucode::cpu_signature();
    let out = ukigen_initrd::ucode::host_only(&img, sig)
        .map_err(|e| format!("{}: {}", input.display(), e.0))?
        .ok_or_else(|| format!("{}: no updates for CPU signature {sig:#x}", input.display()))?;
    std::fs::write(output, out).map_err(|e| format!("{}: {e}", output.display()))
}

fn read_stdin() -> String {
    let mut s = String::new();
    let _ = std::io::stdin().read_to_string(&mut s);
    s
}

fn ukigen_main(args: &[String]) -> i32 {
    let cmd = args.first().map(String::as_str).unwrap_or("run");
    let (cmd, rest) =
        if cmd.starts_with('-') && !matches!(cmd, "-h" | "--help" | "-V" | "--version") {
            ("run", args)
        } else {
            (cmd, args.get(1..).unwrap_or(&[]))
        };
    let result: Result<(), String> = match cmd {
        "ukify" | "eukify" => return ukify::main("ukify", rest),
        "booster" => return ukigen_initrd::booster_cli::main(rest),
        "build" | "inspect" | "genkey" => return ukify::main("ukigen", args),
        "--version" | "-V" | "version" => {
            println!("{}", ukify::VERSION);
            return 0;
        }
        "-h" | "--help" | "help" => {
            print!("{USAGE}");
            return 0;
        }
        "run" => parse_run_opts(rest).and_then(|o| run::run(&o)),
        "hook" => parse_run_opts(rest).and_then(|mut o| {
            if let Some(k) = run::hook_targets(&read_stdin()) {
                if k.is_empty() {
                    return Ok(());
                }
                o.kernels = k;
            }
            run::run(&o)
        }),
        "remove" => {
            let phase = match rest.first().map(String::as_str) {
                Some("--finish") => "finish",
                Some("--now") => "now",
                _ => "record",
            };
            let rest = if phase == "record" { rest } else { &rest[1..] };
            parse_run_opts(rest).and_then(|o| run::remove(&o, &read_stdin(), phase))
        }
        "microcode" => match rest {
            [i, o] => host_microcode(Path::new(i), Path::new(o)),
            _ => Err(format!("usage: ukigen microcode IN OUT\n\n{USAGE}")),
        },
        "list" => parse_run_opts(rest).and_then(|mut o| {
            o.dry_run = true;
            run::run(&o)
        }),
        other => Err(format!("unknown command {other}\n\n{USAGE}")),
    };
    match result {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("ukigen: {e}");
            1
        }
    }
}
