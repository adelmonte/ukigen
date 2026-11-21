use std::path::Path;
use std::process::exit;

use ukigen_core::ukify;

fn main() {
    let mut args = std::env::args();
    let argv0 = args.next().unwrap_or_default();
    let prog = Path::new(&argv0).file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let rest: Vec<String> = args.collect();
    let code = match prog.as_str() {
        "ukify" | "eukify" => ukify::main(&prog, &rest),
        "booster" => ukigen_initrd::booster_cli::main(&rest),
        _ => ukigen_main(&rest),
    };
    exit(code);
}

fn ukigen_main(args: &[String]) -> i32 {
    match args.first().map(String::as_str) {
        Some("ukify") | Some("eukify") => ukify::main("ukify", &args[1..]),
        Some("booster") => ukigen_initrd::booster_cli::main(&args[1..]),
        Some("build") | Some("inspect") | Some("genkey") => ukify::main("ukigen", args),
        Some("--version") | Some("-V") => {
            println!("{}", ukify::VERSION);
            0
        }
        _ => {
            eprintln!(
                "usage: ukigen <command> [args]\n\n\
                 commands:\n  \
                 build ...     build a UKI (ukify-compatible flags)\n  \
                 inspect FILE  show UKI sections\n  \
                 ukify ...     full ukify/eukify command line\n  \
                 booster ...   full booster command line (build, ls, cat, unpack)\n\n\
                 Symlink as `ukify`, `eukify` or `booster` for drop-in use."
            );
            2
        }
    }
}
