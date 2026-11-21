//! booster-style logging: debug() only with -v, warnings always (both to stdout, like booster).

use std::sync::atomic::{AtomicBool, Ordering};

static VERBOSE: AtomicBool = AtomicBool::new(false);

pub fn set_verbose(v: bool) {
    VERBOSE.store(v, Ordering::Relaxed);
}

pub fn verbose() -> bool {
    VERBOSE.load(Ordering::Relaxed)
}

pub fn debug(msg: &str) {
    if verbose() {
        println!("{msg}");
    }
}

pub fn warning(msg: &str) {
    println!("{msg}");
}
