//! Debug-flag storage. All output is plain println!/eprintln! at the call site — no
//! timestamps, prefixes, or formatting.

use std::sync::atomic::{AtomicBool, Ordering};

static DEBUG: AtomicBool = AtomicBool::new(false);

pub fn init(debug: bool) {
    DEBUG.store(debug, Ordering::Relaxed);
}

pub fn is_debug() -> bool {
    DEBUG.load(Ordering::Relaxed)
}
