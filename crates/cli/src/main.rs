#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Composition root binary (`agy-lazy`) scaffolded in Stage B; wired in Stage C.

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        eprintln!("agy-lazy {}", env!("CARGO_PKG_VERSION"));
    }
}
