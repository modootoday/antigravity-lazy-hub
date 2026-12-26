#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Net token savings calculator, break-even estimator, token estimator, and JSONL reporter.

mod calculator;
mod estimator;
mod jsonl_sink;

pub use calculator::{compute_break_even_turn, TelemetryCalculator, TelemetryInput};
pub use estimator::{estimate_json_tokens, estimate_text_tokens};
pub use jsonl_sink::JsonlTelemetrySink;
