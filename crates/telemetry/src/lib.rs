#![forbid(unsafe_code)]
#![deny(warnings, dead_code, unused_imports, deprecated)]

//! Net token savings calculator, break-even estimator, token estimator, and JSONL reporter.

mod audit;
mod calculator;
mod estimator;
mod jsonl_sink;
mod optimizer;

pub use audit::{PromptAuditCalculator, PromptAuditInput, DEFAULT_CACHE_READ_DISCOUNT};
pub use calculator::{compute_break_even_turn, TelemetryCalculator, TelemetryInput};
pub use estimator::{estimate_json_tokens, estimate_text_tokens};
pub use jsonl_sink::JsonlTelemetrySink;
pub use optimizer::{
    OptimizationInput, TelemetryOptimizer, DEFAULT_DEMOTE_AFTER_IDLE_DAYS, DEFAULT_HALF_LIFE_DAYS,
    DEFAULT_PROMOTE_SCORE_THRESHOLD,
};
