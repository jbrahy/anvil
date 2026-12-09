//! The adaptive upstream limit: tuning constants, the latency histogram and
//! per-upstream admission.

pub mod histogram;
pub mod limiter;
mod rule;
pub mod tuning;
mod window;

pub use histogram::Histogram;
pub use limiter::{Limiter, LimiterReport, Outcome, Overload, Settings, Ticket};
