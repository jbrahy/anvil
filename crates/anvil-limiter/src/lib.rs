//! The adaptive upstream limit: tuning constants, the latency histogram and
//! per-upstream admission.

pub mod histogram;
pub mod limiter;
pub mod tuning;

pub use histogram::Histogram;
pub use limiter::{Limiter, LimiterReport, Outcome, Overload, Settings, Ticket};
