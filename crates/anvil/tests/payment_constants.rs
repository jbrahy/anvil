//! What anvil and the payment helper must agree on. Each is a constant in its own program,
//! so these are checked when the test is built: one changed alone does not compile.

use anvil_pay::engine::{ANSWER_BY, MAX_WINDOW, VERIFY_BUDGET};
use anvil_pay::journal::KEEP;
use anvil_policy::X402_SECONDS;
use anvil_x402::{REPEAT_SECONDS, SETTLE_TIMEOUT, VERIFY_TIMEOUT};

// Regression caught: the helper answering a settle after anvil has given up on it.
const _: () = assert!(ANSWER_BY.as_nanos() < SETTLE_TIMEOUT.as_nanos());
// The same for a verify.
const _: () = assert!(VERIFY_BUDGET.as_nanos() < VERIFY_TIMEOUT.as_nanos());
// Regression caught: the helper forgetting a payment that anvil still asks about.
const _: () = assert!(KEEP >= REPEAT_SECONDS);
// Regression caught: a site accepting a longer authorization than the helper collects.
const _: () = assert!(MAX_WINDOW >= *X402_SECONDS.end() as u64);
