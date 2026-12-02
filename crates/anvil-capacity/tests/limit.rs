#![cfg(unix)]

#[cfg(target_os = "linux")]
use anvil_capacity::hard_fd_limit;
use anvil_capacity::{raise_fd_limit, soft_fd_limit};

#[test]
fn raise_fd_limit_goes_up_to_the_hard_limit() {
    let before = soft_fd_limit().unwrap();
    let now = raise_fd_limit().unwrap();
    // A soft limit already above the macOS cap is left alone, never lowered.
    assert!(now >= before, "{now} < {before}");
    assert_eq!(soft_fd_limit().unwrap(), now);
    #[cfg(target_os = "linux")]
    assert_eq!(now, hard_fd_limit().unwrap());
}
