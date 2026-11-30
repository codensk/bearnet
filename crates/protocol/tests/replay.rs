use bearnet_protocol::{ReplayError, ReplayWindow};
use std::num::NonZeroU32;

fn window(size: u32) -> ReplayWindow {
    ReplayWindow::new(NonZeroU32::new(size).unwrap())
}

#[test]
fn sliding_window_accepts_reordered_recent_packets() {
    let mut w = window(2048);
    w.check_and_mark(100).unwrap();
    w.check_and_mark(99).unwrap();
    assert_eq!(w.check_and_mark(99), Err(ReplayError::Duplicate));
}

#[test]
fn counter_zero_and_exhaustion_follow_the_spec() {
    let mut w = window(64);

    w.check_and_mark(0).unwrap();
    assert_eq!(w.check(0), Err(ReplayError::Duplicate));
    assert_eq!(w.check(u64::MAX), Err(ReplayError::CounterExhausted));
    assert_eq!(
        w.check_and_mark(u64::MAX),
        Err(ReplayError::CounterExhausted)
    );

    w.check_and_mark(1).unwrap();
    w.check_and_mark(u64::MAX - 1).unwrap();
    assert_eq!(w.check(1), Err(ReplayError::TooOld));
}

#[test]
fn non_mutating_check_cannot_poison_the_window() {
    let mut w = window(64);

    assert_eq!(w.check(u64::MAX - 1), Ok(()));
    assert_eq!(w.check(0), Ok(()));
    w.check_and_mark(0).unwrap();

    assert_eq!(w.check(1_000), Ok(()));
    w.check_and_mark(1).unwrap();
    w.check_and_mark(1_000).unwrap();
    assert_eq!(w.check(1_000), Err(ReplayError::Duplicate));
}

#[test]
fn packets_beyond_the_window_are_too_old() {
    let mut w = window(4);
    w.check_and_mark(4).unwrap();

    assert_eq!(w.check(0), Err(ReplayError::TooOld));
    assert_eq!(w.check_and_mark(0), Err(ReplayError::TooOld));
    w.check_and_mark(1).unwrap();
    assert_eq!(w.check_and_mark(1), Err(ReplayError::Duplicate));
}

#[test]
fn large_forward_jump_expires_previous_window() {
    let mut w = window(4);
    w.check_and_mark(1).unwrap();
    w.check_and_mark(2).unwrap();
    w.check_and_mark(10).unwrap();

    assert_eq!(w.check(2), Err(ReplayError::TooOld));
    assert_eq!(w.check(6), Err(ReplayError::TooOld));
    assert_eq!(w.check(9), Ok(()));
    w.check_and_mark(9).unwrap();
    assert_eq!(w.check(9), Err(ReplayError::Duplicate));
}

#[test]
fn advancing_maximum_retains_unexpired_packets() {
    let mut w = window(4);
    w.check_and_mark(1).unwrap();
    w.check_and_mark(2).unwrap();
    w.check_and_mark(4).unwrap();
    w.check_and_mark(5).unwrap();

    assert_eq!(w.check(1), Err(ReplayError::TooOld));
    assert_eq!(w.check(2), Err(ReplayError::Duplicate));
    assert_eq!(w.check(3), Ok(()));
    w.check_and_mark(3).unwrap();
}

#[test]
fn window_size_one_tracks_only_the_latest_counter() {
    let mut w = window(1);
    w.check_and_mark(0).unwrap();
    assert_eq!(w.check(0), Err(ReplayError::Duplicate));

    w.check_and_mark(2).unwrap();
    assert_eq!(w.check(0), Err(ReplayError::TooOld));
    assert_eq!(w.check(1), Err(ReplayError::TooOld));
    assert_eq!(w.check(2), Err(ReplayError::Duplicate));
    assert_eq!(w.check(3), Ok(()));
}
