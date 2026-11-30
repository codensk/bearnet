use bearnet_protocol::{CongestionConfig, CongestionController, PathSample};
use std::time::{Duration, Instant};

fn config() -> CongestionConfig {
    CongestionConfig {
        initial_rate_bytes_per_second: 1_000,
        minimum_rate_bytes_per_second: 100,
        maximum_rate_bytes_per_second: 2_000,
        burst_bytes: 1_000,
    }
}

fn sample(rtt_ms: u64, loss: f64, now: Instant) -> PathSample {
    PathSample {
        rtt: Duration::from_millis(rtt_ms),
        loss,
        now,
    }
}

#[test]
fn virtual_clock_paces_a_drained_burst_without_sleeps() {
    let now = Instant::now();
    let mut controller = CongestionController::new(config(), now).unwrap();
    assert_eq!(controller.next_send_time(1_000, now), now);

    controller.on_sent(1_000, now);
    assert_eq!(
        controller.next_send_time(500, now),
        now + Duration::from_millis(500)
    );
    assert_eq!(
        controller.next_send_time(500, now + Duration::from_millis(250)),
        now + Duration::from_millis(500)
    );
}

#[test]
fn explicit_loss_reduces_the_rate_and_recovery_is_bounded() {
    let now = Instant::now();
    let mut controller = CongestionController::new(config(), now).unwrap();
    controller.on_loss(now);
    assert_eq!(controller.rate_bytes_per_second(), 500);

    controller.on_ack_sample(sample(20, 0.0, now + Duration::from_millis(20)));
    assert!(controller.rate_bytes_per_second() > 500);
    for index in 1..100 {
        controller.on_ack_sample(sample(
            20,
            0.0,
            now + Duration::from_millis(20 + index * 20),
        ));
    }
    assert_eq!(controller.rate_bytes_per_second(), 2_000);
}

#[test]
fn sustained_loss_samples_reduce_rate_to_the_configured_floor() {
    let now = Instant::now();
    let mut controller = CongestionController::new(config(), now).unwrap();

    controller.on_ack_sample(sample(20, 0.25, now));
    assert_eq!(controller.rate_bytes_per_second(), 1_000);
    controller.on_ack_sample(sample(20, 0.25, now + Duration::from_millis(20)));
    assert_eq!(controller.rate_bytes_per_second(), 500);
    for index in 2..20 {
        controller.on_ack_sample(sample(20, 0.25, now + Duration::from_millis(index * 20)));
    }
    assert_eq!(controller.rate_bytes_per_second(), 100);
}

#[test]
fn sustained_rtt_growth_reduces_rate_without_confusing_a_single_spike() {
    let now = Instant::now();
    let mut controller = CongestionController::new(config(), now).unwrap();
    controller.on_ack_sample(sample(20, 0.0, now));

    controller.on_ack_sample(sample(100, 0.0, now + Duration::from_millis(20)));
    assert_eq!(controller.rate_bytes_per_second(), 1_000);
    controller.on_ack_sample(sample(100, 0.0, now + Duration::from_millis(40)));
    assert_eq!(controller.rate_bytes_per_second(), 800);
}

#[test]
fn long_idle_refill_never_exceeds_the_configured_burst() {
    let now = Instant::now();
    let mut controller = CongestionController::new(config(), now).unwrap();
    controller.on_sent(1_000, now);
    let later = now + Duration::from_secs(60);

    assert_eq!(controller.next_send_time(1_000, later), later);
    controller.on_sent(1_000, later);
    assert_eq!(
        controller.next_send_time(1, later),
        later + Duration::from_millis(1)
    );
}

#[test]
fn default_burst_admits_a_maximum_legal_frame_immediately() {
    let now = Instant::now();
    let controller = CongestionController::new(CongestionConfig::default(), now).unwrap();

    assert_eq!(controller.next_send_time(65_551, now), now);
}

#[test]
fn intermediate_samples_preserve_sub_byte_token_credit() {
    let now = Instant::now();
    let mut controller = CongestionController::new(config(), now).unwrap();
    controller.on_sent(1_000, now);
    controller.on_ack_sample(sample(20, 0.0, now + Duration::from_micros(500)));

    assert_eq!(
        controller.next_send_time(1, now + Duration::from_millis(1)),
        now + Duration::from_millis(1)
    );
}

#[test]
fn backward_ack_cannot_rewind_a_drained_bucket() {
    let now = Instant::now();
    let established = now + Duration::from_secs(10);
    let older = now + Duration::from_secs(5);
    let mut controller = CongestionController::new(config(), established).unwrap();
    controller.on_sent(1_000, established);

    controller.on_ack_sample(sample(20, 0.0, older));

    assert_eq!(
        controller.next_send_time(1, established),
        established + Duration::from_millis(1)
    );
}

#[test]
fn backward_loss_is_ignored_and_cannot_rewind_a_drained_bucket() {
    let now = Instant::now();
    let established = now + Duration::from_secs(10);
    let older = now + Duration::from_secs(5);
    let mut controller = CongestionController::new(config(), established).unwrap();
    controller.on_sent(1_000, established);

    controller.on_loss(older);

    assert_eq!(controller.rate_bytes_per_second(), 1_000);
    assert_eq!(
        controller.next_send_time(1, established),
        established + Duration::from_millis(1)
    );
}

#[test]
fn backward_send_and_deadline_cannot_rewind_or_predate_the_baseline() {
    let now = Instant::now();
    let established = now + Duration::from_secs(10);
    let older = now + Duration::from_secs(5);
    let mut controller = CongestionController::new(config(), established).unwrap();
    controller.on_sent(1_000, established);

    controller.on_sent(1, older);

    assert_eq!(
        controller.next_send_time(1, established),
        established + Duration::from_millis(1)
    );
    assert_eq!(
        controller.next_send_time(1, older),
        established + Duration::from_millis(1)
    );
}

#[test]
fn invalid_samples_cannot_poison_the_controller() {
    let now = Instant::now();
    let mut controller = CongestionController::new(config(), now).unwrap();
    controller.on_ack_sample(sample(0, f64::NAN, now));
    controller.on_ack_sample(sample(0, -1.0, now));
    controller.on_ack_sample(sample(0, 2.0, now));
    controller.on_ack_sample(sample(0, 0.0, now));

    assert_eq!(controller.rate_bytes_per_second(), 1_000);
    assert_eq!(controller.next_send_time(1, now), now);
}
