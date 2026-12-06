#![no_main]

use bearnet_protocol::{ReplayError, ReplayWindow};
use libfuzzer_sys::fuzz_target;
use std::{collections::BTreeSet, num::NonZeroU32};

fuzz_target!(|input: &[u8]| {
    let Some((&size, counters)) = input.split_first() else {
        return;
    };
    let size = NonZeroU32::new(u32::from(size) + 1).unwrap();
    let mut model = BTreeSet::new();
    let mut window = ReplayWindow::new(size);
    let mut highest = 0_u64;
    for bytes in counters.chunks_exact(2).take(256) {
        let delta = u16::from_le_bytes(bytes.try_into().unwrap());
        let counter = match delta {
            0 => u64::MAX,
            1..=32767 => highest.saturating_sub(u64::from(delta - 1)),
            _ => highest + u64::from(delta - 32768),
        };
        let expected = if counter == u64::MAX {
            Err(ReplayError::CounterExhausted)
        } else if highest.saturating_sub(counter) >= u64::from(size.get()) {
            Err(ReplayError::TooOld)
        } else if model.contains(&counter) {
            Err(ReplayError::Duplicate)
        } else {
            highest = highest.max(counter);
            model.insert(counter);
            model.retain(|value| highest - value < u64::from(size.get()));
            Ok(())
        };
        assert_eq!(window.check_and_mark(counter), expected);
    }
});
