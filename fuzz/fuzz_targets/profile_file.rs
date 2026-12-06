#![no_main]

use bearnet_client_core::{parse_profile, ProfileError, MAX_PROFILE_SIZE};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: &[u8]| {
    // Generate the exact byte-limit case without storing megabyte corpora.
    if input.first() == Some(&0) {
        let suffix = &input[1..];
        let mut oversized = vec![b' '; MAX_PROFILE_SIZE + 1];
        let count = suffix.len().min(oversized.len());
        oversized[..count].copy_from_slice(&suffix[..count]);
        assert!(matches!(
            parse_profile(&oversized, None),
            Err(ProfileError::ProfileTooLarge)
        ));
    } else {
        let _ = parse_profile(input, None);
    }
});
