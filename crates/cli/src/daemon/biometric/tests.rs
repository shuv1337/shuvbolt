use super::*;

#[test]
fn token_header_roundtrip_and_clock_bounds() {
    let now = 1_700_000_000;
    let header = encode_header(true, now);
    let mut token = header.to_vec();
    token.extend_from_slice(b"payload");

    let meta = token_meta(Some(&token)).unwrap();
    assert!(meta.is_ready(now));
    assert!(meta.is_ready(now + MAX_AGE_SECS));
    assert!(!meta.is_ready(now + MAX_AGE_SECS + 1));
    assert!(!meta.is_ready(now - 1));

    assert!(matches!(
        validate_token(&token, true, now - 1),
        Err(UnlockError::Expired(_))
    ));
    assert!(matches!(
        validate_token(&token, true, now + MAX_AGE_SECS + 1),
        Err(UnlockError::Expired(_))
    ));
}

#[test]
fn watch_slots_match_only_watch_opt_in_and_need_an_enrolled_factor() {
    let now = 1_700_000_000;
    let watch_mode = SlotMode::BiometryOrWatch;
    let touch_id_only = BiometricStatus {
        enclave: true,
        biometrics: true,
        biometrics_or_watch: true,
        ..BiometricStatus::default()
    };
    let companion_available = BiometricStatus {
        enclave: true,
        companion: true,
        ..BiometricStatus::default()
    };
    assert!(!companion_available.is_available_for(SlotMode::Biometry));
    for has_fingerprints in [false, true] {
        let mut token = encode_header_with_flags(watch_mode.flag(), now).to_vec();
        token.extend_from_slice(&[u8::from(has_fingerprints), 0, 0, 0]);
        let meta = token_meta(Some(&token)).unwrap();
        assert!(meta.is_ready_for(watch_mode, None, None, now));
        assert!(companion_available.can_use(watch_mode, meta));
        assert_eq!(touch_id_only.can_use(watch_mode, meta), has_fingerprints);
        for other in [SlotMode::Biometry, SlotMode::DeviceSession] {
            assert!(!meta.is_ready_for(other, None, None, now));
            assert!(matches!(
                validate_token_for(&token, other, true, None, None, now),
                Err(UnlockError::Invalidated(_))
            ));
        }
    }
}
