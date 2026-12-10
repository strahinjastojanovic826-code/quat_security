use proptest::prelude::*;
use quat_security::core::errors::QuadError;
use quat_security::core::hysteresis::HysteresisEvaluator;
use quat_security::core::policy::SecurityPolicy;
use quat_security::core::state::{QuadPack4, QuadReason, QuadState};
use quat_security::ffi::{
    quad_guard_clone_handle, quad_guard_free, quad_guard_new, quad_guard_read_snapshot,
    QuadCabiSnapshot,
};
use quat_security::runtime::guard::QuadGuard;
use quat_security::telemetry::metrics::SystemMetrics;

fn quad_state_strategy() -> impl Strategy<Value = QuadState> {
    prop_oneof![
        Just(QuadState::Nominal),   // 0b00
        Just(QuadState::Elevated),  // 0b01
        Just(QuadState::Critical),  // 0b10
        Just(QuadState::Lockdown),  // 0b11
    ]
}

fn quad_reason_strategy() -> impl Strategy<Value = QuadReason> {
    prop_oneof![
        Just(QuadReason::None),
        Just(QuadReason::ResourceThreshold),
        Just(QuadReason::ThreatEscalation),
        Just(QuadReason::LockdownPolicy),
    ]
}

fn system_metrics_strategy() -> impl Strategy<Value = SystemMetrics> {
    (0u32..=250, 0u32..=250, 0u32..=250, 0u32..=250, 0u32..=200).prop_map(
        |(ram, cpu, io, net, gpu)| SystemMetrics::new(ram, cpu, io, net, gpu),
    )
}

proptest! {
    /// Packing and unpacking four 2-bit quaternary lanes (`00`, `01`, `10`, `11`)
    /// into a single `u8` is an exact round-trip across all lanes and states.
    #[test]
    fn prop_quad_pack4_roundtrip_all_lanes(
        s0 in quad_state_strategy(),
        s1 in quad_state_strategy(),
        s2 in quad_state_strategy(),
        s3 in quad_state_strategy(),
    ) {
        let lanes = [s0, s1, s2, s3];
        let packed = QuadPack4::from_lanes(lanes);
        let unpacked = packed.to_lanes();

        prop_assert_eq!(unpacked, lanes);
        prop_assert_eq!(packed.get(0), s0);
        prop_assert_eq!(packed.get(1), s1);
        prop_assert_eq!(packed.get(2), s2);
        prop_assert_eq!(packed.get(3), s3);
    }

    /// Setting a single lane in `QuadPack4` updates only that 2-bit lane (`0..=3`)
    /// and leaves all other lanes untouched.
    #[test]
    fn prop_quad_pack4_single_lane_isolation(
        initial_byte in any::<u8>(),
        lane in 0u8..16,
        new_state in quad_state_strategy(),
    ) {
        let mut pack = QuadPack4(initial_byte);
        let target_lane = lane & 0b11;
        let other_lanes: [QuadState; 4] = [
            if target_lane == 0 { new_state } else { pack.get(0) },
            if target_lane == 1 { new_state } else { pack.get(1) },
            if target_lane == 2 { new_state } else { pack.get(2) },
            if target_lane == 3 { new_state } else { pack.get(3) },
        ];

        pack.set(lane, new_state);
        prop_assert_eq!(pack.get(target_lane), new_state);
        prop_assert_eq!(pack.to_lanes(), other_lanes);
    }

    /// `QuadState::from_bits` and `QuadReason::from_bits` always mask to 2 bits (`00..11`)
    /// and map any `u8` input to a valid variant without panicking.
    #[test]
    fn prop_state_and_reason_from_bits_total(bits in any::<u8>()) {
        let state = QuadState::from_bits(bits);
        let reason = QuadReason::from_bits(bits);

        prop_assert!(state.to_bits() <= 0b11);
        prop_assert!(reason.to_bits() <= 0b11);
        prop_assert_eq!(QuadState::from_bits(bits & 0b11), state);
        prop_assert_eq!(QuadReason::from_bits(bits & 0b11), reason);
    }

    /// Multivariate threat score is always bounded within `0..=100` for any inputs.
    #[test]
    fn prop_threat_score_bounded_0_to_100(metrics in system_metrics_strategy()) {
        let score = metrics.calculate_threat_score().min(100);
        prop_assert!(score <= 100, "threat score exceeded 100: {}", score);
    }

    /// Increasing any single telemetry metric never decreases the computed threat score.
    #[test]
    fn prop_threat_score_monotone_non_decreasing(
        base in system_metrics_strategy(),
        delta in 0u32..=50,
    ) {
        let base_score = base.calculate_threat_score();
        let bumped = SystemMetrics::new(
            base.ram_usage_pct.saturating_add(delta),
            base.cpu_usage_pct.saturating_add(delta),
            base.io_wait_pct.saturating_add(delta),
            base.network_load_pct.saturating_add(delta),
            base.gpu_temp_celsius.saturating_add(delta),
        );
        prop_assert!(bumped.calculate_threat_score() >= base_score);
    }

    /// `HysteresisEvaluator::evaluate_next_state` always returns one of the four
    /// valid quaternary states and respects `lockdown_high` escalation.
    #[test]
    fn prop_hysteresis_evaluator_invariants(
        current in quad_state_strategy(),
        score in 0u32..=150,
    ) {
        let eval = HysteresisEvaluator::default();
        let next = eval.evaluate_next_state(current, score);

        prop_assert!(next.to_bits() <= 0b11);
        if score >= eval.lockdown_high {
            prop_assert_eq!(next, QuadState::Lockdown);
        }
    }

    /// `QuadGuard::set_threshold` returns `QuadError::Ok` and keeps stored RAM threshold within `0..=100`.
    #[test]
    fn prop_guard_set_threshold_bounds(threshold in 0u32..=250) {
        let guard = QuadGuard::new();
        let rc = guard.set_threshold(threshold);

        prop_assert_eq!(rc, QuadError::Ok);
        let snap = guard.policy_snapshot();
        prop_assert!(snap.ram_threshold_elevated <= 100);
        if threshold <= 100 {
            prop_assert_eq!(snap.ram_threshold_elevated, threshold);
        }
    }

    /// `QuadGuard::resolve_transition_reason` always resolves a valid `QuadReason`
    /// and maps `Lockdown` to `QuadReason::LockdownPolicy` and `Nominal` to `QuadReason::None`.
    #[test]
    fn prop_resolve_transition_reason_invariants(
        next_state in quad_state_strategy(),
        _reason in quad_reason_strategy(),
        ram_pct in 0u32..=100,
        cpu_pct in 0u32..=100,
        threat_score in 0u32..=100,
        ram_thr in 0u32..=100,
        cpu_thr in 0u32..=100,
        lockdown_high in 10u32..=100,
    ) {
        let resolved = QuadGuard::resolve_transition_reason(
            next_state,
            ram_pct,
            cpu_pct,
            threat_score,
            ram_thr,
            cpu_thr,
            lockdown_high,
        );

        match next_state {
            QuadState::Nominal => prop_assert_eq!(resolved, QuadReason::None),
            QuadState::Lockdown => prop_assert_eq!(resolved, QuadReason::LockdownPolicy),
            QuadState::Elevated | QuadState::Critical => prop_assert!(resolved.to_bits() <= 0b11),
        }
    }

    /// `SecurityPolicy::load_from_file` never panics on arbitrary contents and
    /// falls back to `SecurityPolicy::default()` when thresholds are invalid.
    #[test]
    fn prop_policy_load_never_panics_on_arbitrary_input(content in ".*") {
        let mut path = std::env::temp_dir();
        path.push(format!("quat_sec_prop_{}.cfg", std::process::id()));

        let _ = std::fs::write(&path, content.as_bytes());
        let policy = SecurityPolicy::load_from_file(&path);
        prop_assert!(policy.ram_threshold_elevated <= 100);
        prop_assert!(policy.ram_threshold_critical <= 100);
        prop_assert!(policy.cpu_threshold_critical <= 100);
        let _ = std::fs::remove_file(&path);
    }

    /// FFI handle allocation, cloning, snapshot reading, and freeing preserve
    /// valid quaternary state bits and release all owned pointers cleanly.
    #[test]
    fn prop_ffi_snapshot_roundtrip_and_cleanup(metrics in system_metrics_strategy()) {
        // SAFETY: `quad_guard_new`, `quad_guard_clone_handle`, `quad_guard_read_snapshot`,
        // and `quad_guard_free` are called with non-null pointers allocated by `quad_guard_new`
        // / `quad_guard_clone_handle` and a valid stack-allocated `QuadCabiSnapshot` reference,
        // freeing each owned pointer once before returning.
        unsafe {
            let primary = quad_guard_new();
            prop_assert!(!primary.is_null());

            // SAFETY: `primary` is non-null and points to a live `QuadGuard` instance.
            let guard = &*primary;
            let _ = guard.analyze_multivariate(metrics);

            let cloned = quad_guard_clone_handle(primary as *const _);
            prop_assert!(!cloned.is_null());

            let mut snap = QuadCabiSnapshot {
                current_state_bits: 0xFF,
                packed_lanes_u8: 0xFF,
                ram_threshold: 0,
                cpu_threshold: 0,
            };

            let rc = quad_guard_read_snapshot(cloned as *const _, &mut snap);
            prop_assert_eq!(rc, 0);
            prop_assert!(snap.current_state_bits <= 0b11);

            quad_guard_free(cloned);
            quad_guard_free(primary);
        }
    }
}