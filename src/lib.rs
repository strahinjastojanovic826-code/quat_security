/*
 * QUAD-GUARD SECURITY TELEMETRY CORE v0.2.0
 * 4-State Biological Model | Zero-Dependency
 * Cross-Platform: Windows, Linux & C-ABI Support
 */

pub mod core;
pub mod ffi;
pub mod runtime;
pub mod telemetry;

// Re-export za lakše korišćenje u Rust kodu
pub use crate::core::errors::QuadError;
pub use crate::ffi::*;
pub use crate::runtime::guard::QuadGuard;
pub use crate::core::state::{QuadState, StateEvent};

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use std::thread;
    use crate::core::state::QuadReason;
    use crate::telemetry::metrics::SystemMetrics;
    use crate::core::hysteresis::HysteresisEvaluator;
    use crate::core::policy::SecurityPolicy;
    use crate::telemetry::ports;
    use crate::telemetry::ports::ClockPort;
    use crate::telemetry::ports::MetricsProvider;
    use crate::telemetry::ports::ProcessTerminator;

    static CALLBACK_TRIGGERED: AtomicBool = AtomicBool::new(false);

    extern "C" fn mock_callback(_prev: QuadState, _new: QuadState, _reason: QuadReason) {
        CALLBACK_TRIGGERED.store(true, Ordering::SeqCst);
    }

    #[test]
    fn test_quad_guard_initialization() {
        let start = std::time::Instant::now();
        let guard = QuadGuard::new();
        let inner = guard.inner.lock().unwrap();

        assert_eq!(inner.current_state, QuadState::Nominal);
        assert_eq!(inner.ram_threshold, 80);
        assert_eq!(inner.history_count, 0);
        assert_eq!(inner.last_error, QuadError::Ok);
        
        println!("[BENCHMARK] Initialization latency: {:?}", start.elapsed());
    }

    #[test]
    fn test_stress_history_overflow() {
        let start = std::time::Instant::now();
        let guard = QuadGuard::new();

        for i in 0..100 {
            let next = if i % 2 == 0 { QuadState::Elevated } else { QuadState::Nominal };
            let mut inner = guard.inner.lock().unwrap();
            QuadGuard::record_transition_with_reason(&mut inner, next, QuadReason::ResourceThreshold);
        }

        let inner = guard.inner.lock().unwrap();
        assert_eq!(inner.history_count, 10);
        assert_eq!(inner.current_state, QuadState::Nominal);
        
        println!("[BENCHMARK] History Ring-Buffer stress: {:?}", start.elapsed());
    }

    #[test]
    fn test_callback_execution() {
        let guard = QuadGuard::new();
        assert_eq!(guard.set_callback(Some(mock_callback)), QuadError::Ok);
        CALLBACK_TRIGGERED.store(false, Ordering::SeqCst);

        let start = std::time::Instant::now();
        let mut inner = guard.inner.lock().unwrap();
        QuadGuard::record_transition_with_reason(&mut inner, QuadState::Elevated, QuadReason::ResourceThreshold);
        assert!(CALLBACK_TRIGGERED.load(Ordering::SeqCst));
        
        println!("[BENCHMARK] Callback execution latency: {:?}", start.elapsed());
    }

    #[test]
    fn test_ffi_null_pointer_safety() {
        let start = std::time::Instant::now();
        unsafe {
            assert_eq!(quad_guard_set_threshold(std::ptr::null_mut(), 90), QuadError::NullPointer);
            assert_eq!(quad_guard_set_callback(std::ptr::null_mut(), Some(mock_callback)), QuadError::NullPointer);
            assert_eq!(quad_guard_get_last_error(std::ptr::null_mut()), QuadError::NullPointer);
            assert_eq!(quad_guard_terminate(std::ptr::null_mut(), 1234), QuadError::NullPointer);
            assert_eq!(quad_guard_analyze(std::ptr::null_mut()), QuadState::Nominal);
        }
        println!("[BENCHMARK] FFI Null-pointer check overhead: {:?}", start.elapsed());
    }

    #[test]
    fn test_self_termination_guard() {
        let start = std::time::Instant::now();
        unsafe {
            let guard_ptr = quad_guard_new();
            assert!(!guard_ptr.is_null());

            #[cfg(target_os = "windows")]
            let current_pid = crate::telemetry::native_api::win_api::GetCurrentProcessId();
            #[cfg(target_os = "linux")]
            let current_pid = crate::native_api::linux_api::getpid() as u32;

            let err = quad_guard_terminate(guard_ptr, current_pid);
            assert_eq!(err, QuadError::SelfTerminationBlocked);
            assert_eq!(quad_guard_get_last_error(guard_ptr), QuadError::SelfTerminationBlocked);

            quad_guard_free(guard_ptr);
        }
        println!("[BENCHMARK] Self-termination check latency: {:?}", start.elapsed());
    }

    #[test]
    fn test_ffi_full_lifecycle() {
        let start = std::time::Instant::now();
        unsafe {
            let guard_ptr = quad_guard_new();
            assert!(!guard_ptr.is_null());

            let err_threshold = quad_guard_set_threshold(guard_ptr, 75);
            assert_eq!(err_threshold, QuadError::Ok);

            let err_cb = quad_guard_set_callback(guard_ptr, Some(mock_callback));
            assert_eq!(err_cb, QuadError::Ok);

            let state = quad_guard_analyze(guard_ptr);
            assert!(state == QuadState::Nominal || state == QuadState::Elevated);

            quad_guard_free(guard_ptr);
        }
        println!("[BENCHMARK] FFI Full lifecycle duration: {:?}", start.elapsed());
    }

    #[test]
    fn test_quad_bit_packing_and_shifting() {
        let start = std::time::Instant::now();
        assert_eq!(QuadState::from_bits(0b00), QuadState::Nominal);
        assert_eq!(QuadState::from_bits(0b01), QuadState::Elevated);
        assert_eq!(QuadState::from_bits(0b10), QuadState::Critical);
        assert_eq!(QuadState::from_bits(0b11), QuadState::Lockdown);

        let byte: u8 = 0b11_10_01_00;
        assert_eq!(QuadState::from_byte_shift(byte, 0), QuadState::Nominal);
        assert_eq!(QuadState::from_byte_shift(byte, 1), QuadState::Elevated);
        assert_eq!(QuadState::from_byte_shift(byte, 2), QuadState::Critical);
        assert_eq!(QuadState::from_byte_shift(byte, 3), QuadState::Lockdown);

        println!("[BENCHMARK] Bit packing and byte shifting: {:?}", start.elapsed());
    }

    #[test]
    fn test_multithreaded_concurrent_access() {
        let start = std::time::Instant::now();
        let guard = QuadGuard::new();
        let mut handles = vec![];

        for i in 0..10 {
            let guard_clone = guard.clone();
            let handle = thread::spawn(move || {
                guard_clone.set_threshold(50 + i * 2);
                let _ = guard_clone.analyze();
            });
            handles.push(handle);
        }

        for handle in handles {
            handle.join().unwrap();
        }

        let inner = guard.inner.lock().unwrap();
        assert!(inner.ram_threshold >= 50 && inner.ram_threshold <= 70);

        println!("[BENCHMARK] Multithreaded concurrent access (10 threads): {:?}", start.elapsed());
    }

    #[test]
    fn test_threshold_boundary_and_validation() {
        let start = std::time::Instant::now();
        let guard = QuadGuard::new();

        let res_valid = guard.set_threshold(90);
        assert_eq!(res_valid, QuadError::Ok);

        let inner = guard.inner.lock().unwrap();
        assert_eq!(inner.ram_threshold, 90);
        drop(inner);

        let res_ignored = guard.set_threshold(150);
        assert_eq!(res_ignored, QuadError::Ok);

        let inner = guard.inner.lock().unwrap();
        assert_eq!(inner.ram_threshold, 90);

        println!("[BENCHMARK] Threshold validation speed: {:?}", start.elapsed());
    }

    #[test]
    fn test_invalid_bits_fallback() {
        let start = std::time::Instant::now();
        let state_overflow = QuadState::from_bits(0xFF);
        assert_eq!(state_overflow, QuadState::Lockdown);

        let reason_overflow = QuadReason::from_bits(0xFF);
        assert_eq!(reason_overflow, QuadReason::LockdownPolicy);

        println!("[BENCHMARK] Invalid bits fallback resolution: {:?}", start.elapsed());
    }

    #[test]
    fn test_extended_metrics_and_threat_score() {
        let start = std::time::Instant::now();
        let metrics = SystemMetrics::new(75, 80, 40, 85, 90);
        let threat_score = metrics.calculate_threat_score();

        assert!(threat_score > 0);
        assert!(threat_score <= 100);

        println!("[BENCHMARK] Multivariate threat score calc speed: {:?}", start.elapsed());
    }

    #[test]
    fn test_action_executor_safety() {
        let start = std::time::Instant::now();
        crate::runtime::actions::ActionExecutor::trigger_external_action("Critical", 92, None);
        assert!(true);

        println!("[BENCHMARK] Action executor trigger overhead: {:?}", start.elapsed());
    }

    #[test]
    fn test_hysteresis_state_transitions() {
        let start = std::time::Instant::now();
        let evaluator = HysteresisEvaluator::default();

        let next_from_nominal = evaluator.evaluate_next_state(QuadState::Nominal, 80);
        assert_eq!(next_from_nominal, QuadState::Elevated);

        let next_from_critical = evaluator.evaluate_next_state(QuadState::Critical, 99);
        assert_eq!(next_from_critical, QuadState::Lockdown);

        let next_from_lockdown = evaluator.evaluate_next_state(QuadState::Lockdown, 50);
        assert_eq!(next_from_lockdown, QuadState::Critical);

        println!("[BENCHMARK] Hysteresis transition evaluation: {:?}", start.elapsed());
    }

    #[test]
    fn test_security_policy_defaults_and_fallback() {
        let start = std::time::Instant::now();
        let policy = SecurityPolicy::default();

        assert_eq!(policy.ram_threshold_elevated, 75);
        assert_eq!(policy.ram_threshold_critical, 90);
        assert_eq!(policy.cpu_threshold_critical, 85);
        assert!(policy.auto_lockdown_on_breach);

        let fallback_policy = SecurityPolicy::load_from_file("non_existent_policy_file_xyz.toml");
        assert_eq!(fallback_policy.ram_threshold_elevated, 75);

        println!("[BENCHMARK] Security policy load & fallback speed: {:?}", start.elapsed());
    }

    #[test]
    fn test_quad_pack4_four_lanes_in_one_byte() {
        let start = std::time::Instant::now();
        let mut pack = crate::core::state::QuadPack4::new();

        pack.set(0, QuadState::Nominal);   // 0b00
        pack.set(1, QuadState::Elevated);  // 0b01
        pack.set(2, QuadState::Critical);  // 0b10
        pack.set(3, QuadState::Lockdown);  // 0b11

        assert_eq!(pack.get(0), QuadState::Nominal);
        assert_eq!(pack.get(1), QuadState::Elevated);
        assert_eq!(pack.get(2), QuadState::Critical);
        assert_eq!(pack.get(3), QuadState::Lockdown);
        assert_eq!(std::mem::size_of::<crate::core::state::QuadPack4>(), 1);

        println!("[BENCHMARK] QuadPack4 lane set/get (1 byte): {:?}", start.elapsed());
    }

    #[test]
    fn test_hysteresis_from_policy_thresholds() {
        let start = std::time::Instant::now();
        let policy = SecurityPolicy::default();
        let evaluator = HysteresisEvaluator::from_policy(&policy);

        assert_eq!(evaluator.elevated_high, 75);
        assert_eq!(evaluator.critical_high, 90);
        assert_eq!(evaluator.elevated_low, 65);
        assert_eq!(evaluator.critical_low, 80);

        let next = evaluator.evaluate_next_state(QuadState::Elevated, 60);
        assert_eq!(next, QuadState::Nominal);

        println!("[BENCHMARK] Hysteresis from_policy evaluation: {:?}", start.elapsed());
    }

    #[test]
    fn test_safe_action_executor_disabled_by_default() {
        let start = std::time::Instant::now();
        let executor = crate::runtime::actions::SafeActionExecutor::new(
            crate::runtime::actions::ActionConfig::default(),
        );

        assert!(executor.execute_alert(0b11, 95).is_err());
        assert!(executor
            .send_json_webhook("https://example.invalid/hook", 0b10, 88)
            .is_err());

        println!("[BENCHMARK] SafeActionExecutor guard checks: {:?}", start.elapsed());
    }

    #[test]
    fn test_ffi_clone_handle_and_snapshot() {
        let start = std::time::Instant::now();
        unsafe {
            let primary = crate::ffi::quad_guard_new();
            assert!(!primary.is_null());

            let cloned = crate::ffi::quad_guard_clone_handle(primary);
            assert!(!cloned.is_null());

            let mut snap = crate::ffi::QuadCabiSnapshot {
                current_state_bits: 0xFF,
                packed_lanes_u8: 0xFF,
                ram_threshold: 0,
                cpu_threshold: 0,
            };
            let rc = crate::ffi::quad_guard_read_snapshot(cloned, &mut snap);
            assert_eq!(rc, 0);
            assert_eq!(snap.current_state_bits, 0b00);

            crate::ffi::quad_guard_free(cloned);
            crate::ffi::quad_guard_free(primary);
        }

        println!("[BENCHMARK] FFI clone handle & snapshot read: {:?}", start.elapsed());
    }

    #[test]
fn test_quad_pack4_lanes_and_reason_bits() {
    let start = std::time::Instant::now();

    let lanes = [
        QuadState::Nominal,   // 0b00
        QuadState::Elevated,  // 0b01
        QuadState::Critical,  // 0b10
        QuadState::Lockdown,  // 0b11
    ];
    let packed = crate::core::state::QuadPack4::from_lanes(lanes);
    let unpacked = packed.to_lanes();

    assert_eq!(unpacked, lanes);
    assert_eq!(packed.0, 0b11_10_01_00);
    assert_eq!(QuadReason::None.to_bits(), 0);
    assert_eq!(QuadReason::ResourceThreshold.to_bits(), 1);
    assert_eq!(QuadReason::ThreatEscalation.to_bits(), 2);
    assert_eq!(QuadReason::LockdownPolicy.to_bits(), 3);

    println!(
        "[BENCHMARK] QuadPack4 lanes & QuadReason bits: {:?}",
        start.elapsed()
    );
}

#[test]
fn test_unified_analyze_and_reason_resolution() {
    let start = std::time::Instant::now();

    let guard = QuadGuard::new();
    let low_metrics = SystemMetrics::new(10, 10, 5, 5, 30);
    let state_low = guard.analyze_multivariate(low_metrics);
    assert_eq!(state_low, QuadState::Nominal);

    let high_metrics = SystemMetrics::new(95, 95, 80, 70, 95);
    let state_high = guard.analyze_multivariate(high_metrics);
    assert!(
        state_high == QuadState::Critical || state_high == QuadState::Lockdown,
        "unexpected state for high metrics: {:?}",
        state_high
    );

    let state_os = guard.analyze();
    assert_eq!(guard.current_state(), state_os);
    assert_eq!(guard.packed_lanes_u8() & 0b11, state_os.to_bits() & 0b11);

    let reason_res = crate::runtime::guard::QuadGuard::resolve_transition_reason(
        QuadState::Elevated,
        85,
        20,
        78,
        80,
        80,
        98,
    );
    assert_eq!(reason_res, QuadReason::ResourceThreshold);

    let reason_lock = crate::runtime::guard::QuadGuard::resolve_transition_reason(
        QuadState::Lockdown,
        99,
        99,
        99,
        80,
        80,
        98,
    );
    assert_eq!(reason_lock, QuadReason::LockdownPolicy);

    println!(
        "[BENCHMARK] Unified analyze & reason resolution: {:?}",
        start.elapsed()
    );
}

#[test]
fn test_guard_diagnostics_and_reset() {
    let start = std::time::Instant::now();

    let guard = QuadGuard::new();
    let _ = guard.analyze_multivariate(SystemMetrics::new(98, 95, 90, 90, 95));

    let policy = guard.policy_snapshot();
    assert_eq!(policy.ram_threshold_elevated, 80);
    assert_eq!(policy.ram_threshold_critical, 90);
    assert_eq!(policy.cpu_threshold_critical, 80);

    let history = guard.history_snapshot();
    assert!(!history.is_empty());

    assert_eq!(guard.clear_last_error(), QuadError::Ok);
    assert_eq!(guard.reset_to_nominal(), QuadError::Ok);
    assert_eq!(guard.current_state(), QuadState::Nominal);

    println!(
        "[BENCHMARK] Guard diagnostics, history & reset: {:?}",
        start.elapsed()
    );
}

#[test]
fn test_policy_file_parsing_and_validation() {
    let start = std::time::Instant::now();

    let mut path = std::env::temp_dir();
    path.push(format!("quat_security_test_policy_{}.cfg", std::process::id()));

    let valid_cfg = "\
# Quaternary policy test config
ram_threshold_elevated = 60
ram_threshold_critical = 85
cpu_threshold_critical = 75
auto_lockdown_on_breach = false
";
    std::fs::write(&path, valid_cfg).expect("failed to write test policy file");
    let loaded = SecurityPolicy::load_from_file(&path);
    assert_eq!(loaded.ram_threshold_elevated, 60);
    assert_eq!(loaded.ram_threshold_critical, 85);
    assert_eq!(loaded.cpu_threshold_critical, 75);
    assert!(!loaded.auto_lockdown_on_breach);

    let invalid_cfg = "ram_threshold_elevated = 95\nram_threshold_critical = 70\n";
    std::fs::write(&path, invalid_cfg).expect("failed to write invalid policy file");
    let fallback = SecurityPolicy::load_from_file(&path);
    assert_eq!(fallback, SecurityPolicy::default());

    let _ = std::fs::remove_file(&path);

    println!(
        "[BENCHMARK] Policy file parsing & validation: {:?}",
        start.elapsed()
    );
}

#[test]
fn test_core_ports_mock_implementations() {
    struct MockClock(u64);
    impl ports::ClockPort for MockClock {
        fn now_secs(&self) -> u64 {
            self.0
        }
        fn now_millis(&self) -> u64 {
            self.0.saturating_mul(1000)
        }
    }

    struct MockMetrics(SystemMetrics);
    impl ports::MetricsProvider for MockMetrics {
        fn collect_metrics(&self) -> SystemMetrics {
            self.0
        }
    }

    struct MockTerminator;
    impl ports::ProcessTerminator for MockTerminator {
        fn terminate_pid(&self, pid: u32, _current_state: QuadState) -> Result<(), QuadError> {
            if pid == 0 {
                Err(QuadError::InvalidPid)
            } else {
                Ok(())
            }
        }
    }

    let start = std::time::Instant::now();

    let clock = MockClock(1_700_000_000);
    let metrics_src = MockMetrics(SystemMetrics::new(50, 40, 10, 10, 45));
    let terminator = MockTerminator;

    assert_eq!(clock.now_secs(), 1_700_000_000);
    assert_eq!(clock.now_millis(), 1_700_000_000_000);
    assert_eq!(metrics_src.collect_metrics().ram_usage_pct, 50);
    assert_eq!(terminator.terminate_pid(0, QuadState::Nominal), Err(QuadError::InvalidPid));
    assert_eq!(terminator.terminate_pid(4242, QuadState::Lockdown), Ok(()));

    println!(
        "[BENCHMARK] Core ports mock execution: {:?}",
        start.elapsed()
    );
}

#[test]
fn test_ffi_snapshot_packed_lanes_lifecycle() {
    let start = std::time::Instant::now();

    // SAFETY: `quad_guard_new`, `quad_guard_read_snapshot`, and `quad_guard_free`
    // are invoked with valid pointers returned by `quad_guard_new` and a stack-allocated
    // `QuadCabiSnapshot` out-pointer, freeing the handle exactly once before return.
    unsafe {
        let ptr = crate::ffi::quad_guard_new();
        assert!(!ptr.is_null());

        // SAFETY: `ptr` is non-null and points to a live `QuadGuard` instance.
        let guard_ref = unsafe { &*ptr };
        let _ = guard_ref.analyze_multivariate(SystemMetrics::new(90, 85, 40, 30, 80));

        let mut snap = crate::ffi::QuadCabiSnapshot {
            current_state_bits: 0xFF,
            packed_lanes_u8: 0xFF,
            ram_threshold: 0,
            cpu_threshold: 0,
        };

        let rc = crate::ffi::quad_guard_read_snapshot(ptr as *const _, &mut snap);
        assert_eq!(rc, 0);
        assert!(snap.current_state_bits <= 0b11);
        assert_eq!(snap.ram_threshold, 80);
        assert_eq!(snap.cpu_threshold, 80);

        crate::ffi::quad_guard_free(ptr);
    }

    println!(
        "[BENCHMARK] FFI snapshot packed lanes lifecycle: {:?}",
        start.elapsed()
    );
}

}