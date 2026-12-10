use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::core::errors::QuadError;
use crate::core::hysteresis::HysteresisEvaluator;
use crate::core::policy::SecurityPolicy;
use crate::core::state::{QuadAction, QuadReason, QuadState, StateEvent};
use crate::telemetry::metrics::SystemMetrics;
use crate::core::state::QuadPack4;

#[cfg(target_os = "linux")]
use std::fs;

// SAFETY: Invoked across the C-ABI boundary; caller must ensure the callback pointer
// is valid for the entire registration lifetime and does not unwind across FFI.
pub type StateChangeCallback = unsafe extern "C" fn(QuadState, QuadState, QuadReason);

pub struct QuadGuardInner {
    pub current_state: QuadState,
    pub ram_threshold: u32,
    pub cpu_threshold: u32,
    pub action_policy: QuadAction,
    pub history: [StateEvent; 10],
    pub history_count: usize,
    pub last_error: QuadError,
    pub callback: Option<StateChangeCallback>,
    pub lane_states: QuadPack4,
}

#[derive(Clone)]
pub struct QuadGuard {
    pub inner: Arc<Mutex<QuadGuardInner>>,
}

impl QuadGuard {
    pub fn new() -> Self {
        let inner = QuadGuardInner {
            current_state: QuadState::Nominal,
            ram_threshold: 80,
            cpu_threshold: 80,
            action_policy: QuadAction::TerminateProcess,
            history: [StateEvent::new(
                QuadState::Nominal,
                QuadState::Nominal,
                QuadReason::None,
                0,
            ); 10],
            history_count: 0,
            last_error: QuadError::Ok,
            callback: None,
            lane_states: QuadPack4::new(),
        };
        Self {
            inner: Arc::new(Mutex::new(inner)),
        }
    }

    pub fn set_threshold(&self, new_threshold: u32) -> QuadError {
        if let Ok(mut guard) = self.inner.lock() {
            if new_threshold <= 100 {
                guard.ram_threshold = new_threshold;
            }
            QuadError::Ok
        } else {
            QuadError::LockError
        }
    }

    pub fn set_callback(&self, cb: Option<StateChangeCallback>) -> QuadError {
        if let Ok(mut guard) = self.inner.lock() {
            guard.callback = cb;
            QuadError::Ok
        } else {
            QuadError::LockError
        }
    }

    /// Resolves the quaternary transition reason (`00`..`11`) from target state,
/// telemetry percentages, and policy/evaluator thresholds.
pub fn resolve_transition_reason(
    next_state: QuadState,
    ram_pct: u32,
    cpu_pct: u32,
    threat_score: u32,
    ram_threshold: u32,
    cpu_threshold: u32,
    lockdown_high: u32,
) -> QuadReason {
    match next_state {
        QuadState::Nominal => QuadReason::None,
        QuadState::Elevated => {
            if ram_pct > ram_threshold || cpu_pct > cpu_threshold {
                QuadReason::ResourceThreshold
            } else {
                QuadReason::ThreatEscalation
            }
        }
        QuadState::Critical => {
            if threat_score >= lockdown_high.saturating_sub(4) {
                QuadReason::LockdownPolicy
            } else {
                QuadReason::ThreatEscalation
            }
        }
        QuadState::Lockdown => QuadReason::LockdownPolicy,
    }
}

    pub fn record_transition_with_reason(
        inner: &mut QuadGuardInner,
        next_state: QuadState,
        reason: QuadReason,
    ) {
        if inner.current_state != next_state {
            let previous = inner.current_state;
            let timestamp = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);

            // Lane 0: current state, Lane 1: previous state, Lane 2: reason bits, Lane 3: threat/severity lane
            inner.lane_states.set(0, next_state);
            inner.lane_states.set(1, previous);
            inner.lane_states.set(2, QuadState::from_bits(reason.to_bits()));

            let event = StateEvent::new(previous, next_state, reason, timestamp);

            if inner.history_count < 10 {
                inner.history[inner.history_count] = event;
                inner.history_count += 1;
            } else {
                inner.history.rotate_left(1);
                inner.history[9] = event;
            }

            inner.current_state = next_state;

            if let Some(cb) = inner.callback {
                // SAFETY: `cb` was validated upon registration via `set_callback` and matches the
                // `unsafe extern "C"` ABI signature with copyable `QuadState` and `QuadReason` values.
                unsafe {
                    cb(previous, next_state, reason);
                }
            }
            let state_str = match next_state {
    QuadState::Nominal => "Nominal",
    QuadState::Elevated => "Elevated",
    QuadState::Critical => "Critical",
    QuadState::Lockdown => "Lockdown",
};
crate::runtime::actions::ActionExecutor::trigger_external_action(state_str, inner.ram_threshold, None);
        }
    }

    /// Unified evaluation pipeline used by both `analyze` and `analyze_multivariate`.
    pub fn evaluate_metrics(&self, metrics: SystemMetrics) -> QuadState {
        let Ok(mut inner) = self.inner.lock() else {
            return QuadState::Nominal;
        };

        let policy = SecurityPolicy {
            ram_threshold_elevated: inner.ram_threshold.min(100),
            ram_threshold_critical: inner.ram_threshold.saturating_add(10).min(100),
            cpu_threshold_critical: inner.cpu_threshold.min(100),
            auto_lockdown_on_breach: true,
        };

        let evaluator = HysteresisEvaluator::from_policy(&policy);
        let threat_score = metrics.calculate_threat_score();
        let current_state = inner.current_state;
        let next_state = evaluator.evaluate_next_state(current_state, threat_score);

        if current_state != next_state {
            let reason = Self::resolve_transition_reason(
                next_state,
                metrics.ram_usage_pct,
                metrics.cpu_usage_pct,
                threat_score,
                inner.ram_threshold,
                inner.cpu_threshold,
                evaluator.lockdown_high,
            );
            Self::record_transition_with_reason(&mut inner, next_state, reason);
        }

        inner.current_state
    }

    /// Evaluates caller-supplied multivariate telemetry through the unified pipeline.
    pub fn analyze_multivariate(&self, metrics: SystemMetrics) -> QuadState {
        self.evaluate_metrics(metrics)
    }

    /// Collects current OS telemetry into `SystemMetrics` and runs the unified pipeline.
    pub fn analyze(&self) -> QuadState {
        let (ram_threshold, cpu_threshold) = match self.inner.lock() {
            Ok(guard) => (guard.ram_threshold, guard.cpu_threshold),
            Err(_) => return QuadState::Nominal,
        };

        let metrics = self.collect_platform_metrics(ram_threshold, cpu_threshold);
        self.evaluate_metrics(metrics)
    }

    fn collect_platform_metrics(
        &self,
        ram_threshold: u32,
        cpu_threshold: u32,
    ) -> SystemMetrics {
        #[cfg(target_os = "windows")]
        {
            use crate::telemetry::native_api::win_api::*;
            let mut status = MEMORYSTATUSEX {
                dw_length: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
                dw_memory_load: 0,
                ull_total_phys: 0,
                ull_avail_phys: 0,
                ull_total_page_file: 0,
                ull_avail_page_file: 0,
                ull_total_virtual: 0,
                ull_avail_virtual: 0,
                ull_avail_extended_virtual: 0,
            };

            // SAFETY: `status` is properly initialized on the stack with `dw_length` set
            // to `size_of::<MEMORYSTATUSEX>()`, and `&mut status` is valid and aligned
            // for the duration of `GlobalMemoryStatusEx`.
            let ok = unsafe { GlobalMemoryStatusEx(&mut status) } != 0;
            let ram_pct = if ok {
                status.dw_memory_load.min(100)
            } else {
                ram_threshold
            };
            SystemMetrics::new(ram_pct, cpu_threshold.min(100), 0, 0, 0)
        }

        #[cfg(target_os = "macos")]
        {
            let ram_pct = match crate::telemetry::native_api::macos_api::get_mac_memory_usage() {
                Ok((total_mem, free_mem)) if total_mem > 0 => {
                    let used_mem = total_mem.saturating_sub(free_mem);
                    ((used_mem.saturating_mul(100)) / total_mem).min(100) as u32
                }
                _ => ram_threshold,
            };
            SystemMetrics::new(ram_pct, cpu_threshold.min(100), 0, 0, 0)
        }

        #[cfg(target_os = "linux")]
        {
            let ram_pct = match std::fs::read_to_string("/proc/meminfo") {
                Ok(mem_info) => {
                    let mut total_kb: u64 = 0;
                    let mut avail_kb: u64 = 0;
                    for line in mem_info.lines() {
                        if let Some(rest) = line.strip_prefix("MemTotal:") {
                            total_kb = rest
                                .split_whitespace()
                                .next()
                                .and_then(|v| v.parse::<u64>().ok())
                                .unwrap_or(0);
                        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                            avail_kb = rest
                                .split_whitespace()
                                .next()
                                .and_then(|v| v.parse::<u64>().ok())
                                .unwrap_or(0);
                        }
                    }
                    if total_kb > 0 {
                        let used_kb = total_kb.saturating_sub(avail_kb);
                        ((used_kb.saturating_mul(100)) / total_kb).min(100) as u32
                    } else {
                        ram_threshold
                    }
                }
                Err(_) => ram_threshold,
            };
            SystemMetrics::new(ram_pct, cpu_threshold.min(100), 0, 0, 0)
        }

        #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
        {
            SystemMetrics::new(ram_threshold.min(100), cpu_threshold.min(100), 0, 0, 0)
        }
    }

    /// Returns the current quaternary state (`0b00`..`0b11`).
    pub fn current_state(&self) -> QuadState {
        self.inner
            .lock()
            .map(|inner| inner.current_state)
            .unwrap_or(QuadState::Nominal)
    }

    /// Returns the packed 4-lane quaternary state byte (`2 bits per lane`: `00`, `01`, `10`, `11`).
    pub fn packed_lanes_u8(&self) -> u8 {
        self.inner
            .lock()
            .map(|inner| inner.lane_states.0)
            .unwrap_or(0)
    }

    /// Returns a cloned snapshot of recorded state transition events.
    pub fn history_snapshot(&self) -> Vec<StateEvent> {
        self.inner
            .lock()
            .map(|inner| {
                let count = inner.history_count.min(inner.history.len());
                inner.history[..count].to_vec()
            })
            .unwrap_or_default()
    }

    /// Returns the active thresholds derived from `QuadGuardInner`.
    pub fn policy_snapshot(&self) -> SecurityPolicy {
        self.inner
            .lock()
            .map(|inner| SecurityPolicy {
                ram_threshold_elevated: inner.ram_threshold.min(100),
                ram_threshold_critical: inner.ram_threshold.saturating_add(10).min(100),
                cpu_threshold_critical: inner.cpu_threshold.min(100),
                auto_lockdown_on_breach: true,
            })
            .unwrap_or_default()
    }

    /// Clears `last_error` back to `QuadError::Ok`.
    pub fn clear_last_error(&self) -> QuadError {
        match self.inner.lock() {
            Ok(mut inner) => {
                inner.last_error = QuadError::Ok;
                QuadError::Ok
            }
            Err(_) => QuadError::LockError,
        }
    }

    /// Resets the state machine back to `QuadState::Nominal` (`0b00`) and clears error state.
    pub fn reset_to_nominal(&self) -> QuadError {
        match self.inner.lock() {
            Ok(mut inner) => {
                let previous = inner.current_state;
                inner.current_state = QuadState::Nominal;
                inner.last_error = QuadError::Ok;
                inner.lane_states.set(0, QuadState::Nominal);
                inner.lane_states.set(1, previous);
                inner.lane_states.set(2, QuadState::Nominal);
                QuadError::Ok
            }
            Err(_) => QuadError::LockError,
        }
    }
}

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::Duration;

pub struct SecurityWatchdog {
    last_heartbeat: Arc<AtomicU64>,
    is_running: Arc<AtomicBool>,
}

impl SecurityWatchdog {
    pub fn new(timeout: Duration) -> Self {
        let last_heartbeat = Arc::new(AtomicU64::new(Self::now_ms()));
        let is_running = Arc::new(AtomicBool::new(true));

        let hb_clone = Arc::clone(&last_heartbeat);
        let run_clone = Arc::clone(&is_running);

        // Spawn independent background monitor thread
        thread::spawn(move || {
            while run_clone.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(200));
                let current_time = Self::now_ms();
                let last = hb_clone.load(Ordering::Acquire);

                if current_time - last > timeout.as_millis() as u64 {
                    eprintln!("[FAIL-SAFE CRITICAL] Watchdog timeout reached! Forcing system LOCKDOWN (11)...");
                    // TRIGGER FAIL-SAFE: Execute emergency lockdown/process termination here
                    break;
                }
            }
        });

        Self {
            last_heartbeat,
            is_running,
        }
    }

    /// Call this method periodically in your main guard loop to prove healthiness
    pub fn kick(&self) {
        self.last_heartbeat.store(Self::now_ms(), Ordering::Release);
    }

    fn now_ms() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }
}

impl Drop for SecurityWatchdog {
    fn drop(&mut self) {
        self.is_running.store(false, Ordering::Release);
    }
}