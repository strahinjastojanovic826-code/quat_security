use crate::core::state::{QuadAction, StateEvent};
use crate::core::errors::QuadError;
use crate::core::state::QuadState;
use crate::telemetry::metrics::SystemMetrics;

#[derive(Debug, Clone, Copy)]
pub struct TelemetrySample {
    pub ram_usage_pct: u32,
    pub cpu_usage_pct: u32,
    pub io_wait_pct: u32,
    pub network_load_pct: u32,
    pub gpu_temp_celsius: u32,
}

pub trait TelemetryProvider: Send + Sync {
    fn sample(&self) -> TelemetrySample;
}

/// Deterministic clock abstraction (e.g., UNIX seconds or ms in tests/proptest).
pub trait ClockPort: Send + Sync {
    fn now_secs(&self) -> u64;
    fn now_millis(&self) -> u64;
}

/// Abstraction for supplying `SystemMetrics` without requiring OS-specific syscalls.
pub trait MetricsProvider: Send + Sync {
    fn collect_metrics(&self) -> SystemMetrics;
}

/// Abstraction for process termination so OS kills/handles can be mocked in tests.
pub trait ProcessTerminator: Send + Sync {
    fn terminate_pid(&self, pid: u32, current_state: QuadState) -> Result<(), QuadError>;
}

pub trait ActionDispatcher: Send + Sync {
    fn dispatch(
        &self,
        action: QuadAction,
        event: &StateEvent,
        threat_score: u32,
    );
}