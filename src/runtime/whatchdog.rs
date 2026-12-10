use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub type WatchdogTimeoutCallback = Box<dyn FnMut() + Send + 'static>;

/// Single source of truth for runtime watchdog monitoring using quaternary status codes:
/// `0b00` = stopped, `0b01` = healthy/running, `0b11` = timed out (lockdown trigger).
pub struct SecurityWatchdog {
    last_heartbeat_ms: Arc<AtomicU64>,
    is_running: Arc<AtomicBool>,
    timed_out: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl SecurityWatchdog {
    pub fn start<F>(timeout: Duration, poll_interval: Duration, mut on_timeout: F) -> Self
    where
        F: FnMut() + Send + 'static,
    {
        let now = Self::now_ms();
        let last_heartbeat_ms = Arc::new(AtomicU64::new(now));
        let is_running = Arc::new(AtomicBool::new(true));
        let timed_out = Arc::new(AtomicBool::new(false));

        let hb_thread = Arc::clone(&last_heartbeat_ms);
        let running_thread = Arc::clone(&is_running);
        let timed_out_thread = Arc::clone(&timed_out);
        let timeout_ms = timeout.as_millis() as u64;
        let callback: WatchdogTimeoutCallback = Box::new(move || on_timeout());

        let mut cb = callback;
        let worker = thread::spawn(move || {
            while running_thread.load(Ordering::Acquire) {
                thread::sleep(poll_interval);
                if !running_thread.load(Ordering::Acquire) {
                    break;
                }

                let current = Self::now_ms();
                let last = hb_thread.load(Ordering::Acquire);
                let elapsed = current.saturating_sub(last);

                if elapsed > timeout_ms {
                    timed_out_thread.store(true, Ordering::Release);
                    running_thread.store(false, Ordering::Release);
                    cb();
                    break;
                }
            }
        });

        Self {
            last_heartbeat_ms,
            is_running,
            timed_out,
            worker: Some(worker),
        }
    }

    pub fn kick(&self) {
        self.last_heartbeat_ms
            .store(Self::now_ms(), Ordering::Release);
    }

    pub fn is_alive(&self) -> bool {
        self.is_running.load(Ordering::Acquire)
    }

    /// Returns quaternary status bits (`0b00`..`0b11`) for telemetry/snapshot lanes.
    pub fn quad_state_bits(&self) -> u8 {
        if self.timed_out.load(Ordering::Acquire) {
            0b11
        } else if self.is_running.load(Ordering::Acquire) {
            0b01
        } else {
            0b00
        }
    }

    pub fn stop(&mut self) {
        self.is_running.store(false, Ordering::Release);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
    }

    fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
    }
}

impl Drop for SecurityWatchdog {
    fn drop(&mut self) {
        self.stop();
    }
}