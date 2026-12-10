use quat_security::core::state::{QuadPack4, QuadState};
use quat_security::runtime::guard::QuadGuard;
use quat_security::telemetry::metrics::SystemMetrics;

fn main() {
    println!("=== [EXAMPLE 1] Basic QuadGuard Lifecycle & Quaternary State ===");

    let guard = QuadGuard::new();
    println!(
        "[INIT] Initial state: {:?} (bits={:#04b}), packed_lanes={:#010b}",
        guard.current_state(),
        guard.current_state().to_bits(),
        guard.packed_lanes_u8()
    );

    let low = SystemMetrics::new(15, 20, 5, 10, 38);
    let s1 = guard.analyze_multivariate(low);
    println!(
        "[STEP 1 - LOW LOAD] ram=15%, cpu=20%, io=5%, net=10%, gpu=38C -> state={:?} ({:#04b}), packed_lanes={:#010b}",
        s1,
        s1.to_bits(),
        guard.packed_lanes_u8()
    );

    let high = SystemMetrics::new(98, 96, 85, 80, 95);
    let s2 = guard.analyze_multivariate(high);
    println!(
        "[STEP 2 - HIGH LOAD] ram=98%, cpu=96%, io=85%, net=80%, gpu=95C -> state={:?} ({:#04b}), packed_lanes={:#010b}",
        s2,
        s2.to_bits(),
        guard.packed_lanes_u8()
    );

    let os_state = guard.analyze();
    println!(
        "[STEP 3 - OS TELEMETRY] guard.analyze() -> state={:?} ({:#04b}), current_state()={:?}",
        os_state,
        os_state.to_bits(),
        guard.current_state()
    );

    let history = guard.history_snapshot();
    println!("[HISTORY] Recorded transition events count: {}", history.len());
    for (idx, ev) in history.iter().enumerate() {
        println!(
            "  - Event #{}: {:?} ({:#04b}) -> {:?} ({:#04b}), reason={:?}, ts={}",
            idx,
            ev.previous_state,
            ev.previous_state.to_bits(),
            ev.new_state,
            ev.new_state.to_bits(),
            ev.reason,
            ev.timestamp_sec
        );
    }

    let policy = guard.policy_snapshot();
    println!(
        "[POLICY SNAPSHOT] ram_elevated={}%, ram_critical={}%, cpu_critical={}%, auto_lockdown={}",
        policy.ram_threshold_elevated,
        policy.ram_threshold_critical,
        policy.cpu_threshold_critical,
        policy.auto_lockdown_on_breach
    );

    let custom_pack = QuadPack4::from_lanes([
        QuadState::Nominal,  // 0b00
        QuadState::Elevated, // 0b01
        QuadState::Critical, // 0b10
        QuadState::Lockdown, // 0b11
    ]);
    println!(
        "[QUADPACK4 DEMO] byte={:#010b}, lanes={:?}",
        custom_pack.0,
        custom_pack.to_lanes()
    );

    let _ = guard.clear_last_error();
    let _ = guard.reset_to_nominal();
    println!(
        "[RESET] After reset_to_nominal(): state={:?} ({:#04b}), packed_lanes={:#010b}",
        guard.current_state(),
        guard.current_state().to_bits(),
        guard.packed_lanes_u8()
    );
}