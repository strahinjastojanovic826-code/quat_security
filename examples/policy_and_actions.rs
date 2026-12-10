use quat_security::core::hysteresis::HysteresisEvaluator;
use quat_security::core::policy::SecurityPolicy;
use quat_security::core::state::QuadState;
use quat_security::runtime::actions::{ActionConfig, SafeActionExecutor};
use std::env;
use std::fs;

fn main() {
    println!("=== [EXAMPLE 2] SecurityPolicy Parsing, Hysteresis & SafeActionExecutor ===");

    let mut cfg_path = env::temp_dir();
    cfg_path.push("quat_security_example.cfg");

    let sample_cfg = "\
# Example quaternary runtime policy
ram_threshold_elevated = 70
ram_threshold_critical = 88
cpu_threshold_critical = 82
auto_lockdown_on_breach = true
";

    match fs::write(&cfg_path, sample_cfg) {
        Ok(()) => println!("[CONFIG] Wrote temporary policy file to: {}", cfg_path.display()),
        Err(e) => println!("[CONFIG] Could not write temp file ({}), using default path", e),
    }

    let loaded = SecurityPolicy::load_from_file(&cfg_path);
    println!(
        "[POLICY LOADED] ram_elevated={}%, ram_critical={}%, cpu_critical={}%, auto_lockdown={}",
        loaded.ram_threshold_elevated,
        loaded.ram_threshold_critical,
        loaded.cpu_threshold_critical,
        loaded.auto_lockdown_on_breach
    );

    let evaluator = HysteresisEvaluator::from_policy(&loaded);
    println!(
        "[HYSTERESIS] elevated=({}..{}), critical=({}..{}), lockdown_high={}",
        evaluator.elevated_low,
        evaluator.elevated_high,
        evaluator.critical_low,
        evaluator.critical_high,
        evaluator.lockdown_high
    );

    let mut state = QuadState::Nominal;
    for score in [40, 75, 92, 99, 84, 50] {
        let next = evaluator.evaluate_next_state(state, score);
        println!(
            "[EVAL] score={:3} | {:?} ({:#04b}) -> {:?} ({:#04b})",
            score,
            state,
            state.to_bits(),
            next,
            next.to_bits()
        );
        state = next;
    }

    let safe_exec = SafeActionExecutor::new(ActionConfig {
        allow_shell_commands: false,
        allow_webhook: false,
    });
    println!("[ACTIONS] Testing SafeActionExecutor with both shell and webhook disabled:");

    let alert_res = safe_exec.execute_alert(0b11, 96);
    println!("  - execute_alert(0b11, 96) -> {:?}", alert_res);

    let hook_res = safe_exec.send_json_webhook("https://example.invalid/webhook", 0b10, 89);
    println!("  - send_json_webhook(...)      -> {:?}", hook_res);

    let _ = fs::remove_file(&cfg_path);
    println!("[CLEANUP] Removed temporary policy file: {}", cfg_path.display());
}