use quat_security::ffi::{
    quad_guard_clone_handle, quad_guard_free, quad_guard_new, quad_guard_read_snapshot,
    QuadCabiSnapshot,
};
use quat_security::telemetry::metrics::SystemMetrics;
use std::ptr;

fn main() {
    println!("=== [EXAMPLE 3] C-ABI FFI Handle Lifecycle & Snapshot Readout ===");

    // SAFETY: Passing a null pointer to `quad_guard_read_snapshot` tests the documented
    // `NullPointer` (-1) guard contract without dereferencing null.
    let null_rc = unsafe { quad_guard_read_snapshot(ptr::null(), ptr::null_mut()) };
    println!("[FFI NULL CHECK] quad_guard_read_snapshot(null, null) -> rc={}", null_rc);

    // SAFETY: `quad_guard_new` allocates a `QuadGuard` on the heap and returns an owned
    // `*mut QuadGuard` that is freed via `quad_guard_free` before `main` exits.
    unsafe {
        let primary = quad_guard_new();
        println!("[FFI ALLOC] primary handle ptr={:?}, is_null={}", primary, primary.is_null());
        if primary.is_null() {
            println!("[FFI ERROR] Failed to allocate primary QuadGuard handle");
            return;
        }

        // SAFETY: `primary` is verified non-null and points to a valid `QuadGuard`.
        let guard_ref = &*primary;
        let analyzed = guard_ref.analyze_multivariate(SystemMetrics::new(86, 82, 35, 25, 78));
        println!(
            "[FFI ANALYZE] Ran multivariate analysis on primary handle -> state={:?} ({:#04b})",
            analyzed,
            analyzed.to_bits()
        );

        let cloned = quad_guard_clone_handle(primary as *const _);
        println!("[FFI CLONE] cloned handle ptr={:?}, is_null={}", cloned, cloned.is_null());

        let mut snap = QuadCabiSnapshot {
            current_state_bits: 0xFF,
            packed_lanes_u8: 0xFF,
            ram_threshold: 0,
            cpu_threshold: 0,
        };

        let target_ptr = if cloned.is_null() {
            primary as *const _
        } else {
            cloned as *const _
        };

        let rc = quad_guard_read_snapshot(target_ptr, &mut snap);
        println!(
            "[FFI SNAPSHOT] rc={} | current_state_bits={:#04b} | packed_lanes_u8={:#010b} | ram_thr={} | cpu_thr={}",
            rc,
            snap.current_state_bits,
            snap.packed_lanes_u8,
            snap.ram_threshold,
            snap.cpu_threshold
        );

        if !cloned.is_null() {
            quad_guard_free(cloned);
            println!("[FFI FREE] Freed cloned handle");
        }
        quad_guard_free(primary);
        println!("[FFI FREE] Freed primary handle");
    }

    println!("[DONE] FFI example completed cleanly.");
}