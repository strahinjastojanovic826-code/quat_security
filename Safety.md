# Safety Documentation (`quat_security`)

This document details the `unsafe` constructs, FFI boundaries, raw pointer handling, and safety invariants observed in the `quat_security` codebase across `src/telemetry/native_api.rs`, `src/runtime/guard.rs`, and `src/ffi.rs`.

---

## 1. System Telemetry & OS APIs (`src/telemetry/native_api.rs`)

### 1.1 `extern` Function Declarations
- **Windows (`#[cfg(target_os = "windows")]`, `win_api::*`)**: Declares `unsafe extern "system"` bindings for `GlobalMemoryStatusEx`, `OpenProcess`, `TerminateProcess`, `CloseHandle`, and `GetCurrentProcessId`.
- **Linux (`#[cfg(target_os = "linux")]`, `linux_api`)**: Declares `unsafe extern "C"` bindings for `kill` and `getpid`.
- **macOS (`#[cfg(target_os = "macos")]`, `macos_api`)**: Declares `unsafe extern "C"` bindings for `kill` and `getpid`.

**Safety Invariants:**
- Function signatures and calling conventions (`"system"` on Windows, `"C"` on Unix) must match the OS ABI definitions.
- Pointers passed to `GlobalMemoryStatusEx` must reference properly sized and initialized `MEMORYSTATUSEX` memory (`dw_length` set appropriately).
- OS handles returned by `OpenProcess` must be checked for validity/nullness before use and closed via `CloseHandle`.

### 1.2 `collect_snapshot` Functions
- **`win_telemetry::collect_snapshot`**: Initializes a `MEMORYSTATUSEX` structure on the stack with `dw_length` set to `size_of::<MEMORYSTATUSEX>() as u32`, invokes `GlobalMemoryStatusEx(&mut mem)` inside `unsafe`, and calls `GetCurrentProcessId()` inside `unsafe`.
- **`linux_telemetry::collect_snapshot`**: Calls `getpid()` inside `unsafe` and reads `/proc/meminfo` via safe `std::fs` operations.
- **`macos_telemetry::collect_snapshot`**: Calls `getpid()` inside `unsafe` and retrieves memory statistics via `get_mac_memory_usage()`.

**Safety Invariants & Observations:**
- `GetCurrentProcessId` and `getpid` take no pointer arguments and are safe to call in this context; `GlobalMemoryStatusEx` relies on valid stack allocation and proper `dw_length` initialization.

---

## 2. Runtime Guard & Callbacks (`src/runtime/guard.rs`)

### 2.1 `StateChangeCallback` Type & Invocation
- `pub type StateChangeCallback = unsafe extern "C" fn(QuadState, QuadState, QuadReason);`
- In `QuadGuard::record_transition_with_reason`, a callback (`cb`) is invoked inside an `unsafe` block passing `(previous, next_state, reason)`.

**Safety Invariants:**
- The caller registering the callback must supply a valid function pointer matching the `unsafe extern "C"` signature.
- The callback pointer must remain valid for the entire duration of its registration.
- The callback must **not** unwind across the FFI boundary.

### 2.2 Windows Memory Check in `QuadGuard::analyze`
- Under `#[cfg(target_os = "windows")]`, `analyze` initializes `MEMORYSTATUSEX` with `dw_length = size_of::<MEMORYSTATUSEX>() as u32` and calls `GlobalMemoryStatusEx(&mut status)` inside `unsafe` to compare `status.dw_memory_load` against `guard.ram_threshold`.

**Safety Invariants:**
- `&mut status` must point to valid, aligned, initialized `MEMORYSTATUSEX` memory for the duration of the call.

---

## 3. C FFI Layer (`src/ffi.rs`)

All exported FFI entry points use `#[no_mangle]` and `pub unsafe extern "C" fn`, and wrap internal logic in `std::panic::catch_unwind(AssertUnwindSafe(...))` to prevent panics from unwinding across the C ABI boundary.

### 3.1 Lifecycle & Pointer Management
- **`quad_guard_new() -> *mut QuadGuard`**: Allocates `Box::new(QuadGuard::new())` and converts it via `Box::into_raw(...)`, returning `null_mut()` on panic.
  - *Caller responsibility*: Owns the returned pointer and must release it once using `quad_guard_free` or `quad_guard_consume_and_destroy` to avoid leaks.
- **`quad_guard_free(ptr: *mut QuadGuard)`**: Returns early if `ptr.is_null()`; otherwise reconstructs the `Box` via `Box::from_raw(ptr)` inside `unsafe` and drops it.
  - *Caller responsibility*: `ptr` must be null or a valid pointer previously returned by an owned constructor (`quad_guard_new` or `quad_guard_clone_handle`) that has not already been freed/consumed, with no concurrent operations on `ptr`.
- **`quad_guard_consume_and_destroy(ptr: *mut QuadGuard) -> QuadError`**: Returns `QuadError::NullPointer` if `ptr.is_null()`; otherwise takes ownership via `Box::from_raw(ptr)` inside `unsafe`, inspects `guard.inner.lock()` (e.g., checking `QuadState::Lockdown`), and drops the `Box`.
  - *Caller responsibility*: `ptr` must be null or a unique, valid owned pointer not already freed/consumed; no other references or raw pointers to the underlying `QuadGuard` may be used afterward.
- **`quad_guard_clone_handle(ptr: *const QuadGuard) -> *mut QuadGuard`**: Returns `null_mut()` if `ptr.is_null()`; otherwise dereferences `&*ptr` inside `unsafe`, clones `guard` (`guard.clone()`), and returns `Box::into_raw(Box::new(...))`.
  - *Caller responsibility*: `ptr` must be null or point to a valid `QuadGuard`; the returned non-null pointer is owned by the caller and must be freed independently.

### 3.2 State Inspection, Mutation, Callbacks & Termination
- **`quad_guard_set_callback(ptr: *mut QuadGuard, cb: Option<StateChangeCallback>) -> QuadError`**: Checks `ptr.is_null()`, dereferences `&*ptr` inside `unsafe`, and calls `guard.set_callback(cb)`.
  - *Caller responsibility*: `ptr` must be null or point to a valid initialized `QuadGuard`; `cb` (if `Some`) must be a valid `extern "C"` function pointer valid while registered.
- **`quad_guard_set_threshold(ptr: *mut QuadGuard, threshold: u32) -> QuadError`**: Checks `ptr.is_null()`, dereferences `&*ptr` inside `unsafe`, and calls `guard.set_threshold(threshold)`.
  - *Caller responsibility*: `ptr` must be null or point to a valid initialized `QuadGuard` not concurrently invalidated during the call.
- **`quad_guard_analyze(ptr: *mut QuadGuard) -> QuadState`**: Returns `QuadState::Nominal` if `ptr.is_null()`; otherwise dereferences `&*ptr` inside `unsafe` and calls `guard.analyze()`.
  - *Caller responsibility*: `ptr` must be null or point to a valid, properly aligned, initialized `QuadGuard` for the duration of the call.
- **`quad_guard_clone_ref(ptr: *const QuadGuard) -> *mut QuadGuard`**: Checks `ptr.is_null()`, dereferences `&*ptr` inside `unsafe`, and clones the guard reference (`guard_ref.clone()`) into a raw `Box` pointer.
  - *Caller responsibility*: `ptr` must be null or point to a valid `QuadGuard`; caller must free the returned non-null pointer separately.
- **`quad_guard_get_last_error(ptr: *mut QuadGuard) -> QuadError`**: Checks `ptr.is_null()`, dereferences `&*ptr` inside `unsafe`, locks `guard.inner`, and returns `inner.last_error` (or `QuadError::LockError` if locking fails).
  - *Caller responsibility*: `ptr` must be null or point to a valid initialized `QuadGuard` and must not be concurrently destroyed while locking `guard.inner`.
- **`quad_guard_terminate(ptr: *mut QuadGuard, pid: u32) -> QuadError`**: Checks `ptr.is_null()`, dereferences `&*ptr` inside `unsafe`, checks for self-termination on Windows (`GetCurrentProcessId()`) and Linux (`getpid()`), and terminates the target `pid` via OS APIs (`OpenProcess` / `TerminateProcess` / `CloseHandle` on Windows; `kill` with `SIGTERM` then `SIGKILL` on Linux).
  - *Caller responsibility*: `ptr` must be null or point to a valid initialized `QuadGuard`; `pid` must identify a valid target process on the current OS with sufficient privileges.
- **`quad_guard_read_snapshot(ptr: *const QuadGuard, out_snap: *mut QuadCabiSnapshot) -> i32`**: Returns `-1` if `ptr.is_null() || out_snap.is_null()`; otherwise dereferences `&*ptr` inside `unsafe`, locks `guard.inner` (returning `-5` on lock failure), and writes a `QuadCabiSnapshot` (`#[repr(C)]`) to `*out_snap` inside `unsafe`, returning `0`.
  - *Caller responsibility*: Both `ptr` and `out_snap` must be null or point to valid, properly aligned memory (`QuadGuard` and writable `QuadCabiSnapshot`, respectively), and `out_snap` must not alias active Rust references during the write.

### 3.3 General FFI & `AssertUnwindSafe` Note
- Several FFI functions dereference raw pointers (`&*ptr`) inside closures passed to `catch_unwind(AssertUnwindSafe(...))`. Because `AssertUnwindSafe` suppresses compiler unwind-safety lints, callers must uphold all aliasing, lifetime, and `Mutex` invariants so that no partially mutated state or dangling pointer is observed if a panic occurs or after recovery.

## 4. Unified Telemetry Pipeline, Quaternary Packing & Action Execution (`src/runtime/guard.rs`, `src/core/state.rs`, `src/runtime/actions.rs`)

### 4.1 Platform Telemetry Collection & Unified Evaluation (`QuadGuard::collect_platform_metrics`, `QuadGuard::evaluate_metrics`)
- `QuadGuard::analyze(&self)` and `QuadGuard::analyze_multivariate(&self, metrics: SystemMetrics)` route evaluation through the unified `evaluate_metrics` pipeline, while OS-specific memory collection is isolated in `collect_platform_metrics(ram_threshold, cpu_threshold).
- Under `#[cfg(target_os = "windows")]`, `collect_platform_metrics` initializes `MEMORYSTATUSEX` on the stack with `dw_length = size_of::<MEMORYSTATUSEX>() as u32` and invokes `GlobalMemoryStatusEx(&mut status)` inside an `unsafe` block, clamping `dw_memory_load` via `.min(100)` and falling back to `ram_threshold` if the win32 call returns `0`.
- Under `#[cfg(target_os = "macos")]` and `#[cfg(target_os = "linux")]`, telemetry collection uses safe OS/filesystem helpers and saturating arithmetic (`saturating_sub`, `saturating_mul`, `.min(100)`) to avoid integer overflow or underflow when computing percentage load.

**Safety Invariants:**
- `&mut status` passed to `GlobalMemoryStatusEx` must remain properly aligned, initialized, and valid for the entire duration of the `unsafe` call, with `dw_length` matching `size_of::<MEMORYSTATUSEX>() as u32`.
- Lock acquisition on `self.inner` must never be held across external or FFI callbacks, and lock poisoning must be handled gracefully without panicking across C-ABI boundaries.
- All telemetry inputs and computed threat scores must stay clamped to valid bounds (`0..=100`) before state transitions and snapshot reporting are recorded.

### 4.2 Quaternary State Packing & Bit Conversion (`QuadPack4`, `QuadState`, `QuadReason`)
- Quaternary states (`Nominal = 0b00`, `Elevated = 0b01`, `Critical = 0b10`, `Lockdown = 0b11`) are packed at 2 bits per lane into a single `u8` (`QuadPack4`), supporting up to 4 lanes (`0..=3`) and exposed via `QuadGuard::packed_lanes_u8(&self)` and `QuadCabiSnapshot::packed_lanes_u8`.
- `QuadState::from_bits`, `QuadState::to_bits`, `QuadReason::from_bits`, and `QuadReason::to_bits` mask to the 2-bit quaternary domain (`0b11`) so arbitrary `u8` values from FFI or external callers cannot produce invalid enum discriminants.

**Safety Invariants:**
- Lane indices outside `0..=3` must be masked (`lane & 0b11`) or bounded so bit shifts (`lane * 2`) never shift by `>= 8` on a `u8`.
- Bit packing and unpacking must preserve round-trip invariants across all 4 lanes so packed bytes read through C ABI (`QuadCabiSnapshot`) accurately reflect internal state.

### 4.3 `SafeActionExecutor` & External Action Boundaries (`src/runtime/actions.rs`)
- `SafeActionExecutor` wraps `ActionConfig` (`allow_shell_commands`, `allow_webhook`) and delegates alert/webhook dispatch to `ActionExecutor`, enforcing configuration guards and URL scheme checks (`https://` / `http://`) before executing actions.

**Safety Invariants:**
- Destructive or external actions (process termination, shell alert execution, webhook dispatch) must remain gated behind explicit `ActionConfig` flags and input validation before invoking underlying OS or network routines.
- `StateEvent` records must consistently populate `timestamp_sec`, `previous_state`, `next_state`, and `reason` without mutating historical ring-buffer entries out of order.

### 4.4 Extended C-ABI Snapshot & Handle Cloning Invariants (`src/ffi.rs`)
- `quad_guard_clone_handle(ptr: *const QuadGuard) -> *mut QuadGuard` checks for null (`ptr.is_null()`), dereferences `&*ptr` inside `unsafe` only when non-null, and returns a new heap-allocated handle (`Box::into_raw`) that the caller must independently free via `quad_guard_free` or `quad_guard_consume_and_destroy.
- `quad_guard_read_snapshot(ptr: *const QuadGuard, out_snap: *mut QuadCabiSnapshot) -> i32` validates both `ptr` and `out_snap` for non-nullness before writing a `#[repr(C)]` `QuadCabiSnapshot` inside `catch_unwind(AssertUnwindSafe(...)).

**Safety Invariants:**
- Callers must pass either null or a valid, properly aligned pointer to a live `QuadGuard` for `ptr`, and either null or a valid, writable, properly aligned `*mut QuadCabiSnapshot` for `out_snap`.
- Every non-null handle returned by `quad_guard_new` or `quad_guard_clone_handle` represents independent ownership and must be released exactly once to prevent leaks or double-free undefined behavior.
- No panic may unwind across `extern "C"` boundaries; any caught panic must map to a documented error code rather than propagating into C/C++ callers.