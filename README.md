# 🛡️ Quad_security Security Core

> **A high-performance, zero-dependency Rust telemetry engine for real-time threat evaluation & system monitoring.**

---

## ⚡ Overview

**Quad_security Security Core** is a lightweight system telemetry engine engineered in pure **Rust**. Designed to operate with **zero third-party crates**, it interfaces directly with low-level kernel APIs on **Windows** and virtual filesystems on **Linux** to drive a deterministic, 4-state system health model.

---

## Safety & `unsafe` Overview (`quat_security`)

The `quat_security` project uses `unsafe` blocks and foreign function interfaces (`extern "C"` / `extern "system"`) to provide cross-platform system telemetry, process termination, and C-compatible bindings across Windows, Linux, and macOS

### Summary of `unsafe` Areas
- **`src/telemetry/native_api.rs`**: Declares OS-specific `unsafe extern` APIs (`GlobalMemoryStatusEx`, `OpenProcess`, `TerminateProcess`, `CloseHandle`, `GetCurrentProcessId` on Windows; `kill` and `getpid` on Linux and macOS) and invokes them inside `collect_snapshot` functions to gather memory metrics and process IDs.
- **`src/runtime/guard.rs`**: Defines `StateChangeCallback` (`unsafe extern "C" fn`), invokes registered callbacks in `record_transition_with_reason`, and queries Windows memory state via `GlobalMemoryStatusEx` during `analyze`.
- **`src/ffi.rs`**: Exposes `#[no_mangle] pub unsafe extern "C" fn` entry points for `QuadGuard` creation, cloning, configuration, state analysis, snapshot reading, process termination, and destruction, wrapping internal operations in `catch_unwind(AssertUnwindSafe(...))`.

### Key Safety Requirements
- Raw pointers (`*mut QuadGuard`, `*const QuadGuard`, `*mut QuadCabiSnapshot`) must be either null (returning error or default sentinel values where handled) or point to valid, properly aligned, initialized data.
- Callers must avoid concurrent destruction or freeing while operations or `inner` mutex locks are active, and callbacks must not unwind across the FFI boundary.

See `SAFETY.md` for full details on safety invariants, preconditions, and unwind behavior.

---

## 🔑 Key Features

- **2-Bit Quad-State Security Architecture:** Highly efficient 4-state engine using compact 2-bit evaluation:
  - `Nominal` (`0b00`) – Standard baseline operations.
  - `Elevated` (`0b01`) – Anomalous activity detected; telemetry sampling scaled up.
  - `Critical` (`0b10`) – High-risk threshold breached; containment protocols triggered.
  - `Lockdown` (`0b11`) – Emergency state enforcement and process isolation.
- **🔒 Thread-Safe & Atomic State Synchronization:** Built with `Arc<Mutex<QuadGuardInner>>` and lock-free atomic primitives for secure execution across concurrent OS threads.
- **🖥️ Native Cross-Platform OS Inspection:** 
  - **Windows:** Queries memory and process subsystem status via raw `kernel32.dll` FFI bindings.
  - **Linux:** Inspects live process metrics directly via high-speed `/proc` virtual filesystem parsing.
  - **macOS:** System inspection utilizing Mach kernel API and `sysctl` for Apple platforms.
- **📊 Advanced Multivariate Metrics:** Tracks real-time RAM, CPU, I/O wait, Network load (`network_load_pct`), and GPU temperature (`gpu_temp_celsius`) to compute weighted threat scores.
- **📈 Hysteresis State Machine:** Prevents rapid state oscillation (*flapping*) using dedicated high and low evaluation thresholds.
- **🌐 Multi-Language C-ABI Export:** Features un-mangled `#[no_mangle]` C calling conventions (`cdylib`) for seamless integration with C++, C# (.NET), Python, and Go.
- **🛡️ Embedded Self-Termination Guard:** Prevents malicious or accidental self-kill signals against the security monitoring process.
- **🔄 Circular Event History Tracking:** Tracks the last 10 state transitions with precise timestamps and `QuadReason` diagnostics.
- **🚀 Dynamic Action & Webhook Plug-in System:** Automatically triggers local shell scripts or HTTP webhook payloads upon security state escalations.
- **⚡ FFI Panic Safety & Unwind Protection:** Robust FFI boundary protection using `std::panic::catch_unwind` and `AssertUnwindSafe` to prevent Rust panics from unwinding across foreign language boundaries.
- **🔔 Asynchronous State Callbacks:** Support for registering C-compatible callback functions to instantly notify external systems when a security state change occurs.
- **Quaternary Byte Packing (`QuadPack4`):** Packs four 2-bit quaternary states into a single `u8` byte (up to 75% state memory reduction) with safe fallback handling for invalid bit patterns.
- **Policy-Driven Hysteresis & Reason Codes:** Connects `SecurityPolicy` thresholds directly with `HysteresisEvaluator` and standardized `QuadReason` transition variants (`None`, `ResourceThreshold`, `ThreatEscalation`, `LockdownPolicy`).
- **Safe Action Executor & Policy Guards:** Enforces execution policies and input validation before triggering external actions or webhooks to mitigate shell/command injection risks.
- **Extended FFI Handle Cloning & Snapshots:** Supports handle cloning (`quad_guard_clone_handle`) and safe C-ABI snapshot reads (`quad_guard_read_snapshot`) alongside standard lifecycle management.

---

# Project Structure and File Roles in `quat_security`

```text
quat_security/
├── Cargo.toml
├── README.md
├── Safety.md
├── src/
│   ├── lib.rs
│   ├── ffi.rs
│   ├── core/
│   │   ├── mod.rs
│   │   ├── state.rs
│   │   ├── hysteresis.rs
│   │   ├── policy.rs
│   │   ├── errors.rs
│   │   └── ports.rs
│   ├── runtime/
│   │   ├── mod.rs
│   │   ├── guard.rs
│   │   └── actions.rs
│   └── telemetry/
│       ├── mod.rs
│       ├── metrics.rs
│       └── native_api.rs
├── tests/
│   └── prop.rs
└── examples/
    ├── basic_guard.rs
    ├── policy_and_actions.rs
    └── ffi_c_abi.rs
```

## Role of Each File

* **`Cargo.toml`**: Defines the `quat_security` crate, dependencies (including `proptest` in `dev-dependencies`), feature flags, and build metadata for the library, tests, and examples.
* **`README.md`**: Primary project documentation covering key features, quaternary states, security and FFI capabilities, and behavioral/benchmark notes.
* **`Safety.md`**: Detailed safety documentation covering `unsafe` blocks, raw pointer contracts, FFI boundaries, `catch_unwind` protections, memory management, and safety invariants.
* **`src/lib.rs`**: Root library module (`quat_security`) wiring together `core`, `runtime`, `telemetry`, and `ffi`, exposing the public API, and hosting unit tests including `Instant` timing checks.
* **`src/ffi.rs`**: C-ABI interface (`#[no_mangle]`, `extern "C"`) managing handle lifecycles (`new`, `clone_handle`, `free`, `consume_and_destroy`), reading `QuadCabiSnapshot` structs, status/error codes, and `catch_unwind` panic barriers.
* **`src/core/mod.rs`**: Declares and re-exports the core domain submodules (`state`, `hysteresis`, `policy`, `errors`, `ports`).
* **`src/core/state.rs`**: Defines quaternary states (`QuadState`: `Nominal`, `Elevated`, `Critical`, `Lockdown`), transition reasons (`QuadReason` with `from_bits` and `to_bits`), `StateEvent`, and `QuadPack4` packing four 2-bit lanes into a single `u8`.
* **`src/core/hysteresis.rs`**: Implements `HysteresisEvaluator` with high/low thresholds to prevent state oscillation (*flapping*) and builds evaluators from a `SecurityPolicy`.
* **`src/core/policy.rs`**: Defines `SecurityPolicy` and file loading/validation (`load_from_file`) with safe defaults and fallback handling.
* **`src/core/errors.rs`**: Defines `QuadError` error variants and status codes for internal and FFI error reporting.
* **`src/core/ports.rs`**: Defines abstract port/trait boundaries (such as clock, metrics, and process termination abstractions) for testability and dependency isolation.
* **`src/runtime/mod.rs`**: Declares and re-exports the runtime submodules (`guard`, `actions`).
* **`src/runtime/guard.rs`**: Core runtime guard (`QuadGuard` and `QuadGuardInner` behind `Arc<Mutex<...>>`) providing the unified `evaluate_metrics` pipeline for `analyze` and `analyze_multivariate`, transition history, diagnostics, reset, and threshold controls.
* **`src/runtime/actions.rs`**: Action execution (`ActionExecutor` and the `SafeActionExecutor` wrapper with `ActionConfig` checks for shell commands and webhooks).
* **`src/telemetry/mod.rs`**: Declares and re-exports the telemetry submodules (`metrics`, `native_api`).
* **`src/telemetry/metrics.rs`**: Defines `SystemMetrics` and computes the composite threat score clamped to the `0..=100` range.
* **`src/telemetry/native_api.rs`**: Platform-specific OS telemetry helpers and bindings across Windows, Linux, and macOS.
* **`tests/prop.rs`**: Property-based test suite (`proptest`) verifying invariants across `QuadPack4` round-trips, threat score bounds, hysteresis, policies, threshold updates, and FFI handle lifecycles.
* **`examples/basic_guard.rs`**: Practical example demonstrating `QuadGuard` initialization, metric analysis, transition history, `QuadPack4` packing, and resetting state.
* **`examples/policy_and_actions.rs`**: Practical example loading a `SecurityPolicy` file, evaluating scores with `HysteresisEvaluator`, and testing `SafeActionExecutor` restrictions.
* **`examples/ffi_c_abi.rs`**: Practical example demonstrating C-ABI usage (`quad_guard_new`, `quad_guard_clone_handle`, `quad_guard_read_snapshot`, `quad_guard_free`) and null-pointer handling.

---

## Benchmark results

| Benchmark | Category | Measured Value | Notes |
| :--- | :--- | :--- | :--- |
| Callback execution latency | Callbacks / Runtime | `8.8µs` | Single callback invocation latency |
| FFI Full lifecycle duration | FFI / C-ABI | `22.6µs` | End-to-end FFI handle lifecycle |
| Multivariate threat score calc speed | Threat Scoring | `300ns` | Multi-metric threat score calculation |
| FFI clone handle & snapshot read | FFI / C-ABI | `2.6µs` | Handle cloning and snapshot extraction |
| Core ports mock execution | Core / Ports | `800ns` | Mock port trait execution overhead |
| FFI Null-pointer check overhead | FFI / Safety | `400ns` | Pointer validation guard on FFI boundary |
| FFI snapshot packed lanes lifecycle | FFI / Packing | `7.5µs` | Packed lanes lifecycle over FFI snapshot |
| Hysteresis from_policy evaluation | Hysteresis / Policy | `400ns` | Policy-driven hysteresis evaluation |
| Hysteresis transition evaluation | Hysteresis / State | `300ns` | State transition evaluation with hysteresis |
| Invalid bits fallback resolution | Safety / Fallback | `200ns` | Fallback resolution on invalid bit patterns |
| Initialization latency | Lifecycle / Init | `1.8µs` | Guard / component initialization time |
| QuadPack4 lane set/get (1 byte) | Packing (`QuadPack4`) | `8.4µs` | Lane read/write operations on 1-byte pack |
| Multithreaded concurrent access (10 threads) | Concurrency | `1.4853ms` | Concurrent access across 10 threads |
| Bit packing and byte shifting | Bitwise / Packing | `700ns` | Low-level bit packing and shift operations |
| Policy file parsing & validation | Policy | `1.7228ms` | Policy parsing and validation pass |
| QuadPack4 lanes & QuadReason bits | Packing / Reason | `1.4µs` | Combined lane and reason bit operations |
| Action executor trigger overhead | Actions | `3.8834ms` | Action executor trigger path overhead |
| SafeActionExecutor guard checks | Actions / Safety | `200ns` | Guard validation checks before action execution |
| Security policy load & fallback speed | Policy / Fallback | `79.2µs` | Policy loading and fallback handling |
| Self-termination check latency | Runtime / Safety | `5.6µs` | Self-termination condition check |
| History Ring-Buffer stress | Telemetry / History | `32.5µs` | Ring-buffer stress workload |
| Threshold validation speed | Policy / Validation | `1.7µs` | Threshold boundary and validity check |
| Guard diagnostics, history & reset | Diagnostics / Reset | `5.6971ms` | Diagnostics collection, history, and reset |
| Unified analyze & reason resolution | Pipeline / Analysis | `3.0964ms` | Combined analysis and reason resolution |

# With release:

| Benchmark | Category | Measured Value | Notes |
| :--- | :--- | :--- | :--- |
| Callback execution latency | Callbacks / Runtime | `6.8µs` | Single callback invocation latency |
| FFI clone handle & snapshot read | FFI / C-ABI | `400ns` | Handle cloning and snapshot extraction |
| FFI Full lifecycle duration | FFI / C-ABI | `8.5µs` | End-to-end FFI handle lifecycle |
| Multivariate threat score calc speed | Threat Scoring | `0ns` | Multi-metric threat score calculation (sub-tick / unmeasurable in timer) |
| Core ports mock execution | Core / Ports | `100ns` | Mock port trait execution overhead |
| FFI Null-pointer check overhead | FFI / Safety | `6.2µs` | Pointer validation guard on FFI boundary |
| FFI snapshot packed lanes lifecycle | FFI / Packing | `900ns` | Packed lanes lifecycle over FFI snapshot |
| Hysteresis from_policy evaluation | Hysteresis / Policy | `0ns` | Policy-driven hysteresis evaluation (sub-tick / unmeasurable in timer) |
| Invalid bits fallback resolution | Safety / Fallback | `100ns` | Fallback resolution on invalid bit patterns |
| Hysteresis transition evaluation | Hysteresis / State | `100ns` | State transition evaluation with hysteresis |
| Multithreaded concurrent access (10 threads) | Concurrency | `827.8µs` | Concurrent access across 10 threads |
| Bit packing and byte shifting | Bitwise / Packing | `0ns` | Low-level bit packing and shift operations (sub-tick / unmeasurable in timer) |
| Initialization latency | Lifecycle / Init | `200ns` | Guard / component initialization time |
| QuadPack4 lane set/get (1 byte) | Packing (`QuadPack4`) | `100ns` | Lane read/write operations on 1-byte pack |
| Policy file parsing & validation | Policy | `1.3791ms` | Policy parsing and validation pass |
| Action executor trigger overhead | Actions | `3.216ms` | Action executor trigger path overhead |
| QuadPack4 lanes & QuadReason bits | Packing / Reason | `0ns` | Combined lane and reason bit operations (sub-tick / unmeasurable in timer) |
| SafeActionExecutor guard checks | Actions / Safety | `100ns` | Guard validation checks before action execution |
| Security policy load & fallback speed | Policy / Fallback | `84.2µs` | Policy loading and fallback handling |
| Self-termination check latency | Runtime / Safety | `800ns` | Self-termination condition check |
| History Ring-Buffer stress | Telemetry / History | `7.1µs` | Ring-buffer stress workload |
| Threshold validation speed | Policy / Validation | `300ns` | Threshold boundary and validity check |
| Guard diagnostics, history & reset | Diagnostics / Reset | `4.8594ms` | Diagnostics collection, history, and reset |
| Unified analyze & reason resolution | Pipeline / Analysis | `2.581ms` | Combined analysis and reason resolution |

---

## Practical Examples (`cargo run --example ...`)

### 1. Basic Guard Lifecycle and Quaternary State (`basic_guard`)
Demonstrates `QuadGuard` initialization, analysis across different workloads (`LOW LOAD`, `HIGH LOAD`, `OS TELEMETRY`), handling of all four states (`Nominal = 0b00`, `Elevated = 0b01`, `Critical = 0b10`, `Lockdown = 0b11`), transition history recording, state packing via `QuadPack4`, policy inspection, resetting to nominal, and alert triggering under high threat levels.

* **Run:** `cargo run --example basic_guard`
* **What it verifies:**
  * State transitions and transition reasons (e.g., `Nominal -> Critical`, `Critical -> Elevated`) recorded in history.
  * Packing four states (`[Nominal, Elevated, Critical, Lockdown]`) into a single byte (`0b11100100`).
  * State behavior after `reset_to_nominal()` and alert output when high threat is detected.

### 2. Policy, Hysteresis, and Safe Action Execution (`policy_and_actions`)
Demonstrates loading and validating a policy configuration file, evaluating scores with hysteresis across all four states, and enforcing safety guardrails on action execution (`SafeActionExecutor`).

* **Run:** `cargo run --example policy_and_actions`
* **What it verifies:**
  * Stepwise transitions and de-escalation under threshold and hysteresis rules (e.g., from `Lockdown (0b11)` down to `Critical (0b10)` and `Elevated (0b01)`).
  * Guard checks rejecting disallowed shell commands and webhook dispatches when disabled in `ActionConfig`.
  * Cleanup of the temporary configuration file upon completion.

### 3. C-ABI / FFI Lifecycle and Snapshot Readout (`ffi_c_abi`)
Demonstrates safe behavior across the C-ABI boundary: null-pointer checks, handle allocation, analysis, handle cloning, snapshot readout, and proper handle cleanup.

* **Run:** `cargo run --example ffi_c_abi`
* **What it verifies:**
  * Error return code (`rc == -1`) when passing null pointers.
  * Primary handle creation, analysis run, and handle cloning.
  * Snapshot extraction and freeing both the cloned and primary handles cleanly.

---

## 💻 Usage & Integration Example

### Rust Integration (`main.rs`)

Add Quad-Guard as a dependency or use it as an internal library module:

```rust
use quat_security::core::state::{QuadPack4, QuadReason, QuadState};
use quat_security::runtime::guard::QuadGuard;
use quat_security::telemetry::metrics::SystemMetrics;

extern "C" fn on_state_change(prev: QuadState, next: QuadState, reason: QuadReason) {
    println!(
        "[CALLBACK] State transitioned from {:?} to {:?} due to reason: {:?}",
        prev, next, reason
    );
}

fn main() {
    println!("=== QUAD-SECURITY ENGINE DEMO ===");

    // 1. Inicijalizacija garda i čitanje početnog stanja
    let guard = QuadGuard::new();
    println!("Initial state: {:?}", guard.current_state());

    // Registracija C-compatible callback-a
    let _ = guard.set_callback(Some(on_state_change));

    // 2. Podešavanje praga memorije na 75%
    let _ = guard.set_threshold(75);
    println!("RAM threshold updated to 75%");

    // 3. Multivarijatna analiza sa novim metrikama (RAM, CPU, I/O, Network, GPU Temp)
    println!("\n--- 3.1. Advanced Multivariate System Analysis ---");
    let metrics = SystemMetrics::new(78, 65, 30, 85, 88);
    let threat_score = metrics.calculate_threat_score();
    println!("Calculated Multivariate Threat Index: {}/100", threat_score);

    let evaluated_state = guard.analyze_multivariate(metrics);
    println!(
        "Resulting Quad-State after multivariate evaluation: {:?}",
        evaluated_state
    );

    // 4. Pregled istorije događaja i pakovanih stanja
    let history = guard.history_snapshot();
    println!("\nRecorded transition events count: {}", history.len());
    for (idx, ev) in history.iter().enumerate() {
        println!(
            "  - Event #{}: {:?} -> {:?}, reason={:?}, ts={}",
            idx, ev.previous_state, ev.new_state, ev.reason, ev.timestamp_sec
        );
    }

    let packed = QuadPack4::from_lanes([
        QuadState::Nominal,
        QuadState::Elevated,
        QuadState::Critical,
        QuadState::Lockdown,
    ]);
    println!("Packed 4 lanes byte: {:#010b}", packed.0);

    println!("\n=== DEMO COMPLETED SUCCESSFULLY ===");
}
```

---

### Quaternary Packing & FFI Handle Cloning Example

```rust
use quat_security::core::state::{QuadPack4, QuadState};
use quat_security::ffi::{
    quad_guard_clone_handle, quad_guard_free, quad_guard_new, quad_guard_read_snapshot,
    QuadCabiSnapshot,
};

fn main() {
    // 1. Pakovanje 4 stanja (po 2 bita) u jedan bajt
    let packed = QuadPack4::from_lanes([
        QuadState::Nominal,
        QuadState::Elevated,
        QuadState::Critical,
        QuadState::Lockdown,
    ]);
    assert_eq!(packed.get(2), Some(QuadState::Critical));

    // 2. Kloniranje FFI ručke i čitanje snapshot-a
    unsafe {
        let primary = quad_guard_new();
        if !primary.is_null() {
            let cloned = quad_guard_clone_handle(primary as *const _);
            let mut snap = QuadCabiSnapshot {
                current_state_bits: 0,
                packed_lanes_u8: 0,
                ram_threshold: 0,
                cpu_threshold: 0,
            };

            let target = if cloned.is_null() {
                primary as *const _
            } else {
                cloned as *const _
            };

            let status = quad_guard_read_snapshot(target, &mut snap);
            assert_eq!(status, 0);

            if !cloned.is_null() {
                quad_guard_free(cloned);
            }
            quad_guard_free(primary);
        }
    }
}
```

---

```

## 🛠️ Quick Start

### 1. Execute Embedded Test Suite
Run internal test cases and telemetry simulations:
cargo run

### 2. Compile Shared Library
Build optimized dynamic shared objects (`.dll` for Windows, `.so` for Linux):
cargo build --release

### 3. Results
cargo test -- --nocapture

*Outputs are available in `target/release/`.*

---

```
## 🪢 C-ABI Interface

Below are the exported native functions available for host integration:

| Function | Return Type | Description |
| :--- | :--- | :--- |
| `quad_security_new()` | `*mut QuadGuard` | Heap-allocates and returns a fresh engine instance |
| `quad_security_analyze(ptr)` | `QuadState` | Triggers a telemetry pass and returns active state |
| `quad_security_terminate(ptr, pid)` | `i32` | Initiates process isolation/termination for target PID |
| `quad_security_free(ptr)` | `void` | Safely deallocates engine resources from memory |

---

```
## 🔬 Purpose & Disclaimer

This library is an experimental research prototype aimed at exploring low-level security telemetry techniques in Rust. It is intended strictly for educational, testing, and research applications.

## Integration Examples (C, C++, C#)

The `quat_security` library provides a native **C-ABI** interface (`cdylib`), making it compatible with C, C++, and C# (.NET).
```

---

### 1. C Example

Include the generated `quat_security.h` header file and link against the compiled library (`quat_security.dll` on Windows or `libquat_security.so` on Linux).

```c
#include <stdio.h>
#include "quat_security.h"

int main(void) {
    QuadGuard* guard = quad_guard_new();
    if (!guard) {
        fprintf(stderr, "Failed to create QuadGuard instance.\n");
        return 1;
    }

    int err = quad_guard_set_threshold(guard, 75);
    if (err != 0) {
        fprintf(stderr, "Failed to set threshold, error code: %d\n", err);
        quad_guard_free(guard);
        return 1;
    }

    QuadState state = quad_guard_analyze(guard);
    printf("Current Guard State: %d\n", (int)state);

    quad_guard_free(guard);
    return 0;
}
```

---

### Additional C Example: Handle Cloning & Snapshot

```c
#include <stdint.h>
#include <stdio.h>
#include "quat_security.h"

static int run_clone_and_snapshot_demo(void) {
    QuadGuard* primary = quad_guard_new();
    if (!primary) {
        return 1;
    }

    QuadGuard* cloned = quad_guard_clone_handle(primary);
    if (!cloned) {
        quad_guard_free(primary);
        return 1;
    }

    QuadCabiSnapshot snap = {0};
    int status = quad_guard_read_snapshot(cloned, &snap);
    if (status == 0) {
        printf(
            "Snapshot state bits: %u, packed lanes: 0x%02X, ram_threshold: %u, cpu_threshold: %u\n",
            (unsigned)snap.current_state_bits,
            (unsigned)snap.packed_lanes_u8,
            (unsigned)snap.ram_threshold,
            (unsigned)snap.cpu_threshold
        );
    }

    quad_guard_free(cloned);
    quad_guard_free(primary);
    return (status == 0) ? 0 : 1;
}

int main(void) {
    return run_clone_and_snapshot_demo();
}
```

---


### 2. C++ Example

You can seamlessly use the library in C++ within a class or namespace wrapper.

```cpp
#include <iostream>
#include "quat_security.h"

class SecurityGuard {
private:
    QuadGuard* instance;

public:
    SecurityGuard(uint32_t threshold = 80) {
        instance = quad_guard_new();
        if (instance) {
            quad_guard_set_threshold(instance, threshold);
        }
    }

    ~SecurityGuard() {
        if (instance) {
            quad_guard_free(instance);
        }
    }

    QuadState analyze() {
        return instance ? quad_guard_analyze(instance) : Nominal;
    }
};

int main() {
    SecurityGuard guard(85);
    QuadState state = guard.analyze();

    std::cout << "Analysis Result State Code: " << static_cast<int>(state) << std::endl;
    return 0;
}
```

---

### 3. C# (.NET) Example

Use **Platform Invoke (P/Invoke)** to import functions from the compiled dynamic library (`quat_security.dll` / `libquat_security.so`).

```csharp
using System;
using System.Runtime.InteropServices;

namespace SecurityIntegration
{
    public enum QuadState : byte
    {
        Nominal = 0,
        Elevated = 1,
        Critical = 2,
        Lockdown = 3
    }

    public enum QuadError : int
    {
        Ok = 0,
        NullPointer = -1,
        AccessDenied = -2,
        InvalidPid = -3,
        SelfTerminationBlocked = -4,
        LockError = -5,
        UnknownError = -99
    }

    class Program
    {
        private const string DllName = "quat_security";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr quad_guard_new();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void quad_guard_free(IntPtr ptr);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern QuadError quad_guard_set_threshold(IntPtr ptr, uint threshold);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern QuadState quad_guard_analyze(IntPtr ptr);

        static void Main()
        {
            IntPtr guard = quad_guard_new();
            if (guard == IntPtr.Zero)
            {
                Console.WriteLine("Failed to instantiate QuadGuard.");
                return;
            }

            quad_guard_set_threshold(guard, 80);
            QuadState state = quad_guard_analyze(guard);

            Console.WriteLine($"Current State: {state}");

            quad_guard_free(guard);
        }
    }
}
``` 

---

## 📄 License & Commercial Licensing

This project is dual-licensed:

- **Open Source (AGPL-3.0):** Available under the [GNU Affero General Public License v3.0](./LICENSE) for open-source projects, education, and non-commercial research.
- **Commercial License:** If you wish to integrate `quat_security` into proprietary software without the viral requirements of AGPL-3.0, custom commercial licenses are available.

For commercial licensing inquiries or enterprise support, please contact: `strahinjastojanovic826@gmail.com`