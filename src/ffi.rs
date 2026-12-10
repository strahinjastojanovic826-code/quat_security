use std::panic::{catch_unwind, AssertUnwindSafe};
use crate::core::errors::QuadError;
use crate::core::state::QuadState;
use crate::runtime::guard::{QuadGuard, StateChangeCallback};
use std::ptr;
use crate::runtime::guard::QuadGuardInner;
use std::sync::{MutexGuard, PoisonError};

#[unsafe(no_mangle)]
/// Allocates a new `QuadGuard` instance on the heap and returns it as a raw pointer.
///
/// # Safety
/// - The caller owns the returned pointer and must eventually release it using
///   `quad_guard_free` or `quad_guard_consume_and_destroy` to avoid memory leaks.
/// - Returns a null pointer if allocation panics or fails to produce a valid handle.
pub unsafe extern "C" fn quad_guard_new() -> *mut QuadGuard {
    let result = catch_unwind(|| {
        Box::into_raw(Box::new(QuadGuard::new()))
    });
    result.unwrap_or(std::ptr::null_mut())
}

#[unsafe(no_mangle)]
/// Reclaims and drops a `QuadGuard` instance previously created by `quad_guard_new`.
///
/// # Safety
/// - `ptr` must either be null or a valid pointer previously returned by
///   `quad_guard_new` (or another owned handle constructor) that has not yet been freed.
/// - Must not be called concurrently with other operations using the same `ptr`.
pub unsafe extern "C" fn quad_guard_free(ptr: *mut QuadGuard) { unsafe {
    if ptr.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| {
        drop(Box::from_raw(ptr));
    }));
}}

#[unsafe(no_mangle)]
/// Registers a state-change callback on the given `QuadGuard` instance.
///
/// # Safety
/// - `ptr` must either be null or point to a valid, initialized `QuadGuard` instance.
/// - `cb`, if `Some`, must be a valid function pointer compatible with the expected
///   `extern "C"` calling convention and remain valid for as long as it can be invoked.
pub unsafe extern "C" fn quad_guard_set_callback(
    ptr: *mut QuadGuard,
    cb: Option<StateChangeCallback>,
) -> QuadError { unsafe {
    if ptr.is_null() {
        return QuadError::NullPointer;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let guard = &*ptr;
        guard.set_callback(cb)
    }));

    result.unwrap_or(QuadError::UnknownError)
}}

#[unsafe(no_mangle)]
/// Consumes a `QuadGuard` pointer, performs pre-destruction state checks, and destroys it.
///
/// # Safety
/// - `ptr` must either be null or a valid owned pointer to a `QuadGuard` that has not
///   already been freed or consumed.
/// - No other references or raw pointers to the underlying `QuadGuard` may be used
///   after this call.
pub unsafe extern "C" fn quad_guard_consume_and_destroy(ptr: *mut QuadGuard) -> QuadError { unsafe {
    if ptr.is_null() {
        return QuadError::NullPointer;
    }
    
    let result = catch_unwind(AssertUnwindSafe(|| {
        // Preuzimamo vlasništvo nad Box-om i uništavamo ga, 
        // a ovde možete izvršiti dodatne "move" operacije nad unutrašnjim resursima
        let guard = Box::from_raw(ptr);
        
        // Primer provere stanja pre konačnog uništenja
        if let Ok(inner) = guard.inner.lock() {
            if inner.current_state == QuadState::Lockdown {
                // Možemo izvršiti dodatne bezbednosne radnje pre brisanja
            }
        }
        
        drop(guard);
        QuadError::Ok
    }));

    result.unwrap_or(QuadError::UnknownError)
}}

#[unsafe(no_mangle)]
/// Updates the threshold configuration value on the given `QuadGuard` instance.
///
/// # Safety
/// - `ptr` must either be null or point to a valid, initialized `QuadGuard` instance.
/// - The caller must ensure `ptr` is not concurrently invalidated or freed while this
///   call is in progress.
pub unsafe extern "C" fn quad_guard_set_threshold(
    ptr: *mut QuadGuard,
    threshold: u32,
) -> QuadError { unsafe {
    if ptr.is_null() {
        return QuadError::NullPointer;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let guard = &*ptr;
        guard.set_threshold(threshold)
    }));

    result.unwrap_or(QuadError::UnknownError)
}}

#[unsafe(no_mangle)]
/// Runs state analysis on the `QuadGuard` instance and returns the resulting `QuadState`.
///
/// # Safety
/// - `ptr` must either be null or point to a valid, initialized `QuadGuard` instance.
/// - `ptr` must remain valid and properly aligned for the duration of the call.
pub unsafe extern "C" fn quad_guard_analyze(ptr: *mut QuadGuard) -> QuadState { unsafe {
    if ptr.is_null() {
        return QuadState::Nominal;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let guard = &*ptr;
        guard.analyze()
    }));

    result.unwrap_or(QuadState::Nominal)
}}

#[unsafe(no_mangle)]
/// Clones the guard handle/reference and returns a new owned raw pointer.
///
/// # Safety
/// - `ptr` must either be null or point to a valid `QuadGuard` instance.
/// - The returned non-null pointer is owned by the caller and must be freed separately
///   to avoid leaking memory or reference counts.
pub unsafe extern "C" fn quad_guard_clone_ref(ptr: *const QuadGuard) -> *mut QuadGuard { unsafe {
    if ptr.is_null() {
        return std::ptr::null_mut();
    }
    
    let result = catch_unwind(AssertUnwindSafe(|| {
        // Rekonstruišemo referencu bez uništenja (uz poziv Arc::increment_strong_count u pozadini preko kloniranja)
        let guard_ref = &*ptr;
        let cloned_guard = Box::new(guard_ref.clone());
        Box::into_raw(cloned_guard)
    }));

    result.unwrap_or(std::ptr::null_mut())
}}

#[unsafe(no_mangle)]
/// Reads and returns the last recorded `QuadError` from the `QuadGuard` instance.
///
/// # Safety
/// - `ptr` must either be null or point to a valid, initialized `QuadGuard` instance.
/// - `ptr` must not be concurrently destroyed while locking `guard.inner`.
pub unsafe extern "C" fn quad_guard_get_last_error(ptr: *mut QuadGuard) -> QuadError { unsafe {
    if ptr.is_null() {
        return QuadError::NullPointer;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let guard = &*ptr;
        if let Ok(inner) = guard.inner.lock() {
            inner.last_error
        } else {
            QuadError::LockError
        }
    }));

    result.unwrap_or(QuadError::UnknownError)
}}

#[unsafe(no_mangle)]
/// Validates the target process ID (`pid`) and terminates the process according to the OS.
///
/// # Safety
/// - `ptr` must either be null or point to a valid, initialized `QuadGuard` instance.
/// - `pid` must identify a valid target process on the current OS, and the caller must
///   have sufficient privileges/intent to terminate it (self-termination is blocked).
pub unsafe extern "C" fn quad_guard_terminate(ptr: *mut QuadGuard, pid: u32) -> QuadError { unsafe {
    if ptr.is_null() {
        return QuadError::NullPointer;
    }

    let result = catch_unwind(AssertUnwindSafe(|| {
        let guard = &*ptr;
        
        // Zaštita od samoubistva procesa
        #[cfg(target_os = "windows")]
        {
            if pid == crate::telemetry::native_api::win_api::GetCurrentProcessId() {
                if let Ok(mut inner) = guard.inner.lock() {
                    inner.last_error = QuadError::SelfTerminationBlocked;
                }
                return QuadError::SelfTerminationBlocked;
            }
        }

        #[cfg(target_os = "linux")]
        {
            if pid as i32 == crate::native_api::linux_api::getpid() {
                if let Ok(mut inner) = guard.inner.lock() {
                    inner.last_error = QuadError::SelfTerminationBlocked;
                }
                return QuadError::SelfTerminationBlocked;
            }
        }

        // Gašenje procesa po OS-u
        #[cfg(target_os = "windows")]
        {
            use crate::telemetry::native_api::win_api::*;
            let handle = OpenProcess(0x0001, 0, pid);
            if handle.is_null() {
                if let Ok(mut inner) = guard.inner.lock() {
                    inner.last_error = QuadError::AccessDenied;
                }
                return QuadError::AccessDenied;
            }

            let res = TerminateProcess(handle, 1);
            CloseHandle(handle);

            if res != 0 {
                if let Ok(mut inner) = guard.inner.lock() {
                    inner.last_error = QuadError::Ok;
                }
                QuadError::Ok
            } else {
                if let Ok(mut inner) = guard.inner.lock() {
                    inner.last_error = QuadError::UnknownError;
                }
                QuadError::UnknownError
            }
        }

        #[cfg(target_os = "linux")]
        {
            use crate::native_api::linux_api::*;
            let term_res = kill(pid as i32, 15); // SIGTERM
            if term_res == 0 {
                std::thread::sleep(std::time::Duration::from_millis(50));
                if kill(pid as i32, 0) != 0 {
                    if let Ok(mut inner) = guard.inner.lock() {
                        inner.last_error = QuadError::Ok;
                    }
                    return QuadError::Ok;
                }
            }

            let kill_res = kill(pid as i32, 9); // SIGKILL
            if kill_res == 0 {
                if let Ok(mut inner) = guard.inner.lock() {
                    inner.last_error = QuadError::Ok;
                }
                QuadError::Ok
            } else {
                if let Ok(mut inner) = guard.inner.lock() {
                    inner.last_error = QuadError::AccessDenied;
                }
                QuadError::AccessDenied
            }
        }
    }));

    result.unwrap_or(QuadError::UnknownError)
}}

/// Increments the underlying `Arc` reference count and returns a new owned raw pointer
/// that must also be freed independently by the caller.
#[unsafe(no_mangle)]
/// Increments the underlying `Arc` reference count and returns a new owned raw pointer.
///
/// # Safety
/// - `ptr` must either be null or point to a valid `QuadGuard` instance.
/// - The caller is responsible for freeing the returned pointer independently.
pub unsafe extern "C" fn quad_guard_clone_handle(ptr: *const QuadGuard) -> *mut QuadGuard {
    if ptr.is_null() {
        return ptr::null_mut();
    }

    // SAFETY: `ptr` was checked for null above and points to a valid `QuadGuard`.
    // Cloning `guard` increments the underlying `Arc` count, and `Box::into_raw` transfers
    // ownership of the newly allocated raw pointer to the caller.
    let res = catch_unwind(AssertUnwindSafe(|| unsafe {
        let guard = &*ptr;
        Box::into_raw(Box::new(guard.clone()))
    }));

    res.unwrap_or(ptr::null_mut())
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct QuadCabiSnapshot {
    pub current_state_bits: u8, // 0b00..=0b11
    pub packed_lanes_u8: u8,    // 4 x 2-bit states packed in 1 byte (75% savings)
    pub ram_threshold: u32,
    pub cpu_threshold: u32,
}

#[unsafe(no_mangle)]
/// Reads a packed `QuadCabSnapshot` from `QuadGuard` into the `out_snap` out-pointer.
///
/// # Safety
/// - Both `ptr` and `out_snap` must either be null (which returns `-1`) or point to valid,
///   properly aligned memory (`QuadGuard` and writable `QuadCabSnapshot`, respectively).
/// - `out_snap` must not alias active Rust references during the write.
pub unsafe extern "C" fn quad_guard_read_snapshot(
    ptr: *const QuadGuard,
    out_snap: *mut QuadCabiSnapshot,
) -> i32 {
    if ptr.is_null() || out_snap.is_null() {
        return -1; // NullPointer
    }

    // SAFETY: `ptr` and `out_snap` were verified non-null before `catch_unwind`,
    // `guard.inner` was locked without poisoning or panicking, and `*out_snap`
    // points to valid, aligned, writable memory for `QuadCabiSnapshot`.
    let res: Result<i32, Box<dyn std::any::Any + Send>> =
    catch_unwind(AssertUnwindSafe(|| {
        let guard = unsafe {
            // SAFETY: `ptr` was checked for null above and points to a live `QuadGuard`
            // for the duration of this FFI call; no mutable Rust reference aliases it.
            &*ptr
        };
        let Ok(inner) = guard.inner.lock() else {
            return -5; // LockError
        };

        // SAFETY: `out_snap` was checked for null before entering `catch_unwind` and is
        // uniquely written here without any aliasing `&mut` reference.
        unsafe {
            *out_snap = QuadCabiSnapshot {
                current_state_bits: inner.current_state.to_bits() & 0b11,
                packed_lanes_u8: inner.lane_states.0,
                ram_threshold: inner.ram_threshold,
                cpu_threshold: inner.cpu_threshold,
            };
        }
        0 // Ok
    }));

    res.unwrap_or(-99) // UnknownError
}

/// Executes a closure against a locked `QuadGuardInner` across FFI, catching panics
/// so unwinding never crosses `extern "C"`.
///
/// # Safety
/// - `ptr` must either be null or point to a live, properly aligned `QuadGuard`
///   instance for the duration of the call.
/// - No mutable Rust reference (`&mut QuadGuard` or `&mut QuadGuardInner`) may alias
///   the memory pointed to by `ptr` while this call executes.
unsafe fn with_locked_inner<F>(ptr: *const QuadGuard, f: F) -> Result<i32, QuadError>
where
    F: FnOnce(&mut MutexGuard<'_, QuadGuardInner>) -> Result<i32, QuadError>,
{
    if ptr.is_null() {
        return Err(QuadError::NullPointer);
    }

    let caught = catch_unwind(AssertUnwindSafe(|| {
        // SAFETY: `ptr` was verified non-null above and points to a valid `QuadGuard`
        // for the lifetime of this FFI call, with no conflicting `&mut` aliases.
        let guard: &QuadGuard = unsafe { &*ptr };
        let mut inner = match guard.inner.lock() {
            Ok(locked) => locked,
            Err(PoisonError { .. }) => return Err(QuadError::LockError),
        };
        f(&mut inner)
    }));

    match caught {
        Ok(res) => res,
        Err(_) => Err(QuadError::UnknownError),
    }
}