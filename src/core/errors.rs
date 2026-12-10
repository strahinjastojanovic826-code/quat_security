/// C-ABI compatible error codes returned across FFI boundaries (`#[repr(i32)]`).
/// - `0`: `Ok` (operation succeeded)
/// - `-1`: `NullPointer` (null input pointer passed to FFI)
/// - `-2`: `AccessDenied` (insufficient OS privileges or handle open failure)
/// - `-3`: `InvalidPid` (invalid or non-existent target process ID)
/// - `-4`: `SelfTerminationBlocked` (attempt to terminate the current process)
/// - `-5`: `LockError` (failed to acquire mutex/inner state lock)
/// - `-99`: `UnknownError` (unexpected failure or caught panic across FFI)
#[repr(i32)]
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum QuadError {
    Ok = 0,
    NullPointer = -1,
    AccessDenied = -2,
    InvalidPid = -3,
    SelfTerminationBlocked = -4,
    LockError = -5,
    UnknownError = -99,
}