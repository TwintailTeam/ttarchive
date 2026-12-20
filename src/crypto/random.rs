//! Random bytes for salts, IVs and encryption headers, from the operating
//! system's cryptographic generator and from nowhere else.
//!
//! A salt or an IV that can be guessed undoes what it is there for, and a
//! generator that is merely hard to predict is not one that cannot be. So
//! there is no fallback here: where the system's generator cannot be
//! reached the caller gets an error, not bytes that only look random.

use std::io;

/// Fill `out` with random bytes from the operating system.
pub(crate) fn try_fill(out: &mut [u8]) -> io::Result<()> {
    if out.is_empty() {
        return Ok(());
    }
    system(out).map_err(|cause| io::Error::new(cause.kind(), format!("the operating system's random number generator could not be read ({cause}); refusing to encrypt with a salt that is not random")))
}

/// Fill `out` with random bytes from the operating system, for the one
/// caller that has no error to return.
///
/// # Panics
///
/// If the system's generator cannot be read. That is better than what this
/// function once did in that case, which was to hand back bytes derived
/// from the clock, but callers should move to [`try_fill`].
pub(crate) fn fill(out: &mut [u8]) {
    if let Err(error) = try_fill(out) {
        panic!("{error}");
    }
}

/// The device every Unix has had since before the system calls existed.
#[cfg(unix)]
fn from_device(out: &mut [u8]) -> io::Result<()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")?.read_exact(out)
}

/// The `getrandom` system call, which needs no file descriptor and no device
/// node, and so works in a chroot or with every descriptor in use.
///
/// Returns `None` where the kernel does not have it (before Linux 3.17) or a
/// sandbox forbids it, for the device to be tried instead.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn from_system_call(out: &mut [u8]) -> Option<io::Result<()>> {
    use std::ffi::{c_long, c_uint};

    #[cfg(target_arch = "x86_64")]
    const GETRANDOM: Option<c_long> = Some(318);
    #[cfg(target_arch = "x86")]
    const GETRANDOM: Option<c_long> = Some(355);
    #[cfg(target_arch = "arm")]
    const GETRANDOM: Option<c_long> = Some(384);
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv32", target_arch = "riscv64", target_arch = "loongarch64"))]
    const GETRANDOM: Option<c_long> = Some(278);
    #[cfg(any(target_arch = "powerpc", target_arch = "powerpc64"))]
    const GETRANDOM: Option<c_long> = Some(359);
    #[cfg(target_arch = "s390x")]
    const GETRANDOM: Option<c_long> = Some(349);
    #[cfg(not(any(target_arch = "x86_64", target_arch = "x86", target_arch = "arm", target_arch = "aarch64", target_arch = "riscv32", target_arch = "riscv64", target_arch = "loongarch64", target_arch = "powerpc", target_arch = "powerpc64", target_arch = "s390x")))]
    const GETRANDOM: Option<c_long> = None;

    const ENOSYS: i32 = 38;
    const EPERM: i32 = 1;

    unsafe extern "C" {
        fn syscall(number: c_long, ...) -> c_long;
    }

    let number = GETRANDOM?;
    let mut filled = 0usize;

    while filled < out.len() {
        let rest = &mut out[filled..];
        // SAFETY: the call writes at most `rest.len()` bytes to `rest`, which
        // is valid for that many, and takes its three arguments as a pointer,
        // a length and flags, as declared by the kernel.
        let got = unsafe { syscall(number, rest.as_mut_ptr(), rest.len(), 0 as c_uint) };
        if got > 0 {
            filled += got as usize;
            continue;
        }
        if got == 0 {
            return Some(Err(io::Error::new(io::ErrorKind::UnexpectedEof, "getrandom returned nothing")));
        }

        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if filled == 0 && matches!(error.raw_os_error(), Some(ENOSYS) | Some(EPERM)) {
            return None;
        }
        return Some(Err(error));
    }
    Some(Ok(()))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn system(out: &mut [u8]) -> io::Result<()> {
    match from_system_call(out) {
        Some(result) => result,
        None => from_device(out),
    }
}

/// `getentropy`, which these systems have had in every release this crate
/// can be built for. It gives at most 256 bytes a call.
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd"))]
fn system(out: &mut [u8]) -> io::Result<()> {
    unsafe extern "C" {
        fn getentropy(buffer: *mut std::ffi::c_void, length: usize) -> std::ffi::c_int;
    }

    for chunk in out.chunks_mut(256) {
        // SAFETY: the call writes exactly `chunk.len()` bytes, at most 256,
        // to `chunk`, which is valid for that many.
        if unsafe { getentropy(chunk.as_mut_ptr().cast(), chunk.len()) } != 0 {
            return from_device(out);
        }
    }
    Ok(())
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd"))))]
fn system(out: &mut [u8]) -> io::Result<()> { from_device(out) }

/// `BCryptGenRandom` with the system-preferred generator, which is what the
/// rest of Windows uses.
#[cfg(windows)]
fn system(out: &mut [u8]) -> io::Result<()> {
    const BCRYPT_USE_SYSTEM_PREFERRED_RNG: u32 = 0x0000_0002;

    #[link(name = "bcrypt")]
    unsafe extern "system" {
        fn BCryptGenRandom(algorithm: *mut std::ffi::c_void, buffer: *mut u8, length: u32, flags: u32) -> i32;
    }

    for chunk in out.chunks_mut(u32::MAX as usize) {
        // SAFETY: with the system-preferred flag the algorithm handle must be
        // null; the call writes exactly `chunk.len()` bytes to `chunk`, which
        // is valid for that many and no longer than a u32 can say.
        let status = unsafe { BCryptGenRandom(std::ptr::null_mut(), chunk.as_mut_ptr(), chunk.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        if status < 0 {
            return Err(io::Error::other(format!("BCryptGenRandom failed with status {status:#010x}")));
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn system(_out: &mut [u8]) -> io::Result<()> { Err(io::Error::new(io::ErrorKind::Unsupported, "this platform has no random number generator this crate knows how to reach")) }
