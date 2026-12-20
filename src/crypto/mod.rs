pub mod aes;
pub(crate) mod aes_ct;
pub(crate) mod aes_ni;
pub mod hmac;
pub mod md5;
pub(crate) mod random;
pub mod sevenz_aes;
pub mod sha1;
pub mod sha256;
pub mod sha512;
pub mod sha_ni;
pub(crate) mod stream;
pub(crate) mod winzip_aes;
pub mod zipcrypto;

use std::fmt;

pub use winzip_aes::{AesExtra, Strength};

/// Which encryption scheme to use when writing with a password.
///
/// The AES ones mean WinZip AES in a ZIP and 7zAES in a 7z.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Encryption {
    /// AES with a 256-bit key. The default, and the only scheme 7z defines.
    #[default]
    Aes256,
    /// AES with a 192-bit key. ZIP only.
    Aes192,
    /// AES with a 128-bit key. ZIP only.
    Aes128,
    /// ZIP's original encryption. Broken; use it only for readers that accept
    /// nothing else.
    ZipCrypto,
}

impl Encryption {
    /// The AES key length, or `None` for ZipCrypto.
    pub fn strength(self) -> Option<Strength> {
        match self {
            Encryption::Aes256 => Some(Strength::Aes256),
            Encryption::Aes192 => Some(Strength::Aes192),
            Encryption::Aes128 => Some(Strength::Aes128),
            Encryption::ZipCrypto => None,
        }
    }

    /// How many extra bytes this scheme adds to each entry.
    pub fn overhead(self) -> u64 {
        match self.strength() {
            Some(s) => winzip_aes::overhead(s),
            None => zipcrypto::HEADER_LEN as u64,
        }
    }

    /// The ZIP version a reader needs to handle this scheme.
    pub fn version_needed(self) -> u16 {
        match self {
            Encryption::ZipCrypto => 20,
            _ => 51,
        }
    }
}

/// A password, kept out of logs and panic messages.
///
/// Its `Debug` prints a placeholder instead of the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Password(Vec<u8>);

impl Password {
    /// Build a password from any bytes.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Self { Password(bytes.into()) }

    /// The password's bytes.
    pub fn as_bytes(&self) -> &[u8] { &self.0 }

    /// Whether the password is empty, which counts as no password.
    pub fn is_empty(&self) -> bool { self.0.is_empty() }
}

impl From<&str> for Password {
    fn from(s: &str) -> Self { Password(s.as_bytes().to_vec()) }
}

impl From<String> for Password {
    fn from(s: String) -> Self { Password(s.into_bytes()) }
}

impl Drop for Password {
    fn drop(&mut self) { self.0.wipe(); }
}

/// Overwrite every element of `slice` with `zero`, in a way the compiler may
/// not leave out.
///
/// An ordinary assignment to memory that is about to be freed is a dead
/// store, and optimisers remove dead stores. A volatile write is one they
/// must perform, and the fence keeps them from reordering it past the free.
fn wipe_slice<T: Copy>(slice: &mut [T], zero: T) {
    for item in slice.iter_mut() {
        // SAFETY: `item` is a valid, aligned, exclusive reference, and `T`
        // is `Copy`, so overwriting it drops nothing.
        unsafe { std::ptr::write_volatile(item, zero) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Something that can be overwritten with zeros where it lies.
pub trait Wipe {
    /// Overwrite the value with zeros. What it holds afterwards is still a
    /// valid value of its type, of the same length.
    fn wipe(&mut self);
}

impl<const N: usize> Wipe for [u8; N] {
    fn wipe(&mut self) { wipe_slice(self, 0); }
}

impl<const N: usize> Wipe for [u32; N] {
    fn wipe(&mut self) { wipe_slice(self, 0); }
}

impl<const N: usize> Wipe for [u64; N] {
    fn wipe(&mut self) { wipe_slice(self, 0); }
}

impl Wipe for Vec<u8> {
    /// The bytes in use and the spare room after them, which can hold what
    /// the vector held before it was last shortened.
    fn wipe(&mut self) {
        wipe_slice(self.as_mut_slice(), 0);
        wipe_slice(self.spare_capacity_mut(), std::mem::MaybeUninit::new(0));
    }
}

/// A secret that is overwritten with zeros when it is dropped.
///
/// For keys, and for anything a key can be worked out from: derived key
/// material, the hash states HMAC keeps, a password re-encoded for a format.
/// Without this they stay in freed memory until something else happens to
/// be written there, to be found in a core dump, a swap file, or by a bug
/// that reads what it should not.
///
/// It guards the copy it holds. A value that is copied out of it, or that
/// the compiler kept in a register or spilled elsewhere on the stack, is
/// beyond its reach.
#[derive(Clone, Default)]
#[repr(transparent)]
pub struct Secret<T: Wipe>(T);

impl<T: Wipe> Secret<T> {
    /// Take charge of `value`.
    pub fn new(value: T) -> Self { Secret(value) }
}

impl<T: Wipe> std::ops::Deref for Secret<T> {
    type Target = T;

    fn deref(&self) -> &T { &self.0 }
}

impl<T: Wipe> std::ops::DerefMut for Secret<T> {
    fn deref_mut(&mut self) -> &mut T { &mut self.0 }
}

impl<T: Wipe> Drop for Secret<T> {
    fn drop(&mut self) { self.0.wipe(); }
}

impl<T: Wipe> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str("Secret(redacted)") }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { write!(f, "Password({} bytes, redacted)", self.0.len()) }
}
