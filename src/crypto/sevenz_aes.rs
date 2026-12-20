use std::io::Read;

use crate::crypto::Password;
use crate::crypto::aes::{BLOCK_SIZE, CbcDecrypt};
use crate::crypto::sha256::Sha256;
use crate::utils::error::{Error, Result, Unsupported};

pub const MAX_FIELD: usize = 16;

const CYCLES_LITERAL: u8 = 0x3F;

pub const MAX_CYCLES: u8 = 24;

const CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Properties {
    pub cycles: u8,
    pub salt: Vec<u8>,
    pub iv: [u8; BLOCK_SIZE],
}

impl Properties {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let short = || Error::malformed("7zAES coder properties end before the salt and IV they declare");

        let (&flags, rest) = bytes.split_first().ok_or_else(short)?;
        let cycles = flags & 0x3F;
        if cycles > MAX_CYCLES && cycles != CYCLES_LITERAL {
            return Err(Error::Unsupported(Unsupported::Other("7zAES key derivation of more than 2^24 rounds, which 7-Zip refuses as well")));
        }

        if flags & 0xC0 == 0 {
            return Ok(Properties { cycles, salt: Vec::new(), iv: [0; BLOCK_SIZE] });
        }

        let (&sizes, rest) = rest.split_first().ok_or_else(short)?;
        let salt_len = ((flags >> 7) & 1) as usize + (sizes >> 4) as usize;
        let iv_len = ((flags >> 6) & 1) as usize + (sizes & 0x0F) as usize;

        if salt_len > MAX_FIELD || iv_len > MAX_FIELD {
            return Err(Error::malformed(format!("7zAES coder declares a {salt_len} byte salt and a {iv_len} byte IV; neither may pass {MAX_FIELD}")));
        }
        if rest.len() < salt_len + iv_len {
            return Err(short());
        }

        let mut iv = [0u8; BLOCK_SIZE];
        iv[..iv_len].copy_from_slice(&rest[salt_len..salt_len + iv_len]);

        Ok(Properties { cycles, salt: rest[..salt_len].to_vec(), iv })
    }

    pub fn key(&self, password: &Password) -> [u8; 32] { derive_key(password, &self.salt, self.cycles) }
}

pub fn derive_key(password: &Password, salt: &[u8], cycles: u8) -> [u8; 32] {
    let mut key = [0u8; 32];
    derive_key_into(password, salt, cycles, &mut key);
    key
}

/// Derive the key straight into `key`, so that a caller who keeps it
/// somewhere it will be wiped has no second copy to answer for.
fn derive_key_into(password: &Password, salt: &[u8], cycles: u8, key: &mut [u8; 32]) {
    use crate::crypto::Wipe;

    let password = crate::crypto::Secret::new(utf16le(password));

    if cycles == CYCLES_LITERAL {
        key.fill(0);
        for (slot, &byte) in key.iter_mut().zip(salt.iter().chain(password.iter())) {
            *slot = byte;
        }
        return;
    }

    let mut sha = Sha256::new();
    for counter in 0..1u64 << cycles {
        sha.update(salt);
        sha.update(&password);
        sha.update(&counter.to_le_bytes());
    }

    let mut digest = sha.finish();
    key.copy_from_slice(&digest);
    digest.wipe();
}

/// The keys one password has been stretched into, kept for as long as an
/// archive is being read or written.
///
/// Stretching a password takes 2^19 rounds of SHA-256 by default, a tenth
/// of a second or more, and depends only on the password, the salt and the
/// round count. 7-Zip writes one salt for a whole archive, so every folder
/// and the header share a key; deriving it once per folder instead costs
/// that tenth of a second hundreds of times over.
pub struct Keys {
    password: Password,
    derived: std::sync::Mutex<Vec<std::sync::Arc<Derived>>>,
}

struct Derived {
    salt: Vec<u8>,
    cycles: u8,
    key: std::sync::OnceLock<Box<Key>>,
}

type Key = crate::crypto::Secret<[u8; 32]>;

/// A key held by [`Keys`], lent out without being copied.
///
/// The key stays in the one allocation it was derived into, which is wiped
/// when the last holder lets go. Reading it through this handle leaves no
/// copy of it on the stack for nobody to wipe.
#[derive(Clone)]
pub struct KeptKey(std::sync::Arc<Derived>);

impl std::ops::Deref for KeptKey {
    type Target = [u8];

    fn deref(&self) -> &[u8] { &self.0.key.get().expect("a handle is made only once its key is derived")[..] }
}

impl PartialEq for KeptKey {
    fn eq(&self, other: &Self) -> bool { **self == **other }
}

impl PartialEq<[u8; 32]> for KeptKey {
    fn eq(&self, other: &[u8; 32]) -> bool { **self == other[..] }
}

impl std::fmt::Debug for KeptKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("KeptKey(redacted)") }
}

impl Keys {
    /// How many keys are kept. An archive whose folders each bring a salt
    /// of their own gains nothing from more, and could otherwise make the
    /// list as long as it has folders.
    const KEPT: usize = 32;

    pub fn new(password: Password) -> Self { Keys { password, derived: std::sync::Mutex::new(Vec::new()) } }

    pub fn password(&self) -> &Password { &self.password }

    /// The key for these properties, derived the first time it is asked for.
    ///
    /// Threads asking for the same key wait for the one deriving it. Threads
    /// asking for different keys do not wait for each other.
    pub fn key(&self, properties: &Properties) -> KeptKey {
        let entry = {
            let mut derived = self.derived.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            match derived.iter().find(|known| known.cycles == properties.cycles && known.salt == properties.salt) {
                Some(known) => known.clone(),
                None => {
                    if derived.len() == Self::KEPT {
                        derived.remove(0);
                    }
                    let fresh = std::sync::Arc::new(Derived { salt: properties.salt.clone(), cycles: properties.cycles, key: std::sync::OnceLock::new() });
                    derived.push(fresh.clone());
                    fresh
                }
            }
        };

        entry.key.get_or_init(|| {
            let mut key = Box::new(Key::default());
            derive_key_into(&self.password, &entry.salt, entry.cycles, &mut key);
            key
        });
        KeptKey(entry)
    }
}

impl std::fmt::Debug for Keys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Keys").finish_non_exhaustive() }
}

fn utf16le(password: &Password) -> Vec<u8> { String::from_utf8_lossy(password.as_bytes()).encode_utf16().flat_map(u16::to_le_bytes).collect() }

impl Properties {
    /// Properties with a fresh salt and IV from the system's generator.
    ///
    /// Fails if that generator cannot be read: a salt that is not random
    /// would defeat the point of having one.
    pub fn generate(cycles: u8) -> Result<Self> {
        let mut salt = vec![0u8; 8];
        crate::crypto::random::try_fill(&mut salt)?;
        Properties::with_salt(cycles, salt)
    }

    /// Properties with a salt already chosen and a fresh IV.
    ///
    /// One salt for a whole archive means one key for it, which is what
    /// lets a reader derive that key once. The IV is what must differ from
    /// folder to folder, and does.
    pub fn with_salt(cycles: u8, salt: Vec<u8>) -> Result<Self> {
        let mut iv = [0u8; BLOCK_SIZE];
        crate::crypto::random::try_fill(&mut iv[..8])?;
        Ok(Properties { cycles: cycles & 0x3F, salt, iv })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let salt_len = self.salt.len();
        let iv_len = BLOCK_SIZE;

        let salt_high = (salt_len > 0x0F) as u8;
        let iv_high = (iv_len > 0x0F) as u8;

        let mut out = Vec::with_capacity(2 + salt_len + iv_len);
        out.push(self.cycles | (salt_high << 7) | (iv_high << 6));
        out.push(((salt_len as u8 - salt_high) << 4) | (iv_len as u8 - iv_high));
        out.extend_from_slice(&self.salt);
        out.extend_from_slice(&self.iv);
        out
    }
}

pub use crate::crypto::aes::CbcEncrypt;

pub fn cbc_encrypt(plain: &[u8], key: &[u8], iv: [u8; BLOCK_SIZE]) -> Result<Vec<u8>> {
    let mut cipher = CbcEncrypt::new(key, iv).ok_or_else(|| Error::malformed(format!("7zAES was handed a {} byte key", key.len())))?;

    let mut out = plain.to_vec();
    out.resize(plain.len().div_ceil(BLOCK_SIZE).max(1) * BLOCK_SIZE, 0);
    cipher.apply(&mut out);
    Ok(out)
}

/// Decrypt AES-CBC, returning every byte the blocks hold.
///
/// Nothing is stripped. 7z pads the last block with zeros and records the real
/// size elsewhere, so the caller applies it. Use [`cbc_decrypt_pkcs7`] for data
/// that carries PKCS#7 padding.
pub fn cbc_decrypt(data: &[u8], key: &[u8], iv: [u8; BLOCK_SIZE]) -> Result<Vec<u8>> {
    if !data.len().is_multiple_of(BLOCK_SIZE) {
        return Err(Error::malformed(format!("AES-CBC was handed {} bytes, which is not whole blocks", data.len())));
    }

    let mut cipher = CbcDecrypt::new(key, iv).ok_or_else(|| Error::malformed(format!("7zAES was handed a {} byte key", key.len())))?;
    let mut out = data.to_vec();
    cipher.apply(&mut out);
    Ok(out)
}

/// Decrypt AES-CBC and remove the PKCS#7 padding its last block carries.
///
/// Fails when the padding byte is zero, longer than a block, or not repeated as
/// many times as it claims, which is the usual sign of a wrong key.
pub fn cbc_decrypt_pkcs7(data: &[u8], key: &[u8], iv: [u8; BLOCK_SIZE]) -> Result<Vec<u8>> {
    let mut plain = cbc_decrypt(data, key, iv)?;

    let padding = *plain.last().ok_or_else(|| Error::malformed("AES-CBC with PKCS#7 padding cannot be empty"))? as usize;
    if padding == 0 || padding > BLOCK_SIZE || padding > plain.len() {
        return Err(Error::malformed(format!("PKCS#7 padding claims {padding} bytes")));
    }
    if plain[plain.len() - padding..].iter().any(|&byte| byte as usize != padding) {
        return Err(Error::malformed("PKCS#7 padding is not the same byte throughout"));
    }

    plain.truncate(plain.len() - padding);
    Ok(plain)
}

/// Encrypt AES-CBC with PKCS#7 padding, which [`cbc_decrypt_pkcs7`] undoes.
///
/// As the scheme requires, a whole block of padding is added when the input
/// already fills its last block.
pub fn cbc_encrypt_pkcs7(plain: &[u8], key: &[u8], iv: [u8; BLOCK_SIZE]) -> Result<Vec<u8>> {
    let padding = BLOCK_SIZE - (plain.len() % BLOCK_SIZE);
    let mut padded = Vec::with_capacity(plain.len() + padding);
    padded.extend_from_slice(plain);
    padded.resize(plain.len() + padding, padding as u8);

    cbc_encrypt(&padded, key, iv)
}

pub struct CbcDecryptReader<R> {
    inner: R,
    cipher: CbcDecrypt,
    buffer: Vec<u8>,
    at: usize,
    filled: usize,
    done: bool,
}

impl<R: Read> CbcDecryptReader<R> {
    pub fn new(inner: R, key: &[u8], iv: [u8; BLOCK_SIZE]) -> Result<Self> {
        let cipher = CbcDecrypt::new(key, iv).ok_or_else(|| Error::malformed(format!("7zAES was handed a {} byte key", key.len())))?;
        Ok(CbcDecryptReader { inner, cipher, buffer: vec![0u8; CHUNK], at: 0, filled: 0, done: false })
    }

    pub fn is_hardware_accelerated(&self) -> bool { self.cipher.is_hardware_accelerated() }

    fn next_chunk(&mut self) -> std::io::Result<()> {
        let mut got = 0usize;
        while got < self.buffer.len() {
            match self.inner.read(&mut self.buffer[got..])? {
                0 => break,
                n => got += n,
            }
        }

        if got == 0 {
            self.done = true;
            self.filled = 0;
            return Ok(());
        }
        if !got.is_multiple_of(BLOCK_SIZE) {
            return Err(Error::malformed(format!("7zAES stream ends {} bytes into a {BLOCK_SIZE} byte block", got % BLOCK_SIZE)).into());
        }

        self.cipher.apply(&mut self.buffer[..got]);
        self.at = 0;
        self.filled = got;
        Ok(())
    }
}

impl<R: Read> Read for CbcDecryptReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        if self.at == self.filled {
            if self.done {
                return Ok(0);
            }
            self.next_chunk()?;
            if self.filled == 0 {
                return Ok(0);
            }
        }

        let take = (self.filled - self.at).min(buf.len());
        buf[..take].copy_from_slice(&self.buffer[self.at..self.at + take]);
        self.at += take;
        Ok(take)
    }
}
