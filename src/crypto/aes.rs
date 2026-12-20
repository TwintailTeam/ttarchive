use crate::crypto::Wipe;
use crate::crypto::aes_ct::{self, BATCH_BYTES};

pub const BLOCK_SIZE: usize = 16;

/// The round constants of the key schedule: successive powers of two in the
/// field, indexed by round, which is no secret.
const RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
const fn xtime(b: u8) -> u8 { (b << 1) ^ (((b >> 7) & 1) * 0x1b) }

/// Multiply a key byte by a small constant in the field. The loop and its
/// branch follow the constant, never the byte.
#[inline]
const fn mul(a: u8, b: u8) -> u8 {
    let (mut a, mut b, mut product) = (a, b, 0u8);
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    product
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeySize {
    Aes128,
    Aes192,
    Aes256,
}

impl KeySize {
    pub fn key_len(self) -> usize {
        match self {
            KeySize::Aes128 => 16,
            KeySize::Aes192 => 24,
            KeySize::Aes256 => 32,
        }
    }

    pub fn rounds(self) -> usize {
        match self {
            KeySize::Aes128 => 10,
            KeySize::Aes192 => 12,
            KeySize::Aes256 => 14,
        }
    }

    pub fn from_key_len(len: usize) -> Option<Self> {
        match len {
            16 => Some(KeySize::Aes128),
            24 => Some(KeySize::Aes192),
            32 => Some(KeySize::Aes256),
            _ => None,
        }
    }
}

/// Apply `cipher` to each whole block of `data`, a batch at a time. A last
/// batch that is short is padded out, worked on, and only its real blocks
/// copied back.
fn in_batches(data: &mut [u8], cipher: impl Fn(&mut [u8; BATCH_BYTES])) {
    debug_assert_eq!(data.len() % BLOCK_SIZE, 0);

    for chunk in data.chunks_mut(BATCH_BYTES) {
        match <&mut [u8; BATCH_BYTES]>::try_from(&mut *chunk) {
            Ok(batch) => cipher(batch),
            Err(_) => {
                let mut batch = [0u8; BATCH_BYTES];
                batch[..chunk.len()].copy_from_slice(chunk);
                cipher(&mut batch);
                chunk.copy_from_slice(&batch[..chunk.len()]);
            }
        }
    }
}

/// AES encryption under one key.
///
/// Uses the CPU's AES instructions where it has them. Where it has none,
/// the cipher is computed without tables, in time that does not depend on
/// the key or the data.
pub struct Aes {
    round_keys: Box<[u8; 240]>,
    rounds: usize,
    sliced: Box<aes_ct::Schedule>,
}

/// The round keys are the key, spread out. The bit-sliced copy wipes itself.
impl Drop for Aes {
    fn drop(&mut self) { self.round_keys.wipe(); }
}

impl Aes {
    pub fn new(key: &[u8]) -> Option<Self> {
        let size = KeySize::from_key_len(key.len())?;
        let rounds = size.rounds();
        let nk = key.len() / 4;
        let total_words = 4 * (rounds + 1);

        // The schedule is built where it will stay. A struct that held it
        // inline would leave a copy behind every time it was moved, and only
        // the last of those would ever be wiped.
        let mut round_keys = Box::new([0u8; 240]);
        round_keys[..key.len()].copy_from_slice(key);

        for i in nk..total_words {
            let mut temp = [round_keys[(i - 1) * 4], round_keys[(i - 1) * 4 + 1], round_keys[(i - 1) * 4 + 2], round_keys[(i - 1) * 4 + 3]];

            if i % nk == 0 {
                temp.rotate_left(1);
                temp = aes_ct::sub_word(temp);
                temp[0] ^= RCON[i / nk];
            } else if nk > 6 && i % nk == 4 {
                temp = aes_ct::sub_word(temp);
            }

            for j in 0..4 {
                round_keys[i * 4 + j] = round_keys[(i - nk) * 4 + j] ^ temp[j];
            }
        }

        // Nearly a kilobyte, and unused where the CPU does the work, so it
        // is kept out of line.
        let sliced = aes_ct::Schedule::boxed(&round_keys, rounds);
        Some(Aes { round_keys, rounds, sliced })
    }

    pub fn rounds(&self) -> usize { self.rounds }

    pub fn round_key_bytes(&self) -> &[u8; 240] { &self.round_keys }

    /// Encrypt one block, with the CPU's AES instructions where it has them.
    pub fn encrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
        if crate::crypto::aes_ni::available() {
            crate::crypto::aes_ni::encrypt_block(&self.round_keys, self.rounds, block);
            return;
        }
        self.encrypt_block_portable(block);
    }

    /// Encrypt one block without the CPU's AES instructions, whether or not
    /// it has them. This is what runs where there are none, and what the
    /// hardware paths are checked against.
    pub fn encrypt_block_portable(&self, block: &mut [u8; BLOCK_SIZE]) { self.encrypt_blocks_portable(block) }

    /// Encrypt whole blocks, each on its own, without the CPU's AES
    /// instructions. The portable code works on four blocks at once, so
    /// several blocks in one call cost little more than one.
    pub fn encrypt_blocks_portable(&self, data: &mut [u8]) { in_batches(data, |batch| self.sliced.encrypt(batch)) }
}

/// AES decryption under one key. See [`Aes`].
pub struct AesDecrypt {
    round_keys: Box<[u8; 240]>,
    rounds: usize,
    sliced: Box<aes_ct::Schedule>,
}

impl Drop for AesDecrypt {
    fn drop(&mut self) { self.round_keys.wipe(); }
}

impl AesDecrypt {
    pub fn new(key: &[u8]) -> Option<Self> {
        let forward = Aes::new(key)?;
        let rounds = forward.rounds();
        let mut round_keys = Box::new([0u8; 240]);
        round_keys.copy_from_slice(forward.round_key_bytes());

        for round in 1..rounds {
            for column in 0..4 {
                let at = (round * 4 + column) * 4;
                let word = inv_mix_column(u32::from_le_bytes([round_keys[at], round_keys[at + 1], round_keys[at + 2], round_keys[at + 3]]));
                round_keys[at..at + 4].copy_from_slice(&word.to_le_bytes());
            }
        }

        let sliced = forward.sliced.clone();
        Some(AesDecrypt { round_keys, rounds, sliced })
    }

    pub fn rounds(&self) -> usize { self.rounds }

    /// The schedule of the equivalent inverse cipher: the encryption keys
    /// with every round but the first and last passed through InvMixColumns.
    /// It is what the CPU's decryption instructions want; the portable code
    /// runs the plain inverse cipher off the encryption keys.
    pub fn round_key_bytes(&self) -> &[u8; 240] { &self.round_keys }

    /// Decrypt one block, with the CPU's AES instructions where it has them.
    pub fn decrypt_block(&self, block: &mut [u8; BLOCK_SIZE]) {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
        if crate::crypto::aes_ni::available() {
            crate::crypto::aes_ni::decrypt_block(&self.round_keys, self.rounds, block);
            return;
        }
        self.decrypt_block_portable(block);
    }

    /// Decrypt one block without the CPU's AES instructions.
    pub fn decrypt_block_portable(&self, block: &mut [u8; BLOCK_SIZE]) { self.decrypt_blocks_portable(block) }

    /// Decrypt whole blocks, each on its own, without the CPU's AES
    /// instructions.
    pub fn decrypt_blocks_portable(&self, data: &mut [u8]) { in_batches(data, |batch| self.sliced.decrypt(batch)) }
}

#[inline]
fn inv_mix_column(word: u32) -> u32 {
    let b = word.to_le_bytes();
    u32::from_le_bytes([mul(b[0], 14) ^ mul(b[1], 11) ^ mul(b[2], 13) ^ mul(b[3], 9), mul(b[0], 9) ^ mul(b[1], 14) ^ mul(b[2], 11) ^ mul(b[3], 13), mul(b[0], 13) ^ mul(b[1], 9) ^ mul(b[2], 14) ^ mul(b[3], 11), mul(b[0], 11) ^ mul(b[1], 13) ^ mul(b[2], 9) ^ mul(b[3], 14)])
}

pub struct AesCtr {
    backend: Backend,
    counter: u128,
    keystream: [u8; BLOCK_SIZE],
    used: usize,
}

enum Backend {
    Software(Aes),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    Hardware(crate::crypto::aes_ni::AesNi),
}

/// Keystream not yet used is as secret as the data it will cover.
impl Drop for AesCtr {
    fn drop(&mut self) { self.keystream.wipe(); }
}

impl AesCtr {
    pub fn new(key: &[u8]) -> Option<Self> {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
        if let Some(hardware) = crate::crypto::aes_ni::AesNi::new(key) {
            return Some(AesCtr { backend: Backend::Hardware(hardware), counter: 1, keystream: [0u8; BLOCK_SIZE], used: BLOCK_SIZE });
        }

        Self::portable(key)
    }

    /// Counter mode without the CPU's AES instructions, whether or not it
    /// has them.
    pub fn portable(key: &[u8]) -> Option<Self> { Some(AesCtr { backend: Backend::Software(Aes::new(key)?), counter: 1, keystream: [0u8; BLOCK_SIZE], used: BLOCK_SIZE }) }

    pub fn is_hardware_accelerated(&self) -> bool {
        match self.backend {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
            Backend::Hardware(_) => true,
            Backend::Software(_) => false,
        }
    }

    fn fill_one(&mut self) {
        let value = self.counter.to_le_bytes();
        self.counter = self.counter.wrapping_add(1);

        match &self.backend {
            Backend::Software(cipher) => {
                self.keystream = value;
                cipher.encrypt_block_portable(&mut self.keystream);
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
            Backend::Hardware(cipher) => {
                cipher.keystream(self.counter.wrapping_sub(1), 1, &mut self.keystream);
            }
        }
        self.used = 0;
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        let mut offset = 0;

        while self.used < BLOCK_SIZE && offset < data.len() {
            data[offset] ^= self.keystream[self.used];
            self.used += 1;
            offset += 1;
        }

        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
        if let Backend::Hardware(cipher) = &self.backend {
            use crate::crypto::aes_ni::{LANES, STRIDE};

            let mut stream = [0u8; STRIDE];
            while data.len() - offset >= STRIDE {
                cipher.keystream(self.counter, LANES, &mut stream);
                self.counter = self.counter.wrapping_add(LANES as u128);

                let chunk = &mut data[offset..offset + STRIDE];
                for (byte, key) in chunk.iter_mut().zip(stream.iter()) {
                    *byte ^= key;
                }
                offset += STRIDE;
            }
        }

        match &self.backend {
            Backend::Software(cipher) => {
                while data.len() - offset >= BLOCK_SIZE {
                    let blocks = ((data.len() - offset) / BLOCK_SIZE).min(aes_ct::BATCH);
                    let mut stream = [0u8; BATCH_BYTES];
                    for (index, block) in stream.chunks_exact_mut(BLOCK_SIZE).take(blocks).enumerate() {
                        block.copy_from_slice(&self.counter.wrapping_add(index as u128).to_le_bytes());
                    }
                    self.counter = self.counter.wrapping_add(blocks as u128);
                    cipher.encrypt_blocks_portable(&mut stream[..blocks * BLOCK_SIZE]);

                    let chunk = &mut data[offset..offset + blocks * BLOCK_SIZE];
                    for (byte, key) in chunk.iter_mut().zip(stream.iter()) {
                        *byte ^= key;
                    }
                    offset += blocks * BLOCK_SIZE;
                }
            }
            #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
            Backend::Hardware(_) => {}
        }

        while offset < data.len() {
            if self.used == BLOCK_SIZE {
                self.fill_one();
            }
            data[offset] ^= self.keystream[self.used];
            self.used += 1;
            offset += 1;
        }
    }
}

pub struct CbcDecrypt {
    backend: CbcBackend,
    chain: [u8; BLOCK_SIZE],
}

enum CbcBackend {
    Software(AesDecrypt),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    Hardware(crate::crypto::aes_ni::AesNiDecrypt),
}

impl CbcDecrypt {
    pub fn new(key: &[u8], iv: [u8; BLOCK_SIZE]) -> Option<Self> {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
        if let Some(hardware) = crate::crypto::aes_ni::AesNiDecrypt::new(key) {
            return Some(CbcDecrypt { backend: CbcBackend::Hardware(hardware), chain: iv });
        }

        Self::portable(key, iv)
    }

    /// CBC decryption without the CPU's AES instructions.
    pub fn portable(key: &[u8], iv: [u8; BLOCK_SIZE]) -> Option<Self> { Some(CbcDecrypt { backend: CbcBackend::Software(AesDecrypt::new(key)?), chain: iv }) }

    pub fn is_hardware_accelerated(&self) -> bool {
        match self.backend {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
            CbcBackend::Hardware(_) => true,
            CbcBackend::Software(_) => false,
        }
    }

    pub fn apply(&mut self, data: &mut [u8]) {
        debug_assert_eq!(data.len() % BLOCK_SIZE, 0);

        match &self.backend {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
            CbcBackend::Hardware(cipher) => cipher.cbc(&mut self.chain, data),
            CbcBackend::Software(cipher) => {
                // Decryption of one block does not wait on the one before,
                // only the mask applied afterwards does, so a batch is
                // decrypted together and then masked with its ciphertext.
                for chunk in data.chunks_mut(BATCH_BYTES) {
                    let mut masks = [0u8; BLOCK_SIZE + BATCH_BYTES];
                    masks[..BLOCK_SIZE].copy_from_slice(&self.chain);
                    masks[BLOCK_SIZE..BLOCK_SIZE + chunk.len()].copy_from_slice(chunk);

                    cipher.decrypt_blocks_portable(chunk);
                    for (byte, mask) in chunk.iter_mut().zip(masks.iter()) {
                        *byte ^= mask;
                    }
                    self.chain.copy_from_slice(&masks[chunk.len()..chunk.len() + BLOCK_SIZE]);
                }
            }
        }
    }
}

/// AES in CBC mode, encrypting whole blocks in place.
///
/// Each block is chained to the one before, so encryption cannot be spread
/// over several blocks at once the way decryption can. The state carries
/// from one call to the next, so data may be fed in pieces of whole blocks.
pub struct CbcEncrypt {
    backend: CbcEncryptBackend,
    chain: [u8; BLOCK_SIZE],
}

enum CbcEncryptBackend {
    Software(Aes),
    #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
    Hardware(crate::crypto::aes_ni::AesNi),
}

impl CbcEncrypt {
    pub fn new(key: &[u8], iv: [u8; BLOCK_SIZE]) -> Option<Self> {
        #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
        if let Some(hardware) = crate::crypto::aes_ni::AesNi::new(key) {
            return Some(CbcEncrypt { backend: CbcEncryptBackend::Hardware(hardware), chain: iv });
        }

        Self::portable(key, iv)
    }

    /// CBC encryption without the CPU's AES instructions.
    pub fn portable(key: &[u8], iv: [u8; BLOCK_SIZE]) -> Option<Self> { Some(CbcEncrypt { backend: CbcEncryptBackend::Software(Aes::new(key)?), chain: iv }) }

    pub fn is_hardware_accelerated(&self) -> bool {
        match self.backend {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
            CbcEncryptBackend::Hardware(_) => true,
            CbcEncryptBackend::Software(_) => false,
        }
    }

    /// Encrypt `data`, which must be whole blocks, where it lies.
    pub fn apply(&mut self, data: &mut [u8]) {
        debug_assert_eq!(data.len() % BLOCK_SIZE, 0);

        match &self.backend {
            #[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
            CbcEncryptBackend::Hardware(cipher) => cipher.cbc_encrypt(&mut self.chain, data),
            CbcEncryptBackend::Software(cipher) => {
                for block in data.chunks_exact_mut(BLOCK_SIZE) {
                    for (byte, previous) in block.iter_mut().zip(self.chain.iter()) {
                        *byte ^= previous;
                    }
                    let block: &mut [u8; BLOCK_SIZE] = block.try_into().expect("whole block");
                    cipher.encrypt_block_portable(block);
                    self.chain = *block;
                }
            }
        }
    }
}
