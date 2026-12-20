#![allow(clippy::chunks_exact_to_as_chunks, reason = "mirrors the crate-level allow in src/lib.rs")]
//! The AES that runs where the CPU has no AES instructions is computed
//! without tables, from the cipher's algebra. These tests hold it to the
//! published vectors and to a second implementation written the plain way,
//! straight from FIPS-197, which shares nothing with it.

use ttarchive::crypto::aes::{Aes, AesCtr, AesDecrypt, CbcDecrypt, CbcEncrypt};

fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        })
        .collect()
}

/// FIPS-197 as written: bytes, a table built from the definition, no tricks.
mod textbook {
    fn xtime(b: u8) -> u8 { (b << 1) ^ if b & 0x80 != 0 { 0x1b } else { 0 } }

    fn mul(mut a: u8, mut b: u8) -> u8 {
        let mut product = 0;
        while b != 0 {
            if b & 1 != 0 {
                product ^= a;
            }
            a = xtime(a);
            b >>= 1;
        }
        product
    }

    fn sbox() -> [u8; 256] {
        std::array::from_fn(|x| {
            let x = x as u8;
            let inverse = (1..=255u8).find(|&y| mul(x, y) == 1).unwrap_or(0);
            inverse ^ inverse.rotate_left(1) ^ inverse.rotate_left(2) ^ inverse.rotate_left(3) ^ inverse.rotate_left(4) ^ 0x63
        })
    }

    pub struct Cipher {
        sbox: [u8; 256],
        inverse: [u8; 256],
        keys: Vec<[u8; 16]>,
    }

    impl Cipher {
        pub fn new(key: &[u8]) -> Self {
            let sbox = sbox();
            let mut inverse = [0u8; 256];
            for (x, &s) in sbox.iter().enumerate() {
                inverse[s as usize] = x as u8;
            }

            let nk = key.len() / 4;
            let rounds = nk + 6;
            let mut words: Vec<[u8; 4]> = key.chunks(4).map(|w| w.try_into().unwrap()).collect();
            let mut rcon = 1u8;
            for i in nk..4 * (rounds + 1) {
                let mut temp = words[i - 1];
                if i % nk == 0 {
                    temp.rotate_left(1);
                    temp = temp.map(|b| sbox[b as usize]);
                    temp[0] ^= rcon;
                    rcon = xtime(rcon);
                } else if nk > 6 && i % nk == 4 {
                    temp = temp.map(|b| sbox[b as usize]);
                }
                words.push(std::array::from_fn(|j| words[i - nk][j] ^ temp[j]));
            }
            let keys = words.chunks(4).map(|four| std::array::from_fn(|i| four[i / 4][i % 4])).collect();
            Cipher { sbox, inverse, keys }
        }

        fn add(state: &mut [u8; 16], key: &[u8; 16]) { state.iter_mut().zip(key).for_each(|(s, k)| *s ^= k); }

        fn mix(state: &[u8; 16], by: [u8; 4]) -> [u8; 16] { std::array::from_fn(|i| (0..4).fold(0, |sum, k| sum ^ mul(state[4 * (i / 4) + (i % 4 + k) % 4], by[k]))) }

        pub fn encrypt(&self, block: &mut [u8; 16]) {
            let last = self.keys.len() - 1;
            Self::add(block, &self.keys[0]);
            for round in 1..=last {
                let substituted = block.map(|b| self.sbox[b as usize]);
                let shifted: [u8; 16] = std::array::from_fn(|i| substituted[i % 4 + 4 * ((i / 4 + i % 4) % 4)]);
                *block = if round == last { shifted } else { Self::mix(&shifted, [2, 3, 1, 1]) };
                Self::add(block, &self.keys[round]);
            }
        }

        pub fn decrypt(&self, block: &mut [u8; 16]) {
            let last = self.keys.len() - 1;
            for round in (1..=last).rev() {
                Self::add(block, &self.keys[round]);
                let unmixed = if round == last { *block } else { Self::mix(block, [14, 11, 13, 9]) };
                let unshifted: [u8; 16] = std::array::from_fn(|i| unmixed[i % 4 + 4 * ((i / 4 + 4 - i % 4) % 4)]);
                *block = unshifted.map(|b| self.inverse[b as usize]);
            }
            Self::add(block, &self.keys[0]);
        }
    }
}

#[test]
fn the_portable_cipher_matches_the_fips_197_examples() {
    let plain = unhex("00112233445566778899aabbccddeeff");
    for (key, cipher) in [
        ("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"),
        ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"),
        ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089"),
    ] {
        let key = unhex(key);

        let mut block: [u8; 16] = plain.clone().try_into().unwrap();
        Aes::new(&key).unwrap().encrypt_block_portable(&mut block);
        assert_eq!(block.to_vec(), unhex(cipher), "{} bit key", key.len() * 8);

        AesDecrypt::new(&key).unwrap().decrypt_block_portable(&mut block);
        assert_eq!(block.to_vec(), plain, "{} bit key", key.len() * 8);
    }
}

#[test]
fn the_portable_cipher_agrees_with_one_written_straight_from_the_standard() {
    for key_len in [16usize, 24, 32] {
        for trial in 0..40u64 {
            let key = pattern(key_len, 1000 * key_len as u64 + trial);
            let (forward, backward, reference) = (Aes::new(&key).unwrap(), AesDecrypt::new(&key).unwrap(), textbook::Cipher::new(&key));

            // Blocks go through four at a time, so every position in a batch,
            // a batch that is not full, and blocks that differ all matter.
            for blocks in [1usize, 2, 3, 4, 5, 8, 9] {
                let plain = pattern(16 * blocks, trial * 31 + blocks as u64);

                let mut expected = plain.clone();
                expected.chunks_exact_mut(16).for_each(|b| reference.encrypt(b.try_into().unwrap()));

                let mut sealed = plain.clone();
                forward.encrypt_blocks_portable(&mut sealed);
                assert_eq!(sealed, expected, "{key_len} byte key, encrypting {blocks} blocks");

                let mut one_at_a_time = plain.clone();
                one_at_a_time.chunks_exact_mut(16).for_each(|b| forward.encrypt_block_portable(b.try_into().unwrap()));
                assert_eq!(one_at_a_time, expected, "{key_len} byte key, encrypting {blocks} blocks singly");

                let mut opened = sealed.clone();
                backward.decrypt_blocks_portable(&mut opened);
                assert_eq!(opened, plain, "{key_len} byte key, decrypting {blocks} blocks");

                let mut checked = sealed;
                checked.chunks_exact_mut(16).for_each(|b| reference.decrypt(b.try_into().unwrap()));
                assert_eq!(checked, plain, "the reference does not undo itself");
            }
        }
    }
}

#[test]
fn every_byte_value_goes_through_the_portable_s_box_correctly() {
    // With an all-zero key the first thing that happens to a block is the
    // S-box, so sixteen blocks cover all 256 inputs to it; decryption ends
    // with the inverse S-box in the same way.
    for key_len in [16usize, 32] {
        let key = vec![0u8; key_len];
        let (forward, backward, reference) = (Aes::new(&key).unwrap(), AesDecrypt::new(&key).unwrap(), textbook::Cipher::new(&key));

        let mut blocks: Vec<u8> = (0..=255u8).collect();
        let mut expected = blocks.clone();
        expected.chunks_exact_mut(16).for_each(|b| reference.encrypt(b.try_into().unwrap()));
        forward.encrypt_blocks_portable(&mut blocks);
        assert_eq!(blocks, expected);

        let mut back: Vec<u8> = (0..=255u8).collect();
        let mut expected = back.clone();
        expected.chunks_exact_mut(16).for_each(|b| reference.decrypt(b.try_into().unwrap()));
        backward.decrypt_blocks_portable(&mut back);
        assert_eq!(back, expected);
    }
}

#[test]
fn the_portable_modes_agree_with_the_same_modes_built_from_single_blocks() {
    let key = pattern(32, 77);
    let reference = textbook::Cipher::new(&key);
    let iv: [u8; 16] = pattern(16, 5).try_into().unwrap();

    for len in [0usize, 1, 15, 16, 17, 31, 48, 63, 64, 65, 79, 80, 127, 128, 129, 300, 1000] {
        let plain = pattern(len, len as u64 + 9);

        // Counter mode as WinZip AES runs it: a little-endian counter from 1.
        let mut expected = plain.clone();
        for (index, chunk) in expected.chunks_mut(16).enumerate() {
            let mut stream = (index as u128 + 1).to_le_bytes();
            reference.encrypt(&mut stream);
            chunk.iter_mut().zip(stream).for_each(|(b, s)| *b ^= s);
        }
        for piece in [1usize, 7, 16, 64, 100, 4096] {
            let mut got = plain.clone();
            let mut ctr = AesCtr::portable(&key).unwrap();
            got.chunks_mut(piece).for_each(|c| ctr.apply(c));
            assert_eq!(got, expected, "counter mode over {len} bytes in pieces of {piece}");
        }

        if len % 16 != 0 {
            continue;
        }
        let mut expected = plain.clone();
        let mut chain = iv;
        for block in expected.chunks_exact_mut(16) {
            let block: &mut [u8; 16] = block.try_into().unwrap();
            block.iter_mut().zip(chain).for_each(|(b, m)| *b ^= m);
            reference.encrypt(block);
            chain = *block;
        }
        for piece in [16usize, 32, 48, 64, 80, 4096] {
            let mut sealed = plain.clone();
            let mut encrypt = CbcEncrypt::portable(&key, iv).unwrap();
            sealed.chunks_mut(piece).for_each(|c| encrypt.apply(c));
            assert_eq!(sealed, expected, "cbc encryption of {len} bytes in pieces of {piece}");

            let mut decrypt = CbcDecrypt::portable(&key, iv).unwrap();
            sealed.chunks_mut(piece).for_each(|c| decrypt.apply(c));
            assert_eq!(sealed, plain, "cbc decryption of {len} bytes in pieces of {piece}");
        }
    }
}
