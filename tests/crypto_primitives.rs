#![allow(clippy::chunks_exact_to_as_chunks, reason = "mirrors the crate-level allow in src/lib.rs")]
use ttarchive::crypto::aes::{Aes, AesCtr, AesDecrypt};
use ttarchive::crypto::hmac::{constant_time_eq, hmac_sha1, pbkdf2_sha1};
use ttarchive::crypto::sevenz_aes::{self, Properties};
use ttarchive::crypto::sha1;
use ttarchive::crypto::zipcrypto::ZipCrypto;

fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

fn unhex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }

#[test]
fn sha1_known_vectors() {
    assert_eq!(hex(&sha1::digest(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(hex(&sha1::digest(b"abc")), "a9993e364706816aba3e25717850c26c9cd0d89d");
    assert_eq!(hex(&sha1::digest(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")), "84983e441c3bd26ebaae4aa1f95129e5e54670f1");
    let million = vec![b'a'; 1_000_000];
    assert_eq!(hex(&sha1::digest(&million)), "34aa973cd4c4daa4f61eeb2bdbad27316534016f");
}

#[test]
fn sha1_streaming_matches_one_shot() {
    let data: Vec<u8> = (0..1000).map(|i| (i % 251) as u8).collect();
    let expected = sha1::digest(&data);

    for chunk in [1usize, 7, 63, 64, 65, 128] {
        let mut h = sha1::Sha1::new();
        for piece in data.chunks(chunk) {
            h.update(piece);
        }
        assert_eq!(h.finish(), expected, "chunk size {chunk}");
    }
}

#[test]
fn hmac_sha1_known_vectors() {
    assert_eq!(hex(&hmac_sha1(&[0x0b; 20], b"Hi There")), "b617318655057264e28bc0b6fb378c8ef146be00");
    assert_eq!(hex(&hmac_sha1(b"Jefe", b"what do ya want for nothing?")), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
    assert_eq!(hex(&hmac_sha1(&[0xaa; 20], &[0xdd; 50])), "125d7342b9ac11cd91a39af48aa17b4f63f175d3");
    assert_eq!(hex(&hmac_sha1(&[0xaa; 80], b"Test Using Larger Than Block-Size Key - Hash Key First")), "aa4ae5e15272d00e95705637ce8a3b55ed402112");
}

#[test]
fn pbkdf2_known_vectors() {
    let mut out = [0u8; 20];

    pbkdf2_sha1(b"password", b"salt", 1, &mut out);
    assert_eq!(hex(&out), "0c60c80f961f0e71f3a9b524af6012062fe037a6");

    pbkdf2_sha1(b"password", b"salt", 2, &mut out);
    assert_eq!(hex(&out), "ea6c014dc72d6f8ccd1ed92ace1d41f0d8de8957");

    pbkdf2_sha1(b"password", b"salt", 4096, &mut out);
    assert_eq!(hex(&out), "4b007901b765489abead49d926f721d065a429c1");

    let mut long = [0u8; 25];
    pbkdf2_sha1(b"passwordPASSWORDpassword", b"saltSALTsaltSALTsaltSALTsaltSALTsalt", 4096, &mut long);
    assert_eq!(hex(&long), "3d2eec4fe41c849b80c8d83662c0e44a8b291a964cf2f07038");

    let mut short = [0u8; 16];
    pbkdf2_sha1(b"pass\0word", b"sa\0lt", 4096, &mut short);
    assert_eq!(hex(&short), "56fa6aa75548099dcc37d7f03425e0c3");
}

#[test]
fn pbkdf2_matches_its_definition_in_terms_of_hmac() {
    // The definition, with nothing cached: each round is a whole HMAC.
    fn by_definition(password: &[u8], salt: &[u8], iterations: u32, len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for index in 1u32.. {
            if out.len() >= len {
                break;
            }
            let mut u = hmac_sha1(password, &[salt, &index.to_be_bytes()].concat());
            let mut block = u;
            for _ in 1..iterations {
                u = hmac_sha1(password, &u);
                block.iter_mut().zip(u).for_each(|(sum, byte)| *sum ^= byte);
            }
            out.extend_from_slice(&block);
        }
        out.truncate(len);
        out
    }

    let material: Vec<u8> = (0..300u32).map(|i| (i * 131 + 7) as u8).collect();
    for password_len in [0usize, 1, 20, 63, 64, 65, 200] {
        for (salt_len, iterations, len) in [(0usize, 1u32, 20usize), (8, 2, 19), (16, 3, 21), (16, 50, 66), (40, 7, 100), (12, 1000, 34)] {
            let (password, salt) = (&material[..password_len], &material[100..100 + salt_len]);
            let mut derived = vec![0u8; len];
            pbkdf2_sha1(password, salt, iterations, &mut derived);
            assert_eq!(hex(&derived), hex(&by_definition(password, salt, iterations, len)), "{password_len} byte password, {salt_len} byte salt, {iterations} rounds, {len} bytes");
        }
    }
}

#[test]
fn aes_known_vectors() {
    let plaintext = unhex("00112233445566778899aabbccddeeff");

    for (key_hex, expected) in [("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"), ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"), ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089")] {
        let cipher = Aes::new(&unhex(key_hex)).expect("valid key length");
        let mut block = [0u8; 16];
        block.copy_from_slice(&plaintext);
        cipher.encrypt_block(&mut block);
        assert_eq!(hex(&block), expected, "key {key_hex}");
    }
}

#[test]
fn aes_inverse_cipher_known_vectors() {
    let plaintext = "00112233445566778899aabbccddeeff";

    for (key_hex, ciphertext) in [("000102030405060708090a0b0c0d0e0f", "69c4e0d86a7b0430d8cdb78070b4c55a"), ("000102030405060708090a0b0c0d0e0f1011121314151617", "dda97ca4864cdfe06eaf70a0ec0d7191"), ("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f", "8ea2b7ca516745bfeafc49904b496089")] {
        let cipher = AesDecrypt::new(&unhex(key_hex)).expect("valid key length");
        let mut block = [0u8; 16];
        block.copy_from_slice(&unhex(ciphertext));
        cipher.decrypt_block(&mut block);
        assert_eq!(hex(&block), plaintext, "key {key_hex}");
    }
}

#[test]
fn aes_decrypt_undoes_encrypt_for_every_key_length() {
    let plaintext: [u8; 16] = std::array::from_fn(|i| (i * 17 + 3) as u8);

    for len in [16usize, 24, 32] {
        let key: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
        let mut block = plaintext;
        Aes::new(&key).unwrap().encrypt_block(&mut block);
        assert_ne!(block, plaintext);
        AesDecrypt::new(&key).unwrap().decrypt_block(&mut block);
        assert_eq!(block, plaintext, "{len} byte key");
    }
}

#[test]
fn aes_rejects_bad_key_lengths() {
    assert!(Aes::new(&[0u8; 15]).is_none());
    assert!(Aes::new(&[0u8; 17]).is_none());
    assert!(Aes::new(&[]).is_none());
}

#[test]
fn aes_ctr_is_self_inverse() {
    let key = [0x42u8; 32];
    let original: Vec<u8> = (0..1000).map(|i| (i % 256) as u8).collect();

    let mut data = original.clone();
    AesCtr::new(&key).unwrap().apply(&mut data);
    assert_ne!(data, original, "ciphertext must differ from plaintext");

    AesCtr::new(&key).unwrap().apply(&mut data);
    assert_eq!(data, original);
}

#[test]
fn aes_ctr_is_chunk_independent() {
    let key = [0x7fu8; 16];
    let original: Vec<u8> = (0..500).map(|i| (i * 7 % 256) as u8).collect();

    let mut whole = original.clone();
    AesCtr::new(&key).unwrap().apply(&mut whole);

    for chunk in [1usize, 3, 15, 16, 17, 64] {
        let mut piecewise = original.clone();
        let mut ctr = AesCtr::new(&key).unwrap();
        for piece in piecewise.chunks_mut(chunk) {
            ctr.apply(piece);
        }
        assert_eq!(piecewise, whole, "chunk size {chunk}");
    }
}

#[test]
fn zipcrypto_round_trips() {
    let password = b"correct horse battery staple";
    let original = b"the compressed data stream goes here".to_vec();

    let mut data = original.clone();
    ZipCrypto::new(password).encrypt(&mut data);
    assert_ne!(data, original);

    ZipCrypto::new(password).decrypt(&mut data);
    assert_eq!(data, original);
}

#[test]
fn zipcrypto_wrong_password_produces_different_output() {
    let original = b"secret contents".to_vec();
    let mut data = original.clone();
    ZipCrypto::new(b"right").encrypt(&mut data);

    let mut wrong = data.clone();
    ZipCrypto::new(b"wrong").decrypt(&mut wrong);
    assert_ne!(wrong, original);
}

#[test]
fn zipcrypto_state_carries_across_calls() {
    let password = b"pw";
    let original: Vec<u8> = (0..300).map(|i| (i % 256) as u8).collect();

    let mut whole = original.clone();
    ZipCrypto::new(password).encrypt(&mut whole);

    let mut piecewise = original.clone();
    let mut cipher = ZipCrypto::new(password);
    for piece in piecewise.chunks_mut(17) {
        cipher.encrypt(piece);
    }
    assert_eq!(piecewise, whole);
}

#[test]
fn sevenz_aes_properties_round_trip_through_their_encoding() {
    for salt in [0usize, 1, 8, 15, 16] {
        let mut properties = Properties::generate(19).unwrap();
        properties.salt = vec![0xAB; salt];

        let encoded = properties.to_bytes();
        assert_eq!(Properties::parse(&encoded).unwrap(), properties, "salt {salt}");
    }
}

#[test]
fn sevenz_aes_cbc_encrypt_is_undone_by_the_reader() {
    use std::io::Read;

    let password = ttarchive::crypto::Password::from("correct horse battery");
    let properties = Properties::generate(8).unwrap();
    let key = properties.key(&password);

    for len in [0usize, 1, 15, 16, 17, 4096] {
        let plain: Vec<u8> = (0..len).map(|i| (i * 31 % 251) as u8).collect();
        let cipher = sevenz_aes::cbc_encrypt(&plain, &key, properties.iv).unwrap();
        assert_eq!(cipher.len() % 16, 0, "len {len}");

        let mut back = Vec::new();
        sevenz_aes::CbcDecryptReader::new(&cipher[..], &key, properties.iv).unwrap().read_to_end(&mut back).unwrap();
        assert_eq!(&back[..len], &plain[..], "len {len}");
    }
}

#[test]
fn salts_and_ivs_do_not_repeat_and_are_not_visibly_patterned() {
    // This cannot show that the bytes come from the system's generator, only
    // catch a generator that is plainly broken: a constant, a counter, or one
    // that starts over.
    let mut seen = std::collections::HashSet::new();
    let mut all = Vec::new();
    for _ in 0..4000 {
        let properties = sevenz_aes::Properties::generate(19).unwrap();
        assert_eq!(properties.salt.len(), 8);
        assert!(seen.insert((properties.salt.clone(), properties.iv)), "a salt and IV came up twice in 4000 draws");
        all.extend_from_slice(&properties.salt);
        all.extend_from_slice(&properties.iv[..8]);
    }

    let ones: u32 = all.iter().map(|byte| byte.count_ones()).sum();
    let bits = all.len() as u32 * 8;
    assert!(ones > bits * 49 / 100 && ones < bits * 51 / 100, "{ones} of {bits} bits are set");

    let mut counts = [0u32; 256];
    all.iter().for_each(|&byte| counts[byte as usize] += 1);
    let expected = all.len() as u32 / 256;
    assert!(counts.iter().all(|&count| count > expected / 2 && count < expected * 2), "some byte value is far from its share of {expected}: {counts:?}");
}

#[test]
fn constant_time_eq_behaves_like_eq() {
    assert!(constant_time_eq(b"abc", b"abc"));
    assert!(!constant_time_eq(b"abc", b"abd"));
    assert!(!constant_time_eq(b"abc", b"ab"));
    assert!(constant_time_eq(b"", b""));
}

#[test]
fn hardware_and_software_ctr_agree() {
    use ttarchive::crypto::aes::Aes;

    let mut ctr = AesCtr::new(&[0x42u8; 32]).unwrap();
    println!("hardware accelerated: {}", ctr.is_hardware_accelerated());

    for key_len in [16usize, 24, 32] {
        let key: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(37)).collect();

        let cipher = Aes::new(&key).unwrap();
        let mut expected = Vec::new();
        for counter in 1u128..=40 {
            let mut block = counter.to_le_bytes();
            cipher.encrypt_block_portable(&mut block);
            expected.extend_from_slice(&block);
        }

        let mut got = vec![0u8; expected.len()];
        ctr = AesCtr::new(&key).unwrap();
        ctr.apply(&mut got);

        assert_eq!(got, expected, "key length {key_len}");
    }
}

#[test]
fn ctr_bulk_and_tail_paths_agree() {
    let key = [0x9au8; 32];
    let original: Vec<u8> = (0..5000).map(|i| (i % 256) as u8).collect();

    let mut whole = original.clone();
    AesCtr::new(&key).unwrap().apply(&mut whole);

    for chunk in [1usize, 15, 16, 17, 127, 128, 129, 200, 1000] {
        let mut piecewise = original.clone();
        let mut ctr = AesCtr::new(&key).unwrap();
        for piece in piecewise.chunks_mut(chunk) {
            ctr.apply(piece);
        }
        assert_eq!(piecewise, whole, "chunk size {chunk}");
    }
}

#[test]
fn hardware_and_software_cbc_agree() {
    use ttarchive::crypto::aes::CbcDecrypt;

    let original: Vec<u8> = (0..8192).map(|i| (i * 31 % 251) as u8).collect();

    for key_len in [16usize, 24, 32] {
        let key: Vec<u8> = (0..key_len).map(|i| (i as u8).wrapping_mul(37)).collect();
        let iv: [u8; 16] = std::array::from_fn(|i| (i as u8).wrapping_mul(11));

        let cipher = sevenz_aes::cbc_encrypt(&original, &key, iv).unwrap();
        assert_ne!(cipher[..original.len()], original[..], "key length {key_len}");

        let mut whole = cipher.clone();
        let mut backend = CbcDecrypt::new(&key, iv).unwrap();
        println!("cbc accelerated: {}", backend.is_hardware_accelerated());
        backend.apply(&mut whole);
        assert_eq!(&whole[..original.len()], &original[..], "key length {key_len}");

        for chunk in [16usize, 32, 160, 4096] {
            let mut piecewise = cipher.clone();
            let mut backend = CbcDecrypt::new(&key, iv).unwrap();
            for piece in piecewise.chunks_mut(chunk) {
                backend.apply(piece);
            }
            assert_eq!(piecewise, whole, "key length {key_len}, chunk {chunk}");
        }
    }
}

#[test]
fn cbc_encryption_matches_the_nist_vectors_with_and_without_the_cpu() {
    use ttarchive::crypto::aes::{CbcDecrypt, CbcEncrypt};

    // NIST SP 800-38A, F.2.1, F.2.3 and F.2.5.
    let plain = unhex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
    let iv: [u8; 16] = unhex("000102030405060708090a0b0c0d0e0f").try_into().unwrap();
    let vectors = [
        ("2b7e151628aed2a6abf7158809cf4f3c", "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b273bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7"),
        ("8e73b0f7da0e6452c810f32b809079e562f8ead2522c6b7b", "4f021db243bc633d7178183a9fa071e8b4d9ada9ad7dedf4e5e738763f69145a571b242012fb7ae07fa9baac3df102e008b0e27988598881d920a9e64f5615cd"),
        ("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4", "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"),
    ];

    for (key, cipher) in vectors {
        let key = unhex(key);

        for (label, mut encrypt) in [("as the cpu allows", CbcEncrypt::new(&key, iv).unwrap()), ("portable", CbcEncrypt::portable(&key, iv).unwrap())] {
            let mut whole = plain.clone();
            encrypt.apply(&mut whole);
            assert_eq!(hex(&whole), cipher, "{} bit key, {label}", key.len() * 8);
        }

        // The chain has to carry from one call to the next.
        let mut pieces = plain.clone();
        let mut encrypt = CbcEncrypt::new(&key, iv).unwrap();
        for piece in pieces.chunks_mut(16) {
            encrypt.apply(piece);
        }
        assert_eq!(hex(&pieces), cipher, "{} bit key, a block at a time", key.len() * 8);

        for mut decrypt in [CbcDecrypt::new(&key, iv).unwrap(), CbcDecrypt::portable(&key, iv).unwrap()] {
            let mut back = unhex(cipher);
            decrypt.apply(&mut back);
            assert_eq!(hex(&back), hex(&plain), "{} bit key", key.len() * 8);
        }

        assert_eq!(hex(&sevenz_aes::cbc_encrypt(&plain, &key, iv).unwrap()), cipher, "{} bit key, through the 7z helper", key.len() * 8);
    }
}

#[test]
fn every_aes_entry_point_gives_the_same_answer_with_and_without_the_cpu() {
    use ttarchive::crypto::aes::{Aes, AesDecrypt, CbcDecrypt, CbcEncrypt};

    let material: Vec<u8> = (0..4096u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();

    for key_len in [16usize, 24, 32] {
        let key = &material[key_len..2 * key_len];
        let (forward, backward) = (Aes::new(key).unwrap(), AesDecrypt::new(key).unwrap());

        for block in material.chunks_exact(16).take(64) {
            let plain: [u8; 16] = block.try_into().unwrap();

            let (mut fast, mut plainly) = (plain, plain);
            forward.encrypt_block(&mut fast);
            forward.encrypt_block_portable(&mut plainly);
            assert_eq!(fast, plainly, "{key_len} byte key, encrypting one block");

            let (mut opened, mut opened_plainly) = (fast, fast);
            backward.decrypt_block(&mut opened);
            backward.decrypt_block_portable(&mut opened_plainly);
            assert_eq!((opened, opened_plainly), (plain, plain), "{key_len} byte key, decrypting one block");
        }

        let iv: [u8; 16] = material[200..216].try_into().unwrap();
        for len in [16usize, 32, 48, 64, 80, 128, 144, 1024, 4080] {
            let (mut fast, mut plainly) = (material[..len].to_vec(), material[..len].to_vec());
            CbcEncrypt::new(key, iv).unwrap().apply(&mut fast);
            CbcEncrypt::portable(key, iv).unwrap().apply(&mut plainly);
            assert_eq!(fast, plainly, "{key_len} byte key, cbc encrypting {len} bytes");

            CbcDecrypt::new(key, iv).unwrap().apply(&mut fast);
            CbcDecrypt::portable(key, iv).unwrap().apply(&mut plainly);
            assert_eq!((&fast[..], &plainly[..]), (&material[..len], &material[..len]), "{key_len} byte key, cbc decrypting {len} bytes");
        }

        for len in [0usize, 1, 15, 16, 17, 63, 64, 65, 127, 128, 129, 1000, 4096] {
            let (mut fast, mut plainly) = (material[..len].to_vec(), material[..len].to_vec());
            AesCtr::new(key).unwrap().apply(&mut fast);
            AesCtr::portable(key).unwrap().apply(&mut plainly);
            assert_eq!(fast, plainly, "{key_len} byte key, counter mode over {len} bytes");
        }
    }
}

#[test]
fn the_cbc_reader_agrees_with_itself_at_every_read_size() {
    use std::io::Read;

    let password = ttarchive::crypto::Password::from("chunky");
    let properties = Properties::generate(4).unwrap();
    let key = properties.key(&password);

    let original: Vec<u8> = (0..100_000).map(|i| (i % 256) as u8).collect();
    let cipher = sevenz_aes::cbc_encrypt(&original, &key, properties.iv).unwrap();

    for size in [1usize, 15, 16, 4095, 65_536, 200_000] {
        let mut reader = sevenz_aes::CbcDecryptReader::new(&cipher[..], &key, properties.iv).unwrap();
        let mut out = Vec::new();
        let mut buffer = vec![0u8; size];

        loop {
            match reader.read(&mut buffer).unwrap() {
                0 => break,
                n => out.extend_from_slice(&buffer[..n]),
            }
        }

        assert_eq!(&out[..original.len()], &original[..], "read size {size}");
    }
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0u8;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        let high = a & 0x80;
        a <<= 1;
        if high != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    product
}

fn gf_inverse(value: u8) -> u8 {
    if value == 0 {
        return 0;
    }
    (1u8..=255).find(|&candidate| gf_mul(value, candidate) == 1).expect("every nonzero element inverts")
}

fn aes_sbox() -> [u8; 256] {
    let mut table = [0u8; 256];
    for (index, slot) in table.iter_mut().enumerate() {
        let inverse = gf_inverse(index as u8);
        *slot = inverse ^ inverse.rotate_left(1) ^ inverse.rotate_left(2) ^ inverse.rotate_left(3) ^ inverse.rotate_left(4) ^ 0x63;
    }
    table
}

fn aes_inverse_sbox() -> [u8; 256] {
    let forward = aes_sbox();
    let mut table = [0u8; 256];
    for (index, &value) in forward.iter().enumerate() {
        table[value as usize] = index as u8;
    }
    table
}

fn arm_aese(state: [u8; 16], key: [u8; 16]) -> [u8; 16] {
    let sbox = aes_sbox();
    let mut mixed = [0u8; 16];
    for (slot, (&byte, &mask)) in mixed.iter_mut().zip(state.iter().zip(key.iter())) {
        *slot = byte ^ mask;
    }

    let mut shifted = [0u8; 16];
    for row in 0..4 {
        for column in 0..4 {
            shifted[row + 4 * column] = mixed[row + 4 * ((column + row) % 4)];
        }
    }

    shifted.map(|byte| sbox[byte as usize])
}

fn arm_aesd(state: [u8; 16], key: [u8; 16]) -> [u8; 16] {
    let inverse = aes_inverse_sbox();
    let mut mixed = [0u8; 16];
    for (slot, (&byte, &mask)) in mixed.iter_mut().zip(state.iter().zip(key.iter())) {
        *slot = byte ^ mask;
    }

    let mut shifted = [0u8; 16];
    for row in 0..4 {
        for column in 0..4 {
            shifted[row + 4 * ((column + row) % 4)] = mixed[row + 4 * column];
        }
    }

    shifted.map(|byte| inverse[byte as usize])
}

fn arm_aesmc(state: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for column in 0..4 {
        let s = &state[4 * column..4 * column + 4];
        out[4 * column] = gf_mul(s[0], 2) ^ gf_mul(s[1], 3) ^ s[2] ^ s[3];
        out[4 * column + 1] = s[0] ^ gf_mul(s[1], 2) ^ gf_mul(s[2], 3) ^ s[3];
        out[4 * column + 2] = s[0] ^ s[1] ^ gf_mul(s[2], 2) ^ gf_mul(s[3], 3);
        out[4 * column + 3] = gf_mul(s[0], 3) ^ s[1] ^ s[2] ^ gf_mul(s[3], 2);
    }
    out
}

fn arm_aesimc(state: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for column in 0..4 {
        let s = &state[4 * column..4 * column + 4];
        out[4 * column] = gf_mul(s[0], 14) ^ gf_mul(s[1], 11) ^ gf_mul(s[2], 13) ^ gf_mul(s[3], 9);
        out[4 * column + 1] = gf_mul(s[0], 9) ^ gf_mul(s[1], 14) ^ gf_mul(s[2], 11) ^ gf_mul(s[3], 13);
        out[4 * column + 2] = gf_mul(s[0], 13) ^ gf_mul(s[1], 9) ^ gf_mul(s[2], 14) ^ gf_mul(s[3], 11);
        out[4 * column + 3] = gf_mul(s[0], 11) ^ gf_mul(s[1], 13) ^ gf_mul(s[2], 9) ^ gf_mul(s[3], 14);
    }
    out
}

fn schedule(cipher: &Aes) -> Vec<[u8; 16]> {
    let bytes = cipher.round_key_bytes();
    (0..=cipher.rounds()).map(|index| bytes[index * 16..index * 16 + 16].try_into().expect("whole round key")).collect()
}

fn arm_encrypt_block(keys: &[[u8; 16]], rounds: usize, block: [u8; 16]) -> [u8; 16] {
    let mut state = block;
    for &key in &keys[..rounds - 1] {
        state = arm_aesmc(arm_aese(state, key));
    }
    state = arm_aese(state, keys[rounds - 1]);
    for (slot, &mask) in state.iter_mut().zip(keys[rounds].iter()) {
        *slot ^= mask;
    }
    state
}

fn arm_decrypt_schedule(keys: &[[u8; 16]], rounds: usize) -> Vec<[u8; 16]> {
    let mut reversed = vec![[0u8; 16]; rounds + 1];
    reversed[0] = keys[rounds];
    for index in 1..rounds {
        reversed[index] = arm_aesimc(keys[rounds - index]);
    }
    reversed[rounds] = keys[0];
    reversed
}

fn arm_decrypt_block(keys: &[[u8; 16]], rounds: usize, block: [u8; 16]) -> [u8; 16] {
    let mut state = block;
    for &key in &keys[..rounds - 1] {
        state = arm_aesimc(arm_aesd(state, key));
    }
    state = arm_aesd(state, keys[rounds - 1]);
    for (slot, &mask) in state.iter_mut().zip(keys[rounds].iter()) {
        *slot ^= mask;
    }
    state
}

#[test]
fn the_modelled_arm_instructions_reproduce_the_fips_197_vector() {
    let key = unhex("000102030405060708090a0b0c0d0e0f");
    let cipher = Aes::new(&key).expect("128 bit key");
    let keys = schedule(&cipher);

    let plain: [u8; 16] = unhex("00112233445566778899aabbccddeeff").try_into().expect("one block");
    let produced = arm_encrypt_block(&keys, cipher.rounds(), plain);

    assert_eq!(hex(&produced), "69c4e0d86a7b0430d8cdb78070b4c55a");
}

#[test]
fn the_aarch64_round_structure_computes_aes_for_every_key_size() {
    for len in [16usize, 24, 32] {
        let key: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(23).wrapping_add(5)).collect();
        let cipher = Aes::new(&key).expect("valid key");
        let decipher = AesDecrypt::new(&key).expect("valid key");
        let rounds = cipher.rounds();
        let keys = schedule(&cipher);
        let reversed = arm_decrypt_schedule(&keys, rounds);

        for seed in 0..8u8 {
            let block: [u8; 16] = std::array::from_fn(|i| (i as u8).wrapping_mul(61).wrapping_add(seed));

            let mut expected = block;
            cipher.encrypt_block(&mut expected);
            assert_eq!(arm_encrypt_block(&keys, rounds, block), expected, "encrypt, {} bit key", len * 8);

            let mut undone = expected;
            decipher.decrypt_block(&mut undone);
            assert_eq!(undone, block, "software round trip, {} bit key", len * 8);
            assert_eq!(arm_decrypt_block(&reversed, rounds, expected), block, "decrypt, {} bit key", len * 8);
        }
    }
}

const SHA512_K: [u64; 80] = [
    0x428a2f98d728ae22,
    0x7137449123ef65cd,
    0xb5c0fbcfec4d3b2f,
    0xe9b5dba58189dbbc,
    0x3956c25bf348b538,
    0x59f111f1b605d019,
    0x923f82a4af194f9b,
    0xab1c5ed5da6d8118,
    0xd807aa98a3030242,
    0x12835b0145706fbe,
    0x243185be4ee4b28c,
    0x550c7dc3d5ffb4e2,
    0x72be5d74f27b896f,
    0x80deb1fe3b1696b1,
    0x9bdc06a725c71235,
    0xc19bf174cf692694,
    0xe49b69c19ef14ad2,
    0xefbe4786384f25e3,
    0x0fc19dc68b8cd5b5,
    0x240ca1cc77ac9c65,
    0x2de92c6f592b0275,
    0x4a7484aa6ea6e483,
    0x5cb0a9dcbd41fbd4,
    0x76f988da831153b5,
    0x983e5152ee66dfab,
    0xa831c66d2db43210,
    0xb00327c898fb213f,
    0xbf597fc7beef0ee4,
    0xc6e00bf33da88fc2,
    0xd5a79147930aa725,
    0x06ca6351e003826f,
    0x142929670a0e6e70,
    0x27b70a8546d22ffc,
    0x2e1b21385c26c926,
    0x4d2c6dfc5ac42aed,
    0x53380d139d95b3df,
    0x650a73548baf63de,
    0x766a0abb3c77b2a8,
    0x81c2c92e47edaee6,
    0x92722c851482353b,
    0xa2bfe8a14cf10364,
    0xa81a664bbc423001,
    0xc24b8b70d0f89791,
    0xc76c51a30654be30,
    0xd192e819d6ef5218,
    0xd69906245565a910,
    0xf40e35855771202a,
    0x106aa07032bbd1b8,
    0x19a4c116b8d2d0c8,
    0x1e376c085141ab53,
    0x2748774cdf8eeb99,
    0x34b0bcb5e19b48a8,
    0x391c0cb3c5c95a63,
    0x4ed8aa4ae3418acb,
    0x5b9cca4f7763e373,
    0x682e6ff3d6b2b8a3,
    0x748f82ee5defb2fc,
    0x78a5636f43172f60,
    0x84c87814a1f0ab72,
    0x8cc702081a6439ec,
    0x90befffa23631e28,
    0xa4506cebde82bde9,
    0xbef9a3f7b2c67915,
    0xc67178f2e372532b,
    0xca273eceea26619c,
    0xd186b8c721c0c207,
    0xeada7dd6cde0eb1e,
    0xf57d4f7fee6ed178,
    0x06f067aa72176fba,
    0x0a637dc5a2c898a6,
    0x113f9804bef90dae,
    0x1b710b35131c471b,
    0x28db77f523047d84,
    0x32caab7b40c72493,
    0x3c9ebe0a15c9bebc,
    0x431d67c49c100d4c,
    0x4cc5d4becb3e42b6,
    0x597f299cfc657e2a,
    0x5fcb6fab3ad6faec,
    0x6c44198c4a475817,
];

const SHA512_IV: [u64; 8] = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1, 0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179];

fn cap_sigma0(word: u64) -> u64 { word.rotate_right(28) ^ word.rotate_right(34) ^ word.rotate_right(39) }

fn cap_sigma1(word: u64) -> u64 { word.rotate_right(14) ^ word.rotate_right(18) ^ word.rotate_right(41) }

fn choose64(e: u64, f: u64, g: u64) -> u64 { (e & f) ^ (!e & g) }

fn majority64(a: u64, b: u64, c: u64) -> u64 { (a & b) ^ (a & c) ^ (b & c) }

fn sha512_schedule(block: &[u8; 128]) -> [u64; 80] {
    let mut w = [0u64; 80];
    for (slot, chunk) in w[..16].iter_mut().zip(block.chunks_exact(8)) {
        *slot = u64::from_be_bytes(chunk.try_into().unwrap());
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
    }
    w
}

fn x86_sha512rnds2(trailing: [u64; 4], leading: [u64; 4], scheduled: [u64; 2]) -> [u64; 4] {
    let mut letters = [leading[3], leading[2], trailing[3], trailing[2], leading[1], leading[0], trailing[1], trailing[0]];

    for key in scheduled {
        let carried = choose64(letters[4], letters[5], letters[6]).wrapping_add(cap_sigma1(letters[4])).wrapping_add(key).wrapping_add(letters[7]);
        letters[7] = carried.wrapping_add(majority64(letters[0], letters[1], letters[2])).wrapping_add(cap_sigma0(letters[0]));
        letters[3] = carried.wrapping_add(letters[3]);
        letters.rotate_right(1);
    }

    [letters[5], letters[4], letters[1], letters[0]]
}

fn x86_sha512_block(state: &mut [u64; 8], block: &[u8; 128]) {
    let w = sha512_schedule(block);
    let [a, b, c, d, e, f, g, h] = *state;

    let mut trailing = [h, g, d, c];
    let mut leading = [f, e, b, a];

    for pair in 0..40 {
        let at = pair * 2;
        let scheduled = [SHA512_K[at].wrapping_add(w[at]), SHA512_K[at + 1].wrapping_add(w[at + 1])];
        let next = x86_sha512rnds2(trailing, leading, scheduled);

        trailing = leading;
        leading = next;
    }

    let letters = [leading[3], leading[2], trailing[3], trailing[2], leading[1], leading[0], trailing[1], trailing[0]];
    for (slot, value) in state.iter_mut().zip(letters) {
        *slot = slot.wrapping_add(value);
    }
}

fn arm_sha512h(dest: [u64; 2], fg: [u64; 2], de: [u64; 2]) -> [u64; 2] {
    let low = dest[1].wrapping_add(cap_sigma1(de[1])).wrapping_add(choose64(de[1], fg[0], fg[1]));
    let rolled = de[0].wrapping_add(low);
    let high = dest[0].wrapping_add(cap_sigma1(rolled)).wrapping_add(choose64(rolled, de[1], fg[0]));

    [high, low]
}

fn arm_sha512h2(dest: [u64; 2], cd: [u64; 2], ab: [u64; 2]) -> [u64; 2] {
    let low = dest[1].wrapping_add(cap_sigma0(ab[0])).wrapping_add(majority64(ab[0], ab[1], cd[0]));
    let high = dest[0].wrapping_add(cap_sigma0(low)).wrapping_add(majority64(low, ab[0], ab[1]));

    [high, low]
}

fn arm_extract(low: [u64; 2], high: [u64; 2]) -> [u64; 2] { [low[1], high[0]] }

fn arm_add(left: [u64; 2], right: [u64; 2]) -> [u64; 2] { [left[0].wrapping_add(right[0]), left[1].wrapping_add(right[1])] }

fn arm_sha512_block(state: &mut [u64; 8], block: &[u8; 128]) {
    let w = sha512_schedule(block);

    let mut pairs = [[state[0], state[1]], [state[2], state[3]], [state[4], state[5]], [state[6], state[7]], [0, 0]];
    let kept = [pairs[0], pairs[1], pairs[2], pairs[3]];

    for pair in 0..40 {
        let at = pair * 2;
        let summed = arm_add([w[at], w[at + 1]], [SHA512_K[at], SHA512_K[at + 1]]);
        let scheduled = [summed[1], summed[0]];

        let fg = arm_extract(pairs[2], pairs[3]);
        let de = arm_extract(pairs[1], pairs[2]);

        let mut last = arm_add(pairs[3], scheduled);
        last = arm_sha512h(last, fg, de);
        let carried = arm_add(pairs[1], last);
        last = arm_sha512h2(last, pairs[1], pairs[0]);

        pairs = [last, pairs[0], carried, pairs[2], pairs[1]];
    }

    for (index, (pair, keep)) in pairs[..4].iter().zip(kept).enumerate() {
        let summed = arm_add(*pair, keep);
        state[index * 2] = summed[0];
        state[index * 2 + 1] = summed[1];
    }
}

fn mbedtls_sha512_block(state: &mut [u64; 8], block: &[u8; 128]) {
    let w = sha512_schedule(block);
    let mut ab = [state[0], state[1]];
    let mut cd = [state[2], state[3]];
    let mut ef = [state[4], state[5]];
    let mut gh = [state[6], state[7]];
    let kept = [ab, cd, ef, gh];

    for pair in 0..40 {
        let at = pair * 2;
        let summed = arm_add([w[at], w[at + 1]], [SHA512_K[at], SHA512_K[at + 1]]);
        let scheduled = [summed[1], summed[0]];

        match pair % 4 {
            0 => {
                let intermediate = arm_sha512h(arm_add(scheduled, gh), arm_extract(ef, gh), arm_extract(cd, ef));
                gh = arm_sha512h2(intermediate, cd, ab);
                cd = arm_add(cd, intermediate);
            }
            1 => {
                let intermediate = arm_sha512h(arm_add(scheduled, ef), arm_extract(cd, ef), arm_extract(ab, cd));
                ef = arm_sha512h2(intermediate, ab, gh);
                ab = arm_add(ab, intermediate);
            }
            2 => {
                let intermediate = arm_sha512h(arm_add(scheduled, cd), arm_extract(ab, cd), arm_extract(gh, ab));
                cd = arm_sha512h2(intermediate, gh, ef);
                gh = arm_add(gh, intermediate);
            }
            _ => {
                let intermediate = arm_sha512h(arm_add(scheduled, ab), arm_extract(gh, ab), arm_extract(ef, gh));
                ab = arm_sha512h2(intermediate, ef, cd);
                ef = arm_add(ef, intermediate);
            }
        }
    }

    for (index, (reg, keep)) in [ab, cd, ef, gh].iter().zip(kept).enumerate() {
        let summed = arm_add(*reg, keep);
        state[index * 2] = summed[0];
        state[index * 2 + 1] = summed[1];
    }
}

fn modelled_sha512(block_fn: fn(&mut [u64; 8], &[u8; 128]), data: &[u8]) -> String {
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 128 != 112 {
        message.push(0);
    }
    message.extend_from_slice(&((data.len() as u128) * 8).to_be_bytes());

    let mut state = SHA512_IV;
    for block in message.chunks_exact(128) {
        block_fn(&mut state, block.try_into().unwrap());
    }

    state.iter().map(|word| format!("{word:016x}")).collect()
}

#[test]
fn the_modelled_sha512_instructions_reproduce_the_published_vectors() {
    for (data, want) in [(&b""[..], "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"), (&b"abc"[..], "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"), (&b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu"[..], "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909")] {
        assert_eq!(modelled_sha512(x86_sha512_block, data), want, "vsha512rnds2 round structure at {} bytes", data.len());
        assert_eq!(modelled_sha512(arm_sha512_block, data), want, "sha512h/sha512h2 round structure at {} bytes", data.len());
        assert_eq!(modelled_sha512(mbedtls_sha512_block, data), want, "the same sha512h/sha512h2 models under a different register scheme at {} bytes", data.len());
    }
}

#[test]
fn the_modelled_sha512_structures_match_the_crate_software_path() {
    use ttarchive::crypto::sha512;

    let mut data = vec![0u8; 128 * 6];
    for (index, slot) in data.iter_mut().enumerate() {
        *slot = (index as u8).wrapping_mul(29).wrapping_add(3);
    }

    for shape in [vec![0u8; 128], vec![0xffu8; 128], data[..128].to_vec(), data[129..257].to_vec()] {
        let block: &[u8; 128] = shape.as_slice().try_into().unwrap();

        let mut software = SHA512_IV;
        sha512::software_block(&mut software, block);

        let mut x86 = SHA512_IV;
        x86_sha512_block(&mut x86, block);

        let mut arm = SHA512_IV;
        arm_sha512_block(&mut arm, block);

        assert_eq!(x86, software, "x86 model disagrees with software_block");
        assert_eq!(arm, software, "aarch64 model disagrees with software_block");
    }
}
