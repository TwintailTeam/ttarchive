#![allow(clippy::chunks_exact_to_as_chunks, reason = "mirrors the crate-level allow in src/lib.rs")]
use std::time::Instant;

use ttarchive::crypto::aes::{Aes, AesCtr, AesDecrypt, BLOCK_SIZE, CbcDecrypt, CbcEncrypt};
use ttarchive::crypto::hmac::pbkdf2_sha1;
use ttarchive::crypto::sevenz_aes;
use ttarchive::crypto::{Password, sha1, sha256, sha512};
use ttarchive::utils::{crc32, crc64};

const BYTES: usize = 64 * 1024 * 1024;

fn rate(label: &str, bytes: usize, elapsed: f64) {
    let mbps = (bytes as f64 / (1024.0 * 1024.0)) / elapsed;
    println!("{label:<34} {mbps:>8.0} MiB/s   {elapsed:>7.3}s");
}

fn timed(label: &str, bytes: usize, mut body: impl FnMut()) {
    let start = Instant::now();
    body();
    rate(label, bytes, start.elapsed().as_secs_f64());
}

fn main() {
    let data: Vec<u8> = (0..BYTES).map(|i| (i % 251) as u8).collect();
    let key = [0x42u8; 32];
    let key128 = [0x42u8; 16];

    let probe = AesCtr::new(&[0u8; 32]).expect("256 bit key");
    println!("hardware AES: {}", if probe.is_hardware_accelerated() { "yes" } else { "no" });
    println!("{} MiB per measurement", BYTES / (1024 * 1024));
    println!();

    println!("HASHES");
    timed("sha256", BYTES, || {
        let _ = sha256::digest(&data);
    });
    timed("sha1", BYTES, || {
        let _ = sha1::digest(&data);
    });
    timed("sha512", BYTES, || {
        let _ = sha512::digest(&data);
    });

    println!();
    println!("BLOCK CIPHER");
    let cipher = Aes::new(&key).expect("256 bit key");
    timed("aes-256 encrypt_block", BYTES, || {
        let mut block = [0u8; BLOCK_SIZE];
        for chunk in data.chunks_exact(BLOCK_SIZE) {
            block.copy_from_slice(chunk);
            cipher.encrypt_block(&mut block);
        }
    });

    let inverse = AesDecrypt::new(&key).expect("256 bit key");
    timed("aes-256 decrypt_block", BYTES, || {
        let mut block = [0u8; BLOCK_SIZE];
        for chunk in data.chunks_exact(BLOCK_SIZE) {
            block.copy_from_slice(chunk);
            inverse.decrypt_block(&mut block);
        }
    });

    println!();
    println!("STREAM MODES");
    let mut buffer = data.clone();
    let mut ctr = AesCtr::new(&key).expect("256 bit key");
    println!("  ctr accelerated: {}", ctr.is_hardware_accelerated());
    timed("aes-256 ctr (winzip aes)", BYTES, || ctr.apply(&mut buffer));

    let mut ctr128 = AesCtr::new(&key128).expect("128 bit key");
    let mut buffer128 = data.clone();
    timed("aes-128 ctr", BYTES, || ctr128.apply(&mut buffer128));

    let properties = sevenz_aes::Properties::generate(1).unwrap();
    let derived = properties.key(&Password::from("benchmark"));
    let encrypted = sevenz_aes::cbc_encrypt(&data, &derived, properties.iv).expect("encrypt");

    timed("aes-256 cbc encrypt", BYTES, || {
        let _ = sevenz_aes::cbc_encrypt(&data, &derived, properties.iv).expect("encrypt");
    });

    let mut chained = data.clone();
    let mut cbc = CbcEncrypt::new(&derived, properties.iv).expect("256 bit key");
    println!("  cbc encrypt accelerated: {}", cbc.is_hardware_accelerated());
    timed("aes-256 cbc encrypt in place", BYTES, || cbc.apply(&mut chained));

    {
        use std::io::Read;
        let reader = sevenz_aes::CbcDecryptReader::new(&encrypted[..], &derived, properties.iv).expect("reader");
        println!("  cbc accelerated: {}", reader.is_hardware_accelerated());
        drop(reader);

        timed("aes-256 cbc decrypt (7zAES)", BYTES, || {
            let mut out = Vec::with_capacity(encrypted.len());
            sevenz_aes::CbcDecryptReader::new(&encrypted[..], &derived, properties.iv).expect("reader").read_to_end(&mut out).expect("decrypt");
        });
    }

    let start = Instant::now();
    for round in 0..20_000u32 {
        let mut varied = key;
        varied[..4].copy_from_slice(&round.to_le_bytes());
        std::hint::black_box(AesCtr::new(&varied).expect("256 bit key"));
    }
    println!("{:<34} {:>8.2} us   (per key, counter mode ready to use)", "aes-256 key setup", start.elapsed().as_secs_f64() * 1e6 / 20_000.0);

    println!();
    println!("WITHOUT THE CPU'S AES INSTRUCTIONS");
    let small = BYTES / 8;
    timed("portable aes-256 encrypt_block", small, || {
        let mut block = [0u8; BLOCK_SIZE];
        for chunk in data[..small].chunks_exact(BLOCK_SIZE) {
            block.copy_from_slice(chunk);
            cipher.encrypt_block_portable(&mut block);
        }
    });
    timed("portable aes-256 decrypt_block", small, || {
        let mut block = [0u8; BLOCK_SIZE];
        for chunk in data[..small].chunks_exact(BLOCK_SIZE) {
            block.copy_from_slice(chunk);
            inverse.decrypt_block_portable(&mut block);
        }
    });
    let mut scratch = data[..small].to_vec();
    let mut plain_ctr = AesCtr::portable(&key).expect("256 bit key");
    timed("portable aes-256 ctr", small, || plain_ctr.apply(&mut scratch));
    let mut plain_cbc = CbcDecrypt::portable(&key, [7u8; BLOCK_SIZE]).expect("256 bit key");
    timed("portable aes-256 cbc decrypt", small, || plain_cbc.apply(&mut scratch));
    let mut plain_chain = CbcEncrypt::portable(&key, [7u8; BLOCK_SIZE]).expect("256 bit key");
    timed("portable aes-256 cbc encrypt", small, || plain_chain.apply(&mut scratch));

    println!();
    println!("KEY DERIVATION");
    for cycles in [16u8, 19, 22] {
        let properties = sevenz_aes::Properties::generate(cycles).unwrap();
        let password = Password::from("benchmark");
        let start = Instant::now();
        let _ = properties.key(&password);
        let elapsed = start.elapsed().as_secs_f64();
        println!("{:<34} {:>8.3}s   ({} rounds)", format!("7zAES, 2^{cycles} rounds"), elapsed, 1u64 << cycles);
    }

    // WinZip AES-256 asks for 66 bytes: two keys and a two-byte check.
    let mut fastest = f64::MAX;
    for _ in 0..200 {
        let start = Instant::now();
        let mut out = [0u8; 66];
        pbkdf2_sha1(b"benchmark", b"sixteen byte salt", 1_000, &mut out);
        std::hint::black_box(&out);
        fastest = fastest.min(start.elapsed().as_secs_f64());
    }
    println!("{:<34} {:>8.1} us   (1000 rounds, 66 bytes, best of 200)", "winzip aes, pbkdf2-sha1", fastest * 1e6);

    println!();
    println!("CHECKSUMS BY CALL SIZE");
    for size in [16usize, 64, 128, 256, 1024, 4096, 1 << 20] {
        let calls = (BYTES / 4 / size).max(8);
        let slice = &data[3..3 + size];

        let start = Instant::now();
        let mut sum = 0u32;
        for _ in 0..calls {
            sum ^= crc32::checksum(std::hint::black_box(slice));
        }
        std::hint::black_box(sum);
        rate(&format!("crc32, {size} byte calls"), calls * size, start.elapsed().as_secs_f64());

        let start = Instant::now();
        let mut sum = 0u64;
        for _ in 0..calls {
            sum ^= crc64::checksum(std::hint::black_box(slice));
        }
        std::hint::black_box(sum);
        rate(&format!("crc64, {size} byte calls"), calls * size, start.elapsed().as_secs_f64());
    }
}
