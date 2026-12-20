//! Keys are gone from memory once the values that held them are dropped.
//!
//! The test looks through every writable page of its own process for a key
//! it has just used, which is what a core dump or a swap file would show.
//! It is ignored by default because other tests running beside it share the
//! process: run it alone, with
//! `cargo test --release --test key_wiping -- --ignored --test-threads=1`.

#![cfg(target_os = "linux")]

mod common;

use std::io::{Read, Seek, SeekFrom};

use ttarchive::Archive;
use ttarchive::crypto::aes::{AesCtr, CbcDecrypt, CbcEncrypt};
use ttarchive::crypto::sevenz_aes::{Keys, Properties};
use ttarchive::crypto::{Password, Secret};

/// The keys below are written here with every byte flipped by this, so that
/// the test's own constants are not what the search finds.
const MASK: u8 = 0x5A;

const PASSWORD: &str = "pw-for-the-wipe-test";

/// SHA-256 over 256 rounds of salt 1..=8, the password in UTF-16 and a
/// counter: the 7z key for that salt and round count, masked.
const SEVENZ_KEY: [u8; 32] = [0xe8, 0xf1, 0x6e, 0xda, 0x64, 0xc0, 0x05, 0xfd, 0xd1, 0xf8, 0xbc, 0x7e, 0x1d, 0xdc, 0x56, 0x30, 0x3f, 0xc1, 0x0f, 0xf3, 0x7d, 0xdb, 0x5b, 0xde, 0x55, 0x96, 0x5d, 0xc8, 0xfa, 0x9c, 0xb5, 0x4d];

/// The bytes 3, 10, 17, ... as an AES-256 key, masked.
const AES_KEY: [u8; 32] = [0x59, 0x50, 0x4b, 0x42, 0x45, 0x7c, 0x77, 0x6e, 0x61, 0x18, 0x13, 0x0a, 0x0d, 0x04, 0x3f, 0x36, 0x29, 0x20, 0xdb, 0xd2, 0xd5, 0xcc, 0xc7, 0xfe, 0xf1, 0xe8, 0xe3, 0x9a, 0x9d, 0x94, 0x8f, 0x86];

/// The key of `tests/fixtures/sevenz/wiped_key.7z`, masked. `7zz a -mhe=on`
/// wrote the archive, with no salt and 2^19 rounds, so this is SHA-256 over
/// the password in UTF-16 and a counter, 524,288 times.
const FIXTURE_7Z_KEY: [u8; 32] = [0xc7, 0x56, 0x00, 0xc2, 0xc1, 0xe6, 0x09, 0xd7, 0x11, 0x0d, 0x42, 0x7f, 0x91, 0x4a, 0xc9, 0xea, 0x23, 0xc9, 0x1d, 0xd4, 0x35, 0x28, 0x0a, 0x93, 0x89, 0xe5, 0xba, 0xea, 0x64, 0x86, 0x31, 0x13];

/// The AES key of the one entry of `tests/fixtures/aes/wiped_key.zip`,
/// masked. `7zz a -tzip -mem=AES256` wrote the archive; the key is the
/// first 32 bytes of PBKDF2-HMAC-SHA1 over the password and the 16 bytes of
/// salt that open the entry's data, 1000 rounds.
const FIXTURE_ZIP_KEY: [u8; 32] = [0x35, 0xfa, 0x5b, 0xa1, 0x82, 0x2a, 0x62, 0xf7, 0x9d, 0x6e, 0xa0, 0x03, 0x01, 0xdd, 0x45, 0xc8, 0x56, 0x8c, 0x0a, 0xa9, 0x6f, 0xe0, 0xc2, 0x4e, 0x2e, 0xa8, 0x53, 0xa3, 0x9a, 0x07, 0xd2, 0x6a];

/// How many times the bytes `masked ^ MASK` stand in this process's
/// writable memory, and in which mappings.
fn copies_in_memory(masked: &[u8; 32]) -> Vec<String> {
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let mut memory = std::fs::File::open("/proc/self/mem").unwrap();
    let mut found = Vec::new();
    let mut chunk = vec![0u8; 1 << 20];

    for line in maps.lines() {
        let mut parts = line.split_whitespace();
        let (range, permissions) = (parts.next().unwrap(), parts.next().unwrap());
        let name = parts.nth(3).unwrap_or("anonymous");
        if !permissions.starts_with("rw") || name.starts_with("[v") {
            continue;
        }
        let (start, end) = range.split_once('-').unwrap();
        let (start, end) = (u64::from_str_radix(start, 16).unwrap(), u64::from_str_radix(end, 16).unwrap());

        let mut at = start;
        while at < end {
            let want = ((end - at) as usize).min(chunk.len());
            if memory.seek(SeekFrom::Start(at)).is_err() {
                break;
            }
            let Ok(got) = memory.read(&mut chunk[..want]) else { break };
            if got == 0 {
                break;
            }
            // The read buffer holds what was just read from elsewhere, so a
            // hit inside it is the same copy seen twice. Only those hits are
            // passed over: the buffer may share a mapping with a stack.
            let own = chunk.as_ptr() as u64..chunk.as_ptr() as u64 + chunk.len() as u64;
            for (index, window) in chunk[..got].windows(32).enumerate() {
                if window.iter().zip(masked).all(|(byte, masked)| byte ^ MASK == *masked) && !own.contains(&(at + index as u64)) {
                    found.push(name.to_string());
                }
            }
            // Windows that straddle two reads are covered by stepping back.
            at += if got > 32 { got as u64 - 31 } else { got as u64 };
            if got < want {
                break;
            }
        }
    }
    found
}

fn unmasked(masked: &[u8; 32]) -> Secret<Vec<u8>> {
    let mut key = Secret::new(vec![0u8; 32]);
    for (slot, byte) in key.iter_mut().zip(masked) {
        *slot = byte ^ MASK;
    }
    key
}

#[inline(never)]
fn use_an_aes_key() {
    let key = unmasked(&AES_KEY);
    let mut data = vec![0x41u8; 4096];

    // Ciphers are moved about the way the archive code moves them: into a
    // box, out of it again, into a collection.
    let mut ctr = Box::new(AesCtr::new(&key).unwrap());
    ctr.apply(&mut data);
    let mut moved = *ctr;
    moved.apply(&mut data);
    let mut kept = Some(Box::new(moved));
    kept.as_mut().unwrap().apply(&mut data);

    let mut portable = AesCtr::portable(&key).unwrap();
    portable.apply(&mut data);
    let mut boxed = Box::new(portable);
    boxed.apply(&mut data);

    let encrypt = CbcEncrypt::new(&key, [7; 16]).unwrap();
    let mut encrypt = Some(encrypt);
    encrypt.as_mut().unwrap().apply(&mut data);
    let mut decrypt = Box::new(CbcDecrypt::new(&key, [7; 16]).unwrap());
    decrypt.apply(&mut data);
    let mut decrypt = *decrypt;
    decrypt.apply(&mut data);
    CbcEncrypt::portable(&key, [9; 16]).unwrap().apply(&mut data);
    CbcDecrypt::portable(&key, [9; 16]).unwrap().apply(&mut data);
}

#[inline(never)]
fn use_a_7z_key() {
    let keys = Keys::new(Password::from(PASSWORD));
    let properties = Properties { cycles: 8, salt: vec![1, 2, 3, 4, 5, 6, 7, 8], iv: [3; 16] };
    let mut data = vec![0x42u8; 4096];

    for _ in 0..3 {
        let key = keys.key(&properties);
        assert!(key.iter().zip(&SEVENZ_KEY).all(|(byte, masked)| byte ^ MASK == *masked), "the constant in this test is not the key the library derives");
        CbcEncrypt::new(&key, properties.iv).unwrap().apply(&mut data);
        let mut cipher = Box::new(CbcDecrypt::new(&key, properties.iv).unwrap());
        cipher.apply(&mut data);
    }
}

/// Extract a fixture the way any caller would, on one thread and on all,
/// and say where its key can still be found the moment each call returns.
///
/// The search comes before anything else is done, the check of what was
/// extracted included: whatever runs next would write over the part of the
/// stack the extraction used, and hide what it left there.
fn left_after_extracting(fixture: &str, masked_key: &[u8; 32]) -> Vec<String> {
    let archive = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures").join(fixture);
    let mut left = Vec::new();

    for threads in [Some(1), None] {
        let dir = common::TempDir::new("key-wiping");
        let out = dir.join("out");
        let reader = Archive::new(&archive).set_password(PASSWORD).set_threads(threads);

        let result = reader.extract_to(&out);
        left.extend(copies_in_memory(masked_key));

        assert_eq!(result.unwrap().files, 1);
        assert_eq!(std::fs::read(out.join("note.txt")).unwrap(), b"a few bytes that are kept secret\n");
    }
    left
}

#[test]
#[ignore = "searches this whole process's memory; run alone with --ignored --test-threads=1"]
fn no_copy_of_a_key_outlives_the_values_that_held_it() {
    // First show the search can find a key at all.
    let live = unmasked(&AES_KEY);
    assert!(!copies_in_memory(&AES_KEY).is_empty(), "the search does not find a key that is in memory");
    drop(live);

    let left = left_after_extracting("aes/wiped_key.zip", &FIXTURE_ZIP_KEY);
    assert!(left.is_empty(), "the AES key of a ZIP entry is still in memory after the extraction has returned: {left:?}");

    let left = left_after_extracting("sevenz/wiped_key.7z", &FIXTURE_7Z_KEY);
    assert!(left.is_empty(), "the key of a 7z archive is still in memory after the extraction has returned: {left:?}");

    use_an_aes_key();
    let left = copies_in_memory(&AES_KEY);
    assert!(left.is_empty(), "an AES key, which opens its own schedule, is still in memory after every cipher is gone: {left:?}");

    use_a_7z_key();
    let left = copies_in_memory(&SEVENZ_KEY);
    assert!(left.is_empty(), "a 7z key is still in memory after its Keys were dropped: {left:?}");
}
