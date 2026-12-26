#![cfg(target_os = "linux")]

mod common;

use std::io::{Read, Seek, SeekFrom};

use ttarchive::Archive;
use ttarchive::crypto::aes::{AesCtr, CbcDecrypt, CbcEncrypt};
use ttarchive::crypto::sevenz_aes::{Keys, Properties};
use ttarchive::crypto::{Password, Secret};

const MASK: u8 = 0x5A;

const PASSWORD: &str = "pw-for-the-wipe-test";

const SEVENZ_KEY: [u8; 32] = [0xe8, 0xf1, 0x6e, 0xda, 0x64, 0xc0, 0x05, 0xfd, 0xd1, 0xf8, 0xbc, 0x7e, 0x1d, 0xdc, 0x56, 0x30, 0x3f, 0xc1, 0x0f, 0xf3, 0x7d, 0xdb, 0x5b, 0xde, 0x55, 0x96, 0x5d, 0xc8, 0xfa, 0x9c, 0xb5, 0x4d];

const AES_KEY: [u8; 32] = [0x59, 0x50, 0x4b, 0x42, 0x45, 0x7c, 0x77, 0x6e, 0x61, 0x18, 0x13, 0x0a, 0x0d, 0x04, 0x3f, 0x36, 0x29, 0x20, 0xdb, 0xd2, 0xd5, 0xcc, 0xc7, 0xfe, 0xf1, 0xe8, 0xe3, 0x9a, 0x9d, 0x94, 0x8f, 0x86];

const FIXTURE_7Z_KEY: [u8; 32] = [0xc7, 0x56, 0x00, 0xc2, 0xc1, 0xe6, 0x09, 0xd7, 0x11, 0x0d, 0x42, 0x7f, 0x91, 0x4a, 0xc9, 0xea, 0x23, 0xc9, 0x1d, 0xd4, 0x35, 0x28, 0x0a, 0x93, 0x89, 0xe5, 0xba, 0xea, 0x64, 0x86, 0x31, 0x13];

const FIXTURE_ZIP_KEY: [u8; 32] = [0x35, 0xfa, 0x5b, 0xa1, 0x82, 0x2a, 0x62, 0xf7, 0x9d, 0x6e, 0xa0, 0x03, 0x01, 0xdd, 0x45, 0xc8, 0x56, 0x8c, 0x0a, 0xa9, 0x6f, 0xe0, 0xc2, 0x4e, 0x2e, 0xa8, 0x53, 0xa3, 0x9a, 0x07, 0xd2, 0x6a];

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
            let own = chunk.as_ptr() as u64..chunk.as_ptr() as u64 + chunk.len() as u64;
            for (index, window) in chunk[..got].windows(32).enumerate() {
                if window.iter().zip(masked).all(|(byte, masked)| byte ^ MASK == *masked) && !own.contains(&(at + index as u64)) {
                    found.push(name.to_string());
                }
            }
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
