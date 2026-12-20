// Alone in its file: it reads the process's peak memory, which any other
// test running beside it would raise. Only Linux says what that peak was.
#![cfg(target_os = "linux")]

mod common;

use std::io::Read;

use common::TempDir;
use ttarchive::Archive;
use ttarchive::codecs::{Method, legacy};

/// Bits in the order the PKZIP 1 methods read them: lowest bit of each byte first.
#[derive(Default)]
struct Bits {
    bytes: Vec<u8>,
    pending: u64,
    held: u32,
}

impl Bits {
    fn put(&mut self, value: u32, count: u32) {
        self.pending |= u64::from(value) << self.held;
        self.held += count;
        while self.held >= 8 {
            self.bytes.push(self.pending as u8);
            self.pending >>= 8;
            self.held -= 8;
        }
    }

    fn bytes(mut self) -> Vec<u8> {
        if self.held > 0 {
            self.bytes.push(self.pending as u8);
        }
        self.bytes
    }
}

/// `a`, then every code from 257 up, each asked for before the decoder has
/// finished adding it and so one `a` longer than the last: 31 MB from 13 KB.
fn shrunk_run() -> (Vec<u8>, u64) {
    let mut bits = Bits::default();
    let mut width = 9;
    let mut size = 1u64;

    bits.put(u32::from(b'a'), width);
    for code in 257..8192u32 {
        if code == 1 << width {
            bits.put(256, width);
            bits.put(1, width);
            width += 1;
        }
        bits.put(code, width);
        size += u64::from(code - 255);
    }
    (bits.bytes(), size)
}

/// No follower sets, `a`, then the longest match one byte back over and over.
fn reduced_run(factor: u32, size: u64) -> (Vec<u8>, u64) {
    let mask = 0x7f >> (factor - 1);
    let mut bits = Bits::default();
    for _ in 0..256 {
        bits.put(0, 6);
    }

    bits.put(u32::from(b'a'), 8);
    let mut made = 1u64;
    while made < size {
        for byte in [0x90, mask, 255, 0] {
            bits.put(byte, 8);
        }
        made += u64::from(mask) + 255 + 3;
    }
    (bits.bytes(), made)
}

/// The small dictionary and two trees of six-bit codes; `a`, then the longest
/// match one byte back over and over.
fn imploded_run(size: u64) -> (Vec<u8>, u64) {
    let mut bits = Bits::default();
    for _ in 0..2 {
        bits.put(3, 8);
        for _ in 0..4 {
            bits.put(0xf5, 8);
        }
    }
    // A six-bit code is sent highest bit first, and symbol `s` has code `63 - s`.
    let symbol = |bits: &mut Bits, value: u32| (0..6).rev().for_each(|bit| bits.put((63 - value) >> bit & 1, 1));

    bits.put(1, 1);
    bits.put(u32::from(b'a'), 8);
    let mut made = 1u64;
    while made < size {
        bits.put(0, 1);
        bits.put(0, 6);
        symbol(&mut bits, 0);
        symbol(&mut bits, 63);
        bits.put(255, 8);
        made += 63 + 255 + 2;
    }
    (bits.bytes(), made)
}

fn zip_of(method: u16, packed: &[u8], plain_len: u32, crc: u32) -> Vec<u8> {
    let mut zip = Vec::new();
    let sizes = |zip: &mut Vec<u8>| {
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        zip.extend_from_slice(&plain_len.to_le_bytes());
        zip.extend_from_slice(&[1, 0]);
    };

    zip.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04, 10, 0, 0, 0]);
    zip.extend_from_slice(&method.to_le_bytes());
    zip.extend_from_slice(&[0, 0, 0x21, 0x58]);
    sizes(&mut zip);
    zip.extend_from_slice(&[0, 0, b'f']);
    zip.extend_from_slice(packed);

    let directory = zip.len() as u32;
    zip.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02, 20, 0, 10, 0, 0, 0]);
    zip.extend_from_slice(&method.to_le_bytes());
    zip.extend_from_slice(&[0, 0, 0x21, 0x58]);
    sizes(&mut zip);
    zip.extend_from_slice(&[0; 16]);
    zip.push(b'f');
    let directory_len = zip.len() as u32 - directory;

    zip.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 1, 0, 1, 0]);
    zip.extend_from_slice(&directory_len.to_le_bytes());
    zip.extend_from_slice(&directory.to_le_bytes());
    zip.extend_from_slice(&[0, 0]);
    zip
}

fn peak_kib() -> u64 { std::fs::read_to_string("/proc/self/status").ok().and_then(|status| status.lines().find_map(|line| line.strip_prefix("VmHWM:")).and_then(|value| value.trim().trim_end_matches("kB").trim().parse().ok())).unwrap_or(0) }

#[test]
fn unpacking_a_legacy_entry_takes_the_same_memory_however_large_the_entry_is() {
    let size = 48u64 << 20;
    let streams = [("shrink", Method::Shrink, shrunk_run()), ("reduce 1", Method::Reduce(1), reduced_run(1, size)), ("reduce 4", Method::Reduce(4), reduced_run(4, size)), ("implode", Method::Implode, imploded_run(size))];

    // Through the reader alone, with nowhere for the bytes to go.
    for (label, method, (packed, size)) in &streams {
        let before = peak_kib();

        let mut reader = legacy::Reader::exact(*method, packed.as_slice(), 0, *size).unwrap();
        let mut buffer = vec![0u8; 64 * 1024];
        let mut seen = 0u64;
        loop {
            let count = reader.read(&mut buffer).unwrap();
            if count == 0 {
                break;
            }
            assert!(buffer[..count].iter().all(|&byte| byte == b'a'), "{label}");
            seen += count as u64;
        }
        assert_eq!(seen, *size, "{label}");

        let grown = peak_kib().saturating_sub(before);
        assert!(grown < 4 * 1024, "{label}: unpacking {} MiB raised the peak by {} KiB", size >> 20, grown);
    }

    // And as an archive is extracted, onto disk.
    let dir = TempDir::new("legacy-memory");
    for (label, method, (packed, size)) in &streams {
        let mut crc = ttarchive::utils::crc32::Crc32::new();
        let block = vec![b'a'; 1 << 20];
        let mut left = *size;
        while left > 0 {
            let count = left.min(block.len() as u64) as usize;
            crc.update(&block[..count]);
            left -= count as u64;
        }
        let archive = dir.write("a.zip", zip_of(method.code(), packed, *size as u32, crc.finish()));
        let before = peak_kib();

        Archive::new(&archive).set_threads(Some(1)).extract_to(dir.join("out")).unwrap();
        assert_eq!(std::fs::metadata(dir.join("out/f")).unwrap().len(), *size, "{label}");

        let grown = peak_kib().saturating_sub(before);
        assert!(grown < 16 * 1024, "{label}: extracting {} MiB raised the peak by {} KiB", size >> 20, grown);
        std::fs::remove_file(dir.join("out/f")).unwrap();
    }
}
