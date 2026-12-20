// Alone in its file: it reads the process's peak memory, which any other
// test running beside it would raise. Only Linux says what that peak was.
#![cfg(target_os = "linux")]

mod common;

use std::io::Read;

use common::TempDir;
use ttarchive::crypto::Password;
use ttarchive::sevenz::SevenZReader;
use ttarchive::sevenz::writer::{Item, Options, Packing, SevenZWriter};

fn item(name: &str) -> Item { Item { name: name.into(), mtime: Some(1_700_000_000), mtime_nanos: 0, attributes: Some(0x20) } }

/// Noise that is made as it is read, so the test never holds what it writes.
struct Noise {
    left: u64,
    state: u32,
    crc: ttarchive::utils::crc32::Crc32,
}

impl Read for Noise {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let take = (buf.len() as u64).min(self.left) as usize;
        for slot in &mut buf[..take] {
            self.state = self.state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *slot = (self.state >> 24) as u8;
        }
        self.crc.update(&buf[..take]);
        self.left -= take as u64;
        Ok(take)
    }
}

#[test]
fn writing_a_folder_far_larger_than_any_buffer_does_not_hold_it() {
    fn peak_kib() -> u64 { std::fs::read_to_string("/proc/self/status").ok().and_then(|status| status.lines().find_map(|line| line.strip_prefix("VmHWM:")).and_then(|value| value.trim().trim_end_matches("kB").trim().parse().ok())).unwrap_or(0) }

    let dir = TempDir::new("sz-stream-memory");
    let size = 96u64 << 20;

    // Noise does not pack, so every byte that goes in comes out, and a writer
    // that kept the folder until it was closed would be holding all of it.
    for (label, packing, password) in [("stored", Packing::Copy, None), ("stored and encrypted", Packing::Copy, Some("pw")), ("deflate and encrypted", Packing::Deflate, Some("pw"))] {
        let path = dir.join("big.7z");
        let before = peak_kib();

        let options = Options { packing, password: password.map(Password::from), ..Options::default() };
        let mut writer = SevenZWriter::new(std::io::BufWriter::new(std::fs::File::create(&path).unwrap()), options).unwrap();
        let mut noise = Noise { left: size, state: 12345, crc: ttarchive::utils::crc32::Crc32::new() };
        writer.add_stream(&item("noise.bin"), &mut noise, size).unwrap();
        writer.finish().unwrap();
        let wanted = noise.crc.finish();

        let grown = peak_kib().saturating_sub(before);
        assert!(grown < 24 * 1024, "{label}: writing {} MiB raised the peak by {} MiB", size >> 20, grown / 1024);
        assert!(std::fs::metadata(&path).unwrap().len() >= size, "{label}");

        let reader = SevenZReader::open_with(&path, password.map(Password::from)).unwrap();
        let location = reader.locations().unwrap().remove(0);
        assert_eq!((location.size, location.crc), (size, Some(wanted)), "{label}");

        let mut crc = ttarchive::utils::crc32::Crc32::new();
        let mut stream = reader.entry_reader(&location).unwrap();
        let mut buffer = vec![0u8; 1 << 16];
        loop {
            let n = stream.read(&mut buffer).unwrap();
            if n == 0 {
                break;
            }
            crc.update(&buffer[..n]);
        }
        assert_eq!(crc.finish(), wanted, "{label}: the folder does not read back");
    }
}
