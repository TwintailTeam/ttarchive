// Alone in its file: it reads the process's peak memory, which any other
// test running beside it would raise.
#![cfg(target_os = "linux")]

use ttarchive::sevenz::number::put_number;
use ttarchive::sevenz::{BytesSource, SevenZReader};
use ttarchive::utils::crc32::checksum;
use ttarchive::utils::limits::MemoryLimit;

fn peak_kib() -> u64 { std::fs::read_to_string("/proc/self/status").ok().and_then(|status| status.lines().find_map(|line| line.strip_prefix("VmHWM:")).and_then(|value| value.trim().trim_end_matches("kB").trim().parse().ok())).unwrap_or(0) }

/// A 7z file that is nothing but this header.
fn archive_of(header: &[u8]) -> Vec<u8> {
    let mut start = Vec::new();
    start.extend_from_slice(&0u64.to_le_bytes());
    start.extend_from_slice(&(header.len() as u64).to_le_bytes());
    start.extend_from_slice(&checksum(header).to_le_bytes());

    let mut archive = vec![0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C, 0, 4];
    archive.extend_from_slice(&checksum(&start).to_le_bytes());
    archive.extend_from_slice(&start);
    archive.extend_from_slice(header);
    archive
}

#[test]
fn a_count_with_nothing_behind_it_does_not_size_a_vector() {
    let count = 1u64 << 28;

    // "All of them are defined" is a single byte. This header says it of the
    // checksums of a quarter of a billion packed streams and then ends, with
    // or without a few bytes of the first checksum.
    let mut cut_short = vec![0x01, 0x04, 0x06, 0x00];
    put_number(&mut cut_short, count);
    cut_short.extend_from_slice(&[0x0A, 0x01]);

    let mut with_a_start = cut_short.clone();
    with_a_start.extend_from_slice(&[0xAA, 0xBB, 0xCC]);

    for (label, header) in [("nothing after the flag", cut_short), ("three bytes after the flag", with_a_start)] {
        let before = peak_kib();
        let error = SevenZReader::within(BytesSource::new(archive_of(&header)), None, MemoryLimit::UNLIMITED).expect_err(&format!("{label}: a header that ends mid-list was opened"));
        let grown = peak_kib().saturating_sub(before);

        assert!(matches!(error, ttarchive::Error::Malformed { .. }), "{label}: {error}");
        assert!(grown < 16 * 1024, "{label}: a {} byte header raised the peak by {} MiB", header.len(), grown / 1024);
    }
}
