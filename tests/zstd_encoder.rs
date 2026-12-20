mod common;

use std::io::Write;
use std::process::{Command, Stdio};

use ttarchive::codecs::zstd;

const FAST: usize = 8;
const DEFAULT: usize = 32;
const BEST: usize = 128;

fn one_shot(data: &[u8], depth: usize) -> Vec<u8> {
    let packed = zstd::encode::compress_at(data, true, depth).expect("compress");
    let back = zstd::decompress(&packed, data.len()).unwrap_or_else(|error| panic!("{} bytes at depth {depth} should decode: {error}", data.len()));
    assert!(back == data, "{} bytes at depth {depth} came back different", data.len());
    packed
}

fn streamed(data: &[u8], depth: usize, piece: usize) -> Vec<u8> {
    let mut writer = zstd::encode::Writer::new(Vec::new(), true, depth).expect("start");
    for part in data.chunks(piece.max(1)) {
        writer.push(part).expect("push");
    }
    let packed = writer.finish().expect("finish");
    let back = zstd::decompress(&packed, data.len()).unwrap_or_else(|error| panic!("{} bytes streamed at depth {depth} should decode: {error}", data.len()));
    assert!(back == data, "{} bytes streamed at depth {depth} came back different", data.len());
    packed
}

fn reference_decodes(frame: &[u8], want: &[u8], what: &str) {
    let mut child = Command::new("zstd").args(["-d", "-q", "-c"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("zstd should start");
    let mut stdin = child.stdin.take().expect("zstd takes its input on a pipe");
    let input = frame.to_vec();
    let feeder = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output().expect("zstd should finish");
    let _ = feeder.join().expect("the feeding thread should not panic");
    assert!(output.status.success(), "{what}: zstd refused our frame: {}", String::from_utf8_lossy(&output.stderr));
    assert!(output.stdout == want, "{what}: zstd decoded our frame to different bytes");
}

/// Bytes with no repeats to match, drawn unevenly from `alphabet`.
fn uneven(len: usize, seed: u32, alphabet: &[u8]) -> Vec<u8> {
    let raw = common::pseudo_random(len * 2, seed);
    raw.as_chunks::<2>().0.iter().map(|pair| alphabet[(usize::from(pair[0]).min(usize::from(pair[1])) * alphabet.len()) >> 8]).collect()
}

fn shapes() -> Vec<(&'static str, Vec<u8>)> {
    let high: Vec<u8> = (0x80..=0xFFu8).collect();
    let all: Vec<u8> = (0..=0xFFu8).collect();

    let mut mixed = common::compressible(70_000);
    mixed.extend_from_slice(&common::pseudo_random(50_000, 3));
    mixed.extend_from_slice(&common::machine_code()[..180_000]);
    mixed.extend_from_slice(&common::filled(140_000, 0));
    mixed.extend_from_slice(&uneven(60_000, 4, &high));
    mixed.extend_from_slice(&common::call_heavy(90_000));

    vec![("empty", Vec::new()), ("one byte", vec![7]), ("phrase", common::compressible(5_000)), ("zeros", common::filled(400_000, 0)), ("noise", common::pseudo_random(300_000, 1)), ("two symbols", common::two_symbol(150_000, 2)), ("high bytes", uneven(200_000, 5, &high)), ("every byte", uneven(200_000, 6, &all)), ("machine code", common::machine_code()), ("calls", common::call_heavy(300_000)), ("mixed", mixed)]
}

#[test]
fn every_length_from_nothing_to_three_hundred_bytes_round_trips() {
    let text = common::compressible(300);
    let noise = common::pseudo_random(300, 9);
    let pairs = common::two_symbol(300, 10);

    for len in 0..=300 {
        for depth in [FAST, DEFAULT, BEST] {
            one_shot(&text[..len], depth);
            one_shot(&noise[..len], depth);
            one_shot(&pairs[..len], depth);
        }
        streamed(&pairs[..len], DEFAULT, 7);
    }
}

#[test]
fn inputs_that_end_on_or_beside_a_block_boundary_round_trip() {
    let source = common::machine_code();
    let zeros = common::filled(400_000, 0);

    for len in [131_071, 131_072, 131_073, 262_143, 262_144, 262_145] {
        for depth in [FAST, DEFAULT, BEST] {
            one_shot(&source[..len], depth);
            one_shot(&zeros[..len], depth);
            streamed(&source[..len], depth, 131_072);
            streamed(&source[..len], depth, 4_099);
        }
    }
}

#[test]
fn literals_that_use_the_upper_half_of_the_byte_range_are_still_huffman_coded() {
    let high: Vec<u8> = (0x80..=0xFFu8).collect();
    let data = uneven(200_000, 5, &high);
    let packed = one_shot(&data, DEFAULT);

    assert!(packed.len() * 100 < data.len() * 90, "{} bytes of unevenly spread high bytes packed to {}", data.len(), packed.len());
}

#[test]
fn literals_that_use_every_byte_value_are_still_huffman_coded() {
    let all: Vec<u8> = (0..=0xFFu8).collect();
    let data = uneven(200_000, 6, &all);
    let packed = one_shot(&data, DEFAULT);

    assert!(packed.len() * 100 < data.len() * 98, "{} bytes of unevenly spread bytes packed to {}", data.len(), packed.len());
}

#[test]
fn a_block_gets_sequence_tables_fitted_to_it() {
    // Short matches at scattered distances between unmatched bytes: the
    // format's predefined tables price these far above what a fitted one does.
    let noise = common::pseudo_random(40_000, 11);
    let mut data = Vec::with_capacity(400_000);
    let mut at = 0usize;
    while data.len() < 400_000 {
        data.extend_from_slice(&noise[at % 30_000..at % 30_000 + 16]);
        data.push((at % 251) as u8);
        at += 4_099;
    }

    let packed = one_shot(&data, DEFAULT);
    assert!(packed.len() * 100 < data.len() * 35, "{} bytes of fixed-length repeats packed to {}", data.len(), packed.len());
}

#[test]
fn the_reference_decoder_reads_every_frame_this_encoder_writes() {
    if !common::have("zstd") {
        return common::skip("zstd");
    }

    for (name, data) in shapes() {
        for depth in [FAST, DEFAULT, BEST] {
            reference_decodes(&one_shot(&data, depth), &data, &format!("{name} at depth {depth}"));
        }
        reference_decodes(&streamed(&data, DEFAULT, 50_000), &data, &format!("{name} streamed"));
    }

    let source = common::machine_code();
    for len in [1, 2, 3, 9, 17, 63, 64, 65, 255, 256, 257, 1_023, 1_024, 1_025, 16_383, 16_384, 131_071, 131_072, 131_073] {
        reference_decodes(&one_shot(&source[..len], DEFAULT), &source[..len], &format!("{len} bytes of machine code"));
    }
}

/// Fixed-width records, each a copy of the one before with a single byte
/// changed: every match is at the same distance as the last.
fn records(count: usize) -> Vec<u8> {
    let noise = common::pseudo_random(count + 64, 21);
    let mut record = noise[..64].to_vec();
    let mut data = Vec::with_capacity(count * 64);
    for index in 0..count {
        record[(index * 7) % 64] = noise[64 + index];
        data.extend_from_slice(&record);
    }
    data
}

#[test]
fn a_match_at_the_distance_just_used_costs_no_offset() {
    let data = records(6_000);
    for depth in [FAST, DEFAULT, BEST] {
        let packed = one_shot(&data, depth);
        assert!(packed.len() * 100 < data.len() * 3, "depth {depth}: {} bytes of near-identical records packed to {}", data.len(), packed.len());
    }
}

#[test]
fn a_stream_far_longer_than_the_window_keeps_finding_matches() {
    // Three slides of the writer's buffer, with the only matches to be had
    // three megabytes back.
    let chunk = common::pseudo_random(3 << 20, 31);
    let mut data = Vec::with_capacity(chunk.len() * 11);
    for _ in 0..11 {
        data.extend_from_slice(&chunk);
    }

    for depth in [FAST, DEFAULT, BEST] {
        let packed = streamed(&data, depth, 1 << 20);
        assert!(packed.len() < chunk.len() + (chunk.len() >> 3), "depth {depth}: {} bytes repeating every {} packed to {}", data.len(), chunk.len(), packed.len());

        if depth == DEFAULT && common::have("zstd") {
            reference_decodes(&packed, &data, "a stream of several windows");
        }
    }
}

#[test]
fn one_call_with_more_than_a_window_of_data_still_records_its_length() {
    let mut data = common::machine_code();
    while data.len() < zstd::encode::WINDOW_SIZE + 300_000 {
        data.extend_from_within(..);
    }
    data.truncate(zstd::encode::WINDOW_SIZE + 300_000);

    let packed = one_shot(&data, DEFAULT);
    assert_eq!(packed[4] >> 6, 2, "the frame should carry a four-byte content size");
    assert_eq!(u32::from_le_bytes(packed[6..10].try_into().unwrap()) as usize, data.len());

    if common::have("zstd") {
        reference_decodes(&packed, &data, "one call past the window size");
    }
}

#[test]
fn a_deeper_search_packs_tighter() {
    let mut data = common::machine_code();
    data.extend_from_slice(&records(3_000));
    data.extend_from_slice(&common::call_heavy(200_000));

    let sizes: Vec<usize> = [FAST, DEFAULT, BEST].iter().map(|&depth| one_shot(&data, depth).len()).collect();
    assert!(sizes[1] < sizes[0], "default made {} bytes and fast {}", sizes[1], sizes[0]);
    assert!(sizes[2] < sizes[1], "best made {} bytes and default {}", sizes[2], sizes[1]);
}
