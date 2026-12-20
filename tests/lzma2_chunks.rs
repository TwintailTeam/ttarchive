mod common;

use std::io::Read;
use std::path::Path;

use ttarchive::Error;
use ttarchive::codecs::lzma::{Properties, lzma2};

const DICT_64K: u8 = 8;

fn fixture(name: &str) -> Vec<u8> { std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/lzma").join(name)).unwrap_or_else(|e| panic!("read {name}: {e}")) }

fn packed(data: &[u8]) -> (Vec<u8>, u8) {
    let properties = Properties { lc: 3, lp: 0, pb: 2, dict_size: 1 << 16 };
    (lzma2::compress(data, properties, 16).unwrap(), lzma2::dictionary_code(properties.dict_size))
}

fn refusal(stream: &[u8], prop: u8) -> String {
    match lzma2::decompress(stream, prop, 0) {
        Err(Error::Malformed { detail, .. }) => detail,
        Err(other) => panic!("expected a malformed-stream error, got {other}"),
        Ok(out) => panic!("the stream should be refused, but decoded to {} bytes", out.len()),
    }
}

#[test]
fn an_lzma2_stream_that_stops_before_its_closing_zero_byte_is_truncated() {
    let data = common::compressible(100_000);
    let (stream, prop) = packed(&data);
    assert_eq!(stream.last(), Some(&0), "our writer closes the stream with a zero byte");
    assert_eq!(lzma2::decompress(&stream, prop, 0).unwrap(), data);

    let detail = refusal(&stream[..stream.len() - 1], prop);
    assert!(detail.contains("without the zero byte"), "{detail}");

    assert!(refusal(&[], prop).contains("without the zero byte"), "an empty stream has no closing byte either");
}

#[test]
fn an_end_marker_inside_an_lzma2_chunk_is_refused() {
    let detail = refusal(&fixture("end_marker_in_chunk.lzma2"), DICT_64K);
    assert!(detail.contains("end marker"), "{detail}");
}

#[test]
fn lzma2_refuses_literal_settings_that_only_plain_lzma_allows() {
    let detail = refusal(&fixture("lc4_lp1.lzma2"), DICT_64K);
    assert!(detail.contains("lc=4 and lp=1"), "{detail}");
}

fn chunks(stream: &[u8]) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut at = 0usize;
    while stream[at] != 0 {
        let control = stream[at];
        assert!(control >= 0x80, "this walk expects compressed chunks only");
        let packed = ((stream[at + 3] as usize) << 8 | stream[at + 4] as usize) + 1;
        let header = if control >= 0xC0 { 6 } else { 5 };
        found.push((at, header + packed));
        at += header + packed;
    }
    found
}

#[test]
fn an_lzma2_chunk_must_use_every_packed_byte_it_declares() {
    let data = common::compressible(20_000);
    let (stream, prop) = packed(&data);
    let found = chunks(&stream);
    assert_eq!(found.len(), 1, "20 kB of text fits one chunk");
    let (at, len) = found[0];

    let mut padded = stream[..at + len].to_vec();
    padded.push(0x55);
    padded.extend_from_slice(&stream[at + len..]);
    let declared = ((padded[at + 3] as usize) << 8 | padded[at + 4] as usize) + 1;
    padded[at + 3] = (declared >> 8) as u8;
    padded[at + 4] = declared as u8;

    let detail = refusal(&padded, prop);
    assert!(detail.contains("packed bytes"), "{detail}");
}

#[test]
fn an_lzma2_chunk_cut_short_by_its_own_header_is_refused() {
    let data = common::compressible(20_000);
    let (stream, prop) = packed(&data);
    let (at, len) = chunks(&stream)[0];

    let mut clipped = stream[..at + len - 1].to_vec();
    clipped.extend_from_slice(&stream[at + len..]);
    let declared = ((clipped[at + 3] as usize) << 8 | clipped[at + 4] as usize) - 1;
    clipped[at + 3] = (declared >> 8) as u8;
    clipped[at + 4] = declared as u8;

    assert!(lzma2::decompress(&clipped, prop, 0).is_err(), "a chunk one byte short of its data should not decode");
}

#[test]
fn a_failed_lzma2_reader_stays_failed() {
    let data = common::compressible(300_000);
    let (stream, prop) = packed(&data);
    let cut = &stream[..stream.len() - 1];

    let mut reader = lzma2::Lzma2Decoder::new(cut, lzma2::dictionary_size(prop).unwrap());
    let mut sink = Vec::new();
    assert!(reader.read_to_end(&mut sink).is_err());

    let mut more = [0u8; 64];
    assert!(reader.read(&mut more).is_err(), "a reader that reported an error should not go on to report a clean end");
}

#[test]
fn a_failed_lzma_reader_stays_failed() {
    use ttarchive::codecs::lzma;

    let data = common::compressible(300_000);
    let stream = lzma::alone::compress(&data, 16).unwrap();
    let cut = &stream[..stream.len() / 2];

    let mut reader = lzma::alone::reader(cut).unwrap();
    let mut sink = Vec::new();
    assert!(reader.read_to_end(&mut sink).is_err(), "half a stream should not decode");

    let mut more = [0u8; 64];
    assert!(reader.read(&mut more).is_err(), "a reader that reported an error should not go on to hand out what it had decoded");
}

#[test]
fn an_lzma2_stream_whose_first_chunk_keeps_the_dictionary_is_refused() {
    let stored_without_reset = [0x02, 0x00, 0x00, b'x', 0x00];
    assert!(refusal(&stored_without_reset, DICT_64K).contains("does not reset the dictionary"));

    let data = common::compressible(20_000);
    let (mut stream, prop) = packed(&data);
    assert!(stream[0] >= 0xE0, "our first chunk resets everything");
    stream[0] = 0xC0 | (stream[0] & 0x1F);
    assert!(refusal(&stream, prop).contains("does not reset the dictionary"));
}

#[test]
fn an_lzma2_chunk_after_a_dictionary_reset_must_bring_its_properties() {
    let data = common::compressible(20_000);
    let (stream, prop) = packed(&data);

    let mut after_stored = vec![0x01, 0x00, 0x00, b'x'];
    let mut chunk = stream.clone();
    chunk[0] = 0x80 | (chunk[0] & 0x1F);
    chunk.remove(5);
    after_stored.extend_from_slice(&chunk);

    assert!(refusal(&after_stored, prop).contains("properties that were never sent"));
}

#[test]
fn the_largest_lzma2_dictionary_costs_nothing_until_it_is_used() {
    let data = common::compressible(50_000);
    let (stream, _) = packed(&data);

    for prop in [31u8, 37, 39, 40] {
        let size = lzma2::dictionary_size(prop).unwrap();
        assert!(size > 1 << 26, "byte {prop} names a large dictionary");

        let mut reader = lzma2::Lzma2Decoder::new(stream.as_slice(), size);
        assert_eq!(reader.dictionary_size(), size);

        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap_or_else(|e| panic!("dictionary byte {prop}: {e}"));
        assert!(out == data, "dictionary byte {prop}: contents differ");
    }
}

#[test]
fn an_lzma_stream_may_declare_any_dictionary_its_header_can_hold() {
    use ttarchive::codecs::lzma;

    let data = common::compressible(50_000);
    let mut stream = lzma::alone::compress(&data, 16).unwrap();

    for declared in [(1u32 << 30) + 1, 3 << 30, u32::MAX] {
        stream[1..5].copy_from_slice(&declared.to_le_bytes());

        let mut reader = lzma::alone::reader(stream.as_slice()).unwrap_or_else(|e| panic!("a {declared} byte dictionary: {e}"));
        assert_eq!(reader.dictionary_size(), declared);

        let mut out = Vec::new();
        reader.read_to_end(&mut out).unwrap_or_else(|e| panic!("a {declared} byte dictionary: {e}"));
        assert!(out == data, "a {declared} byte dictionary: contents differ");
    }
}

/// The chunks of an LZMA2 stream as `(unpacked, packed)`, with `None` for
/// the packed size of a chunk that is stored as it is.
fn chunks_of(stream: &[u8]) -> Vec<(usize, Option<usize>)> {
    let mut chunks = Vec::new();
    let mut at = 0usize;
    loop {
        let control = stream[at];
        let word = |from: usize| ((stream[from] as usize) << 8 | stream[from + 1] as usize) + 1;
        match control {
            0 => {
                assert_eq!(at + 1, stream.len(), "the closing byte should be the last");
                return chunks;
            }
            1 | 2 => {
                let size = word(at + 1);
                chunks.push((size, None));
                at += 3 + size;
            }
            _ => {
                assert!(control >= 0x80, "control byte {control:#04x} is none the format has");
                let unpacked = ((control as usize & 0x1f) << 16) + word(at + 1);
                let packed = word(at + 3);
                chunks.push((unpacked, Some(packed)));
                at += if control >= 0xc0 { 6 } else { 5 } + packed;
            }
        }
    }
}

/// Words in an order that never settles, so that the text packs well but not
/// to nothing.
fn chatter(len: usize, mut seed: u32) -> Vec<u8> {
    const WORDS: [&[u8]; 16] = [b"chunk ", b"header ", b"packed ", b"stored ", b"window ", b"the ", b"of ", b"and ", b"size ", b"limit ", b"byte ", b"stream ", b"a ", b"to ", b"is\n", b"reset "];
    let mut out = Vec::with_capacity(len + 8);
    while out.len() < len {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        out.extend_from_slice(WORDS[(seed >> 7) as usize % 16]);
    }
    out.truncate(len);
    out
}

#[test]
fn a_packed_chunk_is_filled_to_what_its_header_can_count_rather_than_closed_every_32_kib() {
    let data = chatter(3 << 19, 5);
    let properties = Properties { lc: 3, lp: 0, pb: 2, dict_size: 1 << 21 };
    let stream = lzma2::compress(&data, properties, 32).unwrap();
    assert!(lzma2::decompress(&stream, lzma2::dictionary_code(properties.dict_size), data.len()).unwrap() == data);

    let chunks = chunks_of(&stream);
    assert_eq!(chunks.iter().map(|(unpacked, _)| unpacked).sum::<usize>(), data.len());
    for &(unpacked, packed) in &chunks {
        let packed = packed.expect("text should never be stored");
        assert!(unpacked <= 1 << 21 && packed <= 1 << 16, "a chunk of {unpacked} bytes packed to {packed} is more than its header can say");
    }

    // Every chunk but the last should be nearly full one way or the other.
    let (last, full) = chunks.split_last().unwrap();
    for &(unpacked, packed) in full {
        assert!(packed.unwrap() >= 48 << 10 || unpacked == 1 << 21, "a chunk was closed at {unpacked} bytes packed to {packed:?} with input still to come");
    }
    assert!(chunks.len() < data.len() / (32 << 10) / 2, "{} chunks for {} bytes, {last:?} last", chunks.len(), data.len());
}

#[test]
fn what_does_not_pack_is_stored_in_chunks_of_at_most_64_kib_and_packing_resumes_after_it() {
    let noise = common::pseudo_random(400_000, 3);
    let text = chatter(300_000, 9);
    let data = [text.as_slice(), noise.as_slice(), text.as_slice(), &[0u8; 70_000]].concat();

    let properties = Properties { lc: 3, lp: 0, pb: 2, dict_size: 1 << 20 };
    for depth in [8usize, 32] {
        let stream = lzma2::compress(&data, properties, depth).unwrap();
        assert!(lzma2::decompress(&stream, lzma2::dictionary_code(properties.dict_size), data.len()).unwrap() == data, "depth {depth}");

        let chunks = chunks_of(&stream);
        let stored: usize = chunks.iter().filter(|(_, packed)| packed.is_none()).map(|(unpacked, _)| unpacked).sum();
        assert!(chunks.iter().all(|&(unpacked, packed)| packed.is_some() || unpacked <= 1 << 16), "depth {depth}: {chunks:?}");
        assert!((300_000..=460_000).contains(&stored), "depth {depth}: {stored} bytes were stored of 400,000 that do not pack");
        assert!(matches!(chunks.first(), Some((_, Some(_)))) && matches!(chunks.last(), Some((_, Some(_)))), "depth {depth}: the text at either end should be packed: {chunks:?}");
        assert!(stream.len() < 400_000 + 2 * 70_000 + 8_000, "depth {depth}: {} bytes", stream.len());
    }

    // Noise alone, from the first byte: the first chunk carries the
    // dictionary reset whether it is stored or not.
    let stream = lzma2::compress(&noise, properties, 32).unwrap();
    assert_eq!(stream[0], 1, "a stored first chunk has to reset the dictionary");
    assert!(lzma2::decompress(&stream, lzma2::dictionary_code(properties.dict_size), noise.len()).unwrap() == noise);
    assert!(stream.len() <= noise.len() + 3 * noise.len().div_ceil(40_000) + 1, "{} bytes for {} of noise", stream.len(), noise.len());
}
