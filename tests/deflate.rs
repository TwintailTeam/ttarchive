use std::fs;
use std::io::{Read, Write};
use std::path::PathBuf;

use ttarchive::codecs::Level;
use ttarchive::codecs::deflate::{DeflateEncoder, InflateReader, compress, decompress};

fn fixture_dir() -> PathBuf { PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/deflate") }

const CASES: [&str; 9] = ["empty", "single_byte", "text", "repeat_one", "incompressible", "binary_struct", "long_matches", "max_distance", "mixed"];

fn read_case(name: &str, suffix: &str) -> (Vec<u8>, Vec<u8>) {
    let dir = fixture_dir();
    let raw = fs::read(dir.join(format!("{name}.raw"))).expect("raw fixture");
    let deflated = fs::read(dir.join(format!("{name}{suffix}.deflate"))).expect("deflate fixture");
    (raw, deflated)
}

#[test]
fn inflates_zlib_output() {
    for name in CASES {
        for suffix in ["", ".l0", ".l9"] {
            let (raw, deflated) = read_case(name, suffix);
            let got = decompress(&deflated, raw.len()).unwrap_or_else(|e| panic!("{name}{suffix}: {e}"));
            assert_eq!(got.len(), raw.len(), "{name}{suffix}: length");
            assert_eq!(got, raw, "{name}{suffix}: contents");
        }
    }
}

struct Trickle<'a> {
    data: &'a [u8],
    chunk: usize,
}

impl Read for Trickle<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.data.len().min(buf.len()).min(self.chunk);
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

fn trickled(data: &[u8], chunk: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    InflateReader::new(Trickle { data, chunk }).read_to_end(&mut out)?;
    Ok(out)
}

#[test]
fn inflates_with_tiny_reads() {
    for name in ["text", "repeat_one", "mixed", "max_distance"] {
        let (raw, deflated) = read_case(name, "");
        for chunk in [1usize, 3, 7, 64] {
            let out = trickled(&deflated, chunk).unwrap_or_else(|e| panic!("{name} chunk {chunk}: {e}"));
            assert_eq!(out, raw, "{name} chunk {chunk}");
        }
    }
}

#[test]
fn inflates_with_tiny_output_reads() {
    let (raw, deflated) = read_case("binary_struct", "");
    let mut reader = InflateReader::new(&deflated[..]);
    let mut out = Vec::new();
    let mut buf = [0u8; 13];
    loop {
        let n = reader.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
    }
    assert_eq!(out, raw);
}

#[test]
fn round_trips_own_output() {
    for name in CASES {
        let (raw, _) = read_case(name, "");
        for level in [Level::None, Level::Fast, Level::Default, Level::Best] {
            let packed = compress(&raw, level);
            let got = decompress(&packed, raw.len()).unwrap_or_else(|e| panic!("{name} {level:?}: {e}"));
            assert_eq!(got, raw, "{name} {level:?}");
        }
    }
}

#[test]
fn achieves_reasonable_ratios() {
    let (text, _) = read_case("text", "");
    let packed = compress(&text, Level::Default);
    assert!(packed.len() < text.len() / 20, "highly repetitive text should compress >20x, got {} -> {}", text.len(), packed.len());

    let (rle, _) = read_case("repeat_one", "");
    let packed = compress(&rle, Level::Default);
    assert!(packed.len() < 1000, "100 KB of one repeated byte should compress to well under 1 KB, got {}", packed.len());

    let (noise, _) = read_case("incompressible", "");
    let packed = compress(&noise, Level::Default);
    assert!(packed.len() <= noise.len() + noise.len() / 1000 + 64, "random data grew too much: {} -> {}", noise.len(), packed.len());
}

#[test]
fn higher_levels_compress_at_least_as_well() {
    let (raw, _) = read_case("long_matches", "");
    let fast = compress(&raw, Level::Fast).len();
    let default = compress(&raw, Level::Default).len();
    let best = compress(&raw, Level::Best).len();

    assert!(default <= fast, "default {default} should not exceed fast {fast}");
    assert!(best <= default, "best {best} should not exceed default {default}");
}

fn prose(len: usize) -> Vec<u8> {
    const WORDS: [&str; 24] = ["archive", "entry", "header", "the", "of", "and", "stream", "block", "window", "length", "distance", "literal", "match", "table", "symbol", "code", "byte", "offset", "volume", "record", "a", "is", "in", "to"];

    let mut state = 0x2545_f491u32;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        (state >> 8) as usize
    };

    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        out.extend_from_slice(WORDS[next() % WORDS.len()].as_bytes());
        out.push(if next() % 11 == 0 { b'\n' } else { b' ' });
    }
    out.truncate(len);
    out
}

#[test]
fn the_lazy_levels_search_their_whole_hash_chain() {
    let data = prose(600_000);
    let fast = compress(&data, Level::Fast).len();
    let default = compress(&data, Level::Default).len();
    let best = compress(&data, Level::Best).len();

    assert_eq!(decompress(&compress(&data, Level::Best), data.len()).unwrap(), data);
    assert!(default * 100 < fast * 90, "default ({default}) should beat fast ({fast}) by a tenth on prose; a chain that loops on itself hides every older match");
    assert!(best * 1000 < default * 990, "best ({best}) should find matches default ({default}) does not");
}

fn base64_noise(len: usize) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    let mut state = 0x9e37_79b9u32;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            ALPHABET[(state >> 13) as usize % 64]
        })
        .collect()
}

#[test]
fn text_with_nothing_to_match_is_still_huffman_coded() {
    let data = base64_noise(1_000_000);

    for level in [Level::Fast, Level::Default, Level::Best] {
        let packed = compress(&data, level);
        assert_eq!(decompress(&packed, data.len()).unwrap(), data, "{level:?}");
        assert!(packed.len() * 100 < data.len() * 78, "{level:?}: six bits of noise a byte should code to about 75%, got {} of {}", packed.len(), data.len());

        let mut encoder = DeflateEncoder::new(Vec::new(), level);
        encoder.write_all(&data).unwrap();
        let streamed = encoder.finish_inner().unwrap();
        assert_eq!(decompress(&streamed, data.len()).unwrap(), data, "{level:?}, streamed");
        assert!(streamed.len() * 100 < data.len() * 78, "{level:?}, streamed: got {} of {}", streamed.len(), data.len());
    }

    let noise: Vec<u8> = (0..600_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8 ^ (i >> 3) as u8).collect();
    let packed = compress(&noise, Level::Default);
    assert_eq!(decompress(&packed, noise.len()).unwrap(), noise);
    assert!(packed.len() <= noise.len() + noise.len() / 1000 + 64, "bytes with nothing to gain must not grow: {} -> {}", noise.len(), packed.len());
}

fn noise(len: usize, seed: u32) -> Vec<u8> {
    let mut state = seed | 1;
    (0..len)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            (state >> 11) as u8
        })
        .collect()
}

fn streamed(data: &[u8], level: Level, piece: usize) -> Vec<u8> {
    let mut encoder = DeflateEncoder::new(Vec::new(), level);
    for part in data.chunks(piece) {
        encoder.write_all(part).unwrap();
    }
    encoder.finish_inner().unwrap()
}

#[test]
fn a_block_can_match_what_the_block_before_it_held() {
    // One block of noise, then the end of it three times over. The copies
    // start a new block, and cost almost nothing only if that block can
    // point back into the one before.
    let mut data = noise(262_144, 7);
    let tail = data[262_144 - 30_000..].to_vec();
    for _ in 0..3 {
        data.extend_from_slice(&tail);
    }

    for level in [Level::Fast, Level::Default, Level::Best] {
        let packed = compress(&data, level);
        assert_eq!(decompress(&packed, data.len()).unwrap(), data, "{level:?}");
        assert!(packed.len() < 262_144 + 4_000, "{level:?}: 90 KB repeating the block before should cost next to nothing, but {} bytes came out as {}", data.len(), packed.len());

        let packed = streamed(&data, level, 10_000);
        assert_eq!(decompress(&packed, data.len()).unwrap(), data, "{level:?}, streamed");
        assert!(packed.len() < 262_144 + 4_000, "{level:?}, streamed: {} bytes came out as {}", data.len(), packed.len());
    }
}

#[test]
fn a_stream_written_in_pieces_is_the_one_compressed_whole() {
    for len in [65_536usize, 262_144, 524_288, 700_001] {
        let data = prose(len);
        for level in [Level::None, Level::Fast, Level::Default, Level::Best] {
            let whole = compress(&data, level);
            for piece in [1_000usize, 65_536, 262_144, 300_000, len] {
                assert!(streamed(&data, level, piece) == whole, "{len} bytes at {level:?} in writes of {piece} differ from the same bytes compressed at once");
            }
        }
    }
}

#[test]
fn a_piece_compressed_after_its_history_refers_back_into_it() {
    use ttarchive::codecs::deflate::{compress_chunk, compress_chunk_after};

    let mut data = noise(100_000, 21);
    let tail = data[100_000 - 20_000..].to_vec();
    data.extend_from_slice(&tail);
    data.extend_from_slice(&prose(150_000));

    for level in [Level::Fast, Level::Default, Level::Best] {
        for piece in [100_000usize, 50_000, 7_001] {
            let (mut alone, mut after) = (Vec::new(), Vec::new());
            let mut start = 0;
            while start < data.len() {
                let end = (start + piece).min(data.len());
                alone.extend_from_slice(&compress_chunk(&data[start..end], level, end == data.len()));
                after.extend_from_slice(&compress_chunk_after(&data[..end], start, level, end == data.len()));
                start = end;
            }

            assert_eq!(decompress(&alone, data.len()).unwrap(), data, "{level:?}, pieces of {piece}, each alone");
            assert_eq!(decompress(&after, data.len()).unwrap(), data, "{level:?}, pieces of {piece}, each after its history");
            assert!(after.len() + 15_000 < alone.len(), "{level:?}, pieces of {piece}: the 20 KB that repeats across the first join should be found, but {} bytes with history is no better than {} without", after.len(), alone.len());
        }
    }

    let nothing_new = compress_chunk_after(&data, data.len(), Level::Default, true);
    assert_eq!(decompress(&nothing_new, 0).unwrap(), b"");
    assert_eq!(compress_chunk_after(&data, 0, Level::Default, true), compress(&data, Level::Default));
}

#[test]
fn matches_of_the_minimum_length_are_found() {
    // Three bytes out of a small set, then one of noise, over and over:
    // nothing ever repeats for four bytes, and a quarter of the size is to be
    // had from the threes.
    let mut state = 0x1234_5678u32;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state
    };
    let table: Vec<[u8; 3]> = (0..48).map(|_| [(next() >> 9) as u8, (next() >> 9) as u8, (next() >> 9) as u8]).collect();
    let mut data = Vec::with_capacity(200_004);
    while data.len() < 200_000 {
        data.extend_from_slice(&table[(next() >> 7) as usize % table.len()]);
        data.push((next() >> 11) as u8);
    }

    let literals_only = compress(&data, Level::Fast).len();
    for level in [Level::Default, Level::Best] {
        let packed = compress(&data, level);
        assert_eq!(decompress(&packed, data.len()).unwrap(), data, "{level:?}");
        assert!(packed.len() * 100 < literals_only * 90, "{level:?}: matches of three bytes should take a tenth off the {literals_only} bytes that Huffman coding alone gives, got {}", packed.len());
    }
}

#[test]
fn a_block_ends_where_its_contents_change() {
    // Six bits of noise a byte, then four. Each half codes to its own
    // entropy under its own Huffman code, 150 KB together; one code for
    // both spends a bit more on every byte.
    let mut data = base64_noise(120_000);
    data.extend(noise(120_000, 99).into_iter().map(|byte| byte & 0x0f));

    for level in [Level::Fast, Level::Default, Level::Best] {
        let packed = compress(&data, level);
        assert_eq!(decompress(&packed, data.len()).unwrap(), data, "{level:?}");
        assert!(packed.len() < 165_000, "{level:?}: two halves that share no symbols should each get a code of their own, got {} for {}", packed.len(), data.len());
    }
}

#[test]
fn matches_are_left_out_where_literals_are_cheaper() {
    // Bytes this few in kind repeat all the time, three or four at a go, and
    // each such match costs more than the literals it replaces: zlib -9
    // makes 120 KB of this, and Huffman coding alone 104 KB.
    let data = fibonacci_skewed();

    for level in [Level::Fast, Level::Default, Level::Best] {
        let packed = compress(&data, level);
        assert_eq!(decompress(&packed, data.len()).unwrap(), data, "{level:?}");
        assert!(packed.len() < 110_000, "{level:?}: 2.5 bits of entropy a byte is 100 KB, got {}", packed.len());
    }
}

#[test]
fn round_trips_multi_block_input() {
    let mut data = Vec::with_capacity(1_500_000);
    let mut x: u32 = 0x1234_5678;
    while data.len() < 1_500_000 {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        data.extend_from_slice(&x.to_le_bytes());
        if x.is_multiple_of(5) {
            data.extend_from_slice(b"a common repeated phrase ");
        }
    }

    let packed = compress(&data, Level::Default);
    assert_eq!(decompress(&packed, data.len()).unwrap(), data);
}

#[test]
fn round_trips_skewed_frequency_distributions() {
    for alphabet in [24usize, 40, 64, 96, 140, 200, 255] {
        let mut data: Vec<u8> = Vec::new();
        let (mut a, mut b) = (1u64, 1u64);
        for symbol in 0..alphabet {
            let count = a.min(4096);
            for _ in 0..count {
                data.push(symbol as u8);
            }
            let next = a.saturating_add(b);
            b = a;
            a = next;
        }

        let mut shuffled = Vec::with_capacity(data.len());
        let mut index = 0usize;
        while shuffled.len() < data.len() {
            shuffled.push(data[index % data.len()]);
            index = index.wrapping_add(7919);
        }

        for level in [Level::Fast, Level::Default, Level::Best] {
            let packed = compress(&shuffled, level);
            let got = decompress(&packed, shuffled.len()).unwrap_or_else(|e| panic!("alphabet {alphabet}, {level:?}: {e}"));
            assert_eq!(got, shuffled, "alphabet {alphabet}, {level:?}");
        }
    }
}

#[test]
fn round_trips_varied_random_inputs() {
    let mut seed = 0x2545_F491_4F6C_DD1Du64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for case in 0..120 {
        let len = 1_000 + (next() % 90_000) as usize;
        let alphabet = 1 + (next() % 256) as usize;
        let skew = 1 + (next() % 6) as u32;

        let mut data = Vec::with_capacity(len);
        while data.len() < len {
            let mut value = (next() % alphabet as u64) as u32;
            for _ in 0..skew {
                value = value.min((next() % alphabet as u64) as u32);
            }
            data.push(value as u8);
        }

        for level in [Level::Fast, Level::Default, Level::Best] {
            let packed = compress(&data, level);
            let got = decompress(&packed, data.len()).unwrap_or_else(|e| panic!("case {case} (len {len}, alphabet {alphabet}, skew {skew}), {level:?}: {e}"));
            assert_eq!(got, data, "case {case}, {level:?}");
        }
    }
}

#[test]
fn rejects_truncated_streams() {
    let (_, deflated) = read_case("text", "");
    for cut in [1usize, 5, 20, deflated.len() - 1] {
        let err = decompress(&deflated[..cut], 0);
        assert!(err.is_err(), "truncating to {cut} bytes should fail");
    }
}

#[test]
fn every_proper_prefix_of_a_stream_is_rejected() {
    let mut inputs: Vec<Vec<u8>> = vec![b"hello world, hello world".to_vec(), b"a".to_vec(), vec![0u8; 3000], prose(5_000)];
    inputs.push((0..=255u8).cycle().take(2_000).collect());

    for input in &inputs {
        for level in [Level::None, Level::Fast, Level::Default, Level::Best] {
            let whole = compress(input, level);
            assert_eq!(decompress(&whole, input.len()).unwrap(), *input);

            for cut in 0..whole.len() {
                assert!(decompress(&whole[..cut], 0).is_err(), "{level:?}: {} of {} bytes decoded as if the stream were whole", cut, whole.len());
            }
        }
    }

    let fixed = [0x03u8];
    assert!(decompress(&fixed, 0).is_err(), "seven zero bits past the end are not an end-of-block code");
}

#[test]
fn the_reader_accounts_for_exactly_the_bytes_the_stream_used() {
    let stream = [0x03u8, 0x00, 0xAA, 0xBB];
    let mut reader = InflateReader::new(&stream[..]);
    let mut out = Vec::new();
    reader.read_to_end(&mut out).unwrap();

    assert!(out.is_empty());
    assert_eq!(reader.consumed(), 2, "the empty fixed block ends in the second byte");
    let (_, rest) = reader.into_parts();
    assert_eq!(rest, [0xAA, 0xBB], "what follows the stream is handed back untouched");

    let alone = [0x03u8, 0x00];
    let mut reader = InflateReader::new(&alone[..]);
    reader.read_to_end(&mut out).unwrap();
    assert_eq!(reader.consumed(), 2);
    assert!(reader.into_parts().1.is_empty(), "padding the reader invented is not input to hand back");
}

fn edge(name: &str) -> Vec<u8> { fs::read(fixture_dir().join("edge").join(name)).unwrap() }

#[test]
fn incomplete_distance_sets_are_judged_the_way_zlib_judges_them() {
    assert_eq!(decompress(&edge("no_dist.deflate"), 0).unwrap(), b"aaaa", "a block of literals needs no distance codes at all");
    assert_eq!(decompress(&edge("only_eob_no_dist.deflate"), 0).unwrap(), b"");
    assert_eq!(decompress(&edge("single_dist_len1.deflate"), 0).unwrap(), b"aaaa", "one distance code of one bit is the other legal incomplete set");
    assert!(decompress(&edge("single_dist_len2.deflate"), 0).is_err(), "a lone code of two bits is not a prefix code zlib accepts");
}

#[test]
fn a_block_cannot_decode_through_the_tables_of_the_block_before() {
    // Each stream has two blocks. The first brings a complete distance code;
    // the second brings one code of one bit, or none. The decoder keeps its
    // tables' storage from block to block, and what the first block left
    // there must not answer for a code the second never defined.
    assert_eq!(decompress(&edge("lone_dist_after_full_used.deflate"), 0).unwrap(), b"aaaaaaaaa", "the one code the second block has is usable");

    for name in ["lone_dist_after_full_other_bit.deflate", "no_dist_after_full_match.deflate"] {
        let stream = edge(name);
        assert!(decompress(&stream, 0).is_err(), "{name}: zlib calls this an invalid distance code");
        assert!(trickled(&stream, 1).is_err(), "{name}, a byte at a time");

        // With input to spare after it, the bad code is met by the path that
        // reads ahead rather than the one that minds the end of the input.
        let mut padded = stream.clone();
        padded.extend_from_slice(&[0u8; 64]);
        assert!(decompress(&padded, 0).is_err(), "{name}, with bytes after it");
    }
}

/// 317,810 bytes in 26 symbols whose counts follow the Fibonacci numbers,
/// shuffled. That makes the deepest Huffman tree there is, and 2.5 bits of
/// entropy a byte.
fn fibonacci_skewed() -> Vec<u8> {
    let mut counts = vec![1usize, 1];
    while counts.len() < 26 {
        counts.push(counts[counts.len() - 1] + counts[counts.len() - 2]);
    }
    let mut data: Vec<u8> = counts.iter().enumerate().flat_map(|(symbol, &count)| std::iter::repeat_n(b'A' + symbol as u8, count)).collect();
    let order = noise(data.len() * 4, 5);
    for i in (1..data.len()).rev() {
        let pick = u32::from_le_bytes(order[i * 4..i * 4 + 4].try_into().unwrap()) as usize % (i + 1);
        data.swap(i, pick);
    }
    data
}

#[test]
fn codes_too_long_for_one_lookup_decode_the_same_by_every_path() {
    // The code lengths run up to the limit of 15, so most symbols are found
    // through a second table.
    let data = fibonacci_skewed();

    for level in [Level::Fast, Level::Default] {
        let packed = compress(&data, level);
        assert_eq!(decompress(&packed, data.len()).unwrap(), data, "{level:?}");
        for chunk in [1usize, 15, 16, 17, 4096] {
            assert!(trickled(&packed, chunk).unwrap() == data, "{level:?}, read {chunk} bytes at a time");
        }
    }
}

#[test]
fn a_stream_of_many_small_blocks_decodes() {
    use ttarchive::codecs::deflate::compress_chunk;

    // Blocks of every type and many sizes of table, one after another, as
    // zlib writes them when it is flushed every few bytes.
    let mut data = prose(40_000);
    data.extend_from_slice(&noise(3_000, 3));
    data.extend_from_slice(&base64_noise(6_000));
    data.extend(std::iter::repeat_n(b'z', 5_000));
    data.extend_from_slice(&prose(40_000));

    for piece in [1usize, 5, 100, 1_000] {
        let mut stream = Vec::new();
        let mut start = 0;
        while start < data.len() {
            let end = (start + piece).min(data.len());
            stream.extend_from_slice(&compress_chunk(&data[start..end], Level::Default, end == data.len()));
            start = end;
        }

        assert!(decompress(&stream, data.len()).unwrap() == data, "pieces of {piece}");
        assert!(trickled(&stream, 5).unwrap() == data, "pieces of {piece}, read five bytes at a time");
    }
}

#[test]
fn rejects_reserved_block_type() {
    assert!(decompress(&[0b0000_0111], 0).is_err());
}

#[test]
fn rejects_bad_stored_length_check() {
    let data = [0b0000_0001, 0x04, 0x00, 0xFF, 0xFF, b'a', b'b', b'c', b'd'];
    assert!(decompress(&data, 0).is_err());
}

#[test]
fn rejects_distance_past_start_of_stream() {
    let mut bits: Vec<bool> = Vec::new();

    fn lsb(bits: &mut Vec<bool>, v: u32, n: u32) {
        for i in 0..n {
            bits.push((v >> i) & 1 == 1);
        }
    }
    fn msb(bits: &mut Vec<bool>, v: u32, n: u32) {
        for i in (0..n).rev() {
            bits.push((v >> i) & 1 == 1);
        }
    }

    lsb(&mut bits, 1, 1);
    lsb(&mut bits, 1, 2);

    msb(&mut bits, 0x30 + 0x61, 8);
    msb(&mut bits, 1, 7);
    msb(&mut bits, 29, 5);
    lsb(&mut bits, 32768 - 24577, 13);

    let mut bytes = vec![0u8; bits.len().div_ceil(8)];
    for (i, b) in bits.iter().enumerate() {
        if *b {
            bytes[i / 8] |= 1 << (i % 8);
        }
    }

    let err = decompress(&bytes, 0);
    assert!(err.is_err(), "distance beyond available history must be rejected");
}

#[test]
fn independently_compressed_chunks_concatenate() {
    use ttarchive::codecs::deflate::compress_chunk;

    for name in ["text", "binary_struct", "long_matches", "mixed", "incompressible"] {
        let (raw, _) = read_case(name, "");

        for chunk_size in [1024usize, 32 * 1024, 100_000] {
            if raw.is_empty() {
                continue;
            }
            let chunks: Vec<&[u8]> = raw.chunks(chunk_size).collect();

            let mut stream = Vec::new();
            for (i, chunk) in chunks.iter().enumerate() {
                let last = i + 1 == chunks.len();
                stream.extend_from_slice(&compress_chunk(chunk, Level::Default, last));
            }

            let got = decompress(&stream, raw.len()).unwrap_or_else(|e| panic!("{name} @ {chunk_size}: {e}"));
            assert_eq!(got, raw, "{name} @ {chunk_size}");
        }
    }
}

#[test]
fn single_final_chunk_matches_whole_stream() {
    use ttarchive::codecs::deflate::compress_chunk;

    for name in ["empty", "single_byte", "text"] {
        let (raw, _) = read_case(name, "");
        let chunked = compress_chunk(&raw, Level::Default, true);
        assert_eq!(decompress(&chunked, raw.len()).unwrap(), raw, "{name}");
    }
}

#[test]
fn round_trips_every_short_length() {
    let fillers: [fn(usize) -> u8; 4] = [|_| 0x61, |i| (i % 7) as u8, |i| (i * 31 % 251) as u8, |i| if i % 64 < 32 { 0x41 } else { (i % 11) as u8 }];

    for (shape, filler) in fillers.iter().enumerate() {
        for len in 0..=320usize {
            let data: Vec<u8> = (0..len).map(filler).collect();
            for level in [Level::None, Level::Fast, Level::Default, Level::Best] {
                let packed = compress(&data, level);
                let got = decompress(&packed, data.len()).unwrap_or_else(|e| panic!("shape {shape}, len {len}, {level:?}: {e}"));
                assert_eq!(got, data, "shape {shape}, len {len}, {level:?}");
            }
        }
    }
}

#[test]
fn round_trips_matches_at_every_distance() {
    for distance in 1..=400usize {
        let mut seed = 0x9E37_79B9u32.wrapping_add(distance as u32);
        let mut prefix = Vec::with_capacity(distance);
        while prefix.len() < distance {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            prefix.push((seed >> 24) as u8);
        }

        for span in [2usize, 3, 4, 257, 258, 259, 1000] {
            let mut data = prefix.clone();
            while data.len() < distance + span {
                let at = data.len() - distance;
                data.push(data[at]);
            }
            data.push(0xFF);

            for level in [Level::Fast, Level::Default, Level::Best] {
                let packed = compress(&data, level);
                let got = decompress(&packed, data.len()).unwrap_or_else(|e| panic!("distance {distance}, span {span}, {level:?}: {e}"));
                assert_eq!(got, data, "distance {distance}, span {span}, {level:?}");
            }
        }
    }
}

#[test]
fn stored_level_round_trips_across_block_boundaries() {
    for len in [0usize, 1, 2, 65_534, 65_535, 65_536, 65_537, 131_070, 131_071, 131_072, 262_144, 262_145] {
        let data: Vec<u8> = (0..len).map(|i| (i * 7 % 256) as u8).collect();
        let packed = compress(&data, Level::None);
        let got = decompress(&packed, data.len()).unwrap_or_else(|e| panic!("len {len}: {e}"));
        assert_eq!(got, data, "len {len}");
    }
}

#[test]
fn round_trips_long_runs_at_window_edges() {
    for distance in [1usize, 2, 3, 4, 16, 255, 256, 257, 4096, 32_766, 32_767, 32_768] {
        let mut data: Vec<u8> = Vec::with_capacity(distance * 2 + 600);
        let mut seed = 0x1234_5678u32;
        while data.len() < distance {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            data.push((seed >> 16) as u8);
        }
        let head = data.clone();
        data.extend_from_slice(&head);
        data.extend(std::iter::repeat_n(0x5A, 600));
        data.extend_from_slice(&head[..head.len().min(300)]);

        for level in [Level::Fast, Level::Default, Level::Best] {
            let packed = compress(&data, level);
            let got = decompress(&packed, data.len()).unwrap_or_else(|e| panic!("distance {distance}, {level:?}: {e}"));
            assert_eq!(got, data, "distance {distance}, {level:?}");
        }
    }
}

#[test]
fn streaming_encoder_round_trips_every_level_and_chunking() {
    for len in [0usize, 1, 65_535, 65_536, 262_144, 262_145, 400_000] {
        let data: Vec<u8> = (0..len).map(|i| if i % 97 < 48 { b'z' } else { (i * 13 % 256) as u8 }).collect();

        for chunk in [1usize, 4_097, 65_536] {
            for level in [Level::None, Level::Fast, Level::Default, Level::Best] {
                let mut encoder = DeflateEncoder::new(Vec::new(), level);
                for piece in data.chunks(chunk) {
                    encoder.write_all(piece).unwrap_or_else(|e| panic!("len {len}, chunk {chunk}, {level:?}: {e}"));
                }
                let packed = encoder.finish_inner().unwrap_or_else(|e| panic!("len {len}, chunk {chunk}, {level:?}: {e}"));
                let got = decompress(&packed, data.len()).unwrap_or_else(|e| panic!("len {len}, chunk {chunk}, {level:?}: {e}"));
                assert_eq!(got, data, "len {len}, chunk {chunk}, {level:?}");
            }
        }
    }
}

#[test]
fn one_large_write_costs_no_more_than_the_same_bytes_in_small_ones() {
    use std::time::{Duration, Instant};

    let data: Vec<u8> = (0..64usize << 20).map(|i| (i ^ (i >> 9)) as u8).collect();

    let timed = |piece: usize| {
        (0..3)
            .map(|_| {
                let started = Instant::now();
                let mut encoder = DeflateEncoder::new(std::io::sink(), Level::None);
                for part in data.chunks(piece) {
                    encoder.write_all(part).unwrap();
                }
                encoder.finish_inner().unwrap();
                started.elapsed()
            })
            .min()
            .unwrap()
    };

    let small = timed(64 << 10);
    let large = timed(data.len());
    assert!(large < small * 8 + Duration::from_millis(100), "one 64 MiB write took {large:?} against {small:?} in 64 KiB writes; the encoder is copying what it has not yet compressed once per block");
}
