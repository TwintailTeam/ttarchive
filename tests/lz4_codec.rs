mod common;

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use common::{TempDir, have, skip};
use ttarchive::codecs::lz4::encode::{Settings, Writer, compress, compress_at, compress_legacy, compress_with, skippable_frame};
use ttarchive::codecs::lz4::{BlockSize, Reader, compress_block, compress_block_with, decompress, decompress_block, decompress_block_with, decompress_to, decompress_to_within, decompress_within};
use ttarchive::utils::xxhash::XxHash32;
use ttarchive::{Archive, ArchiveType, Error, Level};

const DEPTHS: [usize; 4] = [1, 2, 8, 256];

fn samples() -> Vec<(&'static str, Vec<u8>)> {
    let mut mixed = common::incompressible(300_000, 3);
    mixed.extend(common::compressible(200_000));
    mixed.extend(common::two_symbol(150_000, 9));
    mixed.extend(common::filled(400_000, 0));
    mixed.extend(common::incompressible(5, 4));
    vec![("empty", Vec::new()), ("one byte", vec![7]), ("twelve", common::filled(12, b'a')), ("thirteen", common::filled(13, b'a')), ("text", common::compressible(100_000)), ("noise", common::incompressible(70_000, 1)), ("zeros", common::filled(1_000_000, 0)), ("symbols", common::two_symbol(90_000, 5)), ("mixed", mixed)]
}

fn run(args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new("lz4").args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("start lz4");
    let mut stdin = child.stdin.take().unwrap();
    let bytes = input.to_vec();
    let feeder = std::thread::spawn(move || stdin.write_all(&bytes));
    let output = child.wait_with_output().unwrap();
    let _ = feeder.join().unwrap();
    assert!(output.status.success(), "lz4 {args:?}: {}", String::from_utf8_lossy(&output.stderr));
    output.stdout
}

struct Sequence {
    literals: usize,
    start: usize,
    length: usize,
}

fn sequences(block: &[u8]) -> (Vec<Sequence>, usize, usize) {
    let length = |at: &mut usize, code: usize| {
        if code < 15 {
            return code;
        }
        let full = block[*at..].iter().take_while(|byte| **byte == 255).count();
        let last = block[*at + full] as usize;
        *at += full + 1;
        15 + 255 * full + last
    };

    let (mut at, mut made, mut found) = (0usize, 0usize, Vec::new());
    loop {
        let token = block[at] as usize;
        at += 1;
        let literals = length(&mut at, token >> 4);
        at += literals;
        made += literals;
        if at == block.len() {
            assert_eq!(token & 15, 0, "the last token should leave its match length at zero");
            return (found, literals, made);
        }
        assert_ne!(u16::from_le_bytes([block[at], block[at + 1]]), 0, "an offset of zero was written");
        at += 2;
        let copied = length(&mut at, token & 15) + 4;
        found.push(Sequence { literals, start: made, length: copied });
        made += copied;
    }
}

#[test]
fn xxhash32_gives_the_published_values_however_the_input_is_cut() {
    for (text, want) in [("", 0x02CC_5D05), ("a", 0x550D_7456), ("abc", 0x32D1_53FF), ("Nobody inspects the spammish repetition", 0xE229_3B2F)] {
        assert_eq!(XxHash32::hash(text.as_bytes()), want, "{text:?}");
    }

    let data = common::incompressible(200, 8);
    for len in 0..data.len() {
        let whole = XxHash32::hash(&data[..len]);
        for cut in 0..=len {
            let mut state = XxHash32::new(0);
            state.update(&data[..cut]);
            state.update(&data[cut..len]);
            assert_eq!(state.finish(), whole, "{len} bytes cut at {cut}");
        }
    }
}

#[test]
fn hand_written_blocks_decode_as_the_specification_reads() {
    let long = |code: u8, tail: &[u8]| [&[code][..], tail].concat();
    let literals = |count: usize| common::incompressible(count, 6);

    let mut with_48 = long(0xF0, &[33]);
    with_48.extend(literals(48));
    let mut with_280 = long(0xF0, &[255, 10]);
    with_280.extend(literals(280));
    let mut with_15 = long(0xF0, &[0]);
    with_15.extend(literals(15));

    let cases: [(&str, Vec<u8>, Vec<u8>); 7] = [("empty input", vec![0x00], Vec::new()), ("48 literals", with_48, literals(48)), ("280 literals", with_280, literals(280)), ("15 literals", with_15, literals(15)), ("a match over its own output", vec![0x1F, b'x', 1, 0, 6, 0x50, b'a', b'b', b'c', b'd', b'e'], [&[b'x'; 26][..], b"abcde"].concat()), ("a match of offset three", vec![0x34, b'a', b'b', b'c', 3, 0, 0x50, b'1', b'2', b'3', b'4', b'5'], b"abcabcabcab12345".to_vec()), ("a last token with match bits set", vec![0x2B, b'h', b'i'], b"hi".to_vec())];
    for (what, block, want) in cases {
        assert_eq!(decompress_block(&block, want.len()).unwrap_or_else(|e| panic!("{what}: {e}")), want, "{what}");
        assert_eq!(decompress_block(&block, want.len() + 1000).unwrap(), want, "{what}, with room to spare");
        if !want.is_empty() {
            decompress_block(&block, want.len() - 1).expect_err(what);
        }
    }
}

#[test]
fn a_broken_block_is_refused_with_its_reason() {
    let cases: [(&str, &[u8], &str); 8] = [("nothing at all", &[], "a sequence"), ("an offset of zero", &[0x14, b'x', 0, 0, 0x50, 1, 2, 3, 4, 5], "offset of zero"), ("an offset past the start", &[0x14, b'x', 2, 0, 0x50, 1, 2, 3, 4, 5], "reaches 2 bytes back"), ("literals that run out", &[0x50, 1, 2], "its literals"), ("half an offset", &[0x14, b'x', 1], "a match offset"), ("a literal length that runs out", &[0xF0, 255], "a literal length"), ("a match length that runs out", &[0x1F, b'x', 1, 0, 255], "a match length"), ("a match with nothing after it", &[0x14, b'x', 1, 0], "a sequence")];
    for (what, block, reason) in cases {
        let error = decompress_block(block, 1000).expect_err(what);
        assert!(matches!(error, Error::Malformed { .. }) && error.to_string().contains(reason), "{what}: {error}");
    }
}

#[test]
fn blocks_round_trip_at_every_length_and_keep_the_end_of_block_rules() {
    let long: Vec<(&str, Vec<u8>)> = samples();
    let short = (0..300usize).flat_map(|len| [("short run", common::filled(len, b'z')), ("short text", common::compressible(len)), ("short symbols", common::two_symbol(len, len as u32))]);

    for (what, data) in short.chain(long) {
        for depth in DEPTHS {
            let block = compress_block(&data, depth).unwrap();
            assert!(decompress_block(&block, data.len()).unwrap() == data, "{what}, {} bytes at depth {depth}", data.len());

            let (found, last, made) = sequences(&block);
            assert_eq!(made, data.len(), "{what}");
            if let Some(end) = found.last() {
                assert!(last >= 5, "{what} at depth {depth}: only {last} literals close the block");
                assert!(end.start + 12 <= data.len(), "{what} at depth {depth}: the last match starts {} bytes from the end", data.len() - end.start);
                assert!(found.iter().all(|sequence| sequence.length >= 4 && sequence.literals <= data.len()), "{what}");
            }
        }
    }
}

#[test]
fn deeper_searches_make_smaller_blocks() {
    let source: Vec<u8> = ["src/lib.rs", "src/pipeline/tarball.rs", "src/codecs/lzma/encode.rs"].iter().flat_map(|path| std::fs::read(path).unwrap()).collect();
    let sizes: Vec<usize> = DEPTHS.iter().map(|depth| compress_block(&source, *depth).unwrap().len()).collect();
    assert!(sizes.windows(2).all(|pair| pair[1] < pair[0]), "{sizes:?}");

    let levels: Vec<usize> = [Level::Fast, Level::Default, Level::Best].iter().map(|level| compress_at(&source, true, level.lz4_search_depth()).unwrap().len()).collect();
    assert!(levels.windows(2).all(|pair| pair[1] < pair[0]), "{levels:?}");
}

#[test]
fn text_after_noise_is_still_compressed() {
    for depth in DEPTHS {
        let mut data = common::incompressible(3 << 20, 2);
        data.extend(common::compressible(1 << 20));
        let size = compress_block(&data, depth).unwrap().len();
        assert!(size < (3 << 20) + 60_000, "depth {depth}: {size} bytes");
    }
}

fn layouts() -> Vec<Settings> {
    let mut found = Vec::new();
    for block_size in BlockSize::ALL {
        for bits in 0..8u8 {
            found.push(Settings { block_size, linked: bits & 1 != 0, block_checksum: bits & 2 != 0, content_checksum: bits & 4 != 0, ..Settings::default() });
        }
    }
    found
}

#[test]
fn every_frame_layout_round_trips_and_the_lz4_tool_reads_it() {
    let tool = have("lz4");
    if !tool {
        skip("lz4");
    }
    for (what, data) in samples() {
        for settings in layouts() {
            for content_size in [None, Some(data.len() as u64)] {
                let label = format!("{what}: {settings:?}, {content_size:?}");
                let settings = Settings { content_size, ..settings.clone() };
                let packed = compress_with(&data, settings.clone()).unwrap();
                assert!(decompress(&packed, data.len()).unwrap_or_else(|e| panic!("{label}: {e}")) == data, "{label}");

                let mut writer = Writer::with(Vec::new(), settings).unwrap();
                data.chunks(7_919).for_each(|piece| writer.push(piece).unwrap());
                assert!(writer.finish().unwrap() == packed, "{label}: writing in pieces changed the frame");

                if tool {
                    assert!(run(&["-dc"], &packed) == data, "{label}: lz4 read something else");
                }
            }
        }
    }
}

#[test]
fn everything_the_lz4_tool_writes_is_read() {
    if !have("lz4") {
        return skip("lz4");
    }
    for (what, data) in samples() {
        for level in ["-1", "-9", "-12", "--fast=8"] {
            for layout in [&["-B4"][..], &["-B5", "-BD"], &["-B6", "-BX"], &["-B7", "-BD", "-BX"], &["-B4", "-BD", "--no-frame-crc"], &["-B7", "--no-frame-crc"], &["-B100", "-BD"], &["-l"]] {
                let args = [&["-c", level][..], layout].concat();
                let packed = run(&args, &data);
                let back = decompress(&packed, 0).unwrap_or_else(|e| panic!("{what} with {args:?}: {e}"));
                assert!(back == data, "{what} with {args:?}");
            }
        }
    }

    let dir = TempDir::new("lz4-sized");
    let plain = dir.write("plain", common::compressible(100_000));
    let sized = dir.join("sized.lz4");
    let status = Command::new("lz4").args(["-q", "--content-size"]).arg(&plain).arg(&sized).status().unwrap();
    assert!(status.success());
    let packed = std::fs::read(&sized).unwrap();
    assert_eq!(packed[4] & 0x08, 0x08, "the tool did not record a size");
    assert!(decompress(&packed, 0).unwrap() == common::compressible(100_000));
}

#[test]
fn dictionaries_work_both_ways_and_with_the_lz4_tool() {
    let dictionary = [common::incompressible(90_000, 14), common::two_symbol(30_000, 15)].concat();
    let data = [&dictionary[60_000..64_000], &common::compressible(200_000)[..], &dictionary[100_000..110_000]].concat();
    let dir = TempDir::new("lz4-dictionary");
    let path = dir.write("dictionary", &dictionary);
    let path = path.to_str().unwrap();

    for depth in DEPTHS {
        let plain = compress_block(&data, depth).unwrap();
        let block = compress_block_with(&data, depth, &dictionary).unwrap();
        assert!(block.len() + 3_000 < plain.len(), "depth {depth}: the dictionary saved nothing: {} against {}", block.len(), plain.len());
        assert!(decompress_block_with(&block, data.len(), &dictionary).unwrap() == data);
        assert!(decompress_block(&block, data.len()).is_err(), "a block that needs its dictionary decoded without one");

        for linked in [false, true] {
            for id in [None, Some(0), Some(77)] {
                let settings = Settings { block_size: BlockSize::Max64KiB, linked, dictionary: dictionary.clone(), dictionary_id: id, depth, ..Settings::default() };
                let packed = compress_with(&data, settings).unwrap();
                let label = format!("depth {depth}, linked {linked}, id {id:?}");

                for given in [None, Some(77)] {
                    let mut back = Vec::new();
                    Reader::new(packed.as_slice(), 0).with_dictionary(&dictionary, given).read_to_end(&mut back).unwrap_or_else(|e| panic!("{label}: {e}"));
                    assert!(back == data, "{label}");
                }

                let without = decompress(&packed, 0).expect_err(&label);
                assert_eq!(without.is_unsupported(), id == Some(77), "{label}: {without}");

                let mut other = Vec::new();
                let wrong = Reader::new(packed.as_slice(), 0).with_dictionary(&dictionary, Some(78)).read_to_end(&mut other);
                assert_eq!(wrong.is_err(), id == Some(77), "{label}");

                if have("lz4") {
                    assert!(run(&["-dc", "-D", path], &packed) == data, "{label}: lz4 read something else");
                }
            }
        }
    }

    if !have("lz4") {
        return skip("lz4");
    }
    for layout in [&["-B4"][..], &["-B4", "-BD"], &["-B7", "-BX"]] {
        let packed = run(&[&["-c", "-9", "-D", path][..], layout].concat(), &data);
        let mut back = Vec::new();
        Reader::new(packed.as_slice(), 0).with_dictionary(&dictionary, None).read_to_end(&mut back).unwrap_or_else(|e| panic!("{layout:?}: {e}"));
        assert!(back == data, "{layout:?}");
    }
}

#[test]
fn legacy_frames_round_trip_and_the_lz4_tool_reads_them() {
    let big = [common::compressible(9 << 20), common::incompressible(9 << 20, 5)].concat();
    for (what, data) in samples().into_iter().chain([("three blocks", big)]) {
        let packed = compress_legacy(&data, 2).unwrap();
        assert!(decompress(&packed, 0).unwrap() == data, "{what}");

        let kernel = [&packed[..], &[0; 4]].concat();
        assert!(decompress(&kernel, 0).unwrap() == data, "{what}, closed the way the kernel does");

        if have("lz4") {
            assert!(run(&["-dc"], &packed) == data, "{what}: lz4 read something else");
        }
    }
}

#[test]
fn frames_of_every_kind_in_a_row_all_decode() {
    let first = common::compressible(70_000);
    let second = common::two_symbol(50_000, 3);
    let modern = compress(&first, true).unwrap();
    let legacy = compress_legacy(&second, 8).unwrap();
    let skipped = skippable_frame(5, b"passed over").unwrap();
    let linked = compress_with(&second, Settings { linked: true, block_size: BlockSize::Max64KiB, ..Settings::default() }).unwrap();

    let stream = [&skipped[..], &modern, &legacy, &skipped, &legacy, &legacy, &modern, &[0x04, 0x22, 0x4D, 0x18, 0x60, 0x40, 0x82, 0, 0, 0, 0], &linked, &skippable_frame(15, b"").unwrap()].concat();
    let want = [&first[..], &second, &second, &second, &first, &second].concat();
    assert!(decompress(&stream, 0).unwrap() == want);
    if have("lz4") {
        let legacy_first = [&skipped[..], &legacy, &legacy, &skipped, &modern, &linked, &skipped].concat();
        let want = [&second[..], &second, &first, &second].concat();
        assert!(decompress(&legacy_first, 0).unwrap() == want);
        assert!(run(&["-dc"], &legacy_first) == want, "lz4 read something else");
    }

    for kind in 0..16 {
        assert!(decompress(&skippable_frame(kind, b"x").unwrap(), 0).unwrap().is_empty());
    }
    assert!(skippable_frame(16, b"").is_err());
    decompress(&skipped[..skipped.len() - 1], 0).expect_err("a skippable frame was cut short");
    decompress(&[&modern[..], b"more"].concat(), 0).expect_err("bytes that are no frame followed one");
}

fn framed(flags: u8, sizes: u8, fields: &[u8], rest: &[u8]) -> Vec<u8> {
    let descriptor = [&[flags, sizes][..], fields].concat();
    let check = (XxHash32::hash(&descriptor) >> 8) as u8;
    [&[0x04, 0x22, 0x4D, 0x18][..], &descriptor, &[check], rest].concat()
}

#[test]
fn a_header_that_breaks_the_rules_is_refused_by_name() {
    let end = [0u8; 4];
    assert!(decompress(&framed(0x60, 0x40, &[], &end), 0).unwrap().is_empty());

    for (what, frame, reason) in [("version 0", framed(0x20, 0x40, &[], &end), "version"), ("version 2", framed(0xA0, 0x40, &[], &end), "version"), ("the reserved flag", framed(0x62, 0x40, &[], &end), "reserved"), ("reserved size bit 7", framed(0x60, 0xC0, &[], &end), "reserved"), ("reserved size bit 0", framed(0x60, 0x41, &[], &end), "reserved"), ("block size 0", framed(0x60, 0x00, &[], &end), "block size"), ("block size 3", framed(0x60, 0x30, &[], &end), "block size"), ("a dictionary", framed(0x61, 0x40, &[9, 0, 0, 0], &end), "dictionary")] {
        let error = decompress(&frame, 0).expect_err(what);
        assert!(error.is_unsupported() && error.to_string().contains(reason), "{what}: {error}");
    }

    let mut bad = framed(0x60, 0x40, &[], &end);
    bad[6] ^= 1;
    assert!(decompress(&bad, 0).unwrap_err().to_string().contains("descriptor failed its checksum"));
}

#[test]
fn a_block_that_breaks_its_frame_is_refused() {
    let word = |value: u32| value.to_le_bytes();
    let run_of = |len: usize| compress_block(&common::filled(len, 0), 1).unwrap();
    let block = |body: &[u8]| [&word(body.len() as u32)[..], body, &[0; 4]].concat();

    let full = framed(0x60, 0x40, &[], &block(&run_of(65_536)));
    assert_eq!(decompress(&full, 0).unwrap().len(), 65_536);

    let empty_stored = framed(0x60, 0x40, &[], &[word(0x8000_0000), word(0)].concat());
    assert!(decompress(&empty_stored, 0).unwrap().is_empty());

    for (what, frame) in
        [("a block that decodes past its size", framed(0x60, 0x40, &[], &block(&run_of(65_537)))), ("a stored block past its size", framed(0x60, 0x40, &[], &[&word(0x8001_0001)[..], &[0; 65_537], &[0; 4]].concat())), ("a block that claims two gigabytes", framed(0x60, 0x70, &[], &word(0x7FFF_FFFF))), ("more than the declared size", framed(0x68, 0x40, &9u64.to_le_bytes(), &block(&run_of(10)))), ("less than the declared size", framed(0x68, 0x40, &11u64.to_le_bytes(), &block(&run_of(10)))), ("a legacy block past its size", [&[0x02, 0x21, 0x4C, 0x18][..], &word(u32::MAX >> 1)].concat())]
    {
        assert!(matches!(decompress(&frame, 0), Err(Error::Malformed { .. })), "{what} was accepted");
    }

    let second = compress_block_with(&common::compressible(5_000), 8, &common::compressible(1_000)).unwrap();
    let first = compress_block(&common::compressible(1_000), 8).unwrap();
    let body = [&word(first.len() as u32)[..], &first, &word(second.len() as u32), &second, &[0; 4]].concat();
    assert_eq!(decompress(&framed(0x40, 0x40, &[], &body), 0).unwrap().len(), 6_000, "linked blocks may look back");
    assert!(decompress(&framed(0x60, 0x40, &[], &body), 0).is_err(), "independent blocks may not");
}

#[test]
fn damage_is_caught_by_each_checksum_and_every_cut_is_noticed() {
    let data = common::two_symbol(3_000, 21);
    for (block_checksum, content_checksum) in [(true, false), (false, true), (true, true)] {
        let packed = compress_with(&data, Settings { block_checksum, content_checksum, content_size: Some(3_000), ..Settings::default() }).unwrap();
        for at in 0..packed.len() {
            let mut bad = packed.clone();
            bad[at] ^= 0x10;
            match decompress(&bad, 0) {
                Ok(back) => assert!(!block_checksum && back == data, "block {block_checksum}, content {content_checksum}: byte {at} was changed and nothing noticed"),
                Err(_) => continue,
            }
        }
    }

    let packed = compress(&data, true).unwrap();
    for len in 1..packed.len() {
        assert!(decompress(&packed[..len], 0).is_err(), "a frame cut to {len} of {} bytes decoded", packed.len());
    }
}

#[test]
fn many_tiny_linked_blocks_decode_without_a_copy_of_the_window_for_each() {
    let data = common::compressible(3_000_000);
    let mut body = Vec::new();
    for piece in data.chunks(10) {
        body.extend_from_slice(&(piece.len() as u32 | 1 << 31).to_le_bytes());
        body.extend_from_slice(piece);
    }
    body.extend_from_slice(&[0; 4]);

    let began = std::time::Instant::now();
    assert!(decompress(&framed(0x40, 0x40, &[], &body), 0).unwrap() == data);
    assert!(began.elapsed() < std::time::Duration::from_secs(5), "{:?}", began.elapsed());
}

#[test]
fn the_reader_matches_the_other_ways_in_and_obeys_its_limit() {
    let data = [common::compressible(5_000_000), common::incompressible(1_000_000, 2)].concat();
    let packed = compress(&data, true).unwrap();

    let mut out = Vec::new();
    assert_eq!(decompress_to(packed.as_slice(), &mut out).unwrap(), data.len() as u64);
    assert!(out == data);
    assert!(decompress_within(&packed, data.len(), 4 << 20).unwrap() == data);

    let mut reader = Reader::new(packed.as_slice(), 0);
    let (mut back, mut buffer) = (Vec::new(), [0u8; 777]);
    for _ in 0..100 {
        let taken = reader.read(&mut buffer).unwrap();
        back.extend_from_slice(&buffer[..taken]);
    }
    assert_eq!(reader.produced(), back.len() as u64);
    let rest = reader.drain_to(&mut back).unwrap();
    assert_eq!(reader.produced(), data.len() as u64);
    assert!(rest < data.len() as u64 && back == data);

    let tight = (4 << 20) - 1;
    for error in [decompress_within(&packed, 0, tight).unwrap_err(), decompress_to_within(packed.as_slice(), &mut Vec::new(), tight).unwrap_err()] {
        assert!(matches!(error, Error::MemoryLimit { needed: 4_194_304, limit, .. } if limit == tight), "{error}");
    }

    let small = compress(b"a few bytes", true).unwrap();
    assert_eq!(decompress_within(&small, 0, 64 << 10).unwrap(), b"a few bytes", "a small frame should not ask for a large block");
}

#[test]
fn a_frame_given_another_size_than_it_declares_is_not_finished() {
    for given in [9, 11] {
        let mut writer = Writer::with(Vec::new(), Settings { content_size: Some(10), ..Settings::default() }).unwrap();
        writer.push(&vec![0; given]).unwrap();
        assert!(writer.finish().is_err(), "{given} bytes");
    }
}

#[test]
fn a_tarball_is_one_frame_whatever_the_thread_count_and_other_tools_unpack_it() {
    let dir = TempDir::new("lz4-tarball");
    dir.write("src/text.txt", common::compressible(9 << 20));
    dir.write("src/noise.bin", common::incompressible(5 << 20, 7));

    for level in [Level::None, Level::Fast, Level::Default, Level::Best] {
        let pack = |threads: usize| {
            let path = dir.join(format!("{level:?}-{threads}.tar.lz4"));
            Archive::new(&path).set_level(level).set_threads(Some(threads)).create_from([dir.join("src")]).unwrap();
            path
        };
        let alone = std::fs::read(pack(1)).unwrap();
        for threads in [2, 7] {
            assert!(std::fs::read(pack(threads)).unwrap() == alone, "{level:?} on {threads} threads");
        }
        assert_eq!(alone.windows(4).filter(|at| *at == [0x04, 0x22, 0x4D, 0x18]).count(), 1, "{level:?}: more than one frame");
    }

    let renamed = dir.join("no-suffix");
    std::fs::copy(dir.join("Default-1.tar.lz4"), &renamed).unwrap();
    assert_eq!(ArchiveType::from_magic(&std::fs::read(&renamed).unwrap()[..64]), Some(ArchiveType::TarLz4));
    assert!(Archive::new(&renamed).entries().unwrap().iter().any(|entry| entry.name == "src/noise.bin"));
    assert_eq!(ArchiveType::from_magic(&[0x02, 0x21, 0x4C, 0x18]), Some(ArchiveType::TarLz4), "a legacy frame");

    if !have("lz4") || !have("tar") {
        return skip("lz4 or tar");
    }
    std::fs::create_dir(dir.join("theirs")).unwrap();
    let status = Command::new("tar").arg("--use-compress-program=lz4").arg("-xf").arg(&renamed).arg("-C").arg(dir.join("theirs")).status().unwrap();
    assert!(status.success());
    for name in ["text.txt", "noise.bin"] {
        assert!(std::fs::read(dir.join("theirs/src").join(name)).unwrap() == std::fs::read(dir.join("src").join(name)).unwrap(), "{name}");
    }
}

#[test]
fn a_depth_of_zero_or_past_any_use_is_still_a_depth() {
    let data = common::two_symbol(20_000, 6);
    for depth in [0, usize::MAX] {
        let block = compress_block(&data, depth).unwrap();
        assert!(decompress_block(&block, data.len()).unwrap() == data, "depth {depth}");
    }
}
