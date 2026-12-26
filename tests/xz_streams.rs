mod common;

use std::io::Read;
use std::path::Path;
use std::process::Command;

use common::have;
use ttarchive::codecs::xz;

fn fixture(name: &str) -> Vec<u8> { std::fs::read(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/xz").join(name)).unwrap_or_else(|e| panic!("read {name}: {e}")) }

fn xz_tool(args: &[&str], input: &[u8], dir: &common::TempDir) -> Option<Vec<u8>> {
    let raw = dir.join("in.bin");
    std::fs::write(&raw, input).unwrap();

    let out = Command::new(common::resolve("xz")).args(args).arg("-c").arg(&raw).output().unwrap_or_else(|e| panic!("run xz: {e}"));
    out.status.success().then_some(out.stdout)
}

fn streamed(packed: &[u8], step: usize) -> ttarchive::Result<Vec<u8>> {
    let mut reader = xz::Reader::new(packed, 0);
    let mut out = Vec::new();
    let mut piece = vec![0u8; step];
    loop {
        match reader.read(&mut piece)? {
            0 => return Ok(out),
            n => out.extend_from_slice(&piece[..n]),
        }
    }
}

fn machine_code_like(len: usize) -> Vec<u8> {
    let mut data = common::call_heavy(len / 3);
    data.extend_from_slice(&common::pseudo_random(len / 3, 91));
    data.extend_from_slice(&common::compressible(len - data.len()));
    data
}

#[test]
fn the_streaming_reader_undoes_a_filter_chain_stacked_on_lzma2() {
    let packed = fixture("x86_delta.xz");
    let plain = common::call_heavy(6_000);

    for step in [1usize, 7, 4_096, 1 << 20] {
        let back = streamed(&packed, step).unwrap_or_else(|e| panic!("reading {step} bytes at a time: {e}"));
        assert!(back == plain, "reading {step} bytes at a time: contents differ");
    }
}

#[test]
fn the_streaming_reader_undoes_every_filter_the_xz_tool_can_apply() {
    if !have("xz") {
        return common::skip("xz");
    }

    let plain = machine_code_like(700_000);
    let chains: [&[&str]; 12] = [&["--x86"], &["--arm"], &["--armthumb"], &["--arm64"], &["--powerpc"], &["--sparc"], &["--ia64"], &["--riscv"], &["--delta=dist=1"], &["--delta=dist=4"], &["--delta=dist=256"], &["--delta=dist=3", "--x86"]];

    let mut checked = 0;
    for chain in chains {
        let dir = common::TempDir::new("xz-filters");
        let mut args = chain.to_vec();
        args.push("--lzma2=preset=1");

        let Some(packed) = xz_tool(&args, &plain, &dir) else {
            eprintln!("skipping {chain:?}: this xz does not know the filter");
            continue;
        };

        for step in [1usize << 16, 4_099] {
            let back = streamed(&packed, step).unwrap_or_else(|e| panic!("{chain:?}, {step} bytes at a time: {e}"));
            assert!(back == plain, "{chain:?}, {step} bytes at a time: contents differ");
        }
        checked += 1;
    }

    assert!(checked >= 8, "xz refused nearly every filter, so nothing was checked");
}

#[test]
fn a_filtered_block_shorter_than_one_instruction_passes_through() {
    if !have("xz") {
        return common::skip("xz");
    }

    for len in 0..12usize {
        let plain = common::call_heavy(len);
        for chain in ["--x86", "--arm64", "--ia64", "--delta=dist=7"] {
            let dir = common::TempDir::new("xz-tiny");
            let Some(packed) = xz_tool(&[chain, "--lzma2=preset=0"], &plain, &dir) else { continue };

            let back = streamed(&packed, 3).unwrap_or_else(|e| panic!("{chain}, {len} bytes: {e}"));
            assert!(back == plain, "{chain}, {len} bytes: contents differ");
        }
    }
}

#[test]
fn a_filter_chain_with_lzma2_in_the_middle_is_refused() {
    let mut packed = fixture("x86_delta.xz");

    let header_len = (packed[12] as usize + 1) * 4;
    let header = &mut packed[12..12 + header_len];
    assert_eq!(header[1] & 0x03, 2, "the fixture stacks three filters");
    let x86 = header.windows(4).position(|bytes| bytes == [0x04, 0x00, 0x03, 0x01]).expect("x86 then delta open the chain");

    header[x86] = 0x21;
    let crc = ttarchive::utils::crc32::checksum(&header[..header_len - 4]);
    header[header_len - 4..].copy_from_slice(&crc.to_le_bytes());

    let error = streamed(&packed, 4_096).expect_err("LZMA2 can only close a chain");
    assert!(error.to_string().contains("LZMA2"), "{error}");
}

#[test]
fn the_one_shot_decoder_reads_every_block_when_none_declares_its_size() {
    let packed = fixture("three_unsized_blocks.xz");
    assert_eq!(packed[13] & 0xC0, 0, "the fixture's block headers carry no sizes");

    let plain = common::compressible(3_000);
    assert!(xz::decompress(&packed, 0).unwrap() == plain, "the one shot stopped short of the last block");
    assert!(streamed(&packed, 17).unwrap() == plain);
}

#[test]
fn the_one_shot_decoder_checks_a_block_that_does_not_declare_its_size() {
    let mut packed = fixture("three_unsized_blocks.xz");

    let first_check = 12 + 12 + 62 + 2;
    packed[first_check] ^= 0x01;

    let error = xz::decompress(&packed, 0).expect_err("a wrong CRC-32 should not pass");
    assert!(error.to_string().contains("integrity check"), "{error}");
}

#[test]
fn the_one_shot_decoder_and_the_reader_agree_on_what_is_a_stream() {
    let good = fixture("three_unsized_blocks.xz");

    let mut twice = good.clone();
    twice.extend_from_slice(&[0u8; 8]);
    twice.extend_from_slice(&good);
    assert_eq!(xz::decompress(&twice, 0).unwrap().len(), 6_000, "two streams with padding between them");

    let mut ragged = good.clone();
    ragged.extend_from_slice(&[0u8; 3]);
    let mut led = vec![0u8; 4];
    led.extend_from_slice(&good);
    let mut tailed = good.clone();
    tailed.extend_from_slice(b"junk after the stream");

    for (what, bytes) in [("nothing at all", Vec::new()), ("padding that is not a multiple of four", ragged), ("padding before the first stream", led), ("bytes that are not a stream", tailed), ("half a header", good[..7].to_vec())] {
        assert!(xz::decompress(&bytes, 0).is_err(), "the one shot accepted {what}");
        assert!(streamed(&bytes, 64).is_err(), "the reader accepted {what}");
    }
}

const INDEX: usize = 12 + 3 * 80;
const FOOTER: usize = INDEX + 16;

fn crc32(bytes: &[u8]) -> [u8; 4] { ttarchive::utils::crc32::checksum(bytes).to_le_bytes() }

fn resealed(mut packed: Vec<u8>) -> Vec<u8> {
    let index_crc = crc32(&packed[INDEX..FOOTER - 4]);
    packed[FOOTER - 4..FOOTER].copy_from_slice(&index_crc);
    let footer_crc = crc32(&packed[FOOTER + 4..FOOTER + 10]);
    packed[FOOTER..FOOTER + 4].copy_from_slice(&footer_crc);
    packed
}

fn refused_by_both(what: &str, packed: &[u8], expected: &str) {
    for (path, result) in [("the one shot", xz::decompress(packed, 0)), ("the reader", streamed(packed, 50))] {
        match result {
            Err(error) => assert!(error.to_string().contains(expected), "{what}: {path} refused it, but said {error}"),
            Ok(out) => panic!("{what}: {path} accepted it and returned {} bytes", out.len()),
        }
    }
}

#[test]
fn the_fixture_is_laid_out_the_way_these_tests_assume() {
    let packed = fixture("three_unsized_blocks.xz");
    assert_eq!(packed.len(), FOOTER + 12);
    assert_eq!(&packed[INDEX..INDEX + 2], [0x00, 0x03], "the index opens with its indicator and a count of three");
    assert_eq!(&packed[FOOTER + 10..], b"YZ");
    assert!(resealed(packed.clone()) == packed, "resealing an untouched stream changes nothing");
}

#[test]
fn an_xz_index_must_list_the_blocks_the_stream_holds() {
    let good = fixture("three_unsized_blocks.xz");

    let mut fewer = good.clone();
    fewer[INDEX + 1] = 2;
    refused_by_both("an index counting one block too few", &resealed(fewer), "lists 2 blocks");

    let mut more = good.clone();
    more[INDEX + 1] = 4;
    refused_by_both("an index counting one block too many", &resealed(more), "lists 4 blocks");

    let mut longer = good.clone();
    assert_eq!(&longer[INDEX + 2..INDEX + 5], [0x4E, 0xE8, 0x07], "the first record: 78 bytes unpadded, 1000 unpacked");
    longer[INDEX + 3] = 0xE9;
    refused_by_both("an index giving a block one byte more than it unpacked to", &resealed(longer), "does not describe the blocks");

    let mut wider = good.clone();
    wider[INDEX + 2] = 0x4F;
    refused_by_both("an index giving a block one byte more than it occupies", &resealed(wider), "does not describe the blocks");

    let mut swapped = good.clone();
    let (first, second) = (INDEX + 2, INDEX + 5);
    assert_ne!(swapped[first], swapped[second], "the first two blocks differ in size");
    swapped.swap(first, second);
    refused_by_both("an index listing the right blocks in the wrong order", &resealed(swapped), "does not describe the blocks");
}

#[test]
fn an_xz_index_is_held_to_its_checksum_and_its_padding() {
    let good = fixture("three_unsized_blocks.xz");

    let mut flipped = good.clone();
    flipped[FOOTER - 1] ^= 0x80;
    refused_by_both("an index with a wrong CRC-32", &flipped, "index checksum");

    let mut padded = good.clone();
    assert_eq!(padded[FOOTER - 5], 0, "one byte of padding closes the index");
    padded[FOOTER - 5] = 1;
    refused_by_both("an index padded with something other than zeros", &resealed(padded), "index padding");
}

#[test]
fn an_xz_footer_must_match_the_stream_it_closes() {
    let good = fixture("three_unsized_blocks.xz");

    let mut backward = good.clone();
    assert_eq!(&backward[FOOTER + 4..FOOTER + 8], [3, 0, 0, 0], "a 16 byte index is stored as 3");
    backward[FOOTER + 4] = 4;
    refused_by_both("a footer pointing past its index", &resealed(backward), "bytes back");

    let mut flags = good.clone();
    assert_eq!(flags[FOOTER + 9], 0x01, "the stream uses CRC-32");
    flags[FOOTER + 9] = 0x04;
    refused_by_both("a footer naming another check than the header", &resealed(flags), "flags disagree");

    let mut checksum = good.clone();
    checksum[FOOTER] ^= 0x01;
    refused_by_both("a footer with a wrong CRC-32", &checksum, "footer checksum");

    let mut magic = good.clone();
    magic[FOOTER + 11] = b'X';
    refused_by_both("a footer without its magic", &magic, "magic");
}

#[test]
fn no_single_flipped_bit_in_an_xz_index_or_footer_goes_unnoticed() {
    let good = fixture("three_unsized_blocks.xz");

    for at in INDEX..good.len() {
        for bit in 0..8 {
            let mut bent = good.clone();
            bent[at] ^= 1 << bit;
            assert!(xz::decompress(&bent, 0).is_err(), "bit {bit} of byte {at} can be flipped unnoticed");
        }
    }
}

#[test]
fn an_xz_stream_cut_anywhere_is_refused() {
    let good = fixture("three_unsized_blocks.xz");

    for len in 0..good.len() {
        assert!(xz::decompress(&good[..len], 0).is_err(), "the first {len} bytes passed for a whole stream");
        assert!(streamed(&good[..len], 33).is_err(), "the reader took the first {len} bytes for a whole stream");
    }
}

#[test]
fn xz_block_padding_must_be_zero() {
    let mut packed = fixture("three_unsized_blocks.xz");

    let padding = 12 + 12 + 62;
    assert_eq!(&packed[padding..padding + 2], [0, 0], "62 bytes of data are padded to 64");
    packed[padding + 1] = 0x20;
    refused_by_both("a block padded with something other than zeros", &packed, "block padding");
}

fn with_declared_sizes(compressed: u64, uncompressed: u64) -> Vec<u8> {
    fn two_bytes(value: u64) -> [u8; 2] {
        assert!((0x80..0x4000).contains(&value));
        [(value & 0x7F) as u8 | 0x80, (value >> 7) as u8]
    }

    let mut packed = fixture("x86_delta.xz");
    let header_len = (packed[12] as usize + 1) * 4;
    let header = &mut packed[12..12 + header_len];
    assert_eq!(header[1] & 0xC0, 0xC0, "the fixture's block header carries both sizes");
    assert_eq!(header[2..6], [two_bytes(4_206), two_bytes(6_000)].concat());

    header[2..4].copy_from_slice(&two_bytes(compressed));
    header[4..6].copy_from_slice(&two_bytes(uncompressed));
    let crc = crc32(&header[..header_len - 4]);
    header[header_len - 4..].copy_from_slice(&crc);
    packed
}

#[test]
fn an_xz_block_is_held_to_the_sizes_its_header_declares() {
    assert!(xz::decompress(&with_declared_sizes(4_206, 6_000), 0).unwrap() == common::call_heavy(6_000), "rewriting the true sizes leaves the stream intact");

    refused_by_both("a block header declaring one unpacked byte too few", &with_declared_sizes(4_206, 5_999), "more than the 5999 bytes");
    refused_by_both("a block header declaring one unpacked byte too many", &with_declared_sizes(4_206, 6_001), "not the 6001");
    refused_by_both("a block header declaring one packed byte too few", &with_declared_sizes(4_205, 6_000), "not the 4205");
    refused_by_both("a block header declaring one packed byte too many", &with_declared_sizes(4_207, 6_000), "not the 4207");
}

#[test]
fn an_xz_reader_can_be_told_how_large_a_dictionary_to_accept() {
    let packed = fixture("three_unsized_blocks.xz");
    assert_eq!(&packed[14..17], [0x21, 0x01, 0x00], "the fixture's blocks use the smallest dictionary, 4 KiB");

    let mut out = Vec::new();
    xz::Reader::new(packed.as_slice(), 0).limit_dictionary(4_096).read_to_end(&mut out).expect("a 4 KiB dictionary is within a 4 KiB limit");
    assert!(out == common::compressible(3_000));

    let error = xz::Reader::new(packed.as_slice(), 0).limit_dictionary(4_095).read_to_end(&mut Vec::new()).expect_err("a 4 KiB dictionary is past the limit");
    assert!(error.to_string().contains("over the limit of 4095"), "{error}");
}

#[test]
fn an_xz_block_may_declare_the_largest_dictionary_the_format_has() {
    let mut packed = fixture("three_unsized_blocks.xz");

    for byte in [31u8, 37, 40] {
        for block in 0..3 {
            let header = 12 + block * 80;
            packed[header + 4] = byte;
            let crc = crc32(&packed[header..header + 8]);
            packed[header + 8..header + 12].copy_from_slice(&crc);
        }
        assert!(xz::decompress(&packed, 0).unwrap_or_else(|e| panic!("dictionary byte {byte}: {e}")) == common::compressible(3_000));
    }

    packed[12 + 4] = 41;
    let crc = crc32(&packed[12..20]);
    packed[20..24].copy_from_slice(&crc);
    assert!(xz::decompress(&packed, 0).is_err(), "41 names no dictionary size");
}

#[test]
fn whatever_the_xz_tool_rejects_in_a_stream_tail_we_reject_too() {
    if !have("xz") {
        return common::skip("xz");
    }

    let dir = common::TempDir::new("xz-tail");
    let good = fixture("three_unsized_blocks.xz");
    let mut seed = 0x2545_F491u32;
    let mut next = || {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        seed
    };

    let mut rejected = 0;
    for round in 0..300 {
        let mut bent = good.clone();
        for _ in 0..1 + next() % 2 {
            let at = INDEX + next() as usize % (good.len() - INDEX);
            bent[at] = next() as u8;
        }
        let bent = if round % 3 == 0 { bent } else { resealed(bent) };

        let path = dir.write("bent.xz", &bent);
        let tool_accepts = Command::new(common::resolve("xz")).arg("-t").arg("-q").arg(&path).output().expect("run xz").status.success();
        let ours = xz::decompress(&bent, 0);

        assert_eq!(ours.is_ok(), tool_accepts, "round {round}: xz {} this stream, we said {:?}", if tool_accepts { "accepts" } else { "rejects" }, ours.as_ref().map(Vec::len));
        rejected += usize::from(!tool_accepts);
    }

    assert!(rejected > 100, "only {rejected} of the bent streams were bad, so the comparison shows little");
}

#[test]
fn a_tarball_compressed_with_a_branch_filter_lists_and_extracts() {
    if !have("xz") {
        return common::skip("xz");
    }

    let dir = common::TempDir::new("xz-bcj-tar");
    dir.write("tree/bin/program", machine_code_like(400_000));
    dir.write("tree/notes.txt", common::compressible(30_000));

    let plain = dir.join("tree.tar");
    ttarchive::Archive::new(&plain).create_from([dir.join("tree")]).unwrap();

    let out = Command::new(common::resolve("xz")).args(["--x86", "--lzma2=preset=3", "-c"]).arg(&plain).output().expect("run xz");
    assert!(out.status.success(), "xz failed: {}", String::from_utf8_lossy(&out.stderr));
    let packed = dir.write("tree.tar.xz", &out.stdout);

    let names: Vec<String> = ttarchive::Archive::new(&packed).entries().unwrap().into_iter().map(|entry| entry.name).collect();
    assert!(names.iter().any(|name| name.ends_with("bin/program")), "{names:?}");

    let dest = dir.join("out");
    ttarchive::Archive::new(&packed).extract_to(&dest).unwrap();
    assert_eq!(common::snapshot(&dest.join("tree")), common::snapshot(&dir.join("tree")));
}

fn writable_filters() -> [(&'static str, xz::encode::Filter); 11] {
    use xz::encode::Filter;
    [("delta=1", Filter::Delta(1)), ("delta=4", Filter::Delta(4)), ("delta=256", Filter::Delta(256)), ("x86", Filter::X86), ("powerpc", Filter::PowerPc), ("ia64", Filter::Ia64), ("arm", Filter::Arm), ("armthumb", Filter::ArmThumb), ("sparc", Filter::Sparc), ("arm64", Filter::Arm64), ("riscv", Filter::RiscV)]
}

fn filtered(plain: &[u8], filter: xz::encode::Filter, name: &str) -> Vec<u8> {
    let props = ttarchive::codecs::lzma::decode::Properties::from_byte(0x5d, 1 << 23).unwrap();
    xz::encode::compress_with(plain, props, 32, filter).unwrap_or_else(|e| panic!("writing {name}: {e}"))
}

#[test]
fn every_filter_we_write_comes_back_through_our_own_reader() {
    let plain = machine_code_like(700_000);

    for (name, filter) in writable_filters() {
        let packed = filtered(&plain, filter, name);
        let back = xz::decompress(&packed, 0).unwrap_or_else(|e| panic!("reading {name}: {e}"));
        assert!(back == plain, "{name}: contents differ");

        for step in [1usize, 7, 4_096] {
            let piece = streamed(&packed, step).unwrap_or_else(|e| panic!("{name} at {step} bytes: {e}"));
            assert!(piece == plain, "{name} at {step} bytes: contents differ");
        }
    }
}

#[test]
fn the_xz_tool_decodes_every_filter_we_write() {
    if !have("xz") {
        return common::skip("xz");
    }

    let plain = machine_code_like(700_000);
    let mut checked = 0;

    for (name, filter) in writable_filters() {
        let dir = common::TempDir::new("xz-written-filters");
        let packed = filtered(&plain, filter, name);

        let back = xz_tool(&["-d"], &packed, &dir).unwrap_or_else(|| panic!("the xz tool refused the {name} stream we wrote"));
        assert!(back == plain, "{name}: the xz tool decoded different contents");
        checked += 1;
    }

    assert_eq!(checked, 11);
}

#[test]
fn a_delta_distance_the_filter_cannot_record_is_refused() {
    let props = ttarchive::codecs::lzma::decode::Properties::from_byte(0x5d, 1 << 23).unwrap();

    for distance in [0u16, 257, 1_000] {
        let error = xz::encode::compress_with(b"abcabcabc", props, 32, xz::encode::Filter::Delta(distance)).expect_err("a distance outside 1 to 256 should be refused");
        assert!(matches!(error, ttarchive::Error::Unsupported(_)), "{distance}: {error}");
    }

    for distance in [1u16, 256] {
        xz::encode::compress_with(b"abcabcabc", props, 32, xz::encode::Filter::Delta(distance)).unwrap_or_else(|e| panic!("distance {distance} should be allowed: {e}"));
    }
}
