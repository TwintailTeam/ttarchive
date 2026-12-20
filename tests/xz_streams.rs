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

/// Reads the stream a few bytes at a time, the way a tar reader pulls headers
/// and bodies out of it, so that every boundary inside the reader is crossed
/// by some read.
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
