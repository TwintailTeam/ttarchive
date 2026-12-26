mod common;

use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use ttarchive::Error;
use ttarchive::codecs::lzma::Properties;
use ttarchive::codecs::lzma::lzma2::{self, BlockWriter, Writer};

const DICTIONARY: u32 = 1 << 16;
const PROPS: Properties = Properties { lc: 3, lp: 0, pb: 2, dict_size: DICTIONARY };
const DEPTH: usize = 32;

fn mixed(len: usize) -> Vec<u8> {
    let mut data = common::compressible(len);
    let noise = common::pseudo_random(len / 5, 0x5EED);
    let at = len / 3;
    let end = (at + noise.len()).min(len);
    data[at..end].copy_from_slice(&noise[..end - at]);
    data
}

fn in_blocks(data: &[u8], threads: usize, step: usize) -> Vec<u8> {
    let mut writer = BlockWriter::new(Vec::new(), PROPS, DEPTH, data.len(), threads);
    for piece in data.chunks(step) {
        writer.push(piece).unwrap();
    }
    writer.finish().unwrap()
}

fn dictionary_resets(stream: &[u8]) -> Vec<usize> {
    let (mut at, mut unpacked, mut resets) = (0usize, 0usize, Vec::new());

    loop {
        let control = stream[at];
        if control == 0 {
            assert_eq!(at + 1, stream.len(), "the closing byte is the last");
            return resets;
        }

        let size = |high: u8, low: u8| ((high as usize) << 8 | low as usize) + 1;
        if control <= 2 {
            if control == 1 {
                resets.push(unpacked);
            }
            let len = size(stream[at + 1], stream[at + 2]);
            at += 3 + len;
            unpacked += len;
        } else {
            assert!(control >= 0x80, "control byte {control:#04x}");
            if control >= 0xE0 {
                resets.push(unpacked);
            }
            let len = ((control as usize & 0x1F) << 16) + size(stream[at + 1], stream[at + 2]);
            let packed = size(stream[at + 3], stream[at + 4]);
            at += 5 + usize::from(control >= 0xC0) + packed;
            unpacked += len;
        }
    }
}

#[test]
fn a_stream_in_blocks_is_the_same_bytes_on_any_number_of_threads_and_decodes() {
    let block = lzma2::block_size(DICTIONARY);
    assert_eq!(block, 1 << 20, "a small dictionary still gets a block worth a thread");

    for len in [0, 1, block - 1, block, block + 1, 2 * block, 2 * block + 17, 5 * block + 3] {
        let data = mixed(len);

        let mut straight = Writer::new(Vec::new(), PROPS, DEPTH, len).in_blocks(block);
        straight.push(&data).unwrap();
        let straight = straight.finish().unwrap();

        for (threads, step) in [(1, 70_001), (2, 1 << 20), (3, 999_983), (8, 4_096 * 3)] {
            let packed = in_blocks(&data, threads, step);
            assert!(packed == straight, "{len} bytes on {threads} threads in pieces of {step}: {} bytes, where one thread writes {}", packed.len(), straight.len());
        }

        assert!(lzma2::decompress(&straight, lzma2::dictionary_code(DICTIONARY), len).unwrap() == data, "{len} bytes did not come back");

        let cuts: Vec<usize> = (0..len.max(1)).step_by(block).collect();
        assert_eq!(dictionary_resets(&straight), if len == 0 { Vec::new() } else { cuts }, "{len} bytes: the dictionary is reset at the start of each block and nowhere else");

        if len <= block {
            assert!(straight == lzma2::compress(&data, PROPS, DEPTH).unwrap(), "{len} bytes fit one block, so nothing about the stream should change");
        }
    }
}

#[test]
fn text_after_noise_in_one_7z_block_packs_the_same_on_any_number_of_threads() {
    let dir = common::TempDir::new("lzma2-noise-then-text");
    let mut data = common::incompressible(5 << 20, 21);
    data.extend(common::two_symbol(3 << 20, 5));
    data.extend(common::compressible(3 << 20));
    dir.write("src/mixed.bin", &data);

    let pack = |threads: usize| {
        let path = dir.join(format!("on-{threads}.7z"));
        ttarchive::Archive::new(&path).set_threads(Some(threads)).create_from([dir.join("src")]).unwrap();
        std::fs::read(&path).unwrap()
    };

    let alone = pack(1);
    for threads in [2, 3, 8] {
        let shared = pack(threads);
        assert!(shared == alone, "{threads} threads wrote {} bytes, where one wrote {}", shared.len(), alone.len());
    }

    ttarchive::Archive::new(dir.join("on-8.7z")).extract_to(dir.join("out")).unwrap();
    assert!(std::fs::read(dir.join("out/src/mixed.bin")).unwrap() == data);
}

#[test]
fn xz_decodes_a_stream_in_blocks() {
    if !common::have("xz") {
        return common::skip("xz");
    }

    let data = mixed(3 * lzma2::block_size(DICTIONARY) + 12_345);
    let packed = in_blocks(&data, 4, 1 << 16);

    let mut child = Command::new("xz").args(["--format=raw", "--lzma2=dict=64KiB,lc=3,lp=0,pb=2", "-dc"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let feeder = std::thread::spawn(move || stdin.write_all(&packed));
    let out = child.wait_with_output().unwrap();
    feeder.join().unwrap().unwrap();

    assert!(out.status.success(), "xz refused it: {}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout == data, "xz read {} bytes, not the {} that went in", out.stdout.len(), data.len());
}

#[test]
fn a_stream_that_resets_its_dictionary_at_odd_offsets_decodes() {
    let packed = std::fs::read("tests/fixtures/xz/reset_mid_stream.xz").unwrap();
    let plain = std::fs::read("tests/fixtures/xz/reset_mid_stream.raw").unwrap();

    assert!(ttarchive::codecs::xz::decompress(&packed, plain.len()).unwrap() == plain);
}

#[test]
fn blocks_come_out_in_the_order_they_went_in_however_long_each_takes() {
    let block = 1000;
    let data: Vec<u8> = (0..23_456u32).map(|i| (i / block as u32) as u8).collect();

    let slow_start = |bytes: &[u8]| {
        std::thread::sleep(Duration::from_millis(40u64.saturating_sub(bytes[0] as u64 * 2)));
        Ok(bytes.to_vec())
    };

    for threads in [1, 2, 5, 16] {
        let mut writer = BlockWriter::with_packer(Vec::new(), block, threads, slow_start);
        for piece in data.chunks(777) {
            writer.push(piece).unwrap();
        }
        let out = writer.finish().unwrap();

        assert_eq!(out.last(), Some(&0), "{threads} threads: the stream is closed once, at the end");
        assert!(out[..out.len() - 1] == data, "{threads} threads: the blocks are out of order");
    }
}

#[test]
fn no_more_blocks_are_being_packed_at_once_than_there_are_threads() {
    for threads in [1usize, 3, 4] {
        let at_work = Arc::new(AtomicUsize::new(0));
        let most = Arc::new(AtomicUsize::new(0));
        let (inside, seen) = (at_work.clone(), most.clone());

        let counted = move |bytes: &[u8]| {
            let now = inside.fetch_add(1, Ordering::SeqCst) + 1;
            seen.fetch_max(now, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(5));
            inside.fetch_sub(1, Ordering::SeqCst);
            Ok(bytes.to_vec())
        };

        let mut writer = BlockWriter::with_packer(Vec::new(), 64, threads, counted);
        writer.push(&vec![7u8; 64 * 40 + 1]).unwrap();
        writer.finish().unwrap();

        let most = most.load(Ordering::SeqCst);
        assert!(most <= threads, "{most} blocks were being packed at once on {threads} threads");
        assert!(threads == 1 || most > 1, "{threads} threads never packed two blocks at once");
    }
}

#[test]
fn a_panic_while_a_block_is_packed_comes_back_as_an_error() {
    let caller = std::thread::current().id();
    let panics_on_the_fourth = move |bytes: &[u8]| {
        assert!(bytes[0] != 3 || std::thread::current().id() == caller, "a packer that panics on a worker, as a test");
        Ok(bytes.to_vec())
    };

    let data: Vec<u8> = (0..10_000u32).map(|i| (i / 1000) as u8).collect();
    let mut writer = BlockWriter::with_packer(Vec::new(), 1000, 3, panics_on_the_fourth);

    let pushed = data.chunks(500).try_for_each(|piece| writer.push(piece));
    let result = pushed.and_then(|()| writer.finish().map(drop));
    assert!(matches!(result, Err(Error::WorkerPanic)), "{result:?}");
}

#[test]
fn an_error_from_one_block_ends_the_stream() {
    let fails_on_the_third = |bytes: &[u8]| if bytes[0] == 2 { Err(Error::Io(std::io::Error::other("the third block will not pack"))) } else { Ok(bytes.to_vec()) };

    let data: Vec<u8> = (0..10_000u32).map(|i| (i / 1000) as u8).collect();
    let mut writer = BlockWriter::with_packer(Vec::new(), 1000, 2, fails_on_the_third);

    let first = data.chunks(500).try_for_each(|piece| writer.push(piece)).and_then(|()| writer.push(&[9; 4000])).unwrap_err();
    assert!(first.to_string().contains("the third block will not pack"), "{first}");

    let pushed = writer.push(&[9; 4000]);
    assert!(pushed.and_then(|()| writer.finish().map(drop)).is_err());
}

#[test]
fn dropping_a_writer_stops_the_threads_without_packing_what_they_hold() {
    let dictionary = 1 << 22;
    let props = Properties { dict_size: dictionary, ..PROPS };
    let block = lzma2::block_size(dictionary);
    let data = mixed(2 * block + 1);

    let began = Instant::now();
    let mut whole = BlockWriter::new(Vec::new(), props, 64, block, 1);
    whole.push(&data[..block]).unwrap();
    whole.finish().unwrap();
    let one_block = began.elapsed();

    let mut writer = BlockWriter::new(Vec::new(), props, 64, data.len(), 2);
    writer.push(&data).unwrap();

    let began = Instant::now();
    drop(writer);
    let dropped = began.elapsed();

    assert!(dropped < one_block / 2, "dropping took {dropped:?}, and packing a block to the end takes {one_block:?}");
}
