mod common;

use std::io::Write;
use std::process::{Command, Stdio};

use common::TempDir;
use ttarchive::codecs::Level;
use ttarchive::codecs::lzma::encode::{Encoder, Feed, Finder, RangeEncoder};
use ttarchive::codecs::lzma::{Properties, alone};
use ttarchive::{Archive, ArchiveType};

/// Machine code, prose and noise: data with matches of every length and
/// distance, and stretches with none.
fn varied(len: usize) -> Vec<u8> {
    let mut data = common::machine_code();
    data.extend_from_slice(&common::compressible(300_000));
    data.extend_from_slice(&common::pseudo_random(200_000, 77));
    data.extend_from_slice(&common::two_symbol(150_000, 5));
    while data.len() < len {
        let again = data.len().min(len - data.len());
        data.extend_from_within(..again);
    }
    data.truncate(len);
    data
}

/// Code `data` in spans of `span` bytes, with the matches found on
/// `threads` threads.
fn in_spans(data: &[u8], props: Properties, finder: Finder, span: usize, threads: usize) -> Vec<u8> {
    let mut encoder = Encoder::new(props);
    let mut finder = finder;
    let mut coder = RangeEncoder::new(Vec::new());
    let feed = Feed::whole(data);

    let mut at = 0;
    while at < data.len() {
        let end = (at + span).min(data.len());
        encoder.encode_span_on(&feed, at, end, &mut finder, &mut coder, threads).unwrap();
        at = end;
    }
    encoder.encode_end_marker(data.len(), &mut coder).unwrap();
    coder.finish().unwrap()
}

#[test]
fn matches_found_on_other_threads_give_the_stream_one_thread_writes() {
    // A dictionary far shorter than the data, so that the window turns over
    // many times and matches reach right back to its edge.
    let props = Properties { lc: 3, lp: 0, pb: 2, dict_size: 1 << 17 };
    let data = varied(3_000_000);

    for level in [Level::Default, Level::Best] {
        let depth = level.search_depth();
        let finder = || Finder::new(data.len(), props.dict_size as usize, depth);

        for span in [1 << 20, 250_000, 70_001] {
            let alone = in_spans(&data, props, finder(), span, 1);
            for threads in [2, 3, 4, 5, 9] {
                let helped = in_spans(&data, props, finder(), span, threads);
                assert!(helped == alone, "{level:?}, spans of {span}, {threads} threads: {} bytes, where one thread writes {}", helped.len(), alone.len());
            }
        }
    }
}

#[test]
fn data_that_all_hashes_alike_or_never_repeats_is_coded_the_same_with_help() {
    let props = Properties { lc: 3, lp: 0, pb: 2, dict_size: 1 << 16 };
    let depth = Level::Default.search_depth();

    let zeros = vec![0u8; 700_000];
    let noise = common::pseudo_random(700_000, 9);
    let mut runs = Vec::new();
    for index in 0..700_000usize {
        runs.push(if index / 5_000 % 2 == 0 { b'a' } else { (index % 7) as u8 });
    }

    for (label, data) in [("zeros", &zeros), ("noise", &noise), ("runs", &runs)] {
        let alone = in_spans(data, props, Finder::new(data.len(), props.dict_size as usize, depth), 200_000, 1);
        for threads in [2, 4, 5] {
            let helped = in_spans(data, props, Finder::new(data.len(), props.dict_size as usize, depth), 200_000, threads);
            assert!(helped == alone, "{label} on {threads} threads");
        }
    }
}

#[test]
fn helpers_carry_on_across_the_point_where_positions_are_renumbered() {
    let props = Properties { lc: 3, lp: 0, pb: 2, dict_size: 1 << 16 };
    let depth = Level::Default.search_depth();
    let data = varied(1_500_000);

    // The finder's own count of positions wraps 400,000 bytes in. One
    // thread moves everything down at that very position, helpers before
    // the span that would cross it, and it must make no difference.
    let finder = || Finder::new(data.len(), props.dict_size as usize, depth).nearing_wrap(400_000);

    let alone = in_spans(&data, props, finder(), 150_000, 1);
    let unwrapped = in_spans(&data, props, Finder::new(data.len(), props.dict_size as usize, depth), 150_000, 1);
    assert!(alone == unwrapped, "renumbering changed what one thread writes");

    for threads in [2, 4, 5] {
        assert!(in_spans(&data, props, finder(), 150_000, threads) == alone, "{threads} threads");
    }
}

#[test]
fn a_raw_lzma_stream_is_the_same_bytes_on_any_number_of_threads() {
    let data = varied(4_500_000);

    for level in [Level::Fast, Level::Default, Level::Best] {
        let depth = level.search_depth();

        let streamed = |threads: usize, step: usize| {
            let mut writer = alone::Writer::new(Vec::new(), depth, level).unwrap().on_threads(threads);
            for piece in data.chunks(step) {
                writer.push(piece).unwrap();
            }
            writer.finish().unwrap()
        };

        let one = streamed(1, 1 << 16);
        for (threads, step) in [(2, 999_983), (4, 1 << 16), (16, 3_000_000)] {
            assert!(streamed(threads, step) == one, "{level:?}: the stream on {threads} threads is not the one thread's");
        }
        assert!(alone::decompress(&one, data.len()).unwrap() == data, "{level:?}: the stream does not decode");

        let whole = alone::compress_at(&data, depth, level).unwrap();
        for threads in [2, 5] {
            assert!(alone::compress_on(&data, depth, level, threads).unwrap() == whole, "{level:?}: packed in one go on {threads} threads");
        }
    }
}

#[test]
fn a_tar_lzma_made_on_many_threads_is_the_one_made_on_one() {
    let dir = TempDir::new("lzma-threads");
    let source = dir.write("src/code.bin", varied(9_500_000));
    dir.write("src/prose.txt", common::compressible(400_000));
    let source = source.parent().unwrap().to_path_buf();

    let pack = |threads: usize| {
        let archive = dir.join(format!("on-{threads}.tar.lzma"));
        Archive::new(&archive).set_type(ArchiveType::TarLzma).set_threads(Some(threads)).create_from([&source]).unwrap();
        std::fs::read(archive).unwrap()
    };

    let one = pack(1);
    for threads in [2, 5] {
        assert!(pack(threads) == one, "{threads} threads wrote a different archive from one");
    }

    let out = dir.join("out");
    Archive::new(dir.join("on-5.tar.lzma")).extract_to(&out).unwrap();
    assert!(std::fs::read(out.join("src/code.bin")).unwrap() == varied(9_500_000));

    if !common::have("xz") {
        return common::skip("xz");
    }
    let mut child = Command::new("xz").args(["--format=lzma", "-dc"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let feeder = std::thread::spawn(move || stdin.write_all(&one));
    let unpacked = child.wait_with_output().unwrap();
    feeder.join().unwrap().unwrap();
    assert!(unpacked.status.success(), "xz refused it: {}", String::from_utf8_lossy(&unpacked.stderr));
    assert!(unpacked.stdout.len() > 9_900_000, "xz unpacked {} bytes of tar", unpacked.stdout.len());
}
