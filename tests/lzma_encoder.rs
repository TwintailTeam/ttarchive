mod common;

use std::io::{Read, Write};
use std::process::{Command, Stdio};

use common::{have, machine_code, pseudo_random};
use ttarchive::codecs::Level;
use ttarchive::codecs::lzma::encode::{self, Encoder, Feed, Finder};
use ttarchive::codecs::lzma::{LzmaDecoder, Properties, alone, lzma2};
use ttarchive::codecs::{lzip, xz};

/// Sentences from a small vocabulary, with the odd number and a line break:
/// text that has a great deal to match but nothing that repeats exactly for
/// long.
fn prose(len: usize, seed: u32) -> Vec<u8> {
    const WORDS: [&str; 40] = ["the", "of", "and", "archive", "entry", "header", "stream", "window", "match", "literal", "distance", "length", "repeat", "price", "state", "table", "block", "chunk", "reader", "writer", "to", "in", "is", "that", "it", "for", "with", "as", "on", "by", "from", "at", "be", "this", "which", "or", "an", "are", "not", "one"];

    let mut state = seed | 1;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state
    };

    let mut out = Vec::with_capacity(len + 32);
    let mut in_sentence = 0;
    while out.len() < len {
        let pick = next();
        let word = WORDS[(pick % 40) as usize];
        if in_sentence == 0 {
            out.push(word.as_bytes()[0].to_ascii_uppercase());
            out.extend_from_slice(&word.as_bytes()[1..]);
        } else {
            out.extend_from_slice(word.as_bytes());
        }
        in_sentence += 1;

        if pick >> 8 & 31 == 0 {
            out.extend_from_slice(format!(" {}", pick >> 20).as_bytes());
        }
        if in_sentence > 4 && pick >> 16 & 7 == 0 {
            out.extend_from_slice(if pick >> 28 == 0 { b".\n\n" } else { b". " });
            in_sentence = 0;
        } else {
            out.push(b' ');
        }
    }
    out.truncate(len);
    out
}

/// Fixed-width records with a counter, a few slowly changing fields and
/// some noise: the shape of tables and of much binary data.
fn records(len: usize, seed: u32) -> Vec<u8> {
    let noise = pseudo_random(len / 4 + 16, seed);
    let mut out = Vec::with_capacity(len + 24);
    let mut index = 0u32;
    while out.len() < len {
        out.extend_from_slice(&index.to_le_bytes());
        out.extend_from_slice(&(index / 37).to_be_bytes());
        out.extend_from_slice(&[0, 0, 0x80, (index % 7) as u8]);
        out.extend_from_slice(&noise[(index as usize * 4) % (noise.len() - 4)..][..4]);
        out.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        index += 1;
    }
    out.truncate(len);
    out
}

fn xz_tool(args: &[&str], input: &[u8]) -> Vec<u8> {
    let mut child = Command::new("xz").args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("run xz");
    let mut stdin = child.stdin.take().expect("xz stdin");
    let fed = input.to_vec();
    let feeder = std::thread::spawn(move || stdin.write_all(&fed));
    let out = child.wait_with_output().expect("wait for xz");
    let _ = feeder.join();
    assert!(out.status.success(), "xz {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
    out.stdout
}

fn samples() -> Vec<(&'static str, Vec<u8>)> { vec![("prose", prose(700_000, 3)), ("records", records(500_000, 5)), ("machine code", machine_code().into_iter().take(900_000).collect())] }

#[test]
fn the_default_level_packs_about_as_small_as_the_xz_tool_at_its_default() {
    // For scale: the greedy parser this replaced made 188,712 and 127,920
    // bytes of the two generated inputs, and xz -6 makes 154,236 and 105,832.
    let bounds = [("prose", 162_000usize), ("records", 112_000)];

    for (label, data) in samples() {
        let ours = xz::encode::compress_at(&data, Level::Default.search_depth(), Level::Default).unwrap();
        assert!(xz::decompress(&ours, data.len()).unwrap() == data, "{label}");

        if let Some((_, bound)) = bounds.iter().find(|(name, _)| *name == label) {
            assert!(ours.len() < *bound, "{label}: {} bytes, where {bound} is the most this input should take", ours.len());
        }
        if have("xz") {
            let reference = xz_tool(&["-6", "-T1", "-c"], &data).len();
            assert!(ours.len() * 100 <= reference * 104 + 51_200, "{label}: {} bytes where xz -6 writes {reference}", ours.len());
        }
    }
}

#[test]
fn a_higher_level_is_never_much_larger_and_reaches_further_back() {
    // The opening comes again after more than the megabyte the fast level
    // can see behind it, and within what the others can.
    let opening = prose(200_000, 11);
    let mut data = opening.clone();
    data.extend_from_slice(&prose(1_150_000, 12));
    data.extend_from_slice(&opening);

    let size = |level: Level| {
        let packed = xz::encode::compress_at(&data, level.search_depth(), level).unwrap();
        assert!(xz::decompress(&packed, data.len()).unwrap() == data, "{level:?}");
        packed.len()
    };
    let (fast, default, best) = (size(Level::Fast), size(Level::Default), size(Level::Best));

    assert!(default + 20_000 < fast, "the default level ({default} bytes) should find the repeat the fast one ({fast} bytes) cannot reach");
    assert!(best * 100 <= default * 101, "the best level wrote {best} bytes where the default wrote {default}");
}

#[test]
fn the_xz_tool_reads_back_every_wrapper_at_every_level() {
    if !have("xz") {
        return common::skip("xz");
    }

    let mut inputs = samples();
    inputs.push(("runs", [vec![7u8; 5000], pseudo_random(300, 1), vec![7u8; 70_000], vec![9u8; 3]].concat()));
    inputs.push(("noise", pseudo_random(200_000, 9)));
    inputs.push(("one byte", vec![0x41]));
    inputs.push(("nothing", Vec::new()));
    inputs.push(("a short period", b"abcab".iter().copied().cycle().take(4000).collect()));

    for (label, data) in &inputs {
        for level in [Level::Fast, Level::Default, Level::Best] {
            let depth = level.search_depth();

            let packed = xz::encode::compress_at(data, depth, level).unwrap();
            assert!(xz_tool(&["-dc"], &packed) == *data, "xz, {label}, {level:?}");

            let packed = alone::compress_at(data, depth, level).unwrap();
            assert!(xz_tool(&["--format=lzma", "-dc"], &packed) == *data, "lzma, {label}, {level:?}");

            let packed = lzip::compress_at(data, depth, level).unwrap();
            assert!(xz_tool(&["--format=lzip", "-dc"], &packed) == *data, "lzip, {label}, {level:?}");
        }
    }
}

#[test]
fn a_stream_pushed_in_odd_pieces_is_byte_for_byte_what_one_push_writes() {
    let data = [prose(150_000, 21), pseudo_random(70_000, 2), records(80_000, 22), vec![0u8; 100_000], prose(60_000, 21)].concat();

    for level in [Level::Fast, Level::Default] {
        let depth = level.search_depth();
        let props = Properties { lc: 3, lp: 0, pb: 2, dict_size: encode::dictionary_at(data.len(), level) };

        let whole = lzma2::compress(&data, props, depth).unwrap();
        assert!(lzma2::decompress(&whole, lzma2::dictionary_code(props.dict_size), data.len()).unwrap() == data, "{level:?}");

        for step in [1usize, 7, 65_537, 300_001] {
            if step == 1 && level != Level::Fast {
                continue;
            }
            let mut raw = lzma2::Writer::new(Vec::new(), props, depth, data.len());
            let mut member = lzip::Writer::new(Vec::new(), depth, level).unwrap();
            let mut plain = alone::Writer::new(Vec::new(), depth, level).unwrap();
            for piece in data.chunks(step) {
                raw.push(piece).unwrap();
                member.push(piece).unwrap();
                plain.push(piece).unwrap();
            }
            assert!(raw.finish().unwrap() == whole, "lzma2, {level:?}, pieces of {step}");
            assert!(member.finish().unwrap() == lzip::compress_at(&data, depth, level).unwrap(), "lzip, {level:?}, pieces of {step}");

            let mut once = alone::Writer::new(Vec::new(), depth, level).unwrap();
            once.push(&data).unwrap();
            assert!(plain.finish().unwrap() == once.finish().unwrap(), "lzma, {level:?}, pieces of {step}");
        }
    }
}

#[test]
fn renumbering_the_match_finder_changes_nothing_it_finds() {
    // The finder keeps positions in 32 bits and moves them all down before
    // they run out. Started a little short of that point, it has to write
    // the same stream as one started from nothing.
    let data = [prose(300_000, 31), records(200_000, 32), prose(300_000, 31)].concat();
    let props = Properties { lc: 3, lp: 0, pb: 2, dict_size: 1 << 19 };

    for depth in [8usize, 32, 128] {
        let feed = Feed::whole(&data);

        let mut finder = Finder::new(data.len(), props.dict_size as usize, depth);
        let plain = Encoder::new(props).encode_range(&feed, 0, data.len(), &mut finder, Vec::new()).unwrap();

        for room in [1u32, 150_000, 400_000, 799_999] {
            let mut finder = Finder::new(data.len(), props.dict_size as usize, depth).nearing_wrap(room);
            let wrapped = Encoder::new(props).encode_range(&feed, 0, data.len(), &mut finder, Vec::new()).unwrap();
            assert!(wrapped == plain, "depth {depth}, renumbered after {room} positions");
        }

        let mut back = Vec::new();
        LzmaDecoder::new(plain.as_slice(), props, Some(data.len() as u64)).unwrap().read_to_end(&mut back).unwrap();
        assert!(back == data, "depth {depth}");
    }
}

#[test]
fn the_memory_an_encoder_holds_is_reported_near_what_xz_needs_at_the_same_dictionary() {
    let mib = |bytes: usize| bytes >> 20;

    // xz reports 94 MiB at -6 (8 MiB dictionary) and 674 MiB at -9 (64 MiB).
    let default = encode::encoder_memory(usize::MAX, Level::Default);
    let best = encode::encoder_memory(usize::MAX, Level::Best);
    assert!((80..=110).contains(&mib(default)), "default: {} MiB", mib(default));
    assert!((600..=720).contains(&mib(best)), "best: {} MiB", mib(best));

    let fast = encode::encoder_memory(usize::MAX, Level::Fast);
    assert!(mib(fast) <= 12, "fast: {} MiB", mib(fast));

    // A short input needs tables only for itself.
    let small = encode::encoder_memory(100_000, Level::Best);
    assert!(small < 4 << 20, "100 kB at best: {small} bytes");
    assert!(encode::encoder_memory(3 << 20, Level::Best) < encode::encoder_memory(30 << 20, Level::Best));
}
