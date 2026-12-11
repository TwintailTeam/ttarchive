#![allow(clippy::chunks_exact_to_as_chunks, reason = "mirrors the crate-level allow in src/lib.rs")]
mod common;

use ttarchive::codecs::bcj;

const FILTERS: [(u64, &[u8]); 9] = [(bcj::X86, &[]), (bcj::POWERPC, &[]), (bcj::IA64, &[]), (bcj::ARM, &[]), (bcj::ARM_THUMB, &[]), (bcj::SPARC, &[]), (bcj::ARM64, &[]), (bcj::RISCV, &[]), (bcj::DELTA, &[3])];

fn name(id: u64) -> &'static str {
    match id {
        bcj::X86 => "x86",
        bcj::POWERPC => "powerpc",
        bcj::IA64 => "ia64",
        bcj::ARM => "arm",
        bcj::ARM_THUMB => "armthumb",
        bcj::SPARC => "sparc",
        bcj::ARM64 => "arm64",
        bcj::RISCV => "riscv",
        bcj::DELTA => "delta",
        _ => "unknown",
    }
}

#[test]
fn every_filter_undoes_its_own_conversion() {
    let original = common::machine_code();

    for (id, props) in FILTERS {
        let mut data = original.clone();
        bcj::encode(id, props, &mut data).unwrap_or_else(|e| panic!("{}: {e}", name(id)));
        assert_ne!(data, original, "{} did nothing at all to real machine code", name(id));

        bcj::decode(id, props, &mut data).unwrap_or_else(|e| panic!("{}: {e}", name(id)));
        assert_eq!(data, original, "{} did not come back", name(id));
    }
}

#[test]
fn every_filter_is_reversible_on_data_that_is_not_code() {
    for seed in [1u32, 2, 3] {
        let original = common::pseudo_random(50_000, seed);

        for (id, props) in FILTERS {
            let mut data = original.clone();
            bcj::encode(id, props, &mut data).unwrap();
            bcj::decode(id, props, &mut data).unwrap();
            assert_eq!(data, original, "{} on random data, seed {seed}", name(id));
        }
    }
}

#[test]
fn a_converted_stream_decodes_to_what_was_converted_at_any_start_offset() {
    let original = common::machine_code();

    for start in [0u32, 16, 0x1000, 0xFFFF_FFF0] {
        let props = start.to_le_bytes();
        for (id, _) in FILTERS {
            if id == bcj::DELTA {
                continue;
            }

            let mut data = original.clone();
            bcj::encode(id, &props, &mut data).unwrap();
            bcj::decode(id, &props, &mut data).unwrap();
            assert_eq!(data, original, "{} at start {start:#x}", name(id));
        }
    }
}

#[test]
fn a_start_offset_that_splits_an_instruction_is_refused() {
    let mut data = common::pseudo_random(4_096, 5);

    for (id, alignment) in [(bcj::IA64, 16u32), (bcj::ARM, 4), (bcj::ARM_THUMB, 2), (bcj::RISCV, 2), (bcj::ARM64, 4), (bcj::SPARC, 4), (bcj::POWERPC, 4)] {
        let bad = (alignment / 2).max(1).to_le_bytes();
        assert!(bcj::decode(id, &bad, &mut data).is_err(), "{} accepted a start offset inside an instruction", name(id));
        assert!(bcj::encode(id, &bad, &mut data).is_err(), "{} accepted a start offset inside an instruction", name(id));
        assert!(bcj::decode(id, &alignment.to_le_bytes(), &mut data).is_ok(), "{} refused an aligned start offset", name(id));
    }

    assert!(bcj::decode(bcj::X86, &1u32.to_le_bytes(), &mut data).is_ok(), "x86 instructions are not aligned at all");
}

#[test]
fn short_input_is_left_alone_rather_than_panicking() {
    for len in 0usize..16 {
        for (id, props) in FILTERS {
            let original = common::pseudo_random(len, 7);
            let mut data = original.clone();
            bcj::encode(id, props, &mut data).unwrap();
            bcj::decode(id, props, &mut data).unwrap();
            assert_eq!(data, original, "{} on {len} bytes", name(id));
        }
    }
}

#[test]
fn a_branch_filter_makes_repeated_calls_look_alike() {
    let mut data = Vec::new();
    for index in 0..64u32 {
        let target = 0x1000u32.wrapping_sub(index * 4 + 4) >> 2;
        data.extend_from_slice(&[target as u8, (target >> 8) as u8, (target >> 16) as u8, 0xEB]);
    }

    let plain = data.clone();
    bcj::encode(bcj::ARM, &[], &mut data).unwrap();

    let distinct = |bytes: &[u8]| -> usize {
        let mut words: Vec<[u8; 4]> = bytes.chunks_exact(4).map(|c| [c[0], c[1], c[2], c[3]]).collect();
        words.sort();
        words.dedup();
        words.len()
    };

    assert_eq!(distinct(&plain), 64, "every call in the input should differ");
    assert_eq!(distinct(&data), 1, "calls to one address should become one repeated word");

    bcj::decode(bcj::ARM, &[], &mut data).unwrap();
    assert_eq!(data, plain);
}

#[test]
fn the_riscv_filter_survives_a_stream_that_already_looks_converted() {
    let mut data = Vec::new();
    for index in 0..32u32 {
        data.extend_from_slice(&(0x17 | (2 << 7) | (index << 12)).to_le_bytes());
        data.extend_from_slice(&(0x1234_5678u32.wrapping_add(index)).to_be_bytes());
    }

    let original = data.clone();
    bcj::encode(bcj::RISCV, &[], &mut data).unwrap();
    bcj::decode(bcj::RISCV, &[], &mut data).unwrap();
    assert_eq!(data, original, "a stream shaped like the converted form must still round trip");
}

#[test]
fn a_call_instruction_at_the_very_start_is_converted_rather_than_crashing() {
    for lead in [0xE8u8, 0xE9] {
        let mut data = vec![lead, 0x00, 0x00, 0x00, 0x00, 0x90, 0x90, 0x90, lead, 0x10, 0x00, 0x00, 0x00, 0x90];
        let original = data.clone();

        bcj::decode(bcj::X86, &[], &mut data).unwrap();
        assert_ne!(data, original, "a call at offset 0 should be converted");

        bcj::encode(bcj::X86, &[], &mut data).unwrap();
        assert_eq!(data, original);
    }
}

#[test]
fn a_run_of_call_instructions_round_trips() {
    let mut data = Vec::new();
    for index in 0..200u32 {
        data.push(if index % 2 == 0 { 0xE8 } else { 0xE9 });
        data.extend_from_slice(&index.to_le_bytes());
    }

    let original = data.clone();
    bcj::encode(bcj::X86, &[], &mut data).unwrap();
    assert_ne!(data, original);
    bcj::decode(bcj::X86, &[], &mut data).unwrap();
    assert_eq!(data, original);
}

#[test]
fn a_streaming_converter_agrees_with_one_that_sees_everything() {
    let original = common::machine_code();

    for (id, props) in FILTERS {
        let mut whole = original.clone();
        bcj::decode(id, props, &mut whole).unwrap();

        for chunk in [1usize, 3, 16, 17, 64, 1024, 65_536] {
            let mut converter = bcj::Converter::decode(id, props).unwrap();
            let mut pending: Vec<u8> = Vec::new();
            let mut out: Vec<u8> = Vec::new();
            let mut at = 0usize;

            while at < original.len() {
                let take = chunk.min(original.len() - at);
                pending.extend_from_slice(&original[at..at + take]);
                at += take;

                let done = converter.convert(&mut pending, false).unwrap();
                out.extend_from_slice(&pending[..done]);
                pending.drain(..done);
            }

            let done = converter.convert(&mut pending, true).unwrap();
            out.extend_from_slice(&pending[..done]);

            assert_eq!(out.len(), whole.len(), "{} at chunk {chunk}", name(id));
            assert!(out == whole, "{} at chunk {chunk} converted differently in pieces", name(id));
        }
    }
}

#[test]
fn a_streaming_converter_holds_back_no_more_than_its_reserve() {
    let original = common::machine_code();

    for (id, props) in FILTERS {
        let mut converter = bcj::Converter::decode(id, props).unwrap();
        let mut pending: Vec<u8> = Vec::new();
        let mut at = 0usize;
        let mut most = 0usize;

        while at < original.len() {
            let take = 4_096.min(original.len() - at);
            pending.extend_from_slice(&original[at..at + take]);
            at += take;

            let done = converter.convert(&mut pending, false).unwrap();
            pending.drain(..done);
            most = most.max(pending.len());
        }

        assert!(most <= bcj::reserve(id).max(1), "{} held back {most} bytes, past its {} byte reserve", name(id), bcj::reserve(id));
    }
}

fn scalar_x86(data: &mut [u8], start: u32, encoding: bool) {
    let test_msbyte = |b: u8| b.wrapping_add(1) & 0xFE == 0;
    let shift = |source: u32, position: u32| if encoding { source.wrapping_add(position) } else { source.wrapping_sub(position) };

    if data.len() < 5 {
        return;
    }

    let limit = data.len() - 4;
    let ip = start.wrapping_add(5);
    let mut pos = 0usize;
    let mut mask = 0u32;

    loop {
        let mut at = pos;
        while at < limit && data[at] & 0xFE != 0xE8 {
            at += 1;
        }

        let gap = at - pos;
        pos = at;

        if at >= limit {
            return;
        }

        if gap > 2 {
            mask = 0;
        } else {
            mask >>= gap;
            if mask != 0 && (mask > 4 || mask == 3 || test_msbyte(data[pos + (mask >> 1) as usize + 1])) {
                mask = (mask >> 1) | 4;
                pos += 1;
                continue;
            }
        }

        if test_msbyte(data[pos + 4]) {
            let mut value = u32::from_le_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]]);
            let current = ip.wrapping_add(pos as u32);
            pos += 5;

            value = shift(value, current);
            if mask != 0 {
                let at_bit = (mask & 6) << 2;
                if test_msbyte((value >> at_bit) as u8) {
                    value ^= (0x100u32 << at_bit).wrapping_sub(1);
                    value = shift(value, current);
                }
                mask = 0;
            }

            data[pos - 4] = value as u8;
            data[pos - 3] = (value >> 8) as u8;
            data[pos - 2] = (value >> 16) as u8;
            data[pos - 1] = 0u8.wrapping_sub(((value >> 24) & 1) as u8);
        } else {
            mask = (mask >> 1) | 4;
            pos += 1;
        }
    }
}

fn hostile_x86_buffers() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();

    for offset in 0..32usize {
        for opcode in [0xE8u8, 0xE9] {
            let mut buffer = vec![0u8; 64];
            buffer[offset] = opcode;
            out.push((format!("{opcode:#x} alone at offset {offset}"), buffer));
        }
    }

    for len in [5usize, 6, 15, 16, 17, 20, 21, 31, 32, 33, 48, 64, 65] {
        for spot in 0..len {
            let mut buffer = vec![0x90u8; len];
            buffer[spot] = 0xE8;
            out.push((format!("0xe8 at {spot} of {len}"), buffer));
        }
    }

    out.push(("every byte 0xe8".into(), vec![0xE8u8; 200]));
    out.push(("every byte 0xe9".into(), vec![0xE9u8; 200]));
    out.push(("alternating e8/e9".into(), (0..200).map(|i| if i % 2 == 0 { 0xE8 } else { 0xE9 }).collect()));
    out.push(("no candidate anywhere".into(), vec![0x5Au8; 300]));
    out.push(("e8 every 16th byte".into(), (0..512).map(|i| if i % 16 == 0 { 0xE8 } else { 0x00 }).collect()));
    out.push(("e8 every 17th byte".into(), (0..512).map(|i| if i % 17 == 0 { 0xE8 } else { 0xFF }).collect()));
    out.push(("real machine code".into(), common::machine_code()));

    for seed in [7u32, 11] {
        out.push((format!("pseudo random seed {seed}"), common::pseudo_random(9_000, seed)));
    }

    let mut dense = common::pseudo_random(4_096, 3);
    for i in (0..dense.len()).step_by(5) {
        dense[i] = 0xE8;
    }
    out.push(("a candidate every five bytes".into(), dense));

    out
}

#[test]
fn the_x86_branch_scan_agrees_with_a_scalar_transcription() {
    for (label, original) in hostile_x86_buffers() {
        for start in [0u32, 1, 4, 5, 15, 16, 1_000] {
            let props = start.to_le_bytes();

            let mut oracle = original.clone();
            scalar_x86(&mut oracle, start, true);
            let mut shipped = original.clone();
            bcj::encode(bcj::X86, &props, &mut shipped).expect("x86 encode");
            assert_eq!(shipped, oracle, "x86 encode disagrees at start {start} on {label}");

            let mut oracle = original.clone();
            scalar_x86(&mut oracle, start, false);
            let mut shipped = original.clone();
            bcj::decode(bcj::X86, &props, &mut shipped).expect("x86 decode");
            assert_eq!(shipped, oracle, "x86 decode disagrees at start {start} on {label}");
        }
    }
}

#[test]
fn the_x86_branch_scan_agrees_when_fed_in_chunks() {
    for (label, original) in hostile_x86_buffers() {
        let mut whole = original.clone();
        bcj::decode(bcj::X86, &[], &mut whole).expect("x86 decode");

        for chunk in [1usize, 2, 3, 5, 15, 16, 17, 31, 32, 33, 4_096] {
            let mut converter = bcj::Converter::decode(bcj::X86, &[]).expect("x86 converter");
            let mut held: Vec<u8> = Vec::new();
            let mut done: Vec<u8> = Vec::new();

            for piece in original.chunks(chunk) {
                held.extend_from_slice(piece);
                let taken = converter.convert(&mut held, false).expect("convert");
                done.extend_from_slice(&held[..taken]);
                held.drain(..taken);
            }

            let taken = converter.convert(&mut held, true).expect("final convert");
            done.extend_from_slice(&held[..taken]);

            assert_eq!(done, whole, "x86 decode in {chunk}-byte chunks disagrees on {label}");
        }
    }
}

type StridePattern = (&'static str, [(u32, u32); 2], fn(u32) -> bool);

#[test]
fn the_stride_four_patterns_match_their_scalar_predicates_for_every_relevant_byte() {
    let cases: [StridePattern; 4] = [
        ("arm", [(0xFF00_0000, 0xEB00_0000), (0xFF00_0000, 0xEB00_0000)], |word| word.to_le_bytes()[3] == 0xEB),
        ("powerpc", [(0x0300_00FC, 0x0100_0048), (0x0300_00FC, 0x0100_0048)], |word| {
            let b = word.to_le_bytes();
            b[0] & 0xFC == 0x48 && b[3] & 0x03 == 1
        }),
        ("sparc", [(0x0000_C0FF, 0x0000_0040), (0x0000_C0FF, 0x0000_C07F)], |word| {
            let b = word.to_le_bytes();
            (b[0] == 0x40 && b[1] & 0xC0 == 0) || (b[0] == 0x7F && b[1] & 0xC0 == 0xC0)
        }),
        ("arm64", [(0xFC00_0000, 0x9400_0000), (0x9F00_0000, 0x9000_0000)], |word| word >> 26 == 0x25 || word & 0x9F00_0000 == 0x9000_0000),
    ];

    for (name, patterns, scalar) in cases {
        for filler in [0x00u8, 0x5A, 0xFF] {
            for low in 0..=u8::MAX {
                for middle in 0..=u8::MAX {
                    for high in 0..=u8::MAX {
                        let word = u32::from_le_bytes([low, middle, filler, high]);
                        let matched = word & patterns[0].0 == patterns[0].1 || word & patterns[1].0 == patterns[1].1;
                        assert_eq!(matched, scalar(word), "{name} disagrees on {word:#010x}");
                    }
                }
            }
        }
    }
}

fn scalar_stride_four(id: u64, data: &mut [u8], start: u32, encoding: bool) -> usize {
    let shift = |source: u32, position: u32| if encoding { source.wrapping_add(position) } else { source.wrapping_sub(position) };

    let mut i = 0usize;
    while i + 4 <= data.len() {
        if id == bcj::ARM && data[i + 3] == 0xEB {
            let source = (((data[i + 2] as u32) << 16) | ((data[i + 1] as u32) << 8) | (data[i] as u32)) << 2;
            let destination = shift(source, start.wrapping_add(i as u32).wrapping_add(8)) >> 2;
            data[i + 2] = (destination >> 16) as u8;
            data[i + 1] = (destination >> 8) as u8;
            data[i] = destination as u8;
        } else if id == bcj::POWERPC && data[i] & 0xFC == 0x48 && data[i + 3] & 0x03 == 1 {
            let source = (((data[i] & 0x03) as u32) << 24) | ((data[i + 1] as u32) << 16) | ((data[i + 2] as u32) << 8) | (data[i + 3] & 0xFC) as u32;
            let destination = shift(source, start.wrapping_add(i as u32));
            data[i] = 0x48 | ((destination >> 24) & 0x03) as u8;
            data[i + 1] = (destination >> 16) as u8;
            data[i + 2] = (destination >> 8) as u8;
            data[i + 3] = (data[i + 3] & 0x03) | destination as u8 & 0xFC;
        } else if id == bcj::SPARC && ((data[i] == 0x40 && data[i + 1] & 0xC0 == 0) || (data[i] == 0x7F && data[i + 1] & 0xC0 == 0xC0)) {
            let source = u32::from_be_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]) << 2;
            let destination = shift(source, start.wrapping_add(i as u32)) >> 2;
            let rewritten = ((0x4000_0000u32.wrapping_sub(destination & 0x0040_0000)) | 0x4000_0000 | (destination & 0x003F_FFFF)).to_be_bytes();
            data[i..i + 4].copy_from_slice(&rewritten);
        } else if id == bcj::ARM64 {
            let word = u32::from_le_bytes([data[i], data[i + 1], data[i + 2], data[i + 3]]);
            if word >> 26 == 0x25 {
                let destination = shift(word & 0x03FF_FFFF, (start.wrapping_add(i as u32)) >> 2);
                data[i..i + 4].copy_from_slice(&(0x9400_0000 | (destination & 0x03FF_FFFF)).to_le_bytes());
            } else if word & 0x9F00_0000 == 0x9000_0000 {
                let source = ((word >> 29) & 3) | ((word >> 3) & 0x001F_FFFC);
                if (source.wrapping_add(0x0002_0000) & 0x001C_0000) == 0 {
                    let destination = shift(source, (start.wrapping_add(i as u32)) >> 12);
                    let sign = 0u32.wrapping_sub(destination & 0x0002_0000) & 0x00E0_0000;
                    let rewritten = (word & 0x9000_001F) | ((destination & 3) << 29) | ((destination & 0x0003_FFFC) << 3) | sign;
                    data[i..i + 4].copy_from_slice(&rewritten.to_le_bytes());
                }
            }
        }
        i += 4;
    }

    i
}

#[test]
fn the_stride_four_scans_agree_with_scalar_transcriptions() {
    let mut buffers: Vec<(String, Vec<u8>)> = Vec::new();
    buffers.push(("real machine code".into(), common::machine_code()));
    for seed in [13u32, 17] {
        buffers.push((format!("pseudo random {seed}"), common::pseudo_random(20_000, seed)));
    }
    for len in [4usize, 5, 7, 8, 15, 16, 17, 19, 20, 31, 32, 33, 64] {
        buffers.push((format!("all 0xeb, {len} bytes"), vec![0xEBu8; len]));
        buffers.push((format!("all 0x94, {len} bytes"), vec![0x94u8; len]));
    }
    let mut planted = vec![0u8; 512];
    for at in (0..planted.len()).step_by(4) {
        planted[at + 3] = if at % 16 == 0 { 0xEB } else { 0x00 };
    }
    buffers.push(("0xeb every 16 bytes".into(), planted));

    for (id, props) in [(bcj::ARM, &[][..]), (bcj::POWERPC, &[]), (bcj::SPARC, &[]), (bcj::ARM64, &[])] {
        for (label, original) in &buffers {
            for start in [0u32, 4, 16, 4_096] {
                let properties = if props.is_empty() { start.to_le_bytes().to_vec() } else { props.to_vec() };

                for encoding in [true, false] {
                    let mut oracle = original.clone();
                    scalar_stride_four(id, &mut oracle, start, encoding);

                    let mut shipped = original.clone();
                    if encoding {
                        bcj::encode(id, &properties, &mut shipped).expect("encode");
                    } else {
                        bcj::decode(id, &properties, &mut shipped).expect("decode");
                    }

                    assert_eq!(shipped, oracle, "{} at start {start} on {label} (encoding {encoding})", name(id));
                }
            }
        }
    }
}

fn neon_mask_offset(matched: [bool; 16]) -> Option<usize> {
    let lanes: [u8; 16] = std::array::from_fn(|at| if matched[at] { 0xFF } else { 0x00 });

    let narrowed: [u8; 8] = std::array::from_fn(|pair| {
        let low = lanes[pair * 2] as u16;
        let high = lanes[pair * 2 + 1] as u16;
        ((low | (high << 8)) >> 4) as u8
    });

    let scalar = u64::from_le_bytes(narrowed) & 0x8888_8888_8888_8888;
    if scalar == 0 {
        return None;
    }

    Some((scalar.trailing_zeros() >> 2) as usize)
}

#[test]
fn the_neon_mask_arithmetic_finds_the_first_byte_for_every_possible_compare_result() {
    for bits in 0..=u16::MAX {
        let matched: [bool; 16] = std::array::from_fn(|at| bits & (1 << at) != 0);
        let wanted = (0..16).find(|&at| matched[at]);
        assert_eq!(neon_mask_offset(matched), wanted, "byte lanes {bits:#018b}");
    }
}

#[test]
fn the_neon_mask_arithmetic_finds_the_first_word_for_every_possible_compare_result() {
    for bits in 0..16u8 {
        let words: [bool; 4] = std::array::from_fn(|at| bits & (1 << at) != 0);
        let matched: [bool; 16] = std::array::from_fn(|at| words[at / 4]);
        let wanted = (0..4).find(|&at| words[at]).map(|at| at * 4);
        assert_eq!(neon_mask_offset(matched), wanted, "word lanes {bits:#06b}");
    }
}

fn scalar_delta(data: &mut [u8], distance: usize, encoding: bool) {
    if encoding {
        for at in (distance..data.len()).rev() {
            data[at] = data[at].wrapping_sub(data[at - distance]);
        }
        return;
    }

    for at in distance..data.len() {
        data[at] = data[at].wrapping_add(data[at - distance]);
    }
}

fn delta_filler(len: usize, kind: usize) -> Vec<u8> {
    (0..len)
        .map(|at| match kind {
            0 => 0,
            1 => 0xFF,
            _ => (at.wrapping_mul(2_654_435_761) >> 7) as u8,
        })
        .collect()
}

fn delta_tables(distance: usize) -> ([[u8; 16]; 4], usize, [u8; 16]) {
    let mut shifts = [[0x80u8; 16]; 4];
    let mut steps = 0usize;
    let mut step = distance;

    while step < 16 {
        for (at, slot) in shifts[steps].iter_mut().enumerate() {
            *slot = if at >= step { (at - step) as u8 } else { 0x80 };
        }
        steps += 1;
        step *= 2;
    }

    let mut carry = [0u8; 16];
    for (at, slot) in carry.iter_mut().enumerate() {
        *slot = (16 - distance + at % distance) as u8;
    }

    (shifts, steps, carry)
}

fn pshufb(source: [u8; 16], table: [u8; 16]) -> [u8; 16] { std::array::from_fn(|at| if table[at] & 0x80 != 0 { 0 } else { source[(table[at] & 0x0F) as usize] }) }

fn vqtbl1q(source: [u8; 16], table: [u8; 16]) -> [u8; 16] { std::array::from_fn(|at| if table[at] >= 16 { 0 } else { source[table[at] as usize] }) }

#[test]
fn the_delta_filter_agrees_with_a_scalar_transcription_at_every_distance_and_length() {
    for distance in 1..=256usize {
        let props = [(distance - 1) as u8];

        for len in 0..=300usize {
            for kind in 0..3 {
                let source = delta_filler(len, kind);

                let mut wanted = source.clone();
                scalar_delta(&mut wanted, distance, false);
                let mut got = source.clone();
                bcj::decode(bcj::DELTA, &props, &mut got).expect("decode");
                assert_eq!(got, wanted, "decode distance {distance} length {len} filler {kind}");

                let mut wanted = source.clone();
                scalar_delta(&mut wanted, distance, true);
                let mut got = source.clone();
                bcj::encode(bcj::DELTA, &props, &mut got).expect("encode");
                assert_eq!(got, wanted, "encode distance {distance} length {len} filler {kind}");
            }
        }
    }
}

#[test]
fn the_delta_filter_agrees_with_a_scalar_transcription_over_a_long_buffer() {
    let source = delta_filler(1 << 20, 2);

    for distance in [1usize, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 31, 32, 33, 63, 64, 127, 128, 255, 256] {
        let props = [(distance - 1) as u8];

        let mut wanted = source.clone();
        scalar_delta(&mut wanted, distance, false);
        let mut got = source.clone();
        bcj::decode(bcj::DELTA, &props, &mut got).expect("decode");
        assert_eq!(got, wanted, "decode distance {distance}");

        let mut wanted = source.clone();
        scalar_delta(&mut wanted, distance, true);
        let mut got = source.clone();
        bcj::encode(bcj::DELTA, &props, &mut got).expect("encode");
        assert_eq!(got, wanted, "encode distance {distance}");
    }
}

#[test]
fn the_streaming_delta_matches_the_one_shot_filter_at_every_chunk_size() {
    let source = delta_filler(70_000, 2);

    for distance in [1usize, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 31, 32, 255, 256] {
        let props = [(distance - 1) as u8];

        let mut decoded = source.clone();
        bcj::decode(bcj::DELTA, &props, &mut decoded).expect("decode");
        let mut encoded = source.clone();
        bcj::encode(bcj::DELTA, &props, &mut encoded).expect("encode");

        for chunk in [1usize, 2, 3, 15, 16, 17, 31, 255, 256, 257, 4096, 65_536] {
            let mut converter = bcj::Converter::decode(bcj::DELTA, &props).expect("converter");
            let mut got = source.clone();
            for piece in got.chunks_mut(chunk) {
                converter.convert(piece, false).expect("convert");
            }
            assert_eq!(got, decoded, "streaming decode distance {distance} chunk {chunk}");

            let mut converter = bcj::Converter::encode(bcj::DELTA, &props).expect("converter");
            let mut got = source.clone();
            for piece in got.chunks_mut(chunk) {
                converter.convert(piece, false).expect("convert");
            }
            assert_eq!(got, encoded, "streaming encode distance {distance} chunk {chunk}");
        }
    }
}

#[test]
fn the_delta_shuffle_tables_mean_the_same_thing_to_both_instruction_sets() {
    let probe: [u8; 16] = std::array::from_fn(|at| (at as u8).wrapping_mul(37).wrapping_add(11));

    for distance in 1..16usize {
        let (shifts, steps, carry) = delta_tables(distance);

        for table in shifts.iter().take(steps).chain(std::iter::once(&carry)) {
            for &index in table {
                assert!(index < 16 || index & 0x80 != 0, "distance {distance} index {index:#04x} leaves the domain where pshufb and vqtbl1q agree");
            }
            assert_eq!(pshufb(probe, *table), vqtbl1q(probe, *table), "distance {distance} table {table:?}");
        }
    }
}

#[test]
fn the_delta_prefix_sum_scheme_reproduces_a_scalar_decode() {
    for distance in 1..16usize {
        let (shifts, steps, carry) = delta_tables(distance);
        let source = delta_filler(256, 2);

        let mut wanted = source.clone();
        scalar_delta(&mut wanted, distance, false);

        let mut got = source.clone();
        for at in distance..16 {
            got[at] = got[at].wrapping_add(got[at - distance]);
        }

        let mut at = 16usize;
        let mut previous: [u8; 16] = got[..16].try_into().expect("whole block");

        while at + 16 <= got.len() {
            let mut total: [u8; 16] = got[at..at + 16].try_into().expect("whole block");
            for table in shifts.iter().take(steps) {
                let shifted = vqtbl1q(total, *table);
                total = std::array::from_fn(|lane| total[lane].wrapping_add(shifted[lane]));
            }

            let carried = vqtbl1q(previous, carry);
            previous = std::array::from_fn(|lane| total[lane].wrapping_add(carried[lane]));
            got[at..at + 16].copy_from_slice(&previous);
            at += 16;
        }

        assert_eq!(got, wanted, "distance {distance}");
    }
}

fn delta_window(distance: usize) -> ([u8; 16], [u8; 16]) {
    let mut older = [0x80u8; 16];
    let mut newer = [0x80u8; 16];

    for at in 0..16 {
        let index = 32 - distance + at;
        if index < 16 {
            older[at] = index as u8;
        } else {
            newer[at] = (index - 16) as u8;
        }
    }

    (older, newer)
}

#[test]
fn the_delta_window_tables_mean_the_same_thing_to_both_instruction_sets() {
    let probe: [u8; 16] = std::array::from_fn(|at| (at as u8).wrapping_mul(53).wrapping_add(7));

    for distance in 16..32usize {
        let (older, newer) = delta_window(distance);

        for table in [older, newer] {
            for &index in &table {
                assert!(index < 16 || index & 0x80 != 0, "distance {distance} index {index:#04x} leaves the domain where pshufb and vqtbl1q agree");
            }
            assert_eq!(pshufb(probe, table), vqtbl1q(probe, table), "distance {distance} table {table:?}");
        }

        for at in 0..16 {
            let taken = usize::from(older[at] < 16) + usize::from(newer[at] < 16);
            assert_eq!(taken, 1, "distance {distance} lane {at} is taken from {taken} tables, not exactly one");
        }
    }
}

#[test]
fn the_delta_window_scheme_reproduces_a_scalar_decode() {
    for distance in 16..32usize {
        let (behind, ahead) = delta_window(distance);
        let source = delta_filler(320, 2);

        let mut wanted = source.clone();
        scalar_delta(&mut wanted, distance, false);

        let mut got = source.clone();
        for at in distance..32 {
            got[at] = got[at].wrapping_add(got[at - distance]);
        }

        let mut at = 32usize;
        let mut older: [u8; 16] = got[at - 32..at - 16].try_into().expect("whole block");
        let mut newer: [u8; 16] = got[at - 16..at].try_into().expect("whole block");

        while at + 16 <= got.len() {
            let here: [u8; 16] = got[at..at + 16].try_into().expect("whole block");
            let low = vqtbl1q(older, behind);
            let high = vqtbl1q(newer, ahead);
            let window: [u8; 16] = std::array::from_fn(|lane| low[lane] | high[lane]);
            older = newer;
            newer = std::array::from_fn(|lane| here[lane].wrapping_add(window[lane]));
            got[at..at + 16].copy_from_slice(&newer);
            at += 16;
        }

        assert_eq!(got, wanted, "distance {distance}");
    }
}
