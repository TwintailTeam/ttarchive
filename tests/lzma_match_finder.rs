use ttarchive::codecs::Level;
use ttarchive::codecs::lzma::alone;
use ttarchive::codecs::{lzip, xz};

fn round_trip(data: &[u8], level: Level) {
    let depth = level.search_depth();

    let packed = alone::compress_at(data, depth, level).unwrap_or_else(|e| panic!("alone len {}, {level:?}: {e}", data.len()));
    let back = alone::decompress(&packed, data.len()).unwrap_or_else(|e| panic!("alone len {}, {level:?}: {e}", data.len()));
    assert_eq!(back, data, "alone len {}, {level:?}", data.len());
}

fn round_trip_every_wrapper(data: &[u8], level: Level) {
    let depth = level.search_depth();
    round_trip(data, level);

    let packed = xz::encode::compress_at(data, depth, level).unwrap_or_else(|e| panic!("xz len {}, {level:?}: {e}", data.len()));
    let back = xz::decompress(&packed, data.len()).unwrap_or_else(|e| panic!("xz len {}, {level:?}: {e}", data.len()));
    assert_eq!(back, data, "xz len {}, {level:?}", data.len());

    let packed = lzip::compress_at(data, depth, level).unwrap_or_else(|e| panic!("lzip len {}, {level:?}: {e}", data.len()));
    let back = lzip::decompress(&packed, data.len()).unwrap_or_else(|e| panic!("lzip len {}, {level:?}: {e}", data.len()));
    assert_eq!(back, data, "lzip len {}, {level:?}", data.len());
}

#[test]
fn round_trips_every_short_length() {
    let fillers: [fn(usize) -> u8; 3] = [|_| 0x61, |i| (i % 5) as u8, |i| (i * 37 % 241) as u8];

    for filler in &fillers {
        for len in 0..=320usize {
            let data: Vec<u8> = (0..len).map(filler).collect();
            for level in [Level::Fast, Level::Default, Level::Best] {
                round_trip(&data, level);
            }
        }
    }
}

#[test]
fn round_trips_matches_at_every_distance() {
    for distance in 1..=300usize {
        let mut seed = 0x9E37_79B9u32.wrapping_add(distance as u32);
        let mut prefix = Vec::with_capacity(distance);
        while prefix.len() < distance {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            prefix.push((seed >> 24) as u8);
        }

        for span in [2usize, 3, 272, 273, 274, 600] {
            let mut data = prefix.clone();
            while data.len() < distance + span {
                let at = data.len() - distance;
                data.push(data[at]);
            }
            data.push(0xFF);

            for level in [Level::Fast, Level::Default] {
                round_trip(&data, level);
            }
        }
    }
}

#[test]
fn round_trips_repeated_distances_and_window_edges() {
    for distance in [1usize, 2, 3, 4, 8, 273, 274, 4_095, 4_096, 4_097] {
        let mut data: Vec<u8> = Vec::new();
        let mut seed = 0x1234_5678u32;
        while data.len() < distance {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            data.push((seed >> 16) as u8);
        }
        let head = data.clone();
        data.extend_from_slice(&head);
        data.extend(std::iter::repeat_n(0x5A, 400));
        data.extend_from_slice(&head);
        data.extend_from_slice(&head[..head.len().min(273)]);

        for level in [Level::Fast, Level::Default, Level::Best] {
            round_trip_every_wrapper(&data, level);
        }
    }
}

#[test]
fn round_trips_long_runs_that_exhaust_the_match_limit() {
    for run in [271usize, 272, 273, 274, 275, 546, 547, 1_000] {
        let mut data = b"prelude bytes that do not repeat".to_vec();
        data.extend(std::iter::repeat_n(b'Q', run));
        data.extend_from_slice(b"tail");
        data.extend(std::iter::repeat_n(b'Q', run));

        for level in [Level::Fast, Level::Default, Level::Best] {
            round_trip_every_wrapper(&data, level);
        }
    }
}

fn block_repeated(block: usize, total: usize) -> Vec<u8> {
    let mut seed = 0xDEAD_BEEFu32;
    let mut head = Vec::with_capacity(block);
    while head.len() < block {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        head.push((seed >> 23) as u8);
    }

    let mut data = Vec::with_capacity(total);
    while data.len() < total {
        let want = (total - data.len()).min(head.len());
        data.extend_from_slice(&head[..want]);
    }
    data
}

#[test]
fn compresses_a_repeated_incompressible_block() {
    let data = block_repeated(4096, 512 * 1024);

    for level in [Level::Fast, Level::Default, Level::Best] {
        let depth = level.search_depth();

        let packed = alone::compress_at(&data, depth, level).expect("alone");
        assert_eq!(alone::decompress(&packed, data.len()).expect("alone back"), data, "alone {level:?}");
        assert!(packed.len() < 40_000, "alone {level:?} produced {} bytes for 512 KiB of one repeated block", packed.len());

        let packed = xz::encode::compress_at(&data, depth, level).expect("xz");
        assert_eq!(xz::decompress(&packed, data.len()).expect("xz back"), data, "xz {level:?}");
        assert!(packed.len() < 40_000, "xz {level:?} produced {} bytes", packed.len());

        let packed = lzip::compress_at(&data, depth, level).expect("lzip");
        assert_eq!(lzip::decompress(&packed, data.len()).expect("lzip back"), data, "lzip {level:?}");
        assert!(packed.len() < 40_000, "lzip {level:?} produced {} bytes", packed.len());
    }
}

#[test]
fn finds_matches_past_the_four_gigabyte_mark() {
    use ttarchive::codecs::lzma::Properties;
    use ttarchive::codecs::lzma::encode::{Encoder, Feed, Finder};

    let data = block_repeated(4096, 128 * 1024);
    let props = Properties { lc: 3, lp: 0, pb: 2, dict_size: 1 << 20 };

    let mut sizes = Vec::new();
    for base in [0u64, 1 << 20, 4_294_000_000, 4_294_967_000, 9_000_000_000].into_iter().filter_map(|base| usize::try_from(base).ok()) {
        let feed = Feed::from(&data, base);
        let mut finder = Finder::new(data.len(), props.dict_size as usize, 32);
        let mut encoder = Encoder::new(props);
        let packed = encoder.encode_range(&feed, base + 4096, base + data.len(), &mut finder, Vec::new()).unwrap_or_else(|e| panic!("base {base}: {e}"));
        sizes.push((base, packed.len()));
    }

    let (_, reference) = sizes[0];
    for &(base, len) in &sizes {
        assert!(len < reference * 2, "base {base} produced {len} bytes against {reference} at base 0, so the finder stopped matching");
    }
}

#[test]
fn encodes_a_span_that_starts_at_the_feed_base() {
    use ttarchive::codecs::lzma::Properties;
    use ttarchive::codecs::lzma::encode::{Encoder, Feed, Finder};

    let data = block_repeated(1024, 32 * 1024);
    let props = Properties { lc: 3, lp: 0, pb: 2, dict_size: 1 << 16 };

    for base in [0u64, 1, 4096, 1 << 20, 5_000_000_000].into_iter().filter_map(|base| usize::try_from(base).ok()) {
        let feed = Feed::from(&data, base);
        let mut finder = Finder::new(data.len(), props.dict_size as usize, 32);
        let mut encoder = Encoder::new(props);
        let packed = encoder.encode_range(&feed, base, base + data.len(), &mut finder, Vec::new()).unwrap_or_else(|e| panic!("base {base}: {e}"));
        assert!(!packed.is_empty(), "base {base} produced nothing");
    }
}

fn noise(len: usize, mut seed: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        out.push((seed >> 11) as u8);
    }
    out
}

fn xz_tool_size(data: &[u8], preset: &str) -> Option<usize> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("xz").args([preset, "-T1", "-c"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let mut stdin = child.stdin.take()?;
    let input = data.to_vec();
    let feeder = std::thread::spawn(move || stdin.write_all(&input));
    let out = child.wait_with_output().ok()?;
    feeder.join().ok()?.ok()?;
    out.status.success().then_some(out.stdout.len())
}

#[test]
fn a_repeat_far_back_in_an_input_that_is_not_a_power_of_two_long_is_found() {
    // Noise, then the start of it again. Nothing but that one long match can
    // make the output smaller than the noise, and it lies further back than
    // the largest power of two below the input's length.
    for (far, again) in [(5usize << 19, 1usize << 19), ((1 << 21) + 1, 300_000), (3 << 20, 1 << 20)] {
        let mut data = noise(far, 7);
        let head = data[..again].to_vec();
        data.extend_from_slice(&head);
        let found = far + far / 25 + 8192;
        assert!(found < data.len(), "the bound has to tell a found repeat from a missed one");

        for level in [Level::Default, Level::Best] {
            let depth = level.search_depth();

            let packed = alone::compress_at(&data, depth, level).unwrap();
            assert!(packed.len() < found, "lzma, {far} + {again}, {level:?}: {} bytes, so the repeat {far} bytes back was not found", packed.len());
            assert!(alone::decompress(&packed, data.len()).unwrap() == data);

            let packed = xz::encode::compress_at(&data, depth, level).unwrap();
            assert!(packed.len() < found, "xz, {far} + {again}, {level:?}: {} bytes, so the repeat {far} bytes back was not found", packed.len());
            assert!(xz::decompress(&packed, data.len()).unwrap() == data);

            if level == Level::Default
                && let Some(reference) = xz_tool_size(&data, "-6")
            {
                assert!(packed.len() < reference + reference / 50 + 4096, "xz, {far} + {again}: {} bytes where the xz tool needs {reference}", packed.len());
            }
        }
    }
}
