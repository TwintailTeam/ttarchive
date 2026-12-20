use ttarchive::utils::crc32::{self, Crc32, checksum};

#[test]
fn known_vectors() {
    assert_eq!(checksum(b"123456789"), 0xCBF4_3926);
    assert_eq!(checksum(b""), 0x0000_0000);
    assert_eq!(checksum(b"a"), 0xE8B7_BE43);
    assert_eq!(checksum(b"The quick brown fox jumps over the lazy dog"), 0x414F_A339);
}

#[test]
fn streaming_matches_one_shot_at_every_split() {
    let data: Vec<u8> = (0..1000u32).map(|i| (i.wrapping_mul(31) & 0xff) as u8).collect();
    let expected = checksum(&data);

    for split in 0..data.len() {
        let mut c = Crc32::new();
        c.update(&data[..split]);
        c.update(&data[split..]);
        assert_eq!(c.finish(), expected, "split at {split}");
    }
}

#[test]
fn resume_continues_a_finished_checksum() {
    let mut a = Crc32::new();
    a.update(b"hello ");

    let mut b = Crc32::resume(a.finish());
    b.update(b"world");

    assert_eq!(b.finish(), checksum(b"hello world"));
}

#[test]
fn handles_large_input() {
    let data = vec![0xA5u8; 1 << 20];
    let mut c = Crc32::new();
    c.update(&data);
    let mut d = Crc32::new();
    for chunk in data.chunks(7919) {
        d.update(chunk);
    }
    assert_eq!(c.finish(), d.finish());
}

#[test]
fn combine_matches_sequential_checksum() {
    let data: Vec<u8> = (0..50_000u32).map(|i| (i.wrapping_mul(2654435761) >> 24) as u8).collect();
    let whole = checksum(&data);

    for split in [0usize, 1, 2, 15, 16, 17, 1000, 4096, 25_000, 49_999, 50_000] {
        let (a, b) = data.split_at(split);
        let combined = ttarchive::utils::crc32::combine(checksum(a), checksum(b), b.len() as u64);
        assert_eq!(combined, whole, "split at {split}");
    }
}

#[test]
fn combine_across_many_chunks() {
    let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
    let whole = checksum(&data);

    for chunk in [1usize, 7, 1024, 9973] {
        let mut acc = 0u32;
        let mut first = true;
        for piece in data.chunks(chunk) {
            let c = checksum(piece);
            acc = if first {
                first = false;
                c
            } else {
                ttarchive::utils::crc32::combine(acc, c, piece.len() as u64)
            };
        }
        assert_eq!(acc, whole, "chunk size {chunk}");
    }
}

fn pattern(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    (0..len)
        .map(|_| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 33) as u8
        })
        .collect()
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn the_hardware_path_agrees_with_the_table_at_every_length() {
    use ttarchive::utils::{crc32, crc32_ni};

    if !crc32_ni::available() {
        eprintln!("skipping: this cpu has no carryless multiply or crc instructions");
        return;
    }

    let data = pattern(70_000, 0xc0ffee);

    for len in 0..=4_096 {
        let slice = &data[..len];
        assert_eq!(crc32_ni::update(u32::MAX, slice), crc32::sliced(u32::MAX, slice), "hardware disagrees at {len} bytes");
    }

    for len in [4_097, 8_191, 8_192, 8_193, 12_345, 16_384, 65_535, 65_536, 69_999] {
        let slice = &data[..len];
        assert_eq!(crc32_ni::update(u32::MAX, slice), crc32::sliced(u32::MAX, slice), "hardware disagrees at {len} bytes");
    }

    for seed in [1u32, 0xdead_beef, u32::MAX] {
        let slice = &data[..40_000];
        assert_eq!(crc32_ni::update(seed, slice), crc32::sliced(seed, slice), "hardware disagrees with seed {seed:#x}");
    }
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[test]
fn the_hardware_path_matches_the_published_vectors() {
    use ttarchive::utils::crc32_ni;

    if !crc32_ni::available() {
        return;
    }

    let long: Vec<u8> = b"123456789".iter().copied().cycle().take(100_000).collect();
    assert_eq!(!crc32_ni::update(u32::MAX, &long), !crc32::sliced(u32::MAX, &long));
    assert_eq!(checksum(&long), !crc32_ni::update(u32::MAX, &long));
}

#[test]
fn the_field_arithmetic_behaves_like_the_table() {
    use ttarchive::utils::crc32::{ONE, inverse_power_of_x, multiply, power_of_x};

    assert_eq!(multiply(ONE, ONE), ONE);
    assert_eq!(multiply(power_of_x(64), inverse_power_of_x(64)), ONE);
    assert_eq!(multiply(power_of_x(32), inverse_power_of_x(32)), ONE);

    let data = pattern(1_000, 7);
    for bytes in [1usize, 2, 3, 7, 8, 9, 64, 128] {
        let mut padded = data.clone();
        padded.extend(std::iter::repeat_n(0u8, bytes));
        assert_eq!(!multiply(!checksum(&data), power_of_x(8 * bytes as u64)), checksum(&padded), "{bytes} zero bytes");
    }
}

#[test]
fn short_and_unaligned_inputs_agree_with_the_definition_from_any_starting_value() {
    // The definition, a bit at a time, sharing nothing with the tables or
    // the instructions it is checking.
    fn bitwise(mut crc: u32, data: &[u8]) -> u32 {
        for &byte in data {
            crc ^= byte as u32;
            for _ in 0..8 {
                crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
            }
        }
        crc
    }

    let data = pattern(800, 0x5eed);
    for len in 0..=700 {
        for start in [0usize, 1, 5, 13] {
            let slice = &data[start..start + len.min(800 - start)];
            for seed in [u32::MAX, 0, 0x1234_5678] {
                let mut running = ttarchive::utils::crc32::Crc32::resume(!seed);
                running.update(slice);
                assert_eq!(!running.finish(), bitwise(seed, slice), "{len} bytes from offset {start}, starting at {seed:#x}");
            }
        }
    }
}
