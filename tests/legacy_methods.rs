mod common;

use std::io::Read;

use common::TempDir;
use ttarchive::codecs::{Method, legacy};
use ttarchive::{Archive, Error};

/// Bits in the order the PKZIP 1 methods read them: lowest bit of each byte first.
#[derive(Default)]
struct Bits(Vec<bool>);

impl Bits {
    fn low_first(&mut self, value: u32, count: u32) { self.0.extend((0..count).map(|i| value >> i & 1 == 1)); }

    fn high_first(&mut self, value: u32, count: u32) { self.0.extend((0..count).rev().map(|i| value >> i & 1 == 1)); }

    fn bytes(&self) -> Vec<u8> { self.0.chunks(8).map(|byte| byte.iter().enumerate().fold(0u8, |acc, (i, &bit)| acc | (u8::from(bit) << i))).collect() }
}

fn zip_of(method: u16, packed: &[u8], plain_len: u32, crc: u32) -> Vec<u8> {
    let mut zip = Vec::new();
    let sizes = |zip: &mut Vec<u8>| {
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        zip.extend_from_slice(&plain_len.to_le_bytes());
        zip.extend_from_slice(&[1, 0]);
    };

    zip.extend_from_slice(&[0x50, 0x4b, 0x03, 0x04, 10, 0, 0, 0]);
    zip.extend_from_slice(&method.to_le_bytes());
    zip.extend_from_slice(&[0, 0, 0x21, 0x58]);
    sizes(&mut zip);
    zip.extend_from_slice(&[0, 0, b'f']);
    zip.extend_from_slice(packed);

    let directory = zip.len() as u32;
    zip.extend_from_slice(&[0x50, 0x4b, 0x01, 0x02, 20, 0, 10, 0, 0, 0]);
    zip.extend_from_slice(&method.to_le_bytes());
    zip.extend_from_slice(&[0, 0, 0x21, 0x58]);
    sizes(&mut zip);
    zip.extend_from_slice(&[0; 16]);
    zip.push(b'f');
    let directory_len = zip.len() as u32 - directory;

    zip.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 1, 0, 1, 0]);
    zip.extend_from_slice(&directory_len.to_le_bytes());
    zip.extend_from_slice(&directory.to_le_bytes());
    zip.extend_from_slice(&[0, 0]);
    zip
}

fn extracted(tag: &str, method: u16, packed: &[u8], plain: &[u8]) -> ttarchive::Result<Vec<u8>> {
    let dir = TempDir::new(tag);
    let archive = dir.write("a.zip", zip_of(method, packed, plain.len() as u32, ttarchive::utils::crc32::checksum(plain)));
    Archive::new(&archive).extract_to(dir.join("out"))?;
    Ok(std::fs::read(dir.join("out/f")).unwrap())
}

/// Four `a`s in Reduce: every byte but `a` has no followers, `a` is followed
/// only by `a`, so after the first literal each further `a` is two bits. That
/// leaves the last byte two bits of padding, which decode as one more.
fn reduced_run_of_a() -> Vec<u8> {
    let mut bits = Bits::default();
    for byte in (0..=255u32).rev() {
        if byte == u32::from(b'a') {
            bits.low_first(1, 6);
            bits.low_first(byte, 8);
        } else {
            bits.low_first(0, 6);
        }
    }
    bits.low_first(u32::from(b'a'), 8);
    for _ in 0..3 {
        bits.low_first(0, 2);
    }
    assert_eq!(bits.0.len() % 8, 6, "the stream should leave room for one more code in its last byte");
    bits.bytes()
}

#[test]
fn a_reduced_entry_ends_at_its_recorded_size_not_where_its_padding_bits_do() {
    let packed = reduced_run_of_a();

    assert_eq!(legacy::decompress_exact(Method::Reduce(1), &packed, 0, 4).unwrap(), b"aaaa");
    assert_eq!(extracted("legacy-reduce-padding", 2, &packed, b"aaaa").unwrap(), b"aaaa");
    assert!(legacy::decompress(Method::Reduce(1), &packed, 0, 0).unwrap().len() > 4, "with no size to stop at, the padding decodes too");
}

/// Implode with the small dictionary and no literal tree. Both trees give
/// every one of their 64 symbols six bits.
fn imploded(build: impl FnOnce(&mut dyn FnMut(u8), &mut dyn FnMut(u32, u32))) -> Vec<u8> {
    let bits = std::cell::RefCell::new(Bits::default());
    let symbol = |bits: &mut Bits, value: u32| bits.high_first(63 - value, 6);

    let mut literal = |byte: u8| {
        let mut bits = bits.borrow_mut();
        bits.low_first(1, 1);
        bits.low_first(u32::from(byte), 8);
    };
    let mut copy = |distance: u32, length: u32| {
        let mut bits = bits.borrow_mut();
        bits.low_first(0, 1);
        bits.low_first((distance - 1) & 63, 6);
        symbol(&mut bits, (distance - 1) >> 6);
        symbol(&mut bits, length - 2);
    };
    build(&mut literal, &mut copy);

    let tree = [3u8, 0xf5, 0xf5, 0xf5, 0xf5];
    [tree.as_slice(), tree.as_slice(), &bits.into_inner().bytes()].concat()
}

#[test]
fn an_imploded_match_reaching_back_past_the_first_byte_copies_zeros() {
    let within = imploded(|literal, copy| {
        literal(b'A');
        literal(b'B');
        copy(2, 5);
    });
    assert_eq!(extracted("legacy-implode-near", 6, &within, b"ABABABA").unwrap(), b"ABABABA");

    let beyond = imploded(|literal, copy| {
        literal(b'A');
        literal(b'B');
        copy(10, 5);
    });
    assert_eq!(extracted("legacy-implode-far", 6, &beyond, b"AB\0\0\0\0\0").unwrap(), b"AB\0\0\0\0\0", "unzip and 7-Zip read the window before the data as zeros");
}

#[test]
fn a_legacy_entry_stops_at_its_recorded_size_however_much_its_stream_would_unpack_to() {
    // One literal, then a 64 byte match over and over: 19 KiB of stream for
    // half a megabyte of output.
    let packed = imploded(|literal, copy| {
        literal(b'x');
        for _ in 0..8000 {
            copy(1, 64);
        }
    });
    let whole = legacy::decompress(Method::Implode, &packed, 0, 0).unwrap();
    assert!(whole.len() > 500_000, "the stream should unpack to far more than it declares: {}", whole.len());

    let capped = legacy::decompress_exact(Method::Implode, &packed, 0, 1000).unwrap();
    assert_eq!(capped, vec![b'x'; 1000]);
}

#[test]
fn a_legacy_entry_far_larger_than_the_memory_limit_is_unpacked_all_the_same() {
    // These decoders hold their tables and a few kilobytes of what they last
    // wrote, whatever the entry's size, so the limit has nothing to refuse.
    let dir = TempDir::new("legacy-limit");
    let packed = imploded(|literal, copy| {
        literal(b'x');
        for _ in 0..40_000 {
            copy(1, 64);
        }
    });
    let plain = vec![b'x'; 1 + 40_000 * 64];
    let archive = dir.write("a.zip", zip_of(6, &packed, plain.len() as u32, ttarchive::utils::crc32::checksum(&plain)));

    Archive::new(&archive).set_memory_limit(Some(64 * 1024)).extract_to(dir.join("out")).unwrap();
    assert!(std::fs::read(dir.join("out/f")).unwrap() == plain);
}

#[test]
fn a_legacy_entry_claiming_gigabytes_it_does_not_hold_fails_on_its_size() {
    let dir = TempDir::new("legacy-claim");
    let archive = dir.write("a.zip", zip_of(2, &reduced_run_of_a(), 3_000_000_000, 0));

    let error = Archive::new(&archive).extract_to(dir.join("out")).unwrap_err();
    assert!(matches!(error, Error::SizeMismatch { expected: 3_000_000_000, found: 5, .. }), "{error}");
    assert!(!dir.join("out/f").exists(), "the five bytes it did hold are not left behind");
}

/// Shrink codes, each written in the width given beside it.
fn shrunk(codes: &[(u32, u32)]) -> Vec<u8> {
    let mut bits = Bits::default();
    for &(code, width) in codes {
        bits.low_first(code, width);
    }
    bits.bytes()
}

/// `abc`, then codes for strings the three letters built, the last of them a
/// code the decoder has not finished adding when it meets it.
fn shrunk_abc() -> (Vec<u8>, &'static [u8]) { (shrunk(&[(97, 9), (98, 9), (99, 9), (257, 9), (259, 9), (260, 9), (262, 9)]), b"abcabcaabcabca") }

#[test]
fn a_legacy_reader_gives_the_same_bytes_however_little_is_asked_of_it_at_a_time() {
    let (shrunk, abc) = shrunk_abc();
    assert_eq!(legacy::decompress(Method::Shrink, &shrunk, 0, 0).unwrap(), abc);

    let imploded = imploded(|literal, copy| {
        for byte in b"so much depends upon a red wheel barrow" {
            literal(*byte);
        }
        for round in 0..200 {
            copy(1 + round % 39, 2 + round % 60);
            literal(b'0' + (round % 10) as u8);
        }
    });

    for (method, packed) in [(Method::Shrink, &shrunk), (Method::Reduce(1), &reduced_run_of_a()), (Method::Implode, &imploded)] {
        let whole = legacy::decompress(method, packed, 0, 0).unwrap();
        assert!(!whole.is_empty());

        for step in [1usize, 3, 1000] {
            let mut reader = legacy::Reader::new(method, packed.as_slice(), 0).unwrap();
            let mut pieces = Vec::new();
            let mut buffer = vec![0u8; step];
            loop {
                match reader.read(&mut buffer).unwrap() {
                    0 => break,
                    count => pieces.extend_from_slice(&buffer[..count]),
                }
            }
            assert!(pieces == whole, "{method:?}, {step} bytes at a time");
        }

        for size in [0usize, 1, whole.len() / 2, whole.len()] {
            let mut cut = Vec::new();
            legacy::Reader::exact(method, packed.as_slice(), 0, size as u64).unwrap().read_to_end(&mut cut).unwrap();
            assert!(cut == whole[..size], "{method:?}, stopped at {size}");
        }
    }
}

/// A source that fails once, with `kind`, at the first read made once `at`
/// bytes have gone out.
struct Faulty<'a> {
    data: &'a [u8],
    pos: usize,
    at: usize,
    kind: Option<std::io::ErrorKind>,
}

impl Read for Faulty<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.at
            && let Some(kind) = self.kind.take()
        {
            return Err(std::io::Error::new(kind, "the source failed"));
        }
        let count = buf.len().min(self.data.len() - self.pos).min(7);
        buf[..count].copy_from_slice(&self.data[self.pos..self.pos + count]);
        self.pos += count;
        Ok(count)
    }
}

#[test]
fn a_read_that_fails_under_a_legacy_decoder_is_reported_and_not_taken_for_the_end_of_the_entry() {
    use std::io::ErrorKind;

    let (shrunk, _) = shrunk_abc();
    let imploded = imploded(|literal, copy| {
        literal(b'A');
        literal(b'B');
        for _ in 0..50 {
            copy(2, 40);
        }
    });

    for (method, packed) in [(Method::Shrink, &shrunk), (Method::Reduce(1), &reduced_run_of_a()), (Method::Implode, &imploded)] {
        let whole = legacy::decompress(method, packed, 0, 0).unwrap();

        for at in [0, 1, packed.len() / 2, packed.len() - 1] {
            let mut got = Vec::new();
            legacy::Reader::new(method, Faulty { data: packed, pos: 0, at, kind: Some(ErrorKind::Interrupted) }, 0).unwrap().read_to_end(&mut got).unwrap();
            assert!(got == whole, "{method:?}: an interrupted read at {at} is made again");

            let mut reader = legacy::Reader::new(method, Faulty { data: packed, pos: 0, at, kind: Some(ErrorKind::BrokenPipe) }, 0).unwrap();
            let error = reader.read_to_end(&mut Vec::new()).expect_err("the failure is the caller's to see");
            assert_eq!(error.kind(), ErrorKind::BrokenPipe, "{method:?}, failing at {at}");

            // The decoder stopped part of the way through a code, so it does
            // not go on from there as if nothing had happened.
            assert!(reader.read(&mut [0u8; 16]).is_err(), "{method:?}: a reader that has failed stays failed");
        }
    }
}

#[test]
fn a_shrink_stream_that_fills_its_table_and_never_clears_goes_on_with_the_strings_it_has() {
    // 7,936 literals give the table its last free code; the writer clears
    // nothing and carries on. APPNOTE lets a writer clear "at any time" and
    // says nothing of having to, so the strings in the table stay as they are
    // and no more are added. unzip and 7-Zip call the first code after that a
    // data error instead. Going on cannot produce bytes a writer did not
    // mean: one that stopped adding strings meant exactly these, and for any
    // other the entry's CRC decides.
    let letters: Vec<u8> = (0..7940u32).map(|i| b'a' + (i % 7) as u8).collect();
    let mut codes: Vec<(u32, u32)> = letters.iter().map(|&letter| (u32::from(letter), 9)).collect();

    // Code 257 is the first pair of letters and 8191 the last pair the table
    // had room for.
    codes.push((257, 9));
    codes.extend([(256, 9), (1, 9), (256, 10), (1, 10), (256, 11), (1, 11), (256, 12), (1, 12)]);
    codes.push((8191, 13));

    let mut plain = letters.clone();
    plain.extend_from_slice(&letters[..2]);
    plain.extend_from_slice(&letters[7934..7936]);

    let packed = shrunk(&codes);
    assert!(legacy::decompress_exact(Method::Shrink, &packed, 0, plain.len() as u64).unwrap() == plain);
    assert!(extracted("legacy-shrink-full", 1, &packed, &plain).unwrap() == plain);
}

#[test]
fn a_legacy_entry_that_ends_before_its_packed_bytes_do_still_has_them_all_read() {
    // An encrypted entry checks its authentication code when the last of its
    // packed bytes has been read, so a decoder that stopped reading at the
    // entry's size would leave what it had decoded unchecked.
    let (shrunk, _) = shrunk_abc();
    let imploded = imploded(|literal, copy| {
        literal(b'A');
        copy(1, 60);
    });

    for (method, packed) in [(Method::Shrink, &shrunk), (Method::Reduce(1), &reduced_run_of_a()), (Method::Implode, &imploded)] {
        let mut longer = packed.clone();
        longer.extend(std::iter::repeat_n(0xA5, 200_000));

        for size in [0u64, 3] {
            let mut source = longer.as_slice();
            let mut got = Vec::new();
            legacy::Reader::exact(method, &mut source, 0, size).unwrap().read_to_end(&mut got).unwrap();
            assert_eq!(got.len() as u64, size, "{method:?}");
            assert!(source.is_empty(), "{method:?}, {size} bytes: {} packed bytes were never read", source.len());
        }
    }
}

#[test]
fn a_flag_raised_inside_a_legacy_entry_stops_within_that_entry() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    let dir = TempDir::new("legacy-cancel");
    let packed = imploded(|literal, copy| {
        literal(b'x');
        for _ in 0..300_000 {
            copy(1, 64);
        }
    });
    let plain = vec![b'x'; 1 + 300_000 * 64];
    let archive = dir.write("a.zip", zip_of(6, &packed, plain.len() as u32, ttarchive::utils::crc32::checksum(&plain)));

    let flag = Arc::new(AtomicBool::new(false));
    let raised = flag.clone();
    let result = Archive::new(&archive)
        .with_cancel(flag)
        .on_progress(move |update| {
            if update.processed_bytes >= 2 << 20 {
                raised.store(true, Ordering::SeqCst);
            }
        })
        .extract_to(dir.join("out"));

    assert!(matches!(result, Err(Error::Cancelled)), "the entry was finished after the flag went up: {result:?}");
    let written = std::fs::metadata(dir.join("out/f")).map(|m| m.len()).unwrap_or(0);
    assert!(written < plain.len() as u64, "all {written} bytes were written after the flag went up");
}
