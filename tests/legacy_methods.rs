mod common;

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
fn a_legacy_entry_declaring_more_than_the_memory_limit_is_refused_before_it_is_unpacked() {
    let dir = TempDir::new("legacy-limit");
    let packed = reduced_run_of_a();
    let archive = dir.write("a.zip", zip_of(2, &packed, 3_000_000_000, 0));

    let error = Archive::new(&archive).extract_to(dir.join("out")).unwrap_err();
    assert!(matches!(error, Error::MemoryLimit { needed: 3_000_000_000, .. }), "{error}");

    let small = dir.write("b.zip", zip_of(2, &packed, 200_000, 0));
    let error = Archive::new(&small).set_memory_limit(Some(100_000)).extract_to(dir.join("out")).unwrap_err();
    assert!(matches!(error, Error::MemoryLimit { limit: 100_000, .. }), "{error}");
}
