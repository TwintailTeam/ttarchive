mod common;

use std::io::Read;

use ttarchive::Error;
use ttarchive::codecs::ppmd;
use ttarchive::utils::limits::MemoryLimit;

fn fixture(name: &str) -> Vec<u8> { std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ppmd").join(name)).unwrap() }

fn var_h() -> Vec<u8> { fixture("var_h_order6_4000_bytes.bin") }

fn var_i() -> Vec<u8> { fixture("var_i_order8_4000_bytes.bin") }

const PLAIN_LEN: u64 = 4000;
const PLAIN_CRC: u32 = 0x3757_513c;

fn read_h(packed: &[u8], mem_size: u32, limit: MemoryLimit) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    ppmd::h::Reader::new(packed, PLAIN_LEN, 6, mem_size)?.within(limit).read_to_end(&mut out).map_err(Error::from)?;
    Ok(out)
}

fn is_the_text(plain: &[u8]) -> bool { plain.len() as u64 == PLAIN_LEN && ttarchive::utils::crc32::checksum(plain) == PLAIN_CRC }

#[test]
fn the_fixtures_decode_to_the_text_they_were_made_from() {
    assert!(is_the_text(&read_h(&var_h(), 1 << 24, MemoryLimit::default()).unwrap()));
    assert!(is_the_text(&ppmd::i::decompress(&var_i(), PLAIN_LEN).unwrap()));
}

#[test]
fn a_7z_ppmd_model_over_a_gibibyte_is_decoded_once_the_limit_is_lifted() {
    let packed = var_h();
    let large = (1u32 << 30) + (1 << 29);

    let error = read_h(&packed, large, MemoryLimit::default()).unwrap_err();
    assert!(matches!(error, Error::MemoryLimit { needed: 0x6000_0000, limit: 0x4000_0000, .. }), "{error}");
    let error = read_h(&packed, 1 << 24, MemoryLimit::new(Some(1 << 20))).unwrap_err();
    assert!(matches!(error, Error::MemoryLimit { needed: 0x100_0000, limit: 0x10_0000, .. }), "{error}");

    match read_h(&packed, large, MemoryLimit::UNLIMITED) {
        Ok(plain) => assert!(is_the_text(&plain), "a larger sub-allocator changed what a short stream decodes to"),
        Err(Error::Malformed { detail, .. }) if detail.contains("cannot set aside") => eprintln!("skipping: this system will not reserve 1.5 GiB"),
        Err(other) => panic!("{other}"),
    }
}

fn read_i(packed: &[u8]) -> Result<Vec<u8>, Error> { ppmd::i::decompress(packed, PLAIN_LEN) }

fn bent_tails(packed: &[u8]) -> Vec<(String, Vec<u8>)> {
    let mut bent = Vec::new();
    for cut in 1..=4 {
        bent.push((format!("the last {cut} bytes cut off"), packed[..packed.len() - cut].to_vec()));
    }
    for extra in [&[0u8][..], &[0, 0, 0, 0], &[0x55], &[0xff, 0xff, 0xff]] {
        bent.push((format!("{extra:02x?} added"), [packed, extra].concat()));
    }
    bent
}

#[test]
fn a_zip_ppmd_entry_must_end_with_its_end_mark_on_its_last_packed_byte() {
    let packed = var_i();
    assert!(is_the_text(&read_i(&packed).unwrap()));

    for (label, bent) in bent_tails(&packed) {
        let error = read_i(&bent).expect_err(&format!("{label}: accepted"));
        assert!(matches!(error, Error::Malformed { .. }), "{label}: {error}");
    }

    for back in 1..=3 {
        let mut bent = packed.clone();
        let at = bent.len() - back;
        bent[at] ^= 0x01;
        read_i(&bent).expect_err(&format!("a flipped bit {back} bytes from the end was accepted"));
    }
}

#[test]
fn a_zip_ppmd_entry_holding_more_or_less_than_it_declares_is_refused() {
    let packed = var_i();

    let error = ppmd::i::decompress(&packed, PLAIN_LEN - 1).unwrap_err();
    assert!(error.to_string().contains("does not end after the 3999 bytes"), "{error}");

    let error = ppmd::i::decompress(&packed, PLAIN_LEN + 1).unwrap_err();
    assert!(error.to_string().contains("ends after 4000 bytes, not the 4001"), "{error}");
}

#[test]
fn a_7z_ppmd_folder_must_come_to_rest_on_its_last_packed_byte() {
    let packed = var_h();

    for (label, bent) in bent_tails(&packed) {
        let error = read_h(&bent, 1 << 24, MemoryLimit::default()).expect_err(&format!("{label}: accepted"));
        assert!(matches!(error, Error::Malformed { .. }), "{label}: {error}");
    }
    let error = read_h(&[&packed[..], &[0]].concat(), 1 << 24, MemoryLimit::default()).unwrap_err();
    assert!(error.to_string().contains("left over"), "{error}");
}

#[test]
fn a_ppmd_reader_that_has_failed_keeps_failing() {
    let mut cut_h = var_h();
    cut_h.truncate(cut_h.len() - 2);
    let mut reader = ppmd::h::Reader::new(cut_h.as_slice(), PLAIN_LEN, 6, 1 << 24).unwrap();
    reader.read_to_end(&mut Vec::new()).expect_err("a folder cut short was accepted");
    for attempt in 0..3 {
        assert!(reader.read(&mut [0u8; 64]).is_err(), "var. H: read {attempt} after the failure did not report it again");
    }

    let mut cut_i = var_i();
    cut_i.truncate(cut_i.len() - 2);
    let mut reader = ppmd::i::Reader::new(cut_i.as_slice(), PLAIN_LEN);
    reader.read_to_end(&mut Vec::new()).expect_err("an entry cut short was accepted");
    for attempt in 0..3 {
        assert!(reader.read(&mut [0u8; 64]).is_err(), "var. I: read {attempt} after the failure did not report it again");
    }
}

struct Counted<R> {
    inner: R,
    reads: std::rc::Rc<std::cell::Cell<usize>>,
}

impl<R: Read> Read for Counted<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.reads.set(self.reads.get() + 1);
        self.inner.read(buf)
    }
}

#[test]
fn packed_bytes_are_read_in_blocks_rather_than_one_read_each() {
    let reads = std::rc::Rc::new(std::cell::Cell::new(0usize));

    let packed = var_h();
    let mut plain = Vec::new();
    ppmd::h::Reader::new(Counted { inner: packed.as_slice(), reads: reads.clone() }, PLAIN_LEN, 6, 1 << 24).unwrap().read_to_end(&mut plain).unwrap();
    assert!(is_the_text(&plain));
    assert!(reads.get() < 10, "var. H made {} reads for {} packed bytes", reads.get(), packed.len());

    reads.set(0);
    let packed = var_i();
    let mut plain = Vec::new();
    ppmd::i::Reader::new(Counted { inner: packed.as_slice(), reads: reads.clone() }, PLAIN_LEN).read_to_end(&mut plain).unwrap();
    assert!(is_the_text(&plain));
    assert!(reads.get() < 10, "var. I made {} reads for {} packed bytes", reads.get(), packed.len());
}

struct FailsOnce<'a> {
    data: &'a [u8],
    pos: usize,
    at: usize,
    kind: std::io::ErrorKind,
    failed: bool,
}

impl Read for FailsOnce<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if !self.failed && self.pos >= self.at {
            self.failed = true;
            return Err(std::io::Error::new(self.kind, "injected"));
        }
        let room = if self.failed { usize::MAX } else { self.at - self.pos };
        let n = buf.len().min(self.data.len() - self.pos).min(room);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn read_through(variant: char, packed: &[u8], at: usize, kind: std::io::ErrorKind) -> std::io::Result<Vec<u8>> {
    let source = FailsOnce { data: packed, pos: 0, at, kind, failed: false };
    let mut plain = Vec::new();
    match variant {
        'h' => ppmd::h::Reader::new(source, PLAIN_LEN, 6, 1 << 24).map_err(std::io::Error::from)?.read_to_end(&mut plain)?,
        _ => ppmd::i::Reader::new(source, PLAIN_LEN).read_to_end(&mut plain)?,
    };
    Ok(plain)
}

#[test]
fn a_read_that_fails_is_reported_as_that_failure_from_the_first_byte_on() {
    use std::io::ErrorKind;

    for (variant, packed) in [('h', var_h()), ('i', var_i())] {
        for at in (0..10).chain([packed.len() / 2, packed.len() - 1]) {
            for kind in [ErrorKind::ConnectionReset, ErrorKind::WouldBlock, ErrorKind::PermissionDenied] {
                let error = read_through(variant, &packed, at, kind).expect_err("a failed read cannot give the text");
                assert_eq!(error.kind(), kind, "var. {variant}, {kind:?} at packed byte {at}: reported as {error}");
            }

            let plain = read_through(variant, &packed, at, ErrorKind::Interrupted).unwrap_or_else(|e| panic!("var. {variant}, interrupted at packed byte {at}: {e}"));
            assert!(is_the_text(&plain), "var. {variant}, interrupted at packed byte {at}");
        }
    }
}

fn the_text() -> Vec<u8> {
    let mut plain = Vec::new();
    ppmd::h::Reader::new(var_h().as_slice(), PLAIN_LEN, 6, 1 << 24).unwrap().read_to_end(&mut plain).unwrap();
    plain
}

#[test]
fn both_encoders_write_the_very_bytes_7_zip_wrote() {
    let plain = the_text();
    assert!(is_the_text(&plain));

    assert_eq!(ppmd::h::compress(&plain, 6, 1 << 24).unwrap(), var_h());
    assert_eq!(ppmd::i::compress(&plain, 8, 1, 0).unwrap(), var_i());
}

#[test]
fn what_the_encoders_write_reads_back_at_every_setting() {
    let text = the_text();
    let bodies: [&[u8]; 6] = [&[], &[0x41], &[0xff; 10_000], &text, b"the quick brown fox jumps over the lazy dog", &text[..17]];

    for body in bodies {
        for order in [2u32, 6, 16] {
            for mem_size in [1u32 << 11, 1 << 16, 1 << 24] {
                let packed = ppmd::h::compress(body, order, mem_size).unwrap();
                let mut plain = Vec::new();
                ppmd::h::Reader::new(packed.as_slice(), body.len() as u64, order, mem_size).unwrap().read_to_end(&mut plain).unwrap();
                assert_eq!(plain, body, "var. H order {order}, {mem_size} byte model");
            }

            for memory_mb in [1u32, 16] {
                for restore in [0u32, 1] {
                    let packed = ppmd::i::compress(body, order, memory_mb, restore).unwrap();
                    let plain = ppmd::i::decompress(&packed, body.len() as u64).unwrap();
                    assert_eq!(plain, body, "var. I order {order}, {memory_mb} MiB model, restore {restore}");
                }
            }
        }
    }
}

#[test]
fn the_encoders_refuse_settings_the_formats_cannot_carry() {
    for order in [0u32, 1, 65] {
        assert!(ppmd::h::compress(b"x", order, 1 << 16).is_err(), "var. H took order {order}");
    }
    for order in [0u32, 1, 17] {
        assert!(ppmd::i::compress(b"x", order, 1, 0).is_err(), "var. I took order {order}");
    }

    assert!(ppmd::h::compress(b"x", 6, 2047).is_err());
    assert!(ppmd::i::compress(b"x", 6, 0, 0).is_err());
    assert!(ppmd::i::compress(b"x", 6, 257, 0).is_err());

    let error = ppmd::i::compress(b"x", 6, 1, 2).unwrap_err();
    assert!(matches!(error, Error::Unsupported(_)), "{error}");
}
