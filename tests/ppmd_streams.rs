mod common;

use std::io::Read;

use ttarchive::Error;
use ttarchive::codecs::ppmd;
use ttarchive::utils::limits::MemoryLimit;

fn fixture(name: &str) -> Vec<u8> { std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ppmd").join(name)).unwrap() }

/// A var. H stream as 7zz packs it into a 7z folder: 4000 bytes of C header
/// text at order 6.
fn var_h() -> Vec<u8> { fixture("var_h_order6_4000_bytes.bin") }

/// The same text as 7zz packs it into a ZIP entry: var. I at order 8.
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

    // The model is one zeroed allocation of which a short stream touches a
    // few pages, so this costs address space and not memory. A system that
    // will not promise even that says so, and there is nothing to test.
    match read_h(&packed, large, MemoryLimit::UNLIMITED) {
        Ok(plain) => assert!(is_the_text(&plain), "a larger sub-allocator changed what a short stream decodes to"),
        Err(Error::Malformed { detail, .. }) if detail.contains("cannot set aside") => eprintln!("skipping: this system will not reserve 1.5 GiB"),
        Err(other) => panic!("{other}"),
    }
}
