// A WinZip AES entry ends in an authentication code over everything that was
// encrypted. The cipher itself is a keystream, so whoever knows what an entry
// holds can turn it into anything of their choosing without the password;
// the code is the only thing that says so. These rewrite an entry that way
// and require that it is not handed out as genuine.
mod common;

use std::fs;
use std::io::Read;
use std::path::Path;

use common::{TempDir, pseudo_random};
use ttarchive::zip::ZipReader;
use ttarchive::{Archive, ArchiveType, EncryptionMethod, Error, Method, Password};

const PASSWORD: &str = "not known to whoever rewrote the archive";

fn u16_at(bytes: &[u8], at: usize) -> usize { u16::from_le_bytes([bytes[at], bytes[at + 1]]) as usize }

fn put_u32(bytes: &mut [u8], at: usize, value: u32) { bytes[at..at + 4].copy_from_slice(&value.to_le_bytes()) }

fn crc32(data: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

/// Where the AES extra field of the header at `at` keeps the entry's real
/// method, and whether the field asks for the CRC to be checked as well.
fn aes_field(bytes: &[u8], mut at: usize, end: usize) -> (usize, bool) {
    while at + 4 <= end {
        let (id, len) = (u16_at(bytes, at), u16_at(bytes, at + 2));
        if id == 0x9901 {
            return (at + 9, u16_at(bytes, at + 4) == 1);
        }
        at += 4 + len;
    }
    panic!("the entry has no AES extra field");
}

/// Turn the one stored AES entry of `archive`, known to hold `known`,
/// into a deflated entry holding `wanted`, touching nothing that needs the
/// password: the keystream is recovered from the known bytes, and the method
/// and sizes stand in the clear.
fn rewrite(archive: &Path, salt: usize, known: &[u8], wanted: &[u8]) {
    let mut bytes = fs::read(archive).unwrap();
    assert_eq!(&bytes[..4], b"PK\x03\x04");
    let local_extra = 30 + u16_at(&bytes, 26);
    let data = local_extra + u16_at(&bytes, 28);
    let cipher = data + salt + 2;

    // One stored deflate block, the last of its stream.
    let mut stream = vec![0x01];
    stream.extend_from_slice(&(wanted.len() as u16).to_le_bytes());
    stream.extend_from_slice(&(!(wanted.len() as u16)).to_le_bytes());
    stream.extend_from_slice(wanted);
    assert!(stream.len() + (1 << 17) < known.len(), "the stream has to end well before the entry does");

    for (at, &byte) in stream.iter().enumerate() {
        bytes[cipher + at] ^= known[at] ^ byte;
    }

    let end = bytes.len() - 22;
    assert_eq!(&bytes[end..end + 4], b"PK\x05\x06", "the archive ends in a plain end record");
    let central = u32::from_le_bytes(bytes[end + 16..end + 20].try_into().unwrap()) as usize;
    assert_eq!(&bytes[central..central + 4], b"PK\x01\x02");
    let central_extra = central + 46 + u16_at(&bytes, central + 28);

    let (method, checks_crc) = aes_field(&bytes, local_extra, data);
    bytes[method..method + 2].copy_from_slice(&8u16.to_le_bytes());
    let (method, _) = aes_field(&bytes, central_extra, central_extra + u16_at(&bytes, central + 30));
    bytes[method..method + 2].copy_from_slice(&8u16.to_le_bytes());

    put_u32(&mut bytes, 22, wanted.len() as u32);
    put_u32(&mut bytes, central + 24, wanted.len() as u32);
    if checks_crc {
        put_u32(&mut bytes, 14, crc32(wanted));
        put_u32(&mut bytes, central + 16, crc32(wanted));
    }

    fs::write(archive, bytes).unwrap();
}

fn rewritten(dir: &TempDir, encryption: EncryptionMethod, salt: usize, wanted: &[u8]) -> std::path::PathBuf {
    let known = pseudo_random(300_000, 77);
    let input = dir.write("in/statement.bin", &known);
    let archive = dir.join("statement.zip");
    Archive::new(&archive).set_type(ArchiveType::Zip).set_method(Method::Store).set_password(PASSWORD).set_encryption(encryption).create_from([&input]).unwrap();

    let out = dir.join("before");
    Archive::new(&archive).set_password(PASSWORD).extract_to(&out).unwrap();
    assert_eq!(fs::read(out.join("statement.bin")).unwrap(), known, "the archive is sound before it is touched");

    rewrite(&archive, salt, &known, wanted);
    archive
}

const STRENGTHS: [(EncryptionMethod, usize); 3] = [(EncryptionMethod::Aes128, 8), (EncryptionMethod::Aes192, 12), (EncryptionMethod::Aes256, 16)];

#[test]
fn an_aes_entry_rewritten_to_end_early_is_not_extracted_as_genuine() {
    for (encryption, salt) in STRENGTHS {
        let dir = TempDir::new("aes-forged-extract");
        let archive = rewritten(&dir, encryption, salt, b"pay the bearer one million");

        let out = dir.join("after");
        let result = Archive::new(&archive).set_password(PASSWORD).extract_to(&out);
        assert!(matches!(result, Err(Error::AuthenticationFailed)), "{encryption:?}: a rewritten entry came back as {result:?}");
        assert!(!out.join("statement.bin").exists(), "{encryption:?}: the rewritten bytes were left on disk");
    }
}

#[test]
fn an_aes_entry_rewritten_to_end_early_is_not_read_out_as_genuine() {
    for (encryption, salt) in STRENGTHS {
        let dir = TempDir::new("aes-forged-read");
        let archive = rewritten(&dir, encryption, salt, b"pay the bearer one million");

        let mut reader = ZipReader::new(fs::File::open(&archive).unwrap()).unwrap();
        let password = Password::from(PASSWORD);
        let mut entry = reader.entry_reader_with(0, Some(&password)).unwrap();
        let mut bytes = Vec::new();
        let result = entry.read_to_end(&mut bytes);
        assert!(result.is_err(), "{encryption:?}: a rewritten entry read to its end as {:?}", String::from_utf8_lossy(&bytes));
    }
}
