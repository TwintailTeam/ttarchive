// Salts, IVs and encryption headers come from the operating system's random
// number generator, by a different call on each kind of system. These run
// the whole path on whatever system the suite is built for: a generator that
// could not be reached would fail the archive, and one that repeated itself
// would show here.
mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{TempDir, compressible};
use ttarchive::crypto::sevenz_aes::Properties;
use ttarchive::sevenz::SevenZReader;
use ttarchive::sevenz::spec::Codec;
use ttarchive::{Archive, ArchiveType, EncryptionMethod};

const PASSWORD: &str = "the same password both times";

fn body() -> Vec<u8> { compressible(30_000) }

/// Make the same archive of the same file twice, under the same password.
fn twice(dir: &TempDir, kind: ArchiveType, encryption: Option<EncryptionMethod>) -> [PathBuf; 2] {
    let input = dir.write("in/secret.txt", body());
    ["first", "second"].map(|name| {
        let archive = dir.join(format!("{name}{}", kind.extension()));
        let mut builder = Archive::new(&archive).set_type(kind).set_password(PASSWORD);
        if let Some(encryption) = encryption {
            builder = builder.set_encryption(encryption);
        }
        builder.create_from([&input]).unwrap_or_else(|e| panic!("{name} {kind:?} archive under {encryption:?}: {e}"));
        archive
    })
}

fn extracts(archive: &Path, dir: &TempDir, tag: &str) {
    let out = dir.join(format!("out-{tag}"));
    Archive::new(archive).set_password(PASSWORD).extract_to(&out).unwrap_or_else(|e| panic!("{}: {e}", archive.display()));
    assert_eq!(fs::read(out.join("secret.txt")).unwrap(), body(), "{}", archive.display());
}

/// What follows the first local header of a ZIP: the salt of an AES entry,
/// or the twelve byte header of a ZipCrypto one.
fn after_the_first_local_header(archive: &Path, len: usize) -> Vec<u8> {
    let bytes = fs::read(archive).unwrap();
    assert_eq!(&bytes[..4], b"PK\x03\x04");
    let name = u16::from_le_bytes([bytes[26], bytes[27]]) as usize;
    let extra = u16::from_le_bytes([bytes[28], bytes[29]]) as usize;
    let at = 30 + name + extra;
    bytes[at..at + len].to_vec()
}

/// The 7zAES properties of every encrypted folder of a 7z.
fn seven_zip_properties(archive: &Path) -> Vec<Properties> {
    let reader = SevenZReader::open_with(archive, Some(PASSWORD.into())).unwrap();
    let found: Vec<Properties> = reader.header().streams.folders.iter().flat_map(|folder| &folder.coders).filter(|coder| coder.codec == Codec::Aes256Sha256).map(|coder| Properties::parse(&coder.properties).unwrap()).collect();
    assert!(!found.is_empty(), "{} has no encrypted folder", archive.display());
    found
}

#[test]
fn two_aes_zips_of_one_file_under_one_password_carry_different_salts_and_both_extract() {
    for (encryption, salt_len) in [(EncryptionMethod::Aes256, 16), (EncryptionMethod::Aes192, 12), (EncryptionMethod::Aes128, 8)] {
        let dir = TempDir::new("fresh-salt-zip");
        let [first, second] = twice(&dir, ArchiveType::Zip, Some(encryption));

        let salts = [after_the_first_local_header(&first, salt_len), after_the_first_local_header(&second, salt_len)];
        assert_ne!(salts[0], salts[1], "{encryption:?}: the same salt twice");
        assert!(salts.iter().all(|salt| salt.iter().any(|&byte| byte != 0)), "{encryption:?}: a salt of zeros: {salts:02x?}");

        extracts(&first, &dir, "first");
        extracts(&second, &dir, "second");
    }
}

#[test]
fn two_zipcrypto_zips_of_one_file_under_one_password_start_from_different_headers_and_both_extract() {
    let dir = TempDir::new("fresh-salt-zipcrypto");
    let [first, second] = twice(&dir, ArchiveType::Zip, Some(EncryptionMethod::ZipCrypto));

    // The header is itself encrypted; what was random shows in its first
    // eleven bytes, the twelfth being a check on the password.
    assert_ne!(after_the_first_local_header(&first, 11), after_the_first_local_header(&second, 11));

    extracts(&first, &dir, "first");
    extracts(&second, &dir, "second");
}

#[test]
fn two_encrypted_7z_archives_of_one_file_under_one_password_carry_different_salts_and_ivs_and_both_extract() {
    let dir = TempDir::new("fresh-salt-7z");
    let [first, second] = twice(&dir, ArchiveType::SevenZ, None);

    let (one, two) = (seven_zip_properties(&first), seven_zip_properties(&second));
    assert_ne!(one[0].salt, two[0].salt, "the same salt twice");
    assert_ne!(one[0].iv, two[0].iv, "the same IV twice");
    for properties in one.iter().chain(&two) {
        assert!(properties.salt.iter().any(|&byte| byte != 0), "a salt of zeros");
        assert!(properties.iv.iter().any(|&byte| byte != 0), "an IV of zeros");
    }

    extracts(&first, &dir, "first");
    extracts(&second, &dir, "second");
}

#[test]
fn every_salt_and_iv_drawn_in_a_row_is_a_new_one() {
    let mut salts = std::collections::HashSet::new();
    let mut ivs = std::collections::HashSet::new();
    for _ in 0..512 {
        let properties = Properties::generate(19).unwrap();
        assert_eq!(properties.salt.len(), 8);
        salts.insert(properties.salt);
        ivs.insert(properties.iv);
    }
    assert_eq!((salts.len(), ivs.len()), (512, 512));
}
