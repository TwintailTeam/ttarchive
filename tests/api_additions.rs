mod common;

use common::TempDir;
use ttarchive::codecs::zstd;
use ttarchive::crypto::sevenz_aes;
use ttarchive::{Archive, ArchiveType};

fn tree(dir: &TempDir) -> std::path::PathBuf {
    dir.write("src/a.txt", common::compressible(5_000));
    dir.write("src/nested/b.bin", common::pseudo_random(3_000, 7));
    dir.write("src/nested/c.txt", b"third");
    dir.join("src")
}

#[test]
fn unpacked_size_matches_what_extraction_writes() {
    let dir = TempDir::new("api-unpacked");
    let source = tree(&dir);

    for kind in ArchiveType::ALL.into_iter().filter(|k| k.can_write()) {
        let label = kind.extension();
        let archive = dir.join(format!("sized{label}"));
        Archive::new(&archive).set_type(kind).create_from([&source]).unwrap_or_else(|e| panic!("{label}: {e}"));

        let declared = Archive::new(&archive).set_type(kind).unpacked_size().unwrap_or_else(|e| panic!("{label}: {e}"));
        let summary = Archive::new(&archive).set_type(kind).extract_to(dir.join(format!("out{label}"))).unwrap();

        assert_eq!(declared, summary.bytes, "{label}: unpacked_size disagrees with what extraction wrote");
        assert_eq!(declared, 8_005, "{label}: unpacked_size is not the sum of the files");
    }
}

#[test]
fn volumes_lists_every_piece_of_a_split_archive() {
    let dir = TempDir::new("api-volumes");
    let source = tree(&dir);

    let single = dir.join("whole.zip");
    Archive::new(&single).create_from([&source]).unwrap();
    assert_eq!(Archive::new(&single).volumes().unwrap(), vec![single.clone()]);

    let tarball = dir.join("whole.tar");
    Archive::new(&tarball).create_from([&source]).unwrap();
    assert_eq!(Archive::new(&tarball).volumes().unwrap(), vec![tarball.clone()]);

    dir.write("src/big.bin", common::pseudo_random(300_000, 3));
    let split = dir.join("split.7z");
    Archive::new(&split).set_volume_size(65_536).create_from([&source]).unwrap();
    let pieces = Archive::new(&split).volumes().unwrap();
    assert!(pieces.len() > 1, "a split 7z should list its pieces, got {pieces:?}");
    assert!(pieces.iter().all(|p| p.exists()), "every listed piece should exist: {pieces:?}");
    assert!(pieces[0].to_string_lossy().ends_with(".001"), "the first piece should be .001, got {:?}", pieces[0]);
}

#[test]
fn a_zstd_reader_refuses_a_window_past_the_limit_it_was_given() {
    let data = common::compressible(200_000);
    let packed = zstd::encode::compress(&data, true).unwrap();

    let whole = zstd::decompress(&packed, data.len()).unwrap();
    assert_eq!(whole, data);

    let mut out = Vec::new();
    let refused = std::io::Read::read_to_end(&mut zstd::Reader::new(packed.as_slice(), 0).limit_window(1024), &mut out);
    assert!(refused.is_err(), "a 1 KiB window limit should refuse this frame");

    let mut generous = Vec::new();
    std::io::Read::read_to_end(&mut zstd::Reader::new(packed.as_slice(), 0).limit_window(1 << 30), &mut generous).unwrap();
    assert_eq!(generous, data, "a generous limit should still decode");
}

#[test]
fn a_window_limit_holds_through_every_decoding_entry_point() {
    let data = common::compressible(200_000);
    let packed = zstd::encode::compress(&data, true).unwrap();
    let tight = 1024;
    let generous = 1 << 30;

    assert!(zstd::decompress_within(&packed, data.len(), tight).is_err(), "decompress_within should refuse a 1 KiB window");
    assert_eq!(zstd::decompress_within(&packed, data.len(), generous).unwrap(), data, "a generous limit should decode");

    let mut refused = Vec::new();
    assert!(zstd::decompress_to_within(packed.as_slice(), &mut refused, tight).is_err(), "decompress_to_within should refuse a 1 KiB window");

    let mut allowed = Vec::new();
    let written = zstd::decompress_to_within(packed.as_slice(), &mut allowed, generous).unwrap();
    assert_eq!(written, data.len() as u64);
    assert_eq!(allowed, data);

    let mut drained = Vec::new();
    let mut reader = zstd::Reader::new(packed.as_slice(), data.len() as u64).limit_window(generous);
    assert_eq!(reader.drain_to(&mut drained).unwrap(), data.len() as u64, "drain_to should report what it wrote");
    assert_eq!(drained, data, "drain_to should write the same bytes");
    assert_eq!(reader.produced(), data.len() as u64);

    let mut stopped = Vec::new();
    let mut strict = zstd::Reader::new(packed.as_slice(), 0).limit_window(tight);
    assert!(strict.drain_to(&mut stopped).is_err(), "drain_to must keep the limit the reader was given");
}

#[test]
fn decompress_to_writes_the_same_bytes_as_decompress() {
    for len in [0usize, 1, 1_000, 300_000] {
        let data = common::pseudo_random(len, 11);
        let packed = zstd::encode::compress(&data, true).unwrap();

        let mut out = Vec::new();
        let written = zstd::decompress_to(packed.as_slice(), &mut out).unwrap();

        assert_eq!(written, len as u64, "decompress_to reported the wrong count at {len} bytes");
        assert_eq!(out, zstd::decompress(&packed, len).unwrap(), "decompress_to differs at {len} bytes");
    }
}

#[test]
fn pkcs7_padding_round_trips_and_a_wrong_key_is_caught() {
    let key = [7u8; 32];
    let iv = [3u8; 16];

    for len in [0usize, 1, 15, 16, 17, 1_000] {
        let plain = common::pseudo_random(len, 5);
        let sealed = sevenz_aes::cbc_encrypt_pkcs7(&plain, &key, iv).unwrap();

        assert_eq!(sealed.len() % 16, 0, "ciphertext should be whole blocks at {len} bytes");
        assert!(sealed.len() > len, "PKCS#7 always adds padding, even at {len} bytes");
        assert_eq!(sevenz_aes::cbc_decrypt_pkcs7(&sealed, &key, iv).unwrap(), plain, "round trip differs at {len} bytes");

        let raw = sevenz_aes::cbc_decrypt(&sealed, &key, iv).unwrap();
        assert_eq!(&raw[..len], &plain[..], "the raw decrypt should hold the plaintext at {len} bytes");
    }

    let sealed = sevenz_aes::cbc_encrypt_pkcs7(b"some plaintext", &key, iv).unwrap();
    let mut wrong = [7u8; 32];
    wrong[0] = 8;
    assert!(sevenz_aes::cbc_decrypt_pkcs7(&sealed, &wrong, iv).is_err(), "a wrong key should fail the padding check");
    assert!(sevenz_aes::cbc_decrypt(&sealed[..sealed.len() - 4], &key, iv).is_err(), "a partial block should be refused");
}

#[test]
fn volumes_keeps_the_password_so_an_encrypted_header_still_lists() {
    let dir = TempDir::new("api-volumes-locked");
    let source = tree(&dir);

    let archive = dir.join("locked.7z");
    Archive::new(&archive).set_password("volume secret").create_from([&source]).unwrap();

    let listed = Archive::new(&archive).set_password("volume secret").volumes().unwrap();
    assert_eq!(listed, vec![archive.clone()], "a single encrypted 7z should list itself");

    let refused = Archive::new(&archive).volumes();
    assert!(matches!(refused, Err(ttarchive::Error::PasswordRequired { .. })), "without the password it should ask for one, got {refused:?}");

    dir.write("src/bulk.bin", common::pseudo_random(300_000, 9));
    let split = dir.join("locked-split.7z");
    Archive::new(&split).set_password("volume secret").set_volume_size(65_536).create_from([&source]).unwrap();

    let pieces = Archive::new(&split).set_password("volume secret").volumes().unwrap();
    assert!(pieces.len() > 1, "a split encrypted 7z should list its pieces, got {pieces:?}");
    assert!(pieces.iter().all(|piece| piece.exists()), "every piece should exist: {pieces:?}");
}

#[test]
fn the_lzma2_one_shot_matches_the_reader_it_wraps() {
    use std::io::Read;
    use ttarchive::codecs::lzma::{Properties, lzma2};

    for len in [0usize, 1, 5_000, 200_000] {
        let data = common::pseudo_random(len, 23);
        let properties = Properties { lc: 3, lp: 0, pb: 2, dict_size: 1 << 20 };
        let packed = lzma2::compress(&data, properties, 16).unwrap();
        let prop = lzma2::dictionary_code(properties.dict_size);

        let one_shot = lzma2::decompress(&packed, prop, len).unwrap_or_else(|e| panic!("{len} bytes: {e}"));
        assert_eq!(one_shot, data, "the one shot differs at {len} bytes");

        let mut streamed = Vec::new();
        lzma2::Lzma2Decoder::new(packed.as_slice(), lzma2::dictionary_size(prop).unwrap()).read_to_end(&mut streamed).unwrap();
        assert_eq!(one_shot, streamed, "the one shot differs from the reader at {len} bytes");
    }

    assert!(lzma2::decompress(&[0xff, 0xff], 0xff, 0).is_err(), "an impossible dictionary byte should be refused");
}

#[test]
fn extraction_reports_every_volume_it_read() {
    let dir = TempDir::new("api-read-volumes");
    let source = tree(&dir);
    dir.write("src/bulk.bin", common::pseudo_random(300_000, 4));

    for kind in ArchiveType::ALL.into_iter().filter(|k| k.can_write()) {
        let label = kind.extension();
        let archive = dir.join(format!("whole{label}"));
        Archive::new(&archive).set_type(kind).create_from([&source]).unwrap_or_else(|e| panic!("{label}: {e}"));

        let summary = Archive::new(&archive).set_type(kind).extract_to(dir.join(format!("out{label}"))).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(summary.volumes, vec![archive.clone()], "{label}: a single file archive should report itself");
    }

    let split = dir.join("split.7z");
    Archive::new(&split).set_volume_size(65_536).create_from([&source]).unwrap();
    let summary = Archive::new(&split).extract_to(dir.join("out-split-7z")).unwrap();
    assert!(summary.volumes.len() > 1, "a split 7z should report its pieces, got {:?}", summary.volumes);
    assert_eq!(summary.volumes, Archive::new(&split).volumes().unwrap(), "extraction and volumes() should agree");
    assert!(summary.volumes.iter().all(|piece| piece.exists()), "every reported piece should exist");

    let zipped = dir.join("split.zip");
    Archive::new(&zipped).set_volume_size(1 << 16).create_from([&source]).unwrap();
    let summary = Archive::new(&zipped).extract_to(dir.join("out-split-zip")).unwrap();
    assert!(summary.volumes.len() > 1, "a split zip should report its pieces, got {:?}", summary.volumes);
    assert_eq!(summary.volumes, Archive::new(&zipped).volumes().unwrap(), "extraction and volumes() should agree for zip");
}

#[test]
fn extract_names_its_directory_after_the_archive_without_its_format_suffix() {
    let dir = common::TempDir::new("api-default-dest");
    dir.write("src/a.txt", b"alpha");

    for (archive, kind, expected) in [("photos.tar.gz", ttarchive::ArchiveType::TarGz, "photos"), ("backup.tgz", ttarchive::ArchiveType::TarGz, "backup"), ("docs.zip", ttarchive::ArchiveType::Zip, "docs"), ("v1.2.7z", ttarchive::ArchiveType::SevenZ, "v1.2"), ("bundle", ttarchive::ArchiveType::Zip, "bundle.extracted")] {
        ttarchive::Archive::new(dir.join(archive)).set_type(kind).create_from([dir.join("src")]).unwrap();
        ttarchive::Archive::new(dir.join(archive)).extract().unwrap_or_else(|e| panic!("{archive}: {e}"));
        assert_eq!(std::fs::read(dir.join(expected).join("src/a.txt")).unwrap(), b"alpha", "{archive} should unpack into {expected}/");
    }

    ttarchive::Archive::new(dir.join("set.7z")).set_volume_size(64 * 1024).create_from([dir.join("src")]).unwrap();
    ttarchive::Archive::new(dir.join("set.7z.001")).extract().unwrap();
    assert!(dir.join("set/src/a.txt").exists(), "a volume's number is not part of the name either");
}
