mod common;

use common::{TempDir, compressible};
use ttarchive::codecs::{Level, bzip2, gzip, lz4, lzip, lzma, xz, zstd};
use ttarchive::pipeline::entry::EntryDetail;
use ttarchive::{Archive, Overwrite};

fn packed(suffix: &str, plain: &[u8]) -> Vec<u8> {
    let depth = Level::Default.search_depth();
    match suffix {
        "gz" => gzip::compress(plain, Level::Default, &gzip::Member::default()),
        "bz2" => bzip2::compress(plain, 9),
        "xz" => xz::encode::compress_at(plain, depth, Level::Default),
        "zst" => zstd::encode::compress_at(plain, true, depth),
        "lz4" => lz4::encode::compress_at(plain, true, depth),
        "lz" => lzip::compress_at(plain, depth, Level::Default),
        "lzma" => lzma::alone::compress_at(plain, depth, Level::Default),
        other => panic!("no encoder for .{other}"),
    }
    .unwrap()
}

#[test]
fn a_compressed_file_that_holds_no_tar_reads_as_an_archive_of_that_one_file() {
    let dir = TempDir::new("bare-each");
    let plain = compressible(300_000);

    for suffix in ["gz", "bz2", "xz", "zst", "lz4", "lz", "lzma"] {
        let archive = dir.write(format!("notes.txt.{suffix}"), packed(suffix, &plain));

        let listed = Archive::new(&archive).entries().unwrap_or_else(|e| panic!(".{suffix}: {e}"));
        assert_eq!(listed.len(), 1, ".{suffix}");
        assert_eq!(listed[0].name, "notes.txt", ".{suffix}");
        assert_eq!(listed[0].size, plain.len() as u64, ".{suffix}");
        assert!(matches!(listed[0].detail, EntryDetail::Bare), ".{suffix}: {:?}", listed[0].detail);

        let out = dir.join(format!("out-{suffix}"));
        let summary = Archive::new(&archive).extract_to(&out).unwrap_or_else(|e| panic!(".{suffix}: {e}"));
        assert_eq!((summary.files, summary.bytes), (1, plain.len() as u64), ".{suffix}");
        assert_eq!(std::fs::read(out.join("notes.txt")).unwrap(), plain, ".{suffix}");
    }
}

#[test]
fn a_bare_file_is_named_after_its_archive_without_the_compression_suffix() {
    let dir = TempDir::new("bare-names");
    let body = packed("gz", b"not a tar at all");

    for (archive, expected) in [("report.csv.gz", "report.csv"), ("REPORT.CSV.GZ", "REPORT.CSV"), ("image.tgz", "image.tar"), ("image.tlz4", "image.tar"), ("mystery", "mystery.out"), ("dump.gzip", "dump")] {
        let path = dir.write(archive, &body);
        let listed = Archive::new(&path).entries().unwrap_or_else(|e| panic!("{archive}: {e}"));
        assert_eq!(listed[0].name, expected, "{archive}");
    }
}

#[test]
fn a_tar_inside_a_wrapper_is_still_a_tar_whatever_the_file_is_called() {
    let dir = TempDir::new("bare-still-tar");
    dir.write("src/a.txt", b"alpha");
    dir.write("src/b.txt", b"beta");

    let tarball = dir.join("real.tar.gz");
    Archive::new(&tarball).create_from([dir.join("src")]).unwrap();
    let renamed = dir.join("download.gz");
    std::fs::copy(&tarball, &renamed).unwrap();

    let names: Vec<String> = Archive::new(&renamed).entries().unwrap().into_iter().map(|e| e.name).collect();
    assert!(names.iter().any(|n| n.ends_with("a.txt")) && names.iter().any(|n| n.ends_with("b.txt")), "{names:?}");
}

#[test]
fn an_empty_tar_is_not_mistaken_for_a_file_of_zeros_nor_the_other_way_round() {
    let dir = TempDir::new("bare-zeros");

    let empty_tar = dir.write("empty.tar.gz", packed("gz", &[0u8; 10240]));
    assert!(Archive::new(&empty_tar).entries().unwrap().is_empty(), "twenty zero blocks are an empty tar");

    let mut image = vec![0u8; 4096];
    image.extend_from_slice(b"a partition table, eventually");
    let zeros_first = dir.write("disk.img.gz", packed("gz", &image));
    let listed = Archive::new(&zeros_first).entries().unwrap();
    assert_eq!((listed.len(), listed[0].name.as_str(), listed[0].size), (1, "disk.img", image.len() as u64));

    let out = dir.join("out");
    Archive::new(&zeros_first).extract_to(&out).unwrap();
    assert_eq!(std::fs::read(out.join("disk.img")).unwrap(), image);
}

#[test]
fn extract_with_no_destination_writes_a_bare_file_beside_its_archive() {
    let dir = TempDir::new("bare-beside");
    let plain = compressible(50_000);
    let archive = dir.write("sub/notes.txt.zst", packed("zst", &plain));

    let summary = Archive::new(&archive).extract().unwrap();
    assert_eq!(summary.files, 1);
    assert_eq!(std::fs::read(dir.join("sub/notes.txt")).unwrap(), plain);
    assert!(!dir.join("sub/notes").exists() && !dir.join("sub/notes.txt.zst.extracted").exists(), "no directory should have been made for one file");
}

#[test]
fn a_bare_file_obeys_the_overwrite_setting_and_leaves_nothing_behind_when_it_is_corrupt() {
    let dir = TempDir::new("bare-rules");
    let plain = compressible(200_000);
    let good = packed("gz", &plain);
    let archive = dir.write("data.bin.gz", &good);

    let out = dir.join("out");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("data.bin"), b"already here").unwrap();

    let kept = Archive::new(&archive).set_overwrite(Overwrite::Never).extract_to(&out).unwrap();
    assert_eq!((kept.files, kept.skipped), (0, 1));
    assert_eq!(std::fs::read(out.join("data.bin")).unwrap(), b"already here");

    let cut = dir.write("cut.bin.gz", &good[..good.len() / 2]);
    let broken = dir.join("broken");
    Archive::new(&cut).extract_to(&broken).expect_err("half a gzip stream extracted cleanly");
    assert!(!broken.join("cut.bin").exists(), "the half-written file was left behind");
}
