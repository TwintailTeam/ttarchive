mod common;

use std::path::{Path, PathBuf};

use ttarchive::{Archive, Error};

fn hostile(name: &str) -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hostile").join(name) }

fn listing_fails(name: &str) -> Error { Archive::new(hostile(name)).entries().expect_err(&format!("{name} should be refused")) }

#[test]
fn a_7z_coder_declaring_millions_of_streams_is_refused_rather_than_allocated() {
    let error = listing_fails("huge_streams.7z");
    assert!(matches!(error, Error::Malformed { .. }), "{error}");
}

#[test]
fn a_7z_header_with_its_sections_out_of_order_is_refused_rather_than_indexed_past_its_end() {
    for name in ["sub_before_unpack.7z", "unpack_twice.7z"] {
        let error = listing_fails(name);
        assert!(matches!(error, Error::Malformed { .. }), "{name}: {error}");
    }
}

#[test]
fn a_7z_header_declaring_more_files_than_it_could_name_is_refused_before_the_table_is_built() {
    let error = listing_fails("bomb_16M.7z");
    assert!(matches!(error, Error::Malformed { .. }), "{error}");
}

#[test]
fn a_7z_header_naming_millions_of_files_in_a_few_kilobytes_stops_at_the_memory_limit() {
    let error = listing_fails("eight_million_names.7z");
    assert!(matches!(error, Error::MemoryLimit { needed, limit: 0x4000_0000, .. } if needed > 0x4000_0000), "{error}");
}

#[test]
fn a_7z_archive_with_no_files_and_no_names_lists_as_empty() {
    let entries = Archive::new(hostile("zero_files.7z")).entries().expect("an empty archive is still an archive");
    assert!(entries.is_empty());
}

#[test]
fn a_7z_key_derivation_past_what_7zip_allows_is_refused_before_it_starts() {
    use ttarchive::crypto::sevenz_aes::Properties;

    assert!(matches!(Properties::parse(&[25]), Err(Error::Unsupported(_))));
    assert!(matches!(Properties::parse(&[62]), Err(Error::Unsupported(_))));
    assert_eq!(Properties::parse(&[24]).unwrap().cycles, 24);
    assert_eq!(Properties::parse(&[0x3F]).unwrap().cycles, 0x3F, "the literal-key mode costs nothing and stays legal");
}

#[test]
fn a_7z_folder_checksum_still_guards_its_only_file_when_the_substreams_carry_none() {
    let dir = common::TempDir::new("hostile-foldercrc");
    let error = Archive::new(hostile("foldercrc_sub_nocrc_corrupt.7z")).extract_to(dir.join("out")).expect_err("the folder CRC does not match the data");
    assert!(matches!(error, Error::ChecksumMismatch { .. }), "{error}");
}

fn zstd_fails(name: &str) -> Error { ttarchive::codecs::zstd::decompress(&std::fs::read(hostile(name)).unwrap(), 0).expect_err(&format!("{name} should be refused")) }

#[test]
fn a_zstd_table_description_that_reads_past_its_section_is_an_error_rather_than_a_panic() {
    for name in ["z_panic_seq.zst", "z_panic_huf.zst"] {
        let error = zstd_fails(name);
        assert!(matches!(error, Error::Malformed { .. }), "{name}: {error}");
    }
}

#[test]
fn zstd_four_stream_literals_too_short_to_split_are_an_error_rather_than_a_panic() {
    let error = zstd_fails("z_panic_4streams0.zst");
    assert!(matches!(error, Error::Malformed { .. }), "{error}");
}

#[test]
fn a_zstd_block_may_not_regenerate_more_than_its_frame_allows() {
    for name in ["z_bomb_1g.zst", "z_rle_big.zst", "z_rlelit_big.zst"] {
        let error = zstd_fails(name);
        assert!(matches!(error, Error::Malformed { .. }), "{name}: {error}");
    }
}

#[test]
fn malformed_tar_headers_are_errors_rather_than_panics() {
    for name in ["a_paxlen.tar", "b_sparse10_short.tar", "c_size_max.tar", "c2_b256_max.tar"] {
        let dir = common::TempDir::new("hostile-tar");
        let error = Archive::new(hostile(name)).extract_to(dir.join("out")).expect_err(&format!("{name} should be refused"));
        assert!(matches!(error, Error::Malformed { .. }), "{name}: {error}");
    }
}

#[test]
fn a_symlink_entry_carrying_megabytes_of_target_is_refused_before_it_is_read() {
    let dir = common::TempDir::new("hostile-biglink");
    let error = Archive::new(hostile("symlink_150M.7z")).extract_to(dir.join("out")).expect_err("no link target is 150 MB long");
    assert!(matches!(error, Error::Malformed { .. }), "{error}");
}

#[test]
fn a_link_that_is_not_to_be_made_is_passed_over_whatever_its_target() {
    // With links switched off the entry is skipped like any other that is
    // not wanted, as it is in a ZIP: its target is neither read nor judged.
    let dir = common::TempDir::new("hostile-biglink-skipped");
    let summary = Archive::new(hostile("symlink_150M.7z")).set_restore_symlinks(false).extract_to(dir.join("out")).expect("a link nobody asked for cannot fail the archive");
    assert_eq!(summary.symlinks, 0);
    assert!(summary.skipped >= 1, "the link should be counted as skipped: {summary:?}");
}

#[cfg(unix)]
#[test]
fn a_chain_of_links_cannot_climb_out_of_the_destination() {
    for name in ["symlink_chain.7z", "symlink_chain.zip"] {
        let dir = common::TempDir::new("hostile-chain");
        let dest = dir.join("deep/dest");

        let error = Archive::new(hostile(name)).extract_to(&dest).expect_err(&format!("{name} holds a link that walks through another link"));
        assert!(matches!(error, Error::UnsafeEntryPath { .. }), "{name}: {error}");

        let summary = Archive::new(hostile(name)).set_unsafe_entries(ttarchive::UnsafeEntries::Skip).set_overwrite(ttarchive::Overwrite::Always).extract_to(&dest).unwrap();
        assert!(summary.refused > 0, "{name}: the chained links should be counted as refused");

        let inside = std::fs::canonicalize(&dest).unwrap();
        for entry in walk(&dest) {
            if let Ok(resolved) = std::fs::canonicalize(&entry) {
                assert!(resolved.starts_with(&inside), "{name}: {} resolves to {}", entry.display(), resolved.display());
            }
        }
    }
}

#[cfg(unix)]
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if std::fs::symlink_metadata(&path).is_ok_and(|md| md.is_dir()) {
                stack.push(path.clone());
            }
            found.push(path);
        }
    }
    found
}
