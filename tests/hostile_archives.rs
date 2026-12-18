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

