mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ttarchive::Error;
use ttarchive::codecs::zstd;

fn fixture(name: &str) -> Vec<u8> {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/zstd").join(name);
    std::fs::read(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn decodes(name: &str) -> Vec<u8> { zstd::decompress(&fixture(name), 0).unwrap_or_else(|error| panic!("{name} should decode: {error}")) }

fn refused(name: &str) -> String {
    let error = zstd::decompress(&fixture(name), 0).expect_err(&format!("{name} should be refused"));
    assert!(matches!(error, Error::Malformed { .. }), "{name}: {error}");
    error.to_string()
}

#[test]
fn a_sequence_bitstream_with_a_byte_left_unread_is_refused() {
    assert_eq!(decodes("sequences_good.zst"), b"aaaa");

    let message = refused("sequences_spare_byte.zst");
    assert!(message.contains("does not end where its sequences do"), "{message}");
}

#[test]
fn a_literal_stream_with_a_byte_left_unread_is_refused() {
    assert_eq!(decodes("literals_good.zst"), [0, 1, 1, 0, 1, 0, 0]);

    let message = refused("literals_spare_byte.zst");
    assert!(message.contains("does not end where its literals do"), "{message}");
}

#[test]
fn bytes_after_a_block_that_declares_no_sequences_are_refused() {
    assert_eq!(decodes("no_sequences_good.zst"), b"abcd");

    let message = refused("bytes_after_no_sequences.zst");
    assert!(message.contains("declares no sequences"), "{message}");
}

#[test]
fn huffman_weights_that_give_no_two_symbols_the_longest_code_are_refused() {
    let message = refused("weights_without_a_longest_pair.zst");
    assert!(message.contains("no two symbols the longest code"), "{message}");
}

#[test]
fn a_huffman_weight_past_the_longest_code_is_an_error_rather_than_a_panic() {
    let message = refused("weight_of_40.zst");
    assert!(message.contains("weight 40 exceeds the 11"), "{message}");
}

#[test]
fn an_offset_table_finer_than_the_format_allows_is_refused() {
    let message = refused("offset_table_log_9.zst");
    assert!(message.contains("table log 9 exceeds the 8"), "{message}");
}

fn reference_frame(data: &[u8], args: &[&str]) -> Vec<u8> {
    let mut child = Command::new("zstd").args(["-q", "-c"]).args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("zstd should start");
    let mut stdin = child.stdin.take().expect("zstd takes its input on a pipe");
    let input = data.to_vec();
    let feeder = std::thread::spawn(move || stdin.write_all(&input));
    let output = child.wait_with_output().expect("zstd should finish");
    feeder.join().expect("the feeding thread should not panic").expect("zstd should read all of its input");
    assert!(output.status.success(), "zstd {args:?} failed");
    output.stdout
}

#[test]
fn every_frame_the_reference_encoder_writes_still_decodes() {
    if !common::have("zstd") {
        return common::skip("zstd");
    }

    let mut mixed = common::compressible(90_000);
    mixed.extend_from_slice(&common::pseudo_random(40_000, 5));
    mixed.extend_from_slice(&common::two_symbol(70_000, 9));
    mixed.extend_from_slice(&common::machine_code()[..150_000]);

    let inputs: Vec<Vec<u8>> = vec![Vec::new(), b"a".to_vec(), common::two_symbol(200, 1), common::two_symbol(5_000, 2), common::compressible(1_023), common::compressible(131_072), common::compressible(131_073), common::filled(300_000, 0), common::pseudo_random(3_000, 7), mixed];

    let settings: [&[&str]; 9] = [&["-1"], &["-3"], &["-7"], &["-12"], &["-19"], &["--ultra", "-22"], &["--fast=5"], &["-3", "--no-check"], &["-3", "--long=27"]];

    for (index, input) in inputs.iter().enumerate() {
        for args in settings {
            let frame = reference_frame(input, args);
            let decoded = zstd::decompress(&frame, input.len()).unwrap_or_else(|error| panic!("input {index} at zstd {args:?} should decode: {error}"));
            assert!(decoded == *input, "input {index} at zstd {args:?} decoded to different bytes");
        }
    }
}

#[test]
fn a_frame_that_needs_an_external_dictionary_is_refused() {
    let error = zstd::decompress(&fixture("dictionary_id.zst"), 0).expect_err("a dictionary frame should be refused");
    assert!(matches!(error, Error::Unsupported(_)), "{error}");
    assert!(error.to_string().contains("external dictionary"), "{error}");
}

#[test]
fn a_frame_that_declares_a_dictionary_id_of_zero_still_decodes() {
    assert_eq!(decodes("zero_dictionary_id.zst"), fixture("dictionary_plain.bin"));
}
