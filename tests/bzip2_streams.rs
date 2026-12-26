mod common;

use std::io::Read;

use common::{TempDir, compressible};
use ttarchive::Archive;
use ttarchive::codecs::bzip2::{self, Bzip2Reader};

fn fixture(name: &str) -> Vec<u8> { std::fs::read(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/bzip2").join(name)).unwrap() }

#[test]
fn a_block_with_the_randomised_bit_of_bzip2_0_9_0_is_decoded() {
    let plain = bzip2::decompress(&fixture("randomised.bz2"), 0).unwrap();
    assert_eq!(plain.len(), 34_488);
    assert_eq!(ttarchive::utils::crc32::checksum(&plain), 0xd15e_95b4);
    assert!(plain.starts_with(b"zeta gamma eta alpha beta beta zeta"));
}

#[test]
fn bytes_after_the_last_bzip2_stream_are_passed_over_as_bzip2_itself_does() {
    let plain = compressible(120_000);
    let stream = bzip2::compress(&plain, 9).unwrap();

    for (label, tail) in [("zero padding", vec![0u8; 900]), ("a short tail", b"sig".to_vec()), ("a tail that starts like a stream", b"BZnot really".to_vec()), ("a long tail", b"-----BEGIN SIGNATURE-----".repeat(60))] {
        let mut packed = stream.clone();
        packed.extend_from_slice(&tail);
        assert!(bzip2::decompress(&packed, 0).unwrap_or_else(|e| panic!("{label}: {e}")) == plain, "{label}");
    }

    let mut two = stream.clone();
    two.extend_from_slice(&stream);
    two.extend_from_slice(b"tail");
    assert_eq!(bzip2::decompress(&two, 0).unwrap().len(), 2 * plain.len(), "a second stream still counts");

    let mut broken = stream.clone();
    broken.extend_from_slice(&stream[..stream.len() / 2]);
    bzip2::decompress(&broken, 0).expect_err("half a second stream was accepted");
    bzip2::decompress(b"not bzip2 from the first byte", 0).expect_err("a stream that never starts was accepted");
}

#[test]
fn a_tarball_with_bytes_after_its_bzip2_stream_lists_and_extracts_alike() {
    let dir = TempDir::new("bzip2-trailing");
    dir.write("src/a.txt", compressible(200_000));
    dir.write("src/b.txt", b"beta");

    let archive = dir.join("a.tar.bz2");
    Archive::new(&archive).create_from([dir.join("src")]).unwrap();
    let mut bytes = std::fs::read(&archive).unwrap();
    bytes.extend_from_slice(b"appended by some transfer tool\n");
    std::fs::write(&archive, bytes).unwrap();

    assert_eq!(Archive::new(&archive).entries().unwrap().iter().filter(|e| !e.name.ends_with('/')).count(), 2);
    assert_eq!(Archive::new(&archive).extract_to(dir.join("out")).unwrap().files, 2);
}

#[test]
fn a_block_that_fails_its_checksum_is_never_handed_out_however_often_the_reader_is_asked() {
    let plain = compressible(400_000);
    let mut packed = bzip2::compress(&plain, 1).unwrap();
    let last_block = packed.windows(6).rposition(|w| w == [0x31, 0x41, 0x59, 0x26, 0x53, 0x59]).expect("a byte-aligned block header");
    assert!(last_block > 4, "the stream should hold more than one block");
    packed[last_block + 6] ^= 0xff;

    let mut reader = Bzip2Reader::new(packed.as_slice());
    let mut got = Vec::new();
    reader.read_to_end(&mut got).expect_err("the damaged block was accepted");
    assert!(plain.starts_with(&got), "bytes from the failed block were handed out");

    let mut more = [0u8; 4096];
    for attempt in 0..3 {
        assert!(reader.read(&mut more).is_err(), "read {attempt} after the failure returned data");
    }
}

fn packed_with(body: &[u8], threads: usize) -> Vec<u8> {
    use std::io::Write;
    use ttarchive::codecs::Encoder;

    let mut sink = Vec::new();
    {
        let mut encoder = Box::new(bzip2::Bzip2Encoder::with_threads(&mut sink, 9, threads));
        encoder.write_all(body).unwrap();
        Encoder::finish(encoder).unwrap();
    }
    sink
}

#[test]
fn packing_bzip2_across_threads_writes_the_very_bytes_one_thread_writes() {
    let block = 9 * 100_000 - 19;
    let bodies: [(&str, Vec<u8>); 6] = [
        ("empty", Vec::new()),
        ("one byte", vec![7]),
        ("exactly one block", vec![b'x'; block]),
        ("a run across a block boundary", {
            let mut body = vec![b'a'; block - 6];
            body.extend(std::iter::repeat_n(b'z', 600));
            body
        }),
        ("several blocks", compressible(5 * block)),
        ("incompressible", common::incompressible(3 * block, 11)),
    ];

    for (label, body) in bodies {
        let one = packed_with(&body, 1);

        for threads in [2usize, 3, 8, 16] {
            assert_eq!(packed_with(&body, threads), one, "{label}: {threads} threads disagreed with one");
        }

        let mut read_back = Vec::new();
        Bzip2Reader::new(&one[..]).read_to_end(&mut read_back).unwrap_or_else(|e| panic!("{label}: {e}"));
        assert_eq!(read_back, body, "{label}");
    }
}

fn packed_at(body: &[u8], level: u8, threads: usize) -> Vec<u8> {
    use std::io::Write;
    use ttarchive::codecs::Encoder;

    let mut sink = Vec::new();
    {
        let mut encoder = Box::new(bzip2::Bzip2Encoder::with_threads(&mut sink, level, threads));
        encoder.write_all(body).unwrap();
        Encoder::finish(encoder).unwrap();
    }
    sink
}

fn read_on(packed: &[u8], threads: usize) -> (Vec<u8>, Option<String>) {
    let mut reader = Bzip2Reader::with_threads(packed, threads);
    let mut out = Vec::new();
    let mut chunk = vec![0u8; 7919];

    loop {
        match reader.read(&mut chunk) {
            Ok(0) => return (out, None),
            Ok(n) => out.extend_from_slice(&chunk[..n]),
            Err(error) => return (out, Some(error.to_string())),
        }
    }
}

#[test]
fn unpacking_bzip2_across_threads_gives_the_very_bytes_one_thread_gives() {
    let bodies: Vec<(&str, Vec<u8>)> = vec![("empty", Vec::new()), ("one byte", vec![b'q']), ("many blocks", compressible(900_000)), ("a run across blocks", std::iter::repeat_n(b'r', 400_000).collect()), ("incompressible", common::incompressible(700_000, 0x51f3))];

    for (label, body) in &bodies {
        for level in [1u8, 5, 9] {
            let one = packed_at(body, level, 1);
            let two = [one.clone(), one.clone(), one.clone()].concat();

            for (shape, packed) in [("one stream", &one), ("three streams", &two)] {
                let (want, error) = read_on(packed, 1);
                assert!(error.is_none(), "{label}/{level}/{shape}: one thread failed: {error:?}");
                let expected = if shape == "one stream" { body.clone() } else { [body.clone(), body.clone(), body.clone()].concat() };
                assert_eq!(want, expected, "{label}/{level}/{shape}: one thread gave the wrong bytes");

                for threads in [2usize, 3, 8, 16] {
                    let (found, error) = read_on(packed, threads);
                    assert!(error.is_none(), "{label}/{level}/{shape}/{threads}: {error:?}");
                    assert_eq!(found, want, "{label}/{level}/{shape}: {threads} threads disagree with one");
                }
            }
        }
    }
}

#[test]
fn a_damaged_bzip2_stream_fails_the_same_way_however_many_threads_decode() {
    let body = compressible(900_000);
    let whole = packed_at(&body, 1, 1);

    let mut cases: Vec<(String, Vec<u8>)> = Vec::new();

    for cut in [whole.len() / 3, whole.len() / 2, whole.len() - 1] {
        cases.push((format!("truncated to {cut}"), whole[..cut].to_vec()));
    }

    for spot in [whole.len() / 4, whole.len() / 2, whole.len() * 3 / 4] {
        let mut hurt = whole.clone();
        hurt[spot] ^= 0x40;
        cases.push((format!("byte {spot} flipped"), hurt));
    }

    let mut footer = whole.clone();
    let end = footer.len();
    footer[end - 5] ^= 0x10;
    cases.push(("stream checksum changed".into(), footer));

    for (label, packed) in &cases {
        let (want, error) = read_on(packed, 1);

        for threads in [2usize, 3, 8] {
            let (found, found_error) = read_on(packed, threads);
            assert_eq!(found_error.is_some(), error.is_some(), "{label}: {threads} threads disagree on whether it fails");
            assert_eq!(found, want, "{label}: {threads} threads handed out different bytes before the end");
            assert_eq!(found_error, error, "{label}: {threads} threads gave a different error");
        }
    }
}
