mod common;

use ttarchive::codecs::lzma::{self, Properties, lzma2};
use ttarchive::codecs::lzip;
use ttarchive::{Error, Level};

const HEADER: usize = 13;
const UNKNOWN: u64 = u64::MAX;

/// A `.lzma` stream that declares its size and stops there, with no marker.
fn sized(data: &[u8]) -> Vec<u8> {
    let stream = lzma::alone::compress(data, 16).unwrap();
    assert_eq!(u64::from_le_bytes(stream[5..HEADER].try_into().unwrap()), data.len() as u64, "the one shot writes the size it compressed");
    stream
}

/// A `.lzma` stream that leaves its size open and closes with an end marker.
fn marked(data: &[u8]) -> Vec<u8> {
    let mut writer = lzma::alone::Writer::new(Vec::new(), 16, Level::Default).unwrap();
    writer.push(data).unwrap();
    let stream = writer.finish().unwrap();
    assert_eq!(u64::from_le_bytes(stream[5..HEADER].try_into().unwrap()), UNKNOWN, "the streaming writer cannot know the size up front");
    stream
}

fn declaring(mut stream: Vec<u8>, size: u64) -> Vec<u8> {
    stream[5..HEADER].copy_from_slice(&size.to_le_bytes());
    stream
}

fn refusal(what: &str, stream: &[u8]) -> String {
    match lzma::alone::decompress(stream, 0) {
        Err(Error::Malformed { detail, .. }) => detail,
        Err(other) => panic!("{what}: expected a malformed-stream error, got {other}"),
        Ok(out) => panic!("{what}: should be refused, but decoded to {} bytes", out.len()),
    }
}

#[test]
fn an_end_marker_may_follow_a_declared_size_but_not_come_before_it() {
    let data = common::compressible(60_000);
    let stream = marked(&data);
    assert!(lzma::alone::decompress(&stream, 0).unwrap() == data);

    let exact = declaring(stream.clone(), data.len() as u64);
    assert!(lzma::alone::decompress(&exact, 0).unwrap() == data, "a marker after the declared size is how the LZMA SDK closes a stream when asked to");

    for more in [1u64, 1_000, 1 << 40] {
        let detail = refusal("a marker ahead of the declared size", &declaring(stream.clone(), data.len() as u64 + more));
        assert!(detail.contains("short of the"), "{detail}");
    }
}

#[test]
fn a_stream_holding_more_than_its_declared_size_is_not_quietly_cut_there() {
    let data = common::compressible(60_000);

    for (shape, stream) in [("closed by a marker", marked(&data)), ("closed by its size", sized(&data))] {
        for less in [1u64, 7, 30_000, 60_000] {
            let short = declaring(stream.clone(), data.len() as u64 - less);
            let detail = refusal(shape, &short);
            assert!(detail.contains("more data than the size") || detail.contains("past the size"), "{shape}, {less} bytes short: {detail}");
        }
    }
}

#[test]
fn a_sized_stream_that_stops_at_its_size_still_decodes() {
    for len in [0usize, 1, 2, 300, 65_536, 65_537, 200_000] {
        let data = common::pseudo_random(len / 2, 7).into_iter().chain(common::compressible(len - len / 2)).collect::<Vec<u8>>();
        assert!(lzma::alone::decompress(&sized(&data), 0).unwrap() == data, "{len} bytes, closed by size");
        assert!(lzma::alone::decompress(&marked(&data), 0).unwrap() == data, "{len} bytes, closed by a marker");
    }
}

#[test]
fn an_end_marker_has_to_sit_where_the_encoded_data_ends() {
    let data = common::compressible(20_000);
    let stream = marked(&data);

    for back in 1..=4 {
        let at = stream.len() - back;
        for bit in 0..8 {
            let mut bent = stream.clone();
            bent[at] ^= 1 << bit;
            assert!(lzma::alone::decompress(&bent, 0).is_err(), "bit {bit} of the byte {back} from the end can be flipped unnoticed");
        }
    }
}

#[test]
fn an_entry_in_zip_framing_is_held_to_the_size_the_archive_records() {
    let data = common::compressible(40_000);
    let stream = marked(&data);

    let mut entry = vec![9, 20, 5, 0];
    entry.extend_from_slice(&stream[..5]);
    entry.extend_from_slice(&stream[HEADER..]);

    assert!(lzma::decompress(&entry, Some(data.len() as u64)).unwrap() == data);
    assert!(lzma::decompress(&entry, None).unwrap() == data);
    assert!(lzma::decompress(&entry, Some(data.len() as u64 - 1)).is_err(), "an entry recorded one byte shorter than its data");
    assert!(lzma::decompress(&entry, Some(data.len() as u64 + 1)).is_err(), "an entry recorded one byte longer than its data");
}

#[test]
fn every_range_coded_stream_must_open_with_a_zero_byte() {
    let data = common::compressible(5_000);

    let mut alone = sized(&data);
    assert_eq!(alone[HEADER], 0);
    alone[HEADER] = 0x80;
    assert!(refusal("a .lzma stream", &alone).contains("zero byte"));

    let properties = Properties { lc: 3, lp: 0, pb: 2, dict_size: 1 << 16 };
    let mut chunked = lzma2::compress(&data, properties, 16).unwrap();
    assert!(chunked[0] >= 0xE0, "the first chunk carries properties, so its data starts at byte 6");
    assert_eq!(chunked[6], 0);
    chunked[6] = 0x01;
    let error = lzma2::decompress(&chunked, lzma2::dictionary_code(properties.dict_size), 0).expect_err("an lzma2 chunk");
    assert!(error.to_string().contains("zero byte"), "{error}");

    let mut member = lzip::compress_at(&data, 16, Level::Default).unwrap();
    assert_eq!(member[6], 0);
    member[6] = 0x40;
    let error = lzip::decompress(&member, 0).expect_err("an lzip member");
    assert!(error.to_string().contains("zero byte"), "{error}");
}
