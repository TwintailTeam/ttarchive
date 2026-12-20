mod common;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use common::{TempDir, compressible, have, pseudo_random, skip};
use ttarchive::codecs::ppmd;
use ttarchive::sevenz::SevenZReader;
use ttarchive::utils::crc32;
use ttarchive::utils::limits::{MAX_CODEC_MEMORY, PREALLOC_MAX, codec_memory, prealloc, zeroed};
use ttarchive::{Archive, Error};

fn legacy(name: &str) -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/methods/legacy").join(name) }

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> { haystack.windows(needle.len()).position(|w| w == needle) }

fn plain_header_ppmd(dir: &TempDir) -> PathBuf {
    dir.write("src/prose.txt", compressible(20_000));
    dir.write("src/noise.bin", pseudo_random(6_000, 3));

    let output = Command::new(common::resolve("7z")).args(["a", "-mhc=off", "-m0=PPMd", "ppmd.7z", "src"]).current_dir(dir.path()).output().expect("7z");
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    dir.join("ppmd.7z")
}

fn claim_memory(archive: &Path, mem_size: u32) -> Vec<u8> {
    let reader = SevenZReader::open(archive).unwrap();
    let properties = reader.header().streams.folders[0].coders[0].properties.clone();
    assert_eq!(properties.len(), 5, "a PPMd coder carries five property bytes");

    let mut bytes = fs::read(archive).unwrap();
    let header_at = 32 + u64::from_le_bytes(bytes[12..20].try_into().unwrap()) as usize;
    let header_len = u64::from_le_bytes(bytes[20..28].try_into().unwrap()) as usize;

    let mut coder = vec![0x03, 0x04, 0x01, 0x05];
    coder.extend_from_slice(&properties);
    let at = header_at + find(&bytes[header_at..header_at + header_len], &coder).expect("the PPMd coder in a plain header");

    bytes[at + 5..at + 9].copy_from_slice(&mem_size.to_le_bytes());

    let digest = crc32::checksum(&bytes[header_at..header_at + header_len]);
    bytes[28..32].copy_from_slice(&digest.to_le_bytes());
    let start = crc32::checksum(&bytes[12..32]);
    bytes[8..12].copy_from_slice(&start.to_le_bytes());
    bytes
}

#[test]
fn a_declared_size_never_buys_more_than_the_preallocation_ceiling() {
    assert_eq!(prealloc(0), 0);
    assert_eq!(prealloc(4_096), 4_096);
    assert_eq!(prealloc(PREALLOC_MAX as u64), PREALLOC_MAX);
    assert_eq!(prealloc(u32::MAX as u64), PREALLOC_MAX);
    assert_eq!(prealloc(u64::MAX), PREALLOC_MAX);
}

#[test]
fn codec_memory_past_the_ceiling_is_refused_as_unsupported() {
    assert_eq!(codec_memory(MAX_CODEC_MEMORY, "test").unwrap(), MAX_CODEC_MEMORY as usize);

    for declared in [MAX_CODEC_MEMORY + 1, u32::MAX - 3, u32::MAX] {
        let error = codec_memory(declared, "test").unwrap_err();
        assert!(error.is_unsupported(), "{declared}: {error}");
    }
}

#[test]
fn an_allocation_the_machine_cannot_make_is_an_error_rather_than_an_abort() {
    // Half the address space is out of reach where pointers are 64 bits wide.
    // A 32-bit process may well be given it, so there a second half is asked
    // for while the first is held, and the two together cannot be had.
    let error = match zeroed(usize::MAX / 2) {
        Err(error) => error,
        Ok(_held) => zeroed(usize::MAX / 2).map(|granted| granted.len()).unwrap_err(),
    };
    assert!(matches!(error, Error::Malformed { .. }), "{error}");
    assert!(matches!(zeroed(usize::MAX), Err(Error::Malformed { .. })));

    assert_eq!(zeroed(64).unwrap(), vec![0u8; 64]);
}

#[test]
fn a_ppmd_coder_asking_for_more_than_it_may_have_is_refused_before_anything_is_allocated() {
    use std::io::Read;
    use ttarchive::utils::limits::MemoryLimit;

    let stream = [0u8; 64];

    // The format's own ceiling is a few bytes short of 4 GiB, and a coder
    // past it is refused outright.
    let error = ppmd::h::Reader::new(&stream[..], 1_000, 6, u32::MAX).err().expect("refused");
    assert!(error.is_unsupported(), "{error}");
    let mut properties = vec![6u8];
    properties.extend_from_slice(&u32::MAX.to_le_bytes());
    let error = ppmd::h::from_properties(&stream[..], &properties, 1_000).err().expect("refused");
    assert!(error.is_unsupported(), "{error}");

    // Below that it is the caller's limit that decides, at the first read.
    for mem_size in [MAX_CODEC_MEMORY + 1, ppmd::h::MAX_MEM_SIZE] {
        let started = Instant::now();
        let mut reader = ppmd::h::Reader::new(&stream[..], 1_000, 6, mem_size).expect("the format allows it").within(MemoryLimit::default());
        let error = Error::from(reader.read(&mut [0u8; 16]).expect_err("over the limit"));
        assert!(matches!(error, Error::MemoryLimit { needed, limit: 0x4000_0000, .. } if needed == mem_size as u64), "{mem_size}: {error}");
        assert!(started.elapsed() < Duration::from_millis(50), "refusing took {:?}, as if it had allocated first", started.elapsed());
    }
}

#[test]
fn a_real_archive_rewritten_to_claim_four_gigabytes_fails_cleanly() {
    if !have("7z") {
        return skip("7z");
    }

    let dir = TempDir::new("mal-ppmd-archive");
    let archive = plain_header_ppmd(&dir);
    Archive::new(&archive).extract_to(dir.join("honest")).expect("the untouched archive extracts");

    let bomb = dir.join("bomb.7z");
    fs::write(&bomb, claim_memory(&archive, u32::MAX)).unwrap();

    let reader = SevenZReader::open(&bomb).expect("the rewritten header still parses");
    assert_eq!(&reader.header().streams.folders[0].coders[0].properties[1..5], &u32::MAX.to_le_bytes());

    let started = Instant::now();
    let error = Archive::new(&bomb).extract_to(dir.join("out")).expect_err("four gigabytes is refused");
    assert!(matches!(error, ttarchive::Error::MemoryLimit { needed: 0xFFFF_FFFF, limit: 0x4000_0000, .. }), "{error}");
    assert!(started.elapsed() < Duration::from_secs(1), "refusing took {:?}", started.elapsed());
}

#[test]
fn a_zip_entry_that_lies_about_its_size_fails_instead_of_reserving_what_it_claims() {
    let dir = TempDir::new("mal-zip-size");

    for name in ["shrink.zip", "reduce.zip", "implode.zip"] {
        let mut bytes = fs::read(legacy(name)).unwrap();

        let central = find(&bytes, &[0x50, 0x4b, 0x01, 0x02]).expect("a central directory entry");
        bytes[central + 24..central + 28].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        let local = find(&bytes, &[0x50, 0x4b, 0x03, 0x04]).expect("a local header");
        bytes[local + 22..local + 26].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());

        let path = dir.join(format!("lying-{name}"));
        fs::write(&path, &bytes).unwrap();

        let started = Instant::now();
        let result = Archive::new(&path).extract_to(dir.join(format!("out-{name}")));
        assert!(result.is_err(), "{name}: an entry four gigabytes short of its own claim must not extract");
        assert!(started.elapsed() < Duration::from_secs(5), "{name}: took {:?}", started.elapsed());
    }
}

fn zip_claiming(name: &str, method: u16, packed: &[u8], crc: u32, claimed: u32) -> Vec<u8> {
    let mut local = Vec::new();
    local.extend_from_slice(&0x0403_4b50u32.to_le_bytes());
    for field in [20u16, 0, method, 0, 0x21] {
        local.extend_from_slice(&field.to_le_bytes());
    }
    for field in [crc, packed.len() as u32, claimed] {
        local.extend_from_slice(&field.to_le_bytes());
    }
    local.extend_from_slice(&(name.len() as u16).to_le_bytes());
    local.extend_from_slice(&0u16.to_le_bytes());
    local.extend_from_slice(name.as_bytes());

    let mut central = Vec::new();
    central.extend_from_slice(&0x0201_4b50u32.to_le_bytes());
    for field in [20u16, 20, 0, method, 0, 0x21] {
        central.extend_from_slice(&field.to_le_bytes());
    }
    for field in [crc, packed.len() as u32, claimed] {
        central.extend_from_slice(&field.to_le_bytes());
    }
    for field in [name.len() as u16, 0, 0, 0, 0] {
        central.extend_from_slice(&field.to_le_bytes());
    }
    central.extend_from_slice(&0u32.to_le_bytes());
    central.extend_from_slice(&0u32.to_le_bytes());
    central.extend_from_slice(name.as_bytes());

    let mut out = local;
    out.extend_from_slice(packed);
    let directory_at = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
    for field in [0u16, 0, 1, 1] {
        out.extend_from_slice(&field.to_le_bytes());
    }
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&directory_at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn a_zip_entry_that_inflates_past_its_declared_size_stops_there_and_leaves_no_file() {
    let dir = TempDir::new("mal-zip-bomb");
    let zeros = vec![0u8; 16 << 20];
    let packed = ttarchive::codecs::deflate::compress::compress(&zeros, ttarchive::Level::Default);
    assert!(packed.len() < 64 << 10, "the payload should be a small bomb, not {} bytes", packed.len());

    let archive = dir.write("bomb.zip", zip_claiming("file", 8, &packed, crc32::checksum(&zeros), 10));
    let error = Archive::new(&archive).extract_to(dir.join("out")).expect_err("the entry claims 10 bytes");

    match error {
        Error::SizeMismatch { expected, found, .. } => {
            assert_eq!(expected, 10);
            assert!(found < 1 << 20, "decoding should stop within one buffer of the claim, not after {found} bytes");
        }
        other => panic!("expected a size mismatch, got {other}"),
    }
    assert!(!dir.join("out/file").exists(), "the half-written entry should not be left behind");
}

#[cfg(target_os = "linux")]
#[test]
fn none_of_the_malicious_inputs_raise_the_resident_set() {
    fn peak_kib() -> u64 {
        let status = fs::read_to_string("/proc/self/status").unwrap();
        status.lines().find_map(|l| l.strip_prefix("VmHWM:")).and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok()).unwrap_or(0)
    }

    let before = peak_kib();
    let stream = [0u8; 64];

    for _ in 0..16 {
        let _ = ppmd::h::Reader::new(&stream[..], 1_000, 6, u32::MAX);
        let _ = zeroed(usize::MAX / 2);
    }

    let dir = TempDir::new("mal-rss");
    for name in ["shrink.zip", "implode.zip"] {
        let mut bytes = fs::read(legacy(name)).unwrap();
        let central = find(&bytes, &[0x50, 0x4b, 0x01, 0x02]).unwrap();
        bytes[central + 24..central + 28].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
        let path = dir.join(name);
        fs::write(&path, &bytes).unwrap();
        let _ = Archive::new(&path).extract_to(dir.join("out"));
    }

    let grown = peak_kib().saturating_sub(before);
    assert!(grown < 64 * 1024, "malicious sizes raised the peak resident set by {} MiB", grown / 1024);
}

fn resident_peak_kib() -> u64 { fs::read_to_string("/proc/self/status").ok().and_then(|status| status.lines().find_map(|l| l.strip_prefix("VmHWM:")).and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())).unwrap_or(0) }

fn sparse_tar(dir: &TempDir, name: &str, attributes: &[(&str, &str)], body: &[u8]) -> PathBuf {
    use ttarchive::tar::header::{self, Format, Header, Kind};
    use ttarchive::tar::pax::{self, Attributes};

    let mut pax_attributes = Attributes::default();
    for (key, value) in attributes {
        pax_attributes.set(key, value.as_bytes().to_vec());
    }
    let payload = pax::encode(&pax_attributes);

    let mut out = Vec::new();
    out.extend(header::write(&Header { name: b"PaxHeaders/sparse.bin".to_vec(), mode: 0o644, size: payload.len() as u64, kind: Kind::PaxNext, format: Format::Pax, ..Header::default() }));
    out.extend(&payload);
    out.resize(out.len().div_ceil(512) * 512, 0);

    out.extend(header::write(&Header { name: b"sparse.bin".to_vec(), mode: 0o644, size: body.len() as u64, kind: Kind::Regular, format: Format::Pax, ..Header::default() }));
    out.extend(body);
    out.resize(out.len().div_ceil(512) * 512, 0);
    out.extend(vec![0u8; 1024]);

    let archive = dir.join(name);
    fs::write(&archive, &out).unwrap();
    archive
}

#[test]
fn a_sparse_entry_claiming_four_terabytes_of_holes_is_restored_as_holes_rather_than_held_in_memory() {
    let dir = TempDir::new("sparse-realsize");
    let archive = sparse_tar(&dir, "realsize.tar", &[("GNU.sparse.realsize", "4000000000000"), ("GNU.sparse.map", "0,4"), ("GNU.sparse.name", "sparse.bin"), ("size", "4")], b"data");

    let before = resident_peak_kib();
    match Archive::new(&archive).extract_to(dir.join("out")) {
        Ok(summary) => {
            assert_eq!((summary.files, summary.bytes), (1, 4_000_000_000_000));
            let restored = dir.join("out/sparse.bin");
            assert_eq!(fs::metadata(&restored).unwrap().len(), 4_000_000_000_000);

            use std::io::Read;
            let mut head = [0u8; 8];
            fs::File::open(&restored).unwrap().read_exact(&mut head).unwrap();
            assert_eq!(&head, b"data\0\0\0\0");

            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                assert!(fs::metadata(&restored).unwrap().blocks() < 1024, "the holes were written out as zeros");
            }
        }
        // A file system with no sparse files, or none this large, says so.
        Err(error) => assert!(matches!(error, ttarchive::Error::Io(_)), "{error}"),
    }
    assert!(resident_peak_kib().saturating_sub(before) < 64 * 1024, "the holes were held in memory");
}

#[test]
fn a_sparse_entry_claiming_four_terabytes_of_stored_bytes_is_refused_rather_than_aborting() {
    let dir = TempDir::new("sparse-stored");
    let archive = sparse_tar(&dir, "stored.tar", &[("GNU.sparse.major", "1"), ("GNU.sparse.minor", "0"), ("GNU.sparse.realsize", "16"), ("GNU.sparse.name", "sparse.bin"), ("size", "4000000000000")], b"data");

    let result = Archive::new(&archive).extract_to(dir.join("out"));
    assert!(result.is_err(), "a sparse entry claiming 4 TB of stored bytes should be refused, got {result:?}");

    let listed = Archive::new(&archive).entries();
    assert!(listed.is_ok() || listed.is_err(), "listing must return rather than abort");
}

#[cfg(unix)]
#[test]
fn a_zip_symlink_carrying_megabytes_of_target_is_refused_before_it_is_read() {
    let dir = TempDir::new("mal-zip-biglink");
    let zeros = vec![0u8; 16 << 20];
    let packed = ttarchive::codecs::deflate::compress::compress(&zeros, ttarchive::Level::Default);

    let mut bytes = zip_claiming("link", 8, &packed, crc32::checksum(&zeros), zeros.len() as u32);
    let central = find(&bytes, &[0x50, 0x4b, 0x01, 0x02]).expect("a central directory entry");
    bytes[central + 5] = 3;
    bytes[central + 38..central + 42].copy_from_slice(&(0o120777u32 << 16).to_le_bytes());

    let archive = dir.write("biglink.zip", bytes);
    assert!(Archive::new(&archive).entries().unwrap()[0].is_symlink(), "the crafted entry should read as a link");

    let error = Archive::new(&archive).extract_to(dir.join("out")).expect_err("no link target is 16 MiB long");
    assert!(matches!(error, Error::Malformed { .. }), "{error}");
}
