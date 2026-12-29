mod common;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{TempDir, call_heavy, compressible, have, incompressible, machine_code, pseudo_random, shapes, skip, snapshot, write_shape};
use ttarchive::codecs::deflate::{DeflateEncoder, Variant, compress, compress_chunk_variant, compress_variant, inflate::decompress_variant};
use ttarchive::codecs::{Encoder, lzma};
use ttarchive::{Archive, Error, Filter, Level, Method};

const NEW: [Method; 4] = [Method::Deflate64, Method::Lzma, Method::Xz, Method::Zstd];

const LEVELS: [Level; 3] = [Level::Fast, Level::Default, Level::Best];

const FILTERS: [(Filter, &str); 9] = [(Filter::X86, "BCJ"), (Filter::PowerPc, "PPC"), (Filter::Ia64, "IA64"), (Filter::Arm, "ARM"), (Filter::ArmThumb, "ARMT"), (Filter::Sparc, "SPARC"), (Filter::Arm64, "ARM64"), (Filter::RiscV, "RISCV"), (Filter::Delta(4), "Delta")];

type SevenZCase = (Option<Method>, Option<(Filter, &'static str)>, Level);

fn run(dir: &Path, tool: &str, args: &[&str]) -> (bool, String) {
    let output = Command::new(common::resolve(tool)).args(args).current_dir(dir).output().unwrap_or_else(|e| panic!("failed to run {tool}: {e}"));
    let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&output.stderr));
    (output.status.success(), text)
}

fn methods_of(archive: &Path) -> Vec<(String, u64, u16)> {
    let entries = Archive::new(archive).entries().unwrap_or_else(|e| panic!("{}: {e}", archive.display()));
    entries.into_iter().filter(|entry| entry.size > 0).map(|entry| (entry.name.clone(), entry.size, entry.zip().unwrap().effective_method_code())).collect()
}

fn mixed(dir: &TempDir) -> PathBuf {
    dir.write("src/small.txt", compressible(60_000));
    dir.write("src/code.bin", machine_code());
    dir.write("src/noise.bin", pseudo_random(40_000, 12));
    dir.write("src/empty.txt", b"");
    dir.write("src/tiny.txt", b"a few bytes");
    dir.write("src/large.bin", large());
    dir.join("src")
}

fn large() -> Vec<u8> { [compressible(3_000_000), call_heavy(3_000_000), pseudo_random(500_000, 5), compressible(2_500_000)].concat() }

fn deflate64_streams(data: &[u8], level: Level) -> Vec<(&'static str, Vec<u8>)> {
    let mut streamed = Vec::new();
    let mut encoder = Box::new(DeflateEncoder::with_variant(&mut streamed, level, Variant::Deflate64));
    for piece in data.chunks(7_001) {
        encoder.write_all(piece).unwrap();
    }
    let counted = encoder.finish().unwrap();
    assert_eq!(counted, streamed.len() as u64, "{level:?}: the encoder miscounts what it wrote");

    let mut chunked = Vec::new();
    let mut start = 0;
    loop {
        let end = (start + 100_003).min(data.len());
        chunked.extend_from_slice(&compress_chunk_variant(&data[..end], start, level, end == data.len(), Variant::Deflate64));
        start = end;
        if start == data.len() {
            break;
        }
    }

    vec![("whole", compress_variant(data, level, Variant::Deflate64)), ("streamed", streamed), ("chunked", chunked)]
}

#[test]
fn deflate64_round_trips_at_every_length_and_distance_boundary() {
    let mut cases: Vec<(String, Vec<u8>)> = vec![("empty".into(), Vec::new()), ("one".into(), vec![7])];
    for run in [257usize, 258, 259, 260, 513, 32_768, 65_534, 65_535, 65_536, 65_537, 65_538, 65_539, 131_073, 400_000] {
        cases.push((format!("run of {run}"), [&b"x"[..], &vec![b'a'; run], b"y"].concat()));
    }
    for distance in [32_767usize, 32_768, 32_769, 49_152, 49_153, 65_534, 65_535, 65_536, 65_537] {
        for len in [3usize, 40, 258, 259, 5_000] {
            let marker = incompressible(len, 91);
            let gap = incompressible(distance.saturating_sub(len), 17);
            cases.push((format!("{len} bytes at {distance}"), [&marker[..], &gap, &marker, b"end"].concat()));
        }
    }

    for (name, data) in &cases {
        for level in [Level::None, Level::Fast, Level::Default, Level::Best] {
            for (way, packed) in deflate64_streams(data, level) {
                let back = decompress_variant(&packed, data.len(), Variant::Deflate64).unwrap_or_else(|e| panic!("{name}, {level:?}, {way}: {e}"));
                assert!(back == *data, "{name}, {level:?}, {way}: the bytes changed");
            }
        }
    }
}

#[test]
fn deflate64_reaches_what_deflate_cannot() {
    let marker = incompressible(20_000, 3);

    for distance in [32_769usize, 50_000, 65_536] {
        let data = [&compressible(40_000)[..], &marker, &incompressible(distance - marker.len(), 8), &marker].concat();
        let narrow = compress(&data, Level::Default).len();
        for (way, packed) in deflate64_streams(&data, Level::Default) {
            assert!(packed.len() + 15_000 < narrow, "{way}: a repeat {distance} back was not found: {} against {narrow}", packed.len());
        }
    }

    let zeros = vec![0u8; 4_000_000];
    let (wide, narrow) = (compress_variant(&zeros, Level::Default, Variant::Deflate64).len(), compress(&zeros, Level::Default).len());
    assert!(wide * 5 < narrow, "runs over 258 bytes were not used: {wide} against {narrow}");
}

#[test]
fn every_new_method_round_trips_every_shape_at_every_level() {
    let dir = TempDir::new("written-shapes");
    for (index, shape) in shapes().iter().enumerate() {
        let source = write_shape(&dir, &format!("shape{index}"), shape);
        let want = snapshot(&source);

        for method in NEW {
            for level in LEVELS {
                let tag = format!("{index}-{}-{level:?}", method.code());
                let archive = dir.join(format!("{tag}.zip"));
                Archive::new(&archive).set_method(method).set_level(level).create_from([&source]).unwrap_or_else(|e| panic!("{}, {method:?}, {level:?}: {e}", shape.name));

                let out = dir.join(format!("out-{tag}"));
                Archive::new(&archive).set_strip_root(true).extract_to(&out).unwrap_or_else(|e| panic!("{}, {method:?}, {level:?}: {e}", shape.name));
                assert!(snapshot(&out) == want, "{}, {method:?}, {level:?}: the files changed", shape.name);

                std::fs::remove_dir_all(&out).unwrap();
                std::fs::remove_file(&archive).unwrap();
            }
        }
    }
}

#[test]
fn small_and_large_entries_record_the_method_asked_for() {
    let dir = TempDir::new("written-codes");
    let source = mixed(&dir);

    for method in NEW {
        let archive = dir.join(format!("{}.zip", method.code()));
        Archive::new(&archive).set_method(method).create_from([&source]).unwrap();

        for (name, size, code) in methods_of(&archive) {
            let stored = name.ends_with("noise.bin") || name.ends_with("tiny.txt");
            if !stored {
                assert_eq!(code, method.code(), "{method:?}: {name}, {size} bytes");
            }
        }
    }
}

#[test]
fn a_zip_is_the_same_bytes_on_any_number_of_threads() {
    let dir = TempDir::new("written-threads");
    let source = mixed(&dir);

    for method in NEW {
        for level in LEVELS {
            let archives: Vec<Vec<u8>> = [Some(1), Some(2), Some(3), None]
                .into_iter()
                .map(|threads| {
                    let archive = dir.join("t.zip");
                    Archive::new(&archive).set_method(method).set_level(level).set_threads(threads).create_from([&source]).unwrap();
                    std::fs::read(&archive).unwrap()
                })
                .collect();
            assert!(archives.windows(2).all(|pair| pair[0] == pair[1]), "{method:?}, {level:?}: the archive depends on the threads");
        }
    }
}

#[test]
fn an_lzma_entry_declares_its_end_marker_in_both_headers() {
    let dir = TempDir::new("written-lzma-flag");
    let source = mixed(&dir);

    for (method, level, wanted) in [(Method::Lzma, Level::Best, 2u16), (Method::Lzma, Level::Fast, 2), (Method::Xz, Level::Best, 0), (Method::Zstd, Level::Fast, 0)] {
        let archive = dir.join("f.zip");
        Archive::new(&archive).set_method(method).set_level(level).create_from([&source]).unwrap();
        let bytes = std::fs::read(&archive).unwrap();
        let end = bytes.len() - 22;
        let mut at = u32::from_le_bytes(bytes[end + 16..end + 20].try_into().unwrap()) as usize;
        let half = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        let mut seen = 0;

        while bytes[at..].starts_with(b"PK\x01\x02") {
            let local = u32::from_le_bytes(bytes[at + 42..at + 46].try_into().unwrap()) as usize;
            let expected = if half(at + 10) == method.code() { wanted } else { 0 };
            assert_eq!(half(at + 8) & 0b110, expected, "{method:?}, {level:?}: central header");
            assert_eq!(half(local + 6) & 0b110, expected, "{method:?}, {level:?}: local header");

            if half(at + 10) == Method::Lzma.code() {
                let data = local + 30 + half(local + 26) as usize + half(local + 28) as usize;
                assert_eq!(half(data + 2), 5, "the property size of an LZMA entry is always five");
                let packed = u32::from_le_bytes(bytes[at + 20..at + 24].try_into().unwrap()) as usize;
                let plain = u32::from_le_bytes(bytes[at + 24..at + 28].try_into().unwrap()) as usize;
                let unsized_read = lzma::decompress(&bytes[data..data + packed], None).unwrap();
                assert_eq!(unsized_read.len(), plain, "the marker did not end the stream");
                seen += 1;
            }
            at += 46 + half(at + 28) as usize + half(at + 30) as usize + half(at + 32) as usize;
        }
        assert!(method != Method::Lzma || seen >= 3, "too few LZMA entries were checked: {seen}");
    }
}

#[test]
fn every_new_method_works_encrypted_and_split() {
    let dir = TempDir::new("written-sealed");
    let source = mixed(&dir);
    let want = snapshot(&source);

    for method in NEW {
        for scheme in [ttarchive::EncryptionMethod::Aes256, ttarchive::EncryptionMethod::ZipCrypto] {
            for volume in [None, Some(64 << 10)] {
                let tag = format!("{}-{scheme:?}-{}", method.code(), volume.is_some());
                let archive = dir.join(format!("{tag}/a.zip"));
                std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
                let mut builder = Archive::new(&archive).set_method(method).set_password("pw").set_encryption(scheme);
                if let Some(bytes) = volume {
                    builder = builder.set_volume_size(bytes);
                }
                builder.create_from([&source]).unwrap_or_else(|e| panic!("{tag}: {e}"));

                let out = dir.join(format!("out-{tag}"));
                Archive::new(&archive).set_password("pw").set_strip_root(true).extract_to(&out).unwrap_or_else(|e| panic!("{tag}: {e}"));
                assert!(snapshot(&out) == want, "{tag}: the files changed");

                if have("7z") {
                    let (ok, text) = run(archive.parent().unwrap(), "7z", &["t", "-ppw", "a.zip"]);
                    assert!(ok, "{tag}: 7z refused it:\n{text}");
                }
            }
        }
    }
}

#[test]
fn other_tools_read_every_new_zip_method() {
    let dir = TempDir::new("written-tools");
    let source = mixed(&dir);
    let want = snapshot(&source);

    let python = |module: &str| have("python3") && Command::new("python3").args(["-I", "-c", &format!("import zipfile, {module}")]).output().is_ok_and(|out| out.status.success());

    for method in NEW {
        for level in LEVELS {
            let name = format!("{}-{level:?}.zip", method.code());
            Archive::new(dir.join(&name)).set_method(method).set_level(level).create_from([&source]).unwrap();

            let mut readers: Vec<(&str, Vec<String>)> = Vec::new();
            if have("7z") {
                readers.push(("7z", vec!["x".into(), "-y".into(), "-oOUT".into(), name.clone()]));
            }
            if have("bsdtar") && method != Method::Deflate64 {
                readers.push(("bsdtar", vec!["-xf".into(), name.clone(), "-C".into(), "OUT".into()]));
            }
            if method == Method::Deflate64 && have("unzip") {
                readers.push(("unzip", vec!["-qq".into(), name.clone(), "-d".into(), "OUT".into()]));
            }
            if (method == Method::Lzma && python("lzma")) || (method == Method::Zstd && python("compression.zstd")) {
                readers.push(("python3", vec!["-I".into(), "-m".into(), "zipfile".into(), "-e".into(), name.clone(), "OUT".into()]));
            }
            if readers.is_empty() {
                skip("a reader for the new ZIP methods");
            }

            for (tool, args) in readers {
                let out = format!("out-{tool}-{}-{level:?}", method.code());
                std::fs::create_dir_all(dir.join(&out)).unwrap();
                let args: Vec<String> = args.into_iter().map(|arg| arg.replace("OUT", &out)).collect();
                let (ok, text) = run(dir.path(), tool, &args.iter().map(String::as_str).collect::<Vec<_>>());
                assert!(ok, "{tool} refused {method:?} at {level:?}:\n{text}");
                assert!(snapshot(&dir.join(&out).join("src")) == want, "{tool}: {method:?} at {level:?} came out different");
            }
        }
    }
}

#[test]
fn we_read_the_new_zip_methods_as_7zip_writes_them() {
    if !have("7z") {
        return skip("7z");
    }
    let dir = TempDir::new("written-theirs");
    let source = mixed(&dir);
    let want = snapshot(&source);

    for method in ["LZMA", "Deflate64", "XZ"] {
        let name = format!("{method}.zip");
        let (ok, text) = run(dir.path(), "7z", &["a", "-tzip", &format!("-mm={method}"), &name, "src"]);
        assert!(ok, "7z could not write {method}:\n{text}");

        let out = dir.join(format!("out-{method}"));
        Archive::new(dir.join(&name)).set_strip_root(true).extract_to(&out).unwrap_or_else(|e| panic!("{method}: {e}"));
        assert!(snapshot(&out) == want, "{method}: the files changed");
    }
}

#[test]
fn seven_zip_reads_every_new_coder_and_filter() {
    let dir = TempDir::new("written-7z");
    let source = mixed(&dir);
    let want = snapshot(&source);

    let mut cases: Vec<SevenZCase> = Vec::new();
    for method in [Method::Lzma, Method::Deflate64] {
        cases.extend(LEVELS.map(|level| (Some(method), None, level)));
        cases.push((Some(method), Some(FILTERS[0]), Level::Default));
    }
    cases.extend(FILTERS.map(|filter| (None, Some(filter), Level::Fast)));
    cases.extend([Method::Store, Method::Deflate, Method::Bzip2, Method::Ppmd].map(|method| (Some(method), Some(FILTERS[8]), Level::Fast)));
    cases.push((None, Some((Filter::Delta(1), "Delta")), Level::Default));
    cases.push((None, Some((Filter::Delta(256), "Delta")), Level::Default));
    cases.push((None, Some(FILTERS[0]), Level::None));

    for (index, (method, filter, level)) in cases.into_iter().enumerate() {
        for password in [None, Some("pw")] {
            let label = format!("{method:?}, {filter:?}, {level:?}, password {}", password.is_some());
            let name = format!("{index}-{}.7z", password.is_some());

            let archives: Vec<Vec<u8>> = [Some(1), None]
                .into_iter()
                .map(|threads| {
                    let mut builder = Archive::new(dir.join(&name)).set_level(level).set_threads(threads);
                    if let Some(method) = method {
                        builder = builder.set_method(method);
                    }
                    if let Some((filter, _)) = filter {
                        builder = builder.set_filter(filter);
                    }
                    if let Some(password) = password {
                        builder = builder.set_password(password);
                    }
                    builder.create_from([&source]).unwrap_or_else(|e| panic!("{label}: {e}"));
                    std::fs::read(dir.join(&name)).unwrap()
                })
                .collect();
            assert!(password.is_some() || archives[0] == archives[1], "{label}: the archive depends on the threads");

            let out = dir.join("out");
            Archive::new(dir.join(&name)).set_password(password.unwrap_or("")).set_strip_root(true).extract_to(&out).unwrap_or_else(|e| panic!("{label}: {e}"));
            assert!(snapshot(&out) == want, "{label}: the files changed");
            std::fs::remove_dir_all(&out).unwrap();

            if have("7z") {
                let (ok, text) = run(dir.path(), "7z", &["t", "-ppw", &name]);
                assert!(ok, "{label}: 7z refused it:\n{text}");
                let (_, listing) = run(dir.path(), "7z", &["l", "-slt", "-ppw", &name]);
                for wanted in [
                    filter.map(|(_, name)| name),
                    method.filter(|_| level != Level::None).map(|method| {
                        if method == Method::Lzma {
                            "LZMA:"
                        } else if method == Method::Deflate64 {
                            "Deflate64"
                        } else {
                            ""
                        }
                    }),
                ]
                .into_iter()
                .flatten()
                {
                    assert!(listing.contains(wanted), "{label}: 7z does not name {wanted}:\n{listing}");
                }
            }
        }
    }
}

fn calls_to_shared_targets(len: usize) -> Vec<u8> {
    let picks = pseudo_random(len, 77);
    let mut out = Vec::with_capacity(len + 16);
    for pair in picks.as_chunks::<2>().0 {
        if out.len() >= len {
            break;
        }
        out.extend_from_slice(&[0x55, 0x48, 0x89, 0xE5, pair[0] & 7, 0xE8]);
        let target = 0x40_0000 + u32::from(pair[1] & 63) * 0x1230;
        out.extend_from_slice(&target.wrapping_sub(out.len() as u32 + 4).to_le_bytes());
    }
    out
}

#[test]
fn a_branch_filter_shrinks_machine_code() {
    let dir = TempDir::new("written-filter-gain");
    dir.write("calls.bin", calls_to_shared_targets(9_000_000));

    let size = |name: &str, filter: Option<Filter>| {
        let archive = dir.join(name);
        let mut builder = Archive::new(&archive);
        if let Some(filter) = filter {
            builder = builder.set_filter(filter);
        }
        builder.create_from([dir.join("calls.bin")]).unwrap();
        std::fs::metadata(&archive).unwrap().len()
    };

    let (plain, filtered) = (size("plain.7z", None), size("x86.7z", Some(Filter::X86)));
    assert!(filtered * 3 < plain * 2, "the x86 filter did not help code made of calls: {filtered} against {plain}");
}

#[test]
fn a_filter_no_format_can_record_is_refused_before_anything_is_written() {
    let dir = TempDir::new("written-filter-refused");
    let source = dir.write("a.txt", compressible(10_000));

    let cases = [("a.zip", Filter::X86), ("a.tar", Filter::X86), ("a.tar.xz", Filter::Delta(4)), ("a.7z", Filter::Delta(0)), ("a.7z", Filter::Delta(257)), ("a.7z", Filter::Delta(u16::MAX))];
    for (name, filter) in cases {
        let archive = dir.write(name, b"kept");
        let error = Archive::new(&archive).set_filter(filter).create_from([&source]).expect_err("the filter should be refused");
        assert!(matches!(error, Error::Unsupported(_)), "{name}, {filter:?}: {error}");
        assert_eq!(std::fs::read(&archive).unwrap(), b"kept", "{name}, {filter:?}: the file that was there is gone");
    }
}

#[test]
fn a_repetitive_file_is_not_slow_to_pack_as_deflate64() {
    let mut data = compressible(12_000_000);
    data.extend(vec![0u8; 12_000_000]);
    data.extend(common::two_symbol(2_000_000, 3));
    for level in LEVELS {
        let started = std::time::Instant::now();
        let packed = compress_variant(&data, level, Variant::Deflate64);
        let limit = if cfg!(debug_assertions) { 120 } else { 6 };
        assert!(started.elapsed().as_secs() < limit, "{level:?} took {:?}", started.elapsed());
        assert!(decompress_variant(&packed, data.len(), Variant::Deflate64).unwrap() == data, "{level:?}");
    }
}
