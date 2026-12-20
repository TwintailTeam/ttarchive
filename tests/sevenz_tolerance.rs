mod common;

use std::path::{Path, PathBuf};

use common::TempDir;
use ttarchive::Archive;
use ttarchive::sevenz::spec::{Codec, CoderId};

fn hostile(name: &str) -> PathBuf { Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/hostile").join(name) }

#[test]
fn a_folder_packed_with_a_coder_from_a_fork_does_not_hide_the_rest_of_the_archive() {
    // Two folders of one file each: ok.txt is stored, zstd.txt claims the
    // Zstandard coder of the 7-Zip ZS fork.
    let archive = hostile("one_unknown_coder.7z");

    let listed: Vec<(String, u64)> = Archive::new(&archive).entries().unwrap().into_iter().map(|entry| (entry.name, entry.size)).collect();
    assert_eq!(listed, [("ok.txt".to_owned(), 5), ("zstd.txt".to_owned(), 5)]);

    let dir = TempDir::new("7z-foreign-coder");

    let chosen = dir.join("chosen");
    let summary = Archive::new(&archive).set_selection(["ok.txt"]).extract_to(&chosen).unwrap();
    assert_eq!(summary.files, 1);
    assert_eq!(std::fs::read(chosen.join("ok.txt")).unwrap().len(), 5);

    let everything = dir.join("everything");
    let error = Archive::new(&archive).extract_to(&everything).expect_err("a folder nothing here can decode was extracted");
    assert!(error.is_unsupported() && error.to_string().contains("Zstandard"), "{error}");
    assert_eq!(std::fs::read(everything.join("ok.txt")).unwrap().len(), 5, "the folder that could be read was not");
    assert!(!everything.join("zstd.txt").exists(), "a file was left for the folder that could not be read");
}

#[test]
fn a_coder_nothing_knows_is_named_by_its_id() {
    let error = Codec::from_id(CoderId::new(&[0x7F, 0x01, 0xAB]).unwrap()).unwrap_err();
    assert!(error.is_unsupported() && error.to_string().contains("7F01AB"), "{error}");
    assert_eq!(Codec::recognise(CoderId::new(&[0x7F, 0x01, 0xAB]).unwrap()), Codec::Foreign);
    assert_eq!(Codec::recognise(CoderId::new(&[0x21]).unwrap()), Codec::Lzma2);
}

/// An archive of `count` one-byte files, each stored in a folder of its own.
fn many_folders(path: &Path, count: usize) {
    use ttarchive::sevenz::writer::{Item, Options, Packing, SevenZWriter};

    let out = std::io::BufWriter::new(std::fs::File::create(path).unwrap());
    let mut writer = SevenZWriter::new(out, Options { packing: Packing::Copy, block_size: Some(0), ..Options::default() }).unwrap();
    for index in 0..count {
        writer.add_file(&Item { name: format!("d{}/f{index}", index % 100), mtime: Some(1_700_000_000), mtime_nanos: 0, attributes: Some(0x20) }, &[index as u8]).unwrap();
    }
    writer.finish().unwrap();
}

/// Open the archive and read every entry through its own folder, then plan
/// an extraction of them all, which is everything short of writing files.
fn open_and_read_everything(archive: &Path, count: usize) -> std::time::Duration {
    use std::io::Read;

    let started = std::time::Instant::now();

    let reader = ttarchive::sevenz::SevenZReader::open(archive).unwrap();
    let locations = reader.locations().unwrap();
    assert_eq!(locations.len(), count);

    let mut byte = [0u8; 1];
    for location in &locations {
        reader.entry_reader(location).unwrap().read_exact(&mut byte).unwrap();
        assert_eq!(byte[0], location.file as u8);
    }

    let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let raise = cancelled.clone();
    let planned = Archive::new(archive).with_cancel(cancelled).on_progress(move |_| raise.store(true, std::sync::atomic::Ordering::SeqCst)).extract_to(archive.with_extension("out"));
    assert!(matches!(planned, Err(ttarchive::Error::Cancelled)), "{planned:?}");

    started.elapsed()
}

#[test]
fn an_archive_of_many_folders_opens_in_time_proportional_to_their_number() {
    let dir = TempDir::new("7z-many-folders");
    let (small, large) = (25_000, 200_000);

    let few = dir.join("few.7z");
    let many = dir.join("many.7z");
    many_folders(&few, small);
    many_folders(&many, large);

    // Warm the cache and the allocator, then take the better of two runs.
    open_and_read_everything(&few, small);
    let quick = (0..2).map(|_| open_and_read_everything(&few, small)).min().unwrap();
    let slow = (0..2).map(|_| open_and_read_everything(&many, large)).min().unwrap();
    eprintln!("{small} folders: {quick:?}; {large} folders: {slow:?}");

    // Eight times the folders should cost about eight times the work. Work
    // that grows with the square would cost sixty-four times.
    assert!(slow < quick * 24 + std::time::Duration::from_millis(250), "{small} folders took {quick:?} and {large} took {slow:?}");
}

/// A stand-in for a self-extractor's program: bytes that are not an archive,
/// with the 7z signature turning up in them where no archive starts.
fn stub(len: usize) -> Vec<u8> {
    let mut program = common::pseudo_random(len, 77);
    program[..2].copy_from_slice(b"MZ");
    for at in [64, len / 2, len - 40] {
        program[at..at + 6].copy_from_slice(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]);
    }
    program
}

#[test]
fn a_self_extracting_archive_is_found_behind_its_program() {
    let dir = TempDir::new("7z-sfx");
    dir.write("src/readme.txt", b"hello from behind a program");
    dir.write("src/data/prose.txt", common::compressible(150_000));
    dir.write("src/data/noise.bin", common::pseudo_random(60_000, 3));
    dir.write("src/empty.txt", b"");

    for (label, password) in [("plain", None), ("encrypted", Some("secret"))] {
        let archive = dir.join(format!("{label}.7z"));
        let mut create = Archive::new(&archive);
        if let Some(password) = password {
            create = create.set_password(password);
        }
        create.create_from([dir.join("src")]).unwrap();

        let mut program = stub(300_000);
        program.extend_from_slice(&std::fs::read(&archive).unwrap());
        let sfx = dir.write(format!("{label}-setup.exe"), &program);

        let open = |path: &Path| match password {
            Some(password) => Archive::new(path).set_password(password),
            None => Archive::new(path),
        };

        let wanted: Vec<(String, u64)> = open(&archive).entries().unwrap().into_iter().map(|e| (e.name, e.size)).collect();
        let found: Vec<(String, u64)> = open(&sfx).entries().unwrap_or_else(|e| panic!("{label}: {e}")).into_iter().map(|e| (e.name, e.size)).collect();
        assert_eq!(found, wanted, "{label}: recognised by its contents alone");

        for (way, typed) in [("guessed", false), ("named", true)] {
            let out = dir.join(format!("out-{label}-{way}"));
            let extract = if typed { open(&sfx).set_type(ttarchive::ArchiveType::SevenZ) } else { open(&sfx) };
            let summary = extract.extract_to(&out).unwrap_or_else(|e| panic!("{label}, {way}: {e}"));
            assert_eq!(summary.files, 4, "{label}, {way}");
            assert_eq!(common::snapshot(&out.join("src")), common::snapshot(&dir.join("src")), "{label}, {way}");
        }

        if common::have("7zz") {
            let mut test = std::process::Command::new("7zz");
            test.arg("t").arg(format!("-p{}", password.unwrap_or("none"))).arg(&sfx);
            assert!(test.output().unwrap().status.success(), "{label}: 7zz does not read the self-extractor this test built");
        }
    }
}

#[test]
fn an_archive_too_far_into_a_file_or_only_a_signature_is_not_found() {
    let dir = TempDir::new("7z-sfx-not");
    dir.write("src/a.txt", b"alpha");
    let archive = dir.join("a.7z");
    Archive::new(&archive).create_from([dir.join("src")]).unwrap();

    let mut far = stub((1 << 23) + 4096);
    far.extend_from_slice(&std::fs::read(&archive).unwrap());
    let far = dir.write("far.bin", far);
    assert!(matches!(Archive::new(&far).entries(), Err(ttarchive::Error::UnknownFormat { .. })), "an archive past the first eight mebibytes was gone looking for");
    assert!(Archive::new(&far).set_type(ttarchive::ArchiveType::SevenZ).entries().is_err());

    let decoys = dir.write("decoys.bin", stub(200_000));
    assert!(matches!(Archive::new(&decoys).entries(), Err(ttarchive::Error::UnknownFormat { .. })), "six bytes were taken for an archive");

    // A signature whose start header checks out but points past the end of
    // the file is no archive either.
    let mut cut = stub(50_000);
    let whole = std::fs::read(&archive).unwrap();
    cut.extend_from_slice(&whole[..whole.len() - 10]);
    let cut = dir.write("cut.bin", cut);
    assert!(Archive::new(&cut).set_type(ttarchive::ArchiveType::SevenZ).entries().is_err());
}

#[test]
fn an_archive_is_looked_for_as_far_into_a_file_as_7zip_looks() {
    let dir = TempDir::new("7z-sfx-far");
    dir.write("src/a.txt", b"alpha");
    dir.write("src/b.txt", common::compressible(40_000));
    let archive = dir.join("a.7z");
    Archive::new(&archive).create_from([dir.join("src")]).unwrap();
    let packed = std::fs::read(&archive).unwrap();

    // 7-Zip finds an archive that starts up to eight mebibytes in, and no
    // further. The lengths around one mebibyte are where the search moves
    // from one piece of the file to the next.
    for (len, found) in [((1usize << 20) - 2, true), (1 << 20, true), ((1 << 20) + 1, true), (3 << 20, true), (1 << 23, true), ((1 << 23) + 1, false)] {
        let mut file = stub(len);
        file.extend_from_slice(&packed);
        let path = dir.write(format!("behind-{len}.bin"), file);

        match Archive::new(&path).entries() {
            Ok(entries) => {
                assert!(found, "an archive {len} bytes into a file was found");
                assert_eq!(entries.iter().filter(|entry| entry.is_file()).count(), 2, "{len} bytes in");
                let out = dir.join(format!("out-{len}"));
                Archive::new(&path).extract_to(&out).unwrap_or_else(|e| panic!("{len} bytes in: {e}"));
                assert_eq!(common::snapshot(&out.join("src")), common::snapshot(&dir.join("src")), "{len} bytes in");
            }
            Err(error) => assert!(!found, "an archive {len} bytes into a file was not found: {error}"),
        }

        if common::have("7zz") {
            let reads = std::process::Command::new("7zz").arg("t").arg(&path).output().unwrap().status.success();
            assert_eq!(reads, found, "7zz and this crate disagree about an archive {len} bytes into a file");
        }
    }
}

/// Store the archive's header as one more packed stream and put an encoded
/// header after it that says so, which is what packing a header means.
fn wrap_the_header_once_more(archive: &mut Vec<u8>) {
    use ttarchive::sevenz::number::put_number;
    use ttarchive::utils::crc32::checksum;

    let offset = u64::from_le_bytes(archive[12..20].try_into().unwrap());
    let size = u64::from_le_bytes(archive[20..28].try_into().unwrap());
    let inner = archive[32 + offset as usize..].to_vec();
    assert_eq!(inner.len() as u64, size, "the header should be the last thing in the file");

    let mut outer = vec![0x17, 0x06];
    put_number(&mut outer, offset);
    put_number(&mut outer, 1);
    outer.push(0x09);
    put_number(&mut outer, size);
    outer.extend_from_slice(&[0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C]);
    put_number(&mut outer, size);
    outer.extend_from_slice(&[0x0A, 0x01]);
    outer.extend_from_slice(&checksum(&inner).to_le_bytes());
    outer.extend_from_slice(&[0x00, 0x00]);

    archive[12..20].copy_from_slice(&(offset + size).to_le_bytes());
    archive[20..28].copy_from_slice(&(outer.len() as u64).to_le_bytes());
    archive[28..32].copy_from_slice(&checksum(&outer).to_le_bytes());
    let start = checksum(&archive[12..32]);
    archive[8..12].copy_from_slice(&start.to_le_bytes());
    archive.extend_from_slice(&outer);
}

#[test]
fn a_header_packed_more_than_once_is_unwrapped_as_far_as_it_goes_but_not_for_ever() {
    let dir = TempDir::new("7z-nested-header");
    for index in 0..40 {
        dir.write(format!("src/file-{index:02}.txt"), format!("contents of file {index}"));
    }
    let archive = dir.join("a.7z");
    Archive::new(&archive).create_from([dir.join("src")]).unwrap();

    let mut bytes = std::fs::read(&archive).unwrap();
    let plain = Archive::new(&archive).entries().unwrap().len();
    assert!(plain >= 40);

    // The writer packs the header once. Three more layers still open.
    for layers in 2..=4 {
        wrap_the_header_once_more(&mut bytes);
        let wrapped = dir.write(format!("wrapped-{layers}.7z"), &bytes);
        assert_eq!(Archive::new(&wrapped).entries().unwrap_or_else(|e| panic!("{layers} layers: {e}")).len(), plain, "{layers} layers");

        let out = dir.join(format!("out-{layers}"));
        assert_eq!(Archive::new(&wrapped).extract_to(&out).unwrap().files, 40, "{layers} layers");
    }

    wrap_the_header_once_more(&mut bytes);
    let too_deep = dir.write("wrapped-5.7z", &bytes);
    let error = Archive::new(&too_deep).entries().expect_err("a header five layers deep was unwrapped");
    assert!(matches!(error, ttarchive::Error::Malformed { .. }) && error.to_string().contains("wrapped"), "{error}");
}

#[test]
fn a_coder_asking_for_more_memory_than_the_limit_is_refused_by_name_and_allowed_once_the_limit_is_lifted() {
    use ttarchive::Error;

    // Each holds five bytes behind a coder that declares a dictionary or
    // model of 1.5 GiB or more.
    for (name, least) in [("lzma2_dict1g5.7z", 3u64 << 29), ("lzma2_dict4g.7z", u32::MAX as u64), ("lzma_dict4g.7z", u32::MAX as u64), ("ppmd_mem4g.7z", 1 << 31)] {
        let archive = hostile(name);
        let dir = TempDir::new("7z-coder-memory");

        assert_eq!(Archive::new(&archive).entries().unwrap().len(), 1, "{name}: listing needs no coder");

        match Archive::new(&archive).extract_to(dir.join("default")).expect_err(&format!("{name} was decoded under the default limit")) {
            Error::MemoryLimit { needed, limit, .. } => assert!(limit == 1 << 30 && needed >= least, "{name}: needed {needed}, limit {limit}"),
            other => panic!("{name}: expected the memory limit to be named, got {other}"),
        }

        match Archive::new(&archive).set_memory_limit(Some(64 << 20)).extract_to(dir.join("tight")).expect_err(&format!("{name} was decoded under a 64 MiB limit")) {
            Error::MemoryLimit { limit, .. } => assert_eq!(limit, 64 << 20, "{name}"),
            other => panic!("{name}: expected the memory limit to be named, got {other}"),
        }

        // The dictionary is only ever as large as what has been decoded, so
        // lifting the limit costs nothing for five bytes. PPMd sets its whole
        // model aside at once, but as zeroed pages it never touches, which
        // costs address space and not memory. A system that will not promise
        // even that says so. Either way the size is no longer what refuses
        // it: the PPMd fixture's sixteen packed zeros are more than its five
        // bytes use, and it is that the decoder objects to.
        let lifted = Archive::new(&archive).set_memory_limit(None).extract_to(dir.join("lifted"));
        match lifted {
            Ok(summary) if !name.starts_with("ppmd") => assert_eq!(summary.bytes, 5, "{name}"),
            Err(Error::Malformed { detail, .. }) if name.starts_with("ppmd") && (detail.contains("left over") || detail.contains("cannot set aside")) => {}
            other => panic!("{name}: {other:?}"),
        }
    }
}
