mod common;

use std::fs::{self, File, FileTimes};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common::{TempDir, have};
use ttarchive::{Archive, ArchiveType, ExtractOptions};

const FILE_TIME: u64 = 1_000_000_000;
const OTHER_TIME: u64 = 1_300_000_000;
const DIR_TIME: u64 = 1_450_000_000;

fn at(seconds: u64) -> SystemTime { UNIX_EPOCH + Duration::from_secs(seconds) }

fn set_mtime(path: &Path, seconds: u64) {
    let handle = if path.is_dir() { open_dir(path) } else { File::options().write(true).open(path).unwrap() };
    handle.set_times(FileTimes::new().set_modified(at(seconds)).set_accessed(at(seconds))).unwrap();
}

#[cfg(windows)]
fn open_dir(path: &Path) -> File {
    use std::os::windows::fs::OpenOptionsExt;
    File::options().write(true).custom_flags(0x0200_0000).open(path).unwrap()
}

#[cfg(not(windows))]
fn open_dir(path: &Path) -> File { File::open(path).unwrap() }

fn mtime(path: &Path) -> u64 { fs::metadata(path).unwrap().modified().unwrap().duration_since(UNIX_EPOCH).unwrap().as_secs() }

fn tree(dir: &TempDir) -> std::path::PathBuf {
    let first = dir.write("src/first.txt", b"first");
    let second = dir.write("src/nested/second.bin", common::pseudo_random(20_000, 4));
    set_mtime(&first, FILE_TIME);
    set_mtime(&second, OTHER_TIME);
    set_mtime(&dir.join("src/nested"), DIR_TIME);
    dir.join("src")
}

fn tolerance(kind: ArchiveType) -> u64 { if kind == ArchiveType::Zip { 2 } else { 0 } }

fn assert_close(label: &str, found: u64, wanted: u64, slack: u64) {
    assert!(found.abs_diff(wanted) <= slack, "{label}: modified at {found}, expected {wanted} (within {slack}s)");
}

#[test]
fn every_writable_format_restores_file_and_directory_times() {
    for kind in ArchiveType::ALL.into_iter().filter(|k| k.can_write()) {
        let dir = TempDir::new(&format!("times-{}", kind.extension().trim_start_matches('.')));
        let source = tree(&dir);
        let archive = dir.join(format!("archive{}", kind.extension()));
        let label = kind.extension();

        Archive::new(&archive).set_type(kind).create_from([&source]).unwrap_or_else(|e| panic!("{label}: {e}"));

        let out = dir.join("out");
        Archive::new(&archive).set_type(kind).extract_to(&out).unwrap_or_else(|e| panic!("{label}: {e}"));

        let slack = tolerance(kind);
        assert_close(&format!("{label} first.txt"), mtime(&out.join("src/first.txt")), FILE_TIME, slack);
        assert_close(&format!("{label} nested/second.bin"), mtime(&out.join("src/nested/second.bin")), OTHER_TIME, slack);
        assert_close(&format!("{label} nested/"), mtime(&out.join("src/nested")), DIR_TIME, slack);
    }
}

#[test]
fn an_extracted_file_is_not_left_with_the_time_it_was_extracted() {
    let dir = TempDir::new("times-not-now");
    let source = tree(&dir);
    let archive = dir.join("archive.7z");
    Archive::new(&archive).create_from([&source]).unwrap();

    let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let out = dir.join("out");
    Archive::new(&archive).extract_to(&out).unwrap();

    let restored = mtime(&out.join("src/first.txt"));
    assert!(restored < before - 86_400, "first.txt was modified at {restored}, which is extraction time, not the archive's");
}

#[test]
fn a_read_only_file_still_gets_its_time() {
    let dir = TempDir::new("times-readonly");
    let file = dir.write("src/locked.txt", b"cannot write me");
    set_mtime(&file, FILE_TIME);
    let mut permissions = fs::metadata(&file).unwrap().permissions();
    permissions.set_readonly(true);
    fs::set_permissions(&file, permissions).unwrap();

    for name in ["locked.tar", "locked.zip", "locked.7z"] {
        let archive = dir.join(name);
        Archive::new(&archive).create_from([dir.join("src")]).unwrap();

        let out = dir.join(format!("out-{name}"));
        Archive::new(&archive).extract_to(&out).unwrap_or_else(|e| panic!("{name}: {e}"));

        let restored = out.join("src/locked.txt");
        assert!(fs::metadata(&restored).unwrap().permissions().readonly(), "{name}: the file should come back read-only");
        assert_close(name, mtime(&restored), FILE_TIME, if name.ends_with(".zip") { 2 } else { 0 });

        make_writable(&restored);
    }

    make_writable(&file);
}

fn make_writable(path: &std::path::Path) {
    let mut permissions = std::fs::metadata(path).unwrap().permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = permissions.mode();
        permissions.set_mode(mode | 0o200);
    }
    #[cfg(not(unix))]
    #[allow(clippy::permissions_set_readonly_false)]
    {
        permissions.set_readonly(false);
    }
    std::fs::set_permissions(path, permissions).unwrap();
}

#[test]
fn times_are_left_alone_when_timestamps_are_not_being_restored() {
    let dir = TempDir::new("times-off");
    let source = tree(&dir);
    let archive = dir.join("archive.tar");
    Archive::new(&archive).create_from([&source]).unwrap();

    let before = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let out = dir.join("out");
    let options = ExtractOptions { preserve_timestamps: false, ..ExtractOptions::default() };
    Archive::new(&archive).with_extract_options(options).extract_to(&out).unwrap();

    assert!(mtime(&out.join("src/first.txt")) + 5 >= before, "with timestamps off, the file keeps the time it was written");
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_does_not_pass_its_time_on_to_what_it_points_at() {
    let dir = TempDir::new("times-link");
    let target = dir.write("src/target.txt", b"pointed at");
    set_mtime(&target, FILE_TIME);
    std::os::unix::fs::symlink("target.txt", dir.join("src/link.txt")).unwrap();

    for name in ["links.tar", "links.zip", "links.7z"] {
        let archive = dir.join(name);
        Archive::new(&archive).create_from([dir.join("src")]).unwrap();

        let out = dir.join(format!("out-{name}"));
        Archive::new(&archive).extract_to(&out).unwrap();

        assert!(fs::symlink_metadata(out.join("src/link.txt")).unwrap().file_type().is_symlink(), "{name}");
        assert_close(name, mtime(&out.join("src/target.txt")), FILE_TIME, 0);
    }
}

#[test]
fn archives_written_by_other_tools_have_their_times_restored() {
    let dir = TempDir::new("times-tools");
    tree(&dir);

    let mut checked = 0;
    for (tool, name, args) in [("tar", "theirs.tar", vec!["-cf", "theirs.tar", "src"]), ("zip", "theirs.zip", vec!["-q", "-r", "theirs.zip", "src"]), ("7z", "theirs.7z", vec!["a", "-bso0", "-bsp0", "theirs.7z", "src"])] {
        if !have(tool) {
            continue;
        }

        let status = Command::new(common::resolve(tool)).args(&args).current_dir(dir.path()).status().unwrap();
        assert!(status.success(), "{tool} failed");

        let out = dir.join(format!("out-{name}"));
        Archive::new(dir.join(name)).extract_to(&out).unwrap_or_else(|e| panic!("{name}: {e}"));

        let slack = if name.ends_with(".zip") { 2 } else { 0 };
        assert_close(&format!("{name} file"), mtime(&out.join("src/first.txt")), FILE_TIME, slack);
        assert_close(&format!("{name} directory"), mtime(&out.join("src/nested")), DIR_TIME, slack);
        checked += 1;
    }

    if checked == 0 {
        eprintln!("skipping: none of tar, zip or 7z is installed");
    }
}

#[test]
fn a_zip_carries_times_past_2038_through_its_own_round_trip() {
    let dir = TempDir::new("time-2040");
    const IN_2040: u64 = 2_222_222_222;
    const IN_2100: u64 = 4_102_444_800;

    dir.write("src/near.txt", b"near");
    dir.write("src/far.txt", b"far");
    set_mtime(&dir.join("src/near.txt"), IN_2040);
    set_mtime(&dir.join("src/far.txt"), IN_2100);

    let archive = dir.join("t.zip");
    Archive::new(&archive).create_from([dir.join("src")]).unwrap();
    Archive::new(&archive).extract_to(dir.join("out")).unwrap();

    assert_eq!(mtime(&dir.join("out/src/near.txt")), IN_2040, "2040 does not fit a signed 32-bit time, and must not come back as 1904");
    assert_eq!(mtime(&dir.join("out/src/far.txt")), IN_2100);
}

fn precise_mtime(path: &Path) -> Duration { fs::metadata(path).unwrap().modified().unwrap().duration_since(UNIX_EPOCH).unwrap() }

fn keeps_nanoseconds(dir: &TempDir) -> bool {
    let probe = dir.write("probe", b"");
    let wanted = UNIX_EPOCH + Duration::new(1_600_000_000, 123_456_700);
    File::options().write(true).open(&probe).unwrap().set_times(FileTimes::new().set_modified(wanted)).unwrap();
    fs::metadata(&probe).unwrap().modified().unwrap() == wanted
}

#[test]
fn a_7z_keeps_the_part_of_a_time_below_a_second() {
    let dir = TempDir::new("times-subsecond-7z");
    if !keeps_nanoseconds(&dir) {
        eprintln!("skipping: this file system keeps whole seconds only");
        return;
    }

    let file = dir.write("src/precise.txt", b"when exactly");
    let wanted = Duration::new(1_700_000_000, 987_654_300);
    File::options().write(true).open(&file).unwrap().set_times(FileTimes::new().set_modified(UNIX_EPOCH + wanted)).unwrap();

    let archive = dir.join("a.7z");
    Archive::new(&archive).create_from([dir.join("src")]).unwrap();
    Archive::new(&archive).extract_to(dir.join("out")).unwrap();

    assert_eq!(precise_mtime(&dir.join("out/src/precise.txt")), wanted, "7z stores times to 100 ns and should give them back");
}

#[test]
fn a_pax_time_with_a_fraction_is_restored_with_it() {
    use ttarchive::tar::pax::Attributes;

    let mut attributes = Attributes::default();
    for (key, value) in [("mtime", "1700000000.123456789"), ("atime", "1700000001.5"), ("ctime", "-1.25")] {
        attributes.set(key, value.as_bytes().to_vec());
    }
    assert_eq!(attributes.time("mtime"), Some((1_700_000_000, 123_456_789)));
    assert_eq!(attributes.time("atime"), Some((1_700_000_001, 500_000_000)));
    assert_eq!(attributes.time("ctime"), Some((-2, 750_000_000)), "a fraction counts forwards even before 1970");
    assert_eq!(attributes.seconds("mtime"), Some(1_700_000_000));

    if !have("tar") {
        return common::skip("tar");
    }
    let dir = TempDir::new("times-subsecond-pax");
    if !keeps_nanoseconds(&dir) {
        eprintln!("skipping: this file system keeps whole seconds only");
        return;
    }

    let file = dir.write("src/precise.txt", b"when exactly");
    let wanted = Duration::new(1_700_000_000, 123_456_789);
    File::options().write(true).open(&file).unwrap().set_times(FileTimes::new().set_modified(UNIX_EPOCH + wanted)).unwrap();

    let made = Command::new("tar").args(["--format=pax", "-cf", "a.tar", "src"]).current_dir(dir.path()).status().unwrap();
    assert!(made.success());
    Archive::new(dir.join("a.tar")).extract_to(dir.join("out")).unwrap();

    assert_eq!(precise_mtime(&dir.join("out/src/precise.txt")), wanted);
}

#[test]
fn a_pax_record_with_an_empty_value_falls_back_to_the_header_field() {
    use ttarchive::tar::header::{self, Format, Header, Kind};
    use ttarchive::tar::pax::{self, Attributes};

    let mut attributes = Attributes::default();
    attributes.set("path", Vec::new());
    attributes.set("linkpath", Vec::new());
    let payload = pax::encode(&attributes);

    let mut tar = Vec::new();
    tar.extend(header::write(&Header { name: b"PaxHeaders/kept.txt".to_vec(), size: payload.len() as u64, kind: Kind::PaxNext, format: Format::Pax, ..Header::default() }));
    tar.extend(&payload);
    tar.resize(tar.len().div_ceil(512) * 512, 0);
    tar.extend(header::write(&Header { name: b"kept.txt".to_vec(), size: 5, kind: Kind::Regular, format: Format::Pax, ..Header::default() }));
    tar.extend(b"still");
    tar.resize(tar.len().div_ceil(512) * 512 + 1024, 0);

    let dir = TempDir::new("pax-empty-path");
    let archive = dir.write("a.tar", tar);
    let names: Vec<String> = Archive::new(&archive).entries().unwrap().into_iter().map(|e| e.name).collect();
    assert_eq!(names, ["kept.txt"]);

    let summary = Archive::new(&archive).extract_to(dir.join("out")).unwrap();
    assert_eq!(summary.files, 1, "the entry was dropped");
    assert_eq!(fs::read(dir.join("out/kept.txt")).unwrap(), b"still");
}

fn signed_mtime(path: &Path) -> i64 {
    match fs::metadata(path).unwrap().modified().unwrap().duration_since(UNIX_EPOCH) {
        Ok(after) => after.as_secs() as i64,
        Err(before) => -(before.duration().as_secs() as i64),
    }
}

#[test]
fn a_zip_carries_times_before_1970_and_past_2106_through_its_own_round_trip() {
    let dir = TempDir::new("time-far");
    const IN_1965: i64 = -152_625_600;
    const IN_1969: i64 = -43_200;
    const IN_2110: i64 = 4_418_020_800;
    let files = [("src/y1965.txt", IN_1965), ("src/y1969.txt", IN_1969), ("src/y2110.txt", IN_2110)];

    for (name, when) in files {
        let path = dir.write(name, name);
        let time = if when < 0 { UNIX_EPOCH - Duration::from_secs(when.unsigned_abs()) } else { at(when as u64) };
        let kept = File::options().write(true).open(&path).unwrap().set_times(FileTimes::new().set_modified(time).set_accessed(time));
        if kept.is_err() || signed_mtime(&path) != when {
            eprintln!("skipping: this file system does not keep a modification time of {when}");
            return;
        }
    }

    let archive = dir.join("t.zip");
    Archive::new(&archive).create_from([dir.join("src")]).unwrap();

    let listed = Archive::new(&archive).entries().unwrap();
    for (name, when) in files {
        let entry = listed.iter().find(|entry| entry.name == name).unwrap();
        assert_eq!(entry.meta.mtime, Some(when), "{name} as listed");
    }

    Archive::new(&archive).extract_to(dir.join("out")).unwrap();
    assert_eq!(signed_mtime(&dir.join("out/src/y1965.txt")), IN_1965, "a file from 1965 must not come back dated 1980");
    assert_eq!(signed_mtime(&dir.join("out/src/y1969.txt")), IN_1969);
    assert_eq!(signed_mtime(&dir.join("out/src/y2110.txt")), IN_2110, "a file from 2110 must not come back dated 2107");

    if have("7zz") {
        let out = Command::new("7zz").args(["l", "-slt"]).arg(&archive).env("TZ", "UTC").output().unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        for day in ["Modified = 1965-03-01", "Modified = 1969-12-31", "Modified = 2110-01-01"] {
            assert!(text.contains(day), "7zz does not show {day:?} for our archive:\n{text}");
        }
    }
}

/// A ZIP of one stored entry whose records carry `extra` and the DOS date
/// and time given.
fn zip_with_extra(extra: &[u8], dos_date: u16, dos_time: u16) -> Vec<u8> {
    let (name, body) = (b"f.txt", b"body");
    let crc = ttarchive::utils::crc32::checksum(body).to_le_bytes();
    let sizes = (body.len() as u32).to_le_bytes();
    let lengths = [(name.len() as u16).to_le_bytes(), (extra.len() as u16).to_le_bytes()].concat();

    let mut out = Vec::new();
    out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04, 10, 0, 0, 0, 0, 0]);
    for part in [&dos_time.to_le_bytes()[..], &dos_date.to_le_bytes(), &crc, &sizes, &sizes, &lengths, name, extra, body] {
        out.extend_from_slice(part);
    }

    let central_at = out.len();
    out.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02, 30, 3, 10, 0, 0, 0, 0, 0]);
    for part in [&dos_time.to_le_bytes()[..], &dos_date.to_le_bytes(), &crc, &sizes, &sizes, &lengths, &[0; 6], &(0o100644u32 << 16).to_le_bytes(), &[0; 4], name, extra] {
        out.extend_from_slice(part);
    }
    let central_len = out.len() - central_at;

    out.extend_from_slice(&[0x50, 0x4B, 0x05, 0x06, 0, 0, 0, 0, 1, 0, 1, 0]);
    out.extend_from_slice(&(central_len as u32).to_le_bytes());
    out.extend_from_slice(&(central_at as u32).to_le_bytes());
    out.extend_from_slice(&[0, 0]);
    out
}

fn extended_timestamp(stored: u32) -> Vec<u8> {
    let mut field = vec![0x55, 0x54, 5, 0, 0x01];
    field.extend_from_slice(&stored.to_le_bytes());
    field
}

fn ntfs_times(seconds: i64) -> Vec<u8> {
    let ticks = ((seconds + 11_644_473_600) as u64) * 10_000_000;
    let mut field = vec![0x0A, 0x00, 32, 0, 0, 0, 0, 0, 0x01, 0x00, 24, 0];
    for _ in 0..3 {
        field.extend_from_slice(&ticks.to_le_bytes());
    }
    field
}

fn listed_mtime(dir: &TempDir, name: &str, archive: &[u8]) -> Option<i64> {
    let path = dir.write(name, archive);
    Archive::new(&path).entries().unwrap()[0].meta.mtime
}

const DOS_1980: (u16, u16) = (0x0021, 0);

#[test]
fn an_extended_timestamp_with_its_top_bit_set_is_read_against_the_dos_date() {
    let dir = TempDir::new("time-ut-sign");
    const IN_2040: i64 = 2_222_164_800;
    let dos_2040_06_01_noon: (u16, u16) = ((60 << 9) | (6 << 5) | 1, 12 << 11);
    let dos_2038_01_18_evening: (u16, u16) = ((58 << 9) | (1 << 5) | 18, 18 << 11);

    // What zip and bsdtar write for a file from 1969: a negative count,
    // beside the earliest date the DOS field has.
    let from_1969 = zip_with_extra(&extended_timestamp(-43_200i32 as u32), DOS_1980.0, DOS_1980.1);
    assert_eq!(listed_mtime(&dir, "1969.zip", &from_1969), Some(-43_200), "a count with its top bit set beside a DOS date of 1980 is a time before 1970, not one in 2106");

    // And for a file from 2040: the count wrapped into the same 32 bits,
    // beside a DOS date that says 2040.
    let from_2040 = zip_with_extra(&extended_timestamp(IN_2040 as u32), dos_2040_06_01_noon.0, dos_2040_06_01_noon.1);
    assert_eq!(listed_mtime(&dir, "2040.zip", &from_2040), Some(IN_2040), "a count with its top bit set beside a DOS date past 2038 is not a time in 1904");

    // The first second a signed count cannot hold, written some hours west
    // of Greenwich, where the local date is still the day before.
    let at_the_edge = zip_with_extra(&extended_timestamp(0x8000_0000), dos_2038_01_18_evening.0, dos_2038_01_18_evening.1);
    assert_eq!(listed_mtime(&dir, "edge.zip", &at_the_edge), Some(0x8000_0000));

    // Below the top bit there is nothing to decide.
    let plain = zip_with_extra(&extended_timestamp(1_000_000_000), DOS_1980.0, DOS_1980.1);
    assert_eq!(listed_mtime(&dir, "plain.zip", &plain), Some(1_000_000_000));
}

#[test]
fn an_ntfs_time_field_is_believed_over_an_extended_timestamp_wherever_it_stands() {
    let dir = TempDir::new("time-ntfs-first");
    const IN_1965: i64 = -152_625_600;
    const IN_2110: i64 = 4_418_020_800;

    for (label, exact) in [("1965", IN_1965), ("2110", IN_2110)] {
        let wrapped = extended_timestamp(exact as u32);

        let first = [ntfs_times(exact), wrapped.clone()].concat();
        assert_eq!(listed_mtime(&dir, &format!("{label}-first.zip"), &zip_with_extra(&first, DOS_1980.0, DOS_1980.1)), Some(exact), "{label}, NTFS field first");

        let last = [wrapped, ntfs_times(exact)].concat();
        assert_eq!(listed_mtime(&dir, &format!("{label}-last.zip"), &zip_with_extra(&last, DOS_1980.0, DOS_1980.1)), Some(exact), "{label}, NTFS field last");
    }
}
