use std::fs;
use std::io::{self, BufWriter, Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use crate::codecs::{Level, Method};
use crate::crypto::{Encryption, Password};
use crate::pipeline::entry::{Entry, EntryDetail, SevenZDetail};
use crate::pipeline::layout::{self, Claim, Claims, Rejected, should_write};
use crate::pipeline::{CreateOptions, CreateSummary, ExtractOptions, ExtractSummary, Overwrite, Restore, Stopper, UnsafeEntries, create, pool, thread_count};
use crate::platform::{EntryKind, EntryMeta, mode, policy, sys};
use crate::sevenz::SevenZReader;
use crate::sevenz::header::FileEntry;
use crate::sevenz::reader::Location;
use crate::sevenz::spec::attribute;
use crate::sevenz::volumes::VolumeSink;
use crate::sevenz::writer::{DEFAULT_BLOCK_SIZE, Item, Options, Packing, SevenZWriter};
use crate::utils::crc32::Crc32;
use crate::utils::datetime::{nanos_of_filetime, unix_from_filetime};
use crate::utils::error::{Error, PathRejection, Result, Unsupported};
use crate::utils::io::COPY_BUF;
use crate::utils::progress::Reporter;

pub fn entries(archive: &Path, password: Option<&Password>) -> Result<Vec<Entry>> { entries_within(archive, password, crate::utils::limits::MemoryLimit::default()) }

pub fn entries_within(archive: &Path, password: Option<&Password>, limit: crate::utils::limits::MemoryLimit) -> Result<Vec<Entry>> {
    let reader = SevenZReader::open_within(archive, password.cloned(), limit)?;
    let header = reader.header();

    let mut sized = vec![(0u64, None); header.files.len()];
    for location in reader.locations()? {
        sized[location.file] = (location.size, location.crc);
    }

    Ok(header.files.iter().zip(sized).map(|(file, (size, crc))| Entry { name: file.name.clone(), size, meta: meta_of(file), detail: EntryDetail::SevenZ(SevenZDetail { crc, attributes: file.attributes, is_anti: file.is_anti }) }).collect())
}

fn meta_of(file: &FileEntry) -> EntryMeta {
    let attributes = file.attributes.unwrap_or(0);
    let unix_mode = (attributes & crate::sevenz::spec::attribute::UNIX_EXTENSION != 0).then_some(attributes >> 16);

    let kind = if file.is_directory() {
        EntryKind::Directory
    } else if unix_mode.is_some_and(|m| m & mode::S_IFMT == mode::S_IFLNK) {
        EntryKind::Symlink
    } else {
        EntryKind::File
    };

    EntryMeta { kind, unix_mode, dos_attrs: file.attributes.map(|a| a as u8), mtime: file.mtime.map(unix_from_filetime), atime: file.atime.map(unix_from_filetime), ctime: file.ctime.map(unix_from_filetime), mtime_nanos: file.mtime.map_or(0, nanos_of_filetime), atime_nanos: file.atime.map_or(0, nanos_of_filetime), ctime_nanos: file.ctime.map_or(0, nanos_of_filetime), uid: None, gid: None, user: None, group: None }
}

struct Planned {
    path: PathBuf,
    name: String,
    kind: EntryKind,
    meta: EntryMeta,
    location: Option<Location>,
}

pub fn extract(archive: &Path, dest: &Path, options: &ExtractOptions, reporter: &Reporter) -> Result<ExtractSummary> {
    let restore = Restore::new(options);
    let stopper = Stopper::new(options);
    let reader = SevenZReader::open_within(archive, options.password.clone(), options.memory())?;

    let (plan, anti, rejected, specials) = build_plan(&reader, dest, options)?;
    reporter.set_totals(plan.iter().filter_map(|p| p.location.as_ref()).map(|l| l.size).sum(), plan.len() as u64);

    fs::create_dir_all(dest)?;
    let root = fs::canonicalize(dest)?;

    let mut summary = ExtractSummary { refused: rejected.refused, skipped: rejected.skipped(), specials, ..ExtractSummary::default() };

    // An entry that would land beneath a link standing in the destination
    // is unsafe where it goes, whatever its name: passed over, it drops out
    // of the plan here, before anything is written or restored for it.
    let mut kept = Vec::with_capacity(plan.len());
    for item in plan {
        let room = if item.kind == EntryKind::Directory { layout::make_room(&root, &item.path, options)? } else { layout::make_room_for(&root, &item.path, options)? };
        if !room {
            summary.refused += 1;
            reporter.finish_entry();
            continue;
        }
        if item.kind == EntryKind::Directory {
            summary.directories += 1;
            reporter.finish_entry();
        }
        kept.push(item);
    }
    let plan = kept;

    for item in plan.iter().filter(|p| p.kind == EntryKind::File && p.location.is_none()) {
        stopper.check()?;
        let target = root.join(&item.path);
        if should_write(&target, options.overwrite)? {
            crate::utils::io::create(&target)?;
            summary.files += 1;
            restore.apply(&target, &item.meta)?;
        } else {
            summary.skipped += 1;
        }
        reporter.finish_entry();
    }

    // A folder packed with a coder this build cannot run takes only its own
    // entries with it. Everything else is extracted first, and the folder is
    // reported once that is done.
    let folders = &reader.header().streams.folders;
    let (groups, blocked): (Vec<_>, Vec<_>) = group_by_folder(&plan).into_iter().partition(|(folder, _)| folders.get(*folder).is_none_or(|folder| folder.unsupported().is_none()));
    let threads = thread_count(options.threads, groups.len());

    let written = AtomicU64::new(0);
    let skipped = AtomicU64::new(0);
    let links: Mutex<Vec<(usize, String)>> = Mutex::new(Vec::new());

    pool::for_each(
        groups.len(),
        threads,
        || Ok(vec![0u8; COPY_BUF]),
        |buffer, index| {
            let (folder, ref slots) = groups[index];
            let explain = |error: Error| match reader.header().streams.folders.get(folder) {
                Some(folder) => folder.explain(error),
                None => error,
            };
            let mut stream = stopper.watch(reader.folder_reader(folder).map_err(explain)?);
            let mut at = 0u64;

            for &slot in slots {
                stopper.check()?;
                let item = &plan[slot];
                let location = item.location.as_ref().expect("a grouped entry owns bytes");

                if location.offset > at {
                    discard(&mut stream, location.offset - at, buffer).map_err(explain)?;
                    at = location.offset;
                }

                if item.kind == EntryKind::Symlink {
                    // A link that is not going to be made is passed over
                    // like any other entry that is not wanted: what it
                    // points at is neither read nor judged.
                    if !options.restore_symlinks {
                        discard(&mut stream, location.size, buffer).map_err(explain)?;
                        links.lock().unwrap_or_else(|p| p.into_inner()).push((slot, String::new()));
                        at += location.size;
                        continue;
                    }

                    crate::utils::limits::link_target(location.size, &item.name)?;
                    let mut target = Vec::with_capacity(location.size as usize);
                    copy_entry(&mut stream, &mut target, location, &item.name, reporter, buffer).map_err(explain)?;
                    links.lock().unwrap_or_else(|p| p.into_inner()).push((slot, String::from_utf8_lossy(&target).into_owned()));
                    at += location.size;
                    continue;
                }

                let target = root.join(&item.path);
                if !should_write(&target, options.overwrite)? {
                    discard(&mut stream, location.size, buffer).map_err(explain)?;
                    skipped.fetch_add(1, Ordering::Relaxed);
                    reporter.finish_entry();
                    at += location.size;
                    continue;
                }

                reporter.start_entry(&item.name);
                let mut out = BufWriter::with_capacity(COPY_BUF, crate::utils::io::create(&target)?);
                if let Err(error) = copy_entry(&mut stream, &mut out, location, &item.name, reporter, buffer).map_err(explain) {
                    drop(out);
                    if error.condemns_output() {
                        let _ = fs::remove_file(&target);
                    }
                    return Err(error);
                }
                out.flush()?;
                drop(out);

                restore.apply(&target, &item.meta)?;

                written.fetch_add(location.size, Ordering::Relaxed);
                reporter.finish_entry();
                at += location.size;
            }

            Ok(())
        },
    )?;

    let skipped_files = skipped.load(Ordering::Relaxed);
    summary.files += groups.iter().map(|(_, slots)| slots.iter().filter(|&&s| plan[s].kind == EntryKind::File).count() as u64).sum::<u64>() - skipped_files;
    summary.skipped += skipped_files;
    summary.bytes = written.load(Ordering::Relaxed);

    let mut links = links.into_inner().unwrap_or_else(|p| p.into_inner());
    links.sort_by_key(|(slot, _)| *slot);

    let planned_links: policy::PlannedLinks = links.iter().map(|(slot, _)| root.join(&plan[*slot].path)).collect();

    // What the archive holds where each link points, for a system that
    // makes a link to a directory differently.
    let mut shapes = policy::Shapes::where_links_have_kinds();
    for item in &plan {
        match item.kind {
            EntryKind::Directory => shapes.directory(&item.path),
            EntryKind::File => shapes.file(&item.path),
            EntryKind::Symlink => {}
        }
    }
    for (slot, link_target) in &links {
        shapes.link(&plan[*slot].path, link_target);
    }

    for (slot, link_target) in links {
        stopper.check()?;
        let item = &plan[slot];
        let target_path = root.join(&item.path);

        if !options.restore_symlinks {
            summary.skipped += 1;
            continue;
        }

        if policy::symlink_target_escapes(&root, &target_path, &link_target, &planned_links) {
            if options.unsafe_entries == UnsafeEntries::Skip {
                summary.refused += 1;
                continue;
            }
            return Err(Error::UnsafeEntryPath { name: item.name.clone(), reason: PathRejection::SymlinkEscape });
        }

        if !should_write(&target_path, options.overwrite)? {
            summary.skipped += 1;
            continue;
        }

        sys::create_symlink_to(&link_target, &target_path, shapes.knows(&item.path, &link_target, &item.meta))?;
        restore.apply(&target_path, &item.meta)?;
        summary.symlinks += 1;
    }

    apply_deletions(&root, &plan, anti, options, &mut summary)?;

    if restore.anything() {
        let mut dirs: Vec<&Planned> = plan.iter().filter(|p| p.kind == EntryKind::Directory).collect();
        dirs.sort_by_key(|d| std::cmp::Reverse(d.path.components().count()));

        for item in dirs {
            let target = root.join(&item.path);
            if target.exists() {
                restore.apply(&target, &item.meta)?;
            }
        }
    }

    if let Some(error) = blocked.first().and_then(|(folder, _)| folders.get(*folder)).and_then(|folder| folder.unsupported()) {
        return Err(error);
    }

    summary.owners_not_restored = restore.refused();
    summary.volumes = reader.volumes();
    reporter.finish();
    Ok(summary)
}

fn apply_deletions(root: &Path, plan: &[Planned], mut anti: Vec<Planned>, options: &ExtractOptions, summary: &mut ExtractSummary) -> Result<()> {
    anti.sort_by_key(|item| std::cmp::Reverse(item.path.components().count()));
    let written: std::collections::HashSet<&Path> = if anti.is_empty() { Default::default() } else { plan.iter().map(|item| item.path.as_path()).collect() };

    for item in anti {
        if written.contains(item.path.as_path()) {
            continue;
        }

        let target = root.join(&item.path);
        let Some(existing) = symlink_metadata(&target)? else { continue };

        if !resolves_inside(root, &target)? {
            if options.unsafe_entries == UnsafeEntries::Skip {
                summary.refused += 1;
                continue;
            }
            return Err(Error::UnsafeEntryPath { name: item.name.clone(), reason: PathRejection::SymlinkEscape });
        }

        match options.overwrite {
            Overwrite::Never => {
                summary.skipped += 1;
                continue;
            }
            Overwrite::Error => {
                return Err(Error::Io(io::Error::new(io::ErrorKind::AlreadyExists, format!("{} already exists", target.display()))));
            }
            Overwrite::Always => {}
        }

        if existing.is_dir() {
            if fs::read_dir(&target)?.next().is_some() {
                summary.skipped += 1;
                continue;
            }
            fs::remove_dir(&target)?;
        } else {
            fs::remove_file(&target)?;
        }

        summary.deleted += 1;
    }

    Ok(())
}

fn symlink_metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(meta) => Ok(Some(meta)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(Error::from(e)),
    }
}

fn resolves_inside(root: &Path, target: &Path) -> Result<bool> {
    let Some(parent) = target.parent() else { return Ok(false) };
    match fs::canonicalize(parent) {
        Ok(real) => Ok(real == root || real.starts_with(root)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(Error::from(e)),
    }
}

fn group_by_folder(plan: &[Planned]) -> Vec<(usize, Vec<usize>)> {
    let mut groups: Vec<(usize, Vec<usize>)> = Vec::new();
    let mut group_of: std::collections::HashMap<usize, usize> = std::collections::HashMap::new();

    for (slot, item) in plan.iter().enumerate() {
        let Some(location) = &item.location else { continue };
        let group = *group_of.entry(location.folder).or_insert_with(|| {
            groups.push((location.folder, Vec::new()));
            groups.len() - 1
        });
        groups[group].1.push(slot);
    }

    for (_, slots) in &mut groups {
        slots.sort_by_key(|&slot| plan[slot].location.as_ref().expect("a grouped entry owns bytes").offset);
    }
    groups
}

fn discard<R: Read>(stream: &mut R, mut count: u64, buffer: &mut [u8]) -> Result<()> {
    while count > 0 {
        let want = count.min(buffer.len() as u64) as usize;
        match stream.read(&mut buffer[..want])? {
            0 => return Err(Error::malformed("7z folder ends before the entries it holds")),
            got => count -= got as u64,
        }
    }
    Ok(())
}

fn copy_entry<R: Read, W: Write>(stream: &mut R, out: &mut W, location: &Location, name: &str, reporter: &Reporter, buffer: &mut [u8]) -> Result<()> {
    let mut crc = Crc32::new();
    let mut left = location.size;

    while left > 0 {
        let want = left.min(buffer.len() as u64) as usize;
        let got = stream.read(&mut buffer[..want])?;
        if got == 0 {
            return Err(Error::malformed(format!("7z folder ends {left} bytes before {name} does")));
        }
        crc.update(&buffer[..got]);
        out.write_all(&buffer[..got])?;
        reporter.add_bytes(got as u64);
        left -= got as u64;
    }

    match location.crc {
        Some(expected) if crc.finish() != expected => Err(Error::ChecksumMismatch { entry: name.to_owned(), expected, found: crc.finish() }),
        _ => Ok(()),
    }
}

type Plan = (Vec<Planned>, Vec<Planned>, Rejected, u64);

fn build_plan<S: crate::sevenz::source::Source>(reader: &SevenZReader<S>, dest: &Path, options: &ExtractOptions) -> Result<Plan> {
    let files = &reader.header().files;
    let mut located = vec![None; files.len()];
    for location in reader.locations()? {
        located[location.file] = Some(location);
    }

    let mut plan = Vec::with_capacity(files.len());
    let mut anti = Vec::new();
    let mut rejected = Rejected::default();
    layout::check_destination(dest)?;
    let mut claims = Claims::for_destination(dest);
    let mut specials = 0u64;

    let strip = layout::strip_depth(files.iter().map(|f| f.name.as_str()).filter(|n| layout::selected(n, &options.selection)), options);

    for (index, file) in files.iter().enumerate() {
        if !layout::selected(&file.name, &options.selection) {
            continue;
        }

        let Some(relative) = layout::place(&file.name, strip, options, &mut rejected)? else { continue };

        if is_opaque_reparse_point(file) {
            specials += 1;
            continue;
        }

        let meta = meta_of(file);
        let planned = Planned { path: relative, name: file.name.clone(), kind: meta.kind, meta, location: located[index].take() };

        if file.is_anti {
            anti.push(planned);
            continue;
        }

        match claims.claim(&planned.path, plan.len(), planned.kind, options.overwrite, &mut rejected)? {
            Claim::Fresh => plan.push(planned),
            Claim::Replaces(slot) => plan[slot] = planned,
            Claim::Drop => {}
        }
    }

    Ok((plan, anti, rejected, specials))
}

fn is_opaque_reparse_point(file: &FileEntry) -> bool {
    let Some(attributes) = file.attributes else { return false };
    attributes & attribute::REPARSE_POINT != 0 && attributes & attribute::UNIX_EXTENSION == 0 && !file.is_directory() && !file.is_anti
}

pub fn create<I: IntoIterator<Item = P>, P: AsRef<Path>>(archive: &Path, inputs: I, options: &CreateOptions, reporter: &Reporter) -> Result<CreateSummary> {
    if options.sparse {
        return Err(Error::Unsupported(Unsupported::Other("storing holes in a 7z entry, which the format has no way to record")));
    }
    if options.password.is_some() && options.encryption != Encryption::Aes256 {
        return Err(Error::Unsupported(Unsupported::Other("encrypting a 7z archive with anything but AES-256")));
    }
    let packing = packing_for(options)?;

    let mut sources = Vec::new();
    let mut specials = 0u64;
    let own = crate::pipeline::output::Own::of(archive);
    for input in inputs {
        create::collect(input.as_ref(), input.as_ref(), &mut sources, options, &mut specials, &own)?;
    }
    sources.sort_by(|a, b| a.name.cmp(&b.name));

    let total_bytes: u64 = sources.iter().map(|s| s.size).sum();
    reporter.set_totals(total_bytes, sources.len() as u64);

    let mut summary = CreateSummary { specials, ..CreateSummary::default() };
    let stopper = Stopper::of(options);

    match options.volume_size {
        Some(size) => {
            let sink = BufWriter::with_capacity(COPY_BUF, VolumeSink::create(archive, size)?);
            let mut writer = SevenZWriter::new(sink, write_options(options, packing))?;
            fill(&mut writer, &sources, options, packing, &mut summary, reporter, &stopper)?;

            let paths = writer.finish()?.into_inner().map_err(|e| Error::Io(e.into_error()))?.finish()?;
            summary.volumes = paths.len() as u32;
            summary.archive_size = paths.iter().filter_map(|path| fs::metadata(path).ok()).map(|meta| meta.len()).sum();
        }

        None => {
            let (file, landing) = crate::pipeline::output::Landing::open(archive)?;
            let out = BufWriter::with_capacity(COPY_BUF, file);
            let mut writer = SevenZWriter::new(out, write_options(options, packing))?;
            fill(&mut writer, &sources, options, packing, &mut summary, reporter, &stopper)?;

            let finished = writer.finish()?.into_inner().map_err(|e| Error::Io(e.into_error()))?;
            summary.volumes = 1;
            summary.archive_size = finished.metadata()?.len();
            drop(finished);
            landing.settle()?;
        }
    }

    reporter.finish();
    Ok(summary)
}

/// What the workers packing folders may together hold, as for a tarball's
/// pieces: more with every thread asked for, to a ceiling.
const PACKING_PER_THREAD: u64 = 128 << 20;
const PACKING_BUDGET_MAX: u64 = 2 << 30;

/// Cut `sources` where the writer would close one folder and open the next:
/// before the first entry with data to arrive once a folder holds a block.
///
/// Returns each run of entries with the bytes of data it holds. A run is
/// the unit that can be packed apart from the rest, and the cuts fall where
/// they would if the writer were fed everything in order, so the archive is
/// the same however the runs are shared out.
fn folder_runs(sources: &[create::Source]) -> Vec<(std::ops::Range<usize>, u64)> {
    let mut runs = Vec::new();
    let (mut start, mut held, mut open) = (0usize, 0u64, false);

    for (index, source) in sources.iter().enumerate() {
        let data = match source.meta.kind {
            EntryKind::File => source.size,
            EntryKind::Symlink => fs::read_link(&source.path).map_or(0, |target| target.as_os_str().len() as u64),
            EntryKind::Directory => 0,
        };
        if data == 0 {
            continue;
        }
        if open && held >= DEFAULT_BLOCK_SIZE {
            runs.push((start..index, held));
            (start, held) = (index, 0);
        }
        held += data;
        open = true;
    }

    runs.push((start..sources.len(), held));
    runs
}

/// How many threads may pack LZMA2 blocks at once, of the `threads` asked
/// for, when the longest run of entries holds `longest` bytes.
///
/// A thread at work holds a block, what it packs to (counted as half, and
/// as much may be waiting its turn to be written) and an encoder. A block
/// is no longer than the run it is cut from.
fn block_threads(threads: usize, level: Level, longest: u64) -> usize {
    let dictionary = crate::codecs::lzma::encode::dictionary_at(DEFAULT_BLOCK_SIZE as usize, level);
    let block = (crate::codecs::lzma::lzma2::block_size(dictionary) as u64).min(longest.max(1));
    let each = block + block / 2 + crate::codecs::lzma::encode::encoder_memory(block.min(usize::MAX as u64) as usize, level) as u64;

    let budget = (threads as u64 * PACKING_PER_THREAD).clamp(512 << 20, PACKING_BUDGET_MAX);
    ((budget / each).max(1) as usize).min(threads)
}

fn fill<W: Write + Seek>(writer: &mut SevenZWriter<W>, sources: &[create::Source], options: &CreateOptions, packing: Packing, summary: &mut CreateSummary, reporter: &Reporter, stopper: &Stopper) -> Result<()> {
    let runs = folder_runs(sources);
    if let Some(flag) = stopper.flag() {
        writer.set_cancel(flag);
    }

    // LZMA2 is packed in blocks, by threads the writer keeps for the whole
    // archive: the entries are fed to it in order and it does the rest.
    if packing == Packing::Lzma2 && options.level != Level::None {
        let longest = runs.iter().map(|(_, held)| *held).max().unwrap_or(0);
        writer.set_threads(block_threads(thread_count(options.threads, usize::MAX), options.level, longest));
        return fill_in_order(writer, sources, summary, reporter, stopper);
    }

    // The other coders pack a folder on one thread, so it is whole folders
    // that are packed side by side. A worker keeps what its run packs to,
    // which for data that will not compress is the run itself, and an
    // encoder with its tables.
    let wanted = thread_count(options.threads, runs.len());
    let each = DEFAULT_BLOCK_SIZE + crate::codecs::lzma::encode::encoder_memory(usize::MAX, options.level) as u64;
    let budget = (wanted as u64 * PACKING_PER_THREAD).clamp(512 << 20, PACKING_BUDGET_MAX);
    let workers = ((budget / each).max(1) as usize).min(wanted);

    if workers <= 1 {
        return fill_in_order(writer, sources, summary, reporter, stopper);
    }

    let seed = writer.seed();
    let mut waiting: Vec<usize> = Vec::new();

    let pack_waiting = |writer: &mut SevenZWriter<W>, waiting: &mut Vec<usize>, summary: &mut CreateSummary| -> Result<()> {
        if waiting.is_empty() {
            return Ok(());
        }
        let packed: Vec<Mutex<Option<(crate::sevenz::writer::Fragment, CreateSummary)>>> = waiting.iter().map(|_| Mutex::new(None)).collect();

        pool::for_each(waiting.len(), workers.min(waiting.len()), || Ok(()), |(), slot| {
            let mut apart = seed.writer();
            let mut counted = CreateSummary::default();
            fill_in_order(&mut apart, &sources[runs[waiting[slot]].0.clone()], &mut counted, reporter, stopper)?;
            *packed[slot].lock().unwrap_or_else(|p| p.into_inner()) = Some((apart.into_fragment()?, counted));
            Ok(())
        })?;

        for slot in packed {
            let (fragment, counted) = slot.into_inner().unwrap_or_else(|p| p.into_inner()).ok_or_else(|| Error::malformed("internal: a folder was not packed"))?;
            writer.absorb(fragment)?;
            summary.directories += counted.directories;
            summary.symlinks += counted.symlinks;
            summary.files += counted.files;
            summary.bytes += counted.bytes;
        }
        waiting.clear();
        Ok(())
    };

    for (index, (range, held)) in runs.iter().enumerate() {
        // A run is longer than a block or two only when it ends in one very
        // large file. That is written straight through, as it is packed,
        // rather than kept in memory until its turn.
        if *held > 2 * DEFAULT_BLOCK_SIZE {
            pack_waiting(writer, &mut waiting, summary)?;
            fill_in_order(writer, &sources[range.clone()], summary, reporter, stopper)?;
            continue;
        }

        waiting.push(index);
        if waiting.len() == workers {
            pack_waiting(writer, &mut waiting, summary)?;
        }
    }
    pack_waiting(writer, &mut waiting, summary)
}

fn fill_in_order<W: Write + Seek>(writer: &mut SevenZWriter<W>, sources: &[create::Source], summary: &mut CreateSummary, reporter: &Reporter, stopper: &Stopper) -> Result<()> {
    for source in sources {
        stopper.check()?;
        reporter.start_entry(&source.name);

        match source.meta.kind {
            EntryKind::Directory => {
                writer.add_directory(&item(source, attributes_of(&source.meta)));
                summary.directories += 1;
            }
            EntryKind::Symlink => {
                let target = sys::read_symlink_target(&source.path)?;
                writer.add_file(&item(source, attributes_of(&source.meta)), &target)?;
                summary.symlinks += 1;
            }
            EntryKind::File => {
                let mut file = stopper.watch(crate::utils::io::open(&source.path)?);
                writer.add_stream(&item(source, attributes_of(&source.meta)), &mut file, source.size)?;
                reporter.add_bytes(source.size);
                summary.bytes += source.size;
                summary.files += 1;
            }
        }

        reporter.finish_entry();
    }

    Ok(())
}

fn packing_for(options: &CreateOptions) -> Result<Packing> {
    let Some(method) = options.method else { return Ok(Packing::Lzma2) };

    match method {
        Method::Store => Ok(Packing::Copy),
        Method::Deflate => Ok(Packing::Deflate),
        Method::Bzip2 => Ok(Packing::Bzip2),
        other => Err(Error::Unsupported(Unsupported::CompressionMethod(other.code()))),
    }
}

fn write_options(options: &CreateOptions, packing: Packing) -> Options { Options { level: options.level, packing, filter: None, block_size: Some(DEFAULT_BLOCK_SIZE), compress_header: true, encrypt_header: options.password.is_some(), password: options.password.clone() } }

fn item(source: &create::Source, attributes: u32) -> Item { Item { name: source.name.trim_end_matches('/').to_string(), mtime: source.meta.mtime, mtime_nanos: source.meta.mtime_nanos, attributes: Some(attributes) } }

fn attributes_of(meta: &EntryMeta) -> u32 {
    let kind = match meta.kind {
        EntryKind::Directory => mode::S_IFDIR,
        EntryKind::Symlink => mode::S_IFLNK,
        EntryKind::File => mode::S_IFREG,
    };

    let unix = kind | meta.effective_mode();
    let mut attributes = attribute::UNIX_EXTENSION | (unix << 16);

    if meta.kind == EntryKind::Directory {
        attributes |= attribute::DIRECTORY;
    }
    if meta.kind == EntryKind::Symlink {
        attributes |= attribute::REPARSE_POINT;
    }
    if meta.effective_mode() & 0o200 == 0 {
        attributes |= attribute::READONLY;
    }
    attributes
}
