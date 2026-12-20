use std::fs;
use std::io::BufWriter;
use std::path::{Path, PathBuf};

use crate::pipeline::layout::{self, Claim, Claims, Rejected, should_write};
use crate::pipeline::{ExtractOptions, ExtractSummary, Restore, Stopper, UnsafeEntries, pool, thread_count};
use crate::platform::{EntryKind, EntryMeta, policy, sys};
use crate::utils::error::{Error, PathRejection, Result};
use crate::utils::io::COPY_BUF;
use crate::utils::progress::Reporter;
use crate::zip::ZipReader;
use crate::zip::reader::EntryRange;
use crate::zip::volumes::VolumeSet;

struct Planned {
    path: PathBuf,
    name: String,
    kind: EntryKind,
    meta: EntryMeta,
    range: EntryRange,
}

pub fn extract(archive: &Path, dest: &Path, options: &ExtractOptions, reporter: &Reporter) -> Result<ExtractSummary> {
    let restore = Restore::new(options);
    let stopper = Stopper::new(options);
    let volumes = VolumeSet::discover(archive)?;
    let mut reader = ZipReader::with_layout(volumes.open()?, volumes.layout().clone())?;

    let (plan, rejected) = build_plan(&mut reader, dest, options)?;
    drop(reader);

    reporter.set_totals(plan.iter().map(|p| p.range.uncompressed_size).sum(), plan.len() as u64);

    fs::create_dir_all(dest)?;
    let root = fs::canonicalize(dest)?;

    let mut summary = ExtractSummary { refused: rejected.refused, ..ExtractSummary::default() };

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

    let files: Vec<&Planned> = plan.iter().filter(|p| p.kind == EntryKind::File).collect();
    let threads = thread_count(options.threads, files.len());

    let written = std::sync::atomic::AtomicU64::new(0);
    let skipped = std::sync::atomic::AtomicU64::new(0);

    let open = || Ok((volumes.open()?, vec![0u8; COPY_BUF]));

    pool::for_each(files.len(), threads, open, |(source, buffer), index| {
        let item = files[index];
        stopper.check()?;
        let target = root.join(&item.path);

        if !should_write(&target, options.overwrite)? {
            skipped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            reporter.finish_entry();
            return Ok(());
        }

        reporter.start_entry(&item.name);

        let out = crate::utils::io::create(&target)?;
        let mut out = stopper.watch(BufWriter::with_capacity(COPY_BUF, out));
        if let Err(error) = crate::zip::reader::read_range_within(&mut *source, &item.range, &item.name, &mut out, reporter, buffer, options.password.as_ref(), options.memory()) {
            drop(out);
            if error.condemns_output() {
                let _ = std::fs::remove_file(&target);
            }
            return Err(error);
        }
        let out = out.into_inner().into_inner().map_err(|e| Error::Io(e.into_error()))?;
        drop(out);

        restore.apply(&target, &item.meta)?;

        written.fetch_add(item.range.uncompressed_size, std::sync::atomic::Ordering::Relaxed);
        reporter.finish_entry();
        Ok(())
    })?;

    summary.files = files.len() as u64 - skipped.load(std::sync::atomic::Ordering::Relaxed);
    summary.skipped = skipped.load(std::sync::atomic::Ordering::Relaxed) + rejected.skipped();
    summary.bytes = written.load(std::sync::atomic::Ordering::Relaxed);

    if options.restore_symlinks {
        let mut source = volumes.open()?;
        let mut buffer = vec![0u8; COPY_BUF];

        let planned_links: policy::PlannedLinks = plan.iter().filter(|p| p.kind == EntryKind::Symlink).map(|p| root.join(&p.path)).collect();

        // What the archive holds where each link points, for a system that
        // makes a link to a directory differently. A link's own target is
        // known only once it is read, so a link is added as it is met.
        let mut shapes = policy::Shapes::where_links_have_kinds();
        for item in &plan {
            match item.kind {
                EntryKind::Directory => shapes.directory(&item.path),
                EntryKind::File => shapes.file(&item.path),
                EntryKind::Symlink => {}
            }
        }

        for item in plan.iter().filter(|p| p.kind == EntryKind::Symlink) {
            stopper.check()?;
            let target_path = root.join(&item.path);

            crate::utils::limits::link_target(item.range.uncompressed_size, &item.name)?;
            let mut link_bytes = Vec::new();
            crate::zip::reader::read_range_within(&mut source, &item.range, &item.name, &mut link_bytes, reporter, &mut buffer, options.password.as_ref(), options.memory())?;

            let link_target = String::from_utf8_lossy(&link_bytes).into_owned();
            shapes.link(&item.path, &link_target);

            reporter.finish_entry();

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
    }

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

    summary.owners_not_restored = restore.refused();
    summary.volumes = volumes.paths().to_vec();
    reporter.finish();
    Ok(summary)
}

fn build_plan<R: std::io::Read + std::io::Seek>(reader: &mut ZipReader<R>, dest: &Path, options: &ExtractOptions) -> Result<(Vec<Planned>, Rejected)> {
    let count = reader.len();
    let mut plan = Vec::with_capacity(count);
    let mut rejected = Rejected::default();
    layout::check_destination(dest)?;
    let mut claims = Claims::for_destination(dest);

    let strip = layout::strip_depth(reader.entries().iter().map(|e| e.name.as_str()).filter(|n| layout::selected(n, &options.selection)), options);

    for index in 0..count {
        let entry = reader.entries()[index].clone();

        if !layout::selected(&entry.name, &options.selection) {
            continue;
        }
        ZipReader::<R>::check_readable(&entry, options.password.as_ref())?;

        let Some(relative) = layout::place(&entry.name, strip, options, &mut rejected)? else { continue };

        let range = reader.entry_range(index)?;
        let planned = Planned { path: relative, name: entry.name.clone(), kind: entry.meta.kind, meta: entry.meta.clone(), range };

        match claims.claim(&planned.path, plan.len(), planned.kind, options.overwrite, &mut rejected)? {
            Claim::Fresh => plan.push(planned),
            Claim::Replaces(slot) => plan[slot] = planned,
            Claim::Drop => {}
        }
    }

    Ok((plan, rejected))
}
