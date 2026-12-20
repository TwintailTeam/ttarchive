//! Windows makes a link to a directory differently from a link to a file,
//! and has to be told which when the link is made. While an archive is being
//! extracted the directory may not be there yet, so the answer comes from
//! what the archive holds. That part is the same on every system, and is
//! tested here on whichever one the suite runs on.

use std::path::Path;

use ttarchive::platform::policy::{Shapes, directory_link, recorded_as_directory};
use ttarchive::platform::{EntryMeta, dos};

fn shapes() -> Shapes {
    let mut shapes = Shapes::new();
    shapes.directory(Path::new("docs"));
    shapes.file(Path::new("docs/readme.txt"));
    shapes.file(Path::new("src/deep/down/file.rs"));
    shapes.file(Path::new("top.txt"));
    shapes
}

#[test]
fn a_link_to_a_stored_directory_is_a_directory_link_wherever_the_directory_comes() {
    // What is recorded is the whole archive, so the order of its entries
    // does not come into it: the directory may be the last of them.
    let mut later = Shapes::new();
    later.file(Path::new("a.txt"));
    assert_eq!(later.leads_to_directory(Path::new("link"), "late"), None, "nothing is known of a target the archive does not hold");
    later.directory(Path::new("late"));
    assert_eq!(later.leads_to_directory(Path::new("link"), "late"), Some(true));

    assert_eq!(shapes().leads_to_directory(Path::new("link"), "docs"), Some(true));
    assert_eq!(shapes().leads_to_directory(Path::new("link"), "docs/readme.txt"), Some(false));
    assert_eq!(shapes().leads_to_directory(Path::new("link"), "top.txt"), Some(false));
}

#[test]
fn a_directory_that_is_only_implied_by_what_lies_in_it_counts() {
    let shapes = shapes();
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "src"), Some(true));
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "src/deep"), Some(true));
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "src/deep/down"), Some(true));
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "src/deep/down/file.rs"), Some(false));
}

#[test]
fn a_target_is_read_from_where_the_link_stands() {
    let shapes = shapes();
    assert_eq!(shapes.leads_to_directory(Path::new("src/deep/link"), "down"), Some(true));
    assert_eq!(shapes.leads_to_directory(Path::new("src/deep/link"), "../../docs"), Some(true));
    assert_eq!(shapes.leads_to_directory(Path::new("src/deep/link"), "../../docs/readme.txt"), Some(false));
    assert_eq!(shapes.leads_to_directory(Path::new("src/deep/link"), "docs"), None, "there is no src/deep/docs");

    // However it is spelt.
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "./docs/"), Some(true));
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "src\\deep"), Some(true));
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "src//deep/./down"), Some(true));
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "src/deep/../../docs"), Some(true));
}

#[test]
fn the_top_of_the_archive_is_a_directory() {
    let shapes = shapes();
    assert_eq!(shapes.leads_to_directory(Path::new("docs/up"), ".."), Some(true));
    assert_eq!(shapes.leads_to_directory(Path::new("here"), "."), Some(true));
    assert_eq!(shapes.leads_to_directory(Path::new("src/deep/up"), "../.."), Some(true));
}

#[test]
fn nothing_is_known_of_a_target_outside_the_archive() {
    let shapes = shapes();
    assert_eq!(shapes.leads_to_directory(Path::new("link"), ".."), None);
    assert_eq!(shapes.leads_to_directory(Path::new("docs/link"), "../../docs"), None);
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "/docs"), None);
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "\\docs"), None);
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "C:\\docs"), None);
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "c:docs"), None);
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "missing"), None);
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "docs/missing"), None);
}

#[test]
fn a_link_to_a_link_is_what_the_last_of_them_leads_to() {
    let mut shapes = shapes();
    shapes.link(Path::new("first"), "nested/second");
    shapes.link(Path::new("nested/second"), "../third");
    shapes.link(Path::new("third"), "src/deep");
    shapes.link(Path::new("to-file"), "nested/file-link");
    shapes.link(Path::new("nested/file-link"), "../top.txt");

    assert_eq!(shapes.leads_to_directory(Path::new("start"), "first"), Some(true));
    assert_eq!(shapes.leads_to_directory(Path::new("first"), "nested/second"), Some(true));
    assert_eq!(shapes.leads_to_directory(Path::new("start"), "to-file"), Some(false));

    // A link that leads out, or round in a ring, leads nowhere known.
    shapes.link(Path::new("out"), "../elsewhere");
    shapes.link(Path::new("ring-a"), "ring-b");
    shapes.link(Path::new("ring-b"), "ring-a");
    assert_eq!(shapes.leads_to_directory(Path::new("start"), "out"), None);
    assert_eq!(shapes.leads_to_directory(Path::new("start"), "ring-a"), None);
    assert_eq!(shapes.leads_to_directory(Path::new("ring-a"), "ring-b"), None);
}

#[test]
fn a_later_entry_of_the_same_name_is_the_one_that_counts() {
    let mut shapes = Shapes::new();
    shapes.file(Path::new("thing"));
    shapes.directory(Path::new("thing"));
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "thing"), Some(true));
    shapes.file(Path::new("thing"));
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "thing"), Some(false));
}

#[test]
fn the_entry_s_own_directory_attribute_speaks_only_where_the_archive_holds_nothing() {
    let marked = EntryMeta { dos_attrs: Some(dos::DIRECTORY | dos::ARCHIVE), ..EntryMeta::symlink() };
    let unmarked = EntryMeta { dos_attrs: Some(dos::ARCHIVE), ..EntryMeta::symlink() };
    let silent = EntryMeta::symlink();

    assert_eq!(recorded_as_directory(&marked), Some(true));
    assert_eq!(recorded_as_directory(&unmarked), None, "an archiver that never sets the attribute says nothing by leaving it off");
    assert_eq!(recorded_as_directory(&silent), None);

    let shapes = shapes();
    // A link out of the archive: the attribute is all there is.
    assert_eq!(shapes.knows(Path::new("link"), "../elsewhere", &marked), Some(true));
    assert_eq!(shapes.knows(Path::new("link"), "../elsewhere", &unmarked), None);
    // Within it, what the archive holds there outweighs the attribute.
    assert_eq!(shapes.knows(Path::new("link"), "top.txt", &marked), Some(false));
    assert_eq!(shapes.knows(Path::new("link"), "docs", &silent), Some(true));
}

#[test]
fn the_disk_is_asked_only_when_the_archive_knows_nothing() {
    for on_disk in [false, true] {
        assert!(directory_link(Some(true), on_disk));
        assert!(!directory_link(Some(false), on_disk));
        assert_eq!(directory_link(None, on_disk), on_disk);
    }
}

#[test]
fn shapes_are_kept_only_on_a_system_whose_links_have_kinds() {
    let mut shapes = Shapes::where_links_have_kinds();
    shapes.directory(Path::new("docs"));
    assert_eq!(shapes.leads_to_directory(Path::new("link"), "docs"), cfg!(windows).then_some(true));
}
