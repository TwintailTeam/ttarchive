// A tar header says how long its file is before the first byte of it is
// written, so a file that gets shorter while it is being read has to be made
// up to the length its header gave, or everything after it is lost.
mod common;

use std::fs;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use common::{TempDir, pseudo_random};
use ttarchive::Archive;

const LEN: usize = 48 << 20;
const CUT_AFTER: u64 = 4 << 20;

#[test]
fn a_file_cut_short_while_it_is_read_is_made_up_with_zeros_and_the_archive_stays_whole() {
    for suffix in [".tar", ".tar.gz"] {
        let dir = TempDir::new("tar-shrinking");
        let original = pseudo_random(LEN, 5);
        let shrinking = dir.write("src/a-shrinking.bin", &original);
        dir.write("src/b-after.txt", b"still here");

        let cut = Arc::new(AtomicBool::new(false));
        let archive = dir.join(format!("out{suffix}"));
        let (victim, done) = (shrinking.clone(), cut.clone());
        Archive::new(&archive)
            .set_threads(Some(1))
            .on_progress(move |update| {
                if update.processed_bytes >= CUT_AFTER && !done.swap(true, Ordering::SeqCst) {
                    fs::OpenOptions::new().write(true).open(&victim).unwrap().set_len(0).unwrap();
                }
            })
            .create_from([dir.join("src")])
            .unwrap_or_else(|e| panic!("{suffix}: {e}"));
        assert!(cut.load(Ordering::SeqCst), "{suffix}: the file was never cut, so nothing was tested");

        let out = dir.join("out");
        Archive::new(&archive).extract_to(&out).unwrap_or_else(|e| panic!("{suffix}: {e}"));
        assert_eq!(fs::read(out.join("src/b-after.txt")).unwrap(), b"still here", "{suffix}: the entry after the short file");

        let back = fs::read(out.join("src/a-shrinking.bin")).unwrap();
        assert_eq!(back.len(), LEN, "{suffix}: the entry is as long as its header says");
        let kept = back.iter().zip(&original).take_while(|(a, b)| a == b).count();
        assert!(kept >= CUT_AFTER as usize && kept < LEN, "{suffix}: {kept} bytes of the file were kept, so it was not cut while it was read");
        assert!(back[kept..].iter().all(|&byte| byte == 0), "{suffix}: what was missing is made up with something other than zeros");
    }
}
