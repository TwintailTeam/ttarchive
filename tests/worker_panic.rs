mod common;

use common::TempDir;
use ttarchive::{Archive, ArchiveType, Error};

#[test]
fn a_panic_on_a_worker_thread_comes_back_as_an_error() {
    let dir = TempDir::new("worker-panic");
    for index in 0..40 {
        dir.write(format!("src/file-{index:03}.bin"), common::pseudo_random(20_000, index as u32 + 1));
    }
    let source = dir.join("src");

    for kind in [ArchiveType::Zip, ArchiveType::Tar] {
        let label = kind.extension();
        let archive = dir.join(format!("panic{label}"));
        Archive::new(&archive).set_type(kind).create_from([&source]).unwrap();

        let caller = std::thread::current().id();
        let on_a_worker = move |_: &ttarchive::ProgressUpdate<'_>| assert!(std::thread::current().id() == caller, "a callback that panics on a worker, as a test");
        let result = Archive::new(&archive).set_threads(Some(4)).on_progress(on_a_worker).extract_to(dir.join(format!("out{label}")));
        assert!(matches!(result, Err(Error::WorkerPanic)), "{label}: {result:?}");
    }
}
