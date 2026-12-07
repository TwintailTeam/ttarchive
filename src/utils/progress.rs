use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Whether an archive is being read or written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    /// An archive is being extracted.
    Extract,
    /// An archive is being written.
    Create,
}

/// The progress figures handed to a callback.
#[derive(Debug, Clone, Copy)]
pub struct ProgressUpdate<'a> {
    /// Whether the archive is being extracted or created.
    pub operation: Operation,

    /// Uncompressed bytes handled so far, across every entry.
    pub processed_bytes: u64,

    /// Uncompressed bytes expected in total.
    ///
    /// Zero while the total is unknown, as in a streamed archive that records
    /// sizes after the data. [`ProgressUpdate::percent`] returns `None` then.
    pub total_bytes: u64,

    /// Entries finished so far.
    pub processed_entries: u64,

    /// Entries in total, or zero while unknown.
    pub total_entries: u64,

    /// The name of an entry being worked on, if any.
    ///
    /// Workers handle several entries at once, so this is whichever started
    /// most recently, not a position in the archive.
    pub current_entry: Option<&'a str>,
}

impl ProgressUpdate<'_> {
    /// Progress from `0.0` to `100.0`, or `None` when the total is unknown.
    pub fn percent(&self) -> Option<f64> {
        if self.total_bytes == 0 {
            return None;
        }
        let pct = self.processed_bytes as f64 / self.total_bytes as f64 * 100.0;
        Some(pct.min(100.0))
    }
}

/// A receiver for progress updates.
///
/// Implemented for every `Fn(&ProgressUpdate<'_>) + Send + Sync`, so a closure
/// can be passed directly.
pub trait ProgressCallback: Send + Sync {
    /// Called as the work progresses.
    fn on_progress(&self, update: &ProgressUpdate<'_>);
}

impl<F: Fn(&ProgressUpdate<'_>) + Send + Sync> ProgressCallback for F {
    fn on_progress(&self, update: &ProgressUpdate<'_>) { self(update) }
}

const BYTE_THRESHOLD: u64 = 256 * 1024;
const TIME_THRESHOLD: Duration = Duration::from_millis(16);

#[derive(Clone)]
pub struct Reporter {
    inner: Option<Arc<Inner>>,
}

struct Inner {
    callback: Arc<dyn ProgressCallback>,
    operation: Operation,
    processed_bytes: AtomicU64,
    total_bytes: AtomicU64,
    processed_entries: AtomicU64,
    total_entries: AtomicU64,
    last_emit_bytes: AtomicU64,
    last_emit_micros: AtomicU64,
    start: Instant,
}

impl Reporter {
    pub fn disabled() -> Self { Reporter { inner: None } }

    pub fn new(callback: Arc<dyn ProgressCallback>, operation: Operation) -> Self { Reporter { inner: Some(Arc::new(Inner { callback, operation, processed_bytes: AtomicU64::new(0), total_bytes: AtomicU64::new(0), processed_entries: AtomicU64::new(0), total_entries: AtomicU64::new(0), last_emit_bytes: AtomicU64::new(0), last_emit_micros: AtomicU64::new(0), start: Instant::now() })) } }

    pub fn set_totals(&self, total_bytes: u64, total_entries: u64) {
        let Some(inner) = &self.inner else { return };
        inner.total_bytes.store(total_bytes, Ordering::Relaxed);
        inner.total_entries.store(total_entries, Ordering::Relaxed);
        inner.emit(None);
    }

    #[inline]
    pub fn add_bytes(&self, delta: u64) {
        let Some(inner) = &self.inner else { return };
        let processed = inner.processed_bytes.fetch_add(delta, Ordering::Relaxed) + delta;

        if inner.should_emit(processed) {
            inner.emit(None);
        }
    }

    pub fn start_entry(&self, name: &str) {
        let Some(inner) = &self.inner else { return };
        inner.emit(Some(name));
    }

    pub fn finish_entry(&self) {
        let Some(inner) = &self.inner else { return };
        inner.processed_entries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn finish(&self) {
        let Some(inner) = &self.inner else { return };
        inner.emit(None);
    }
}

impl Inner {
    fn should_emit(&self, processed: u64) -> bool {
        let last = self.last_emit_bytes.load(Ordering::Relaxed);
        if processed.saturating_sub(last) >= BYTE_THRESHOLD && self.last_emit_bytes.compare_exchange(last, processed, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            return true;
        }

        let now = self.start.elapsed().as_micros() as u64;
        let last_time = self.last_emit_micros.load(Ordering::Relaxed);
        now.saturating_sub(last_time) >= TIME_THRESHOLD.as_micros() as u64 && self.last_emit_micros.compare_exchange(last_time, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
    }

    fn emit(&self, current_entry: Option<&str>) {
        let update = ProgressUpdate { operation: self.operation, processed_bytes: self.processed_bytes.load(Ordering::Relaxed), total_bytes: self.total_bytes.load(Ordering::Relaxed), processed_entries: self.processed_entries.load(Ordering::Relaxed), total_entries: self.total_entries.load(Ordering::Relaxed), current_entry };
        self.callback.on_progress(&update);
    }
}

impl std::fmt::Debug for Reporter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.debug_struct("Reporter").field("enabled", &self.inner.is_some()).finish() }
}
