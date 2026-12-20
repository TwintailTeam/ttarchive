use crate::utils::error::{Error, Result, Unsupported};

pub const PREALLOC_MAX: usize = 1 << 20;

pub const MAX_CODEC_MEMORY: u32 = 1 << 30;

/// How much memory an archive may make a reader set aside.
///
/// An archive dictates the size of several things a reader must hold: a
/// decoder's dictionary or model, the decoded header of a 7z, the buffer a
/// legacy ZIP method works in. A few bytes of crafted archive can ask for
/// gigabytes, so each such request is checked against this limit first and
/// refused with [`Error::MemoryLimit`] when it is over.
///
/// The limit covers one piece of work at a time: one decoder, or one header.
/// Entries decoded on several threads at once are each allowed it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryLimit(Option<u64>);

impl MemoryLimit {
    /// The limit used when none is set: 1 GiB.
    pub const DEFAULT_BYTES: u64 = 1 << 30;

    /// No limit at all: whatever the archive asks for is attempted.
    pub const UNLIMITED: MemoryLimit = MemoryLimit(None);

    /// A limit of `bytes`, or none for `None`.
    pub const fn new(bytes: Option<u64>) -> Self { MemoryLimit(bytes) }

    /// The limit in bytes, or `None` when there is none.
    pub const fn bytes(self) -> Option<u64> { self.0 }

    /// Check one request of `needed` bytes for `what`.
    pub fn allow(self, needed: u64, what: &'static str) -> Result<()> {
        match self.0 {
            Some(limit) if needed > limit => Err(Error::MemoryLimit { needed, limit, what }),
            _ => Ok(()),
        }
    }

    /// Start counting requests that add up, as the parts of a header do.
    pub fn budget(self) -> Budget { Budget { limit: self, used: 0 } }
}

impl Default for MemoryLimit {
    fn default() -> Self { MemoryLimit(Some(Self::DEFAULT_BYTES)) }
}

/// A running total checked against a [`MemoryLimit`].
#[derive(Debug, Clone)]
pub struct Budget {
    limit: MemoryLimit,
    used: u64,
}

impl Budget {
    /// Add `bytes` for `what` to the total, failing once it passes the limit.
    pub fn charge(&mut self, bytes: u64, what: &'static str) -> Result<()> {
        self.used = self.used.saturating_add(bytes);
        self.limit.allow(self.used, what)
    }

    /// Add `count` items of `each` bytes.
    pub fn charge_each(&mut self, count: usize, each: usize, what: &'static str) -> Result<()> { self.charge((count as u64).saturating_mul(each as u64), what) }
}

/// The longest symbolic link target worth reading: no platform resolves a
/// longer one, so an entry claiming more is not a link.
pub const MAX_LINK_TARGET: u64 = 32 * 1024;

pub fn link_target(declared: u64, name: &str) -> Result<()> {
    if declared > MAX_LINK_TARGET {
        return Err(Error::malformed(format!("symbolic link {name:?} claims a {declared} byte target; {MAX_LINK_TARGET} is the most any system resolves")));
    }
    Ok(())
}

pub fn prealloc(declared: u64) -> usize { declared.min(PREALLOC_MAX as u64) as usize }

pub fn codec_memory(declared: u32, codec: &'static str) -> Result<usize> {
    if declared > MAX_CODEC_MEMORY {
        return Err(Error::Unsupported(Unsupported::Other(codec)));
    }
    Ok(declared as usize)
}

pub fn zeroed(len: usize) -> Result<Vec<u8>> {
    let refused = || Error::malformed(format!("this build cannot set aside the {len} bytes the archive asks a codec for"));
    if len == 0 {
        return Ok(Vec::new());
    }
    let layout = std::alloc::Layout::array::<u8>(len).map_err(|_| refused())?;

    // Asked of the allocator directly, for two things `vec![0; len]` cannot
    // give together: a refusal comes back as a null pointer rather than an
    // abort, and the memory arrives zeroed without being written, so pages
    // of it that are never used are never made real.
    //
    // SAFETY: the layout has a size above zero. A pointer that is not null
    // is to `len` bytes, all zero, from the global allocator under exactly
    // the layout a `Vec<u8>` of capacity `len` frees with.
    unsafe {
        let pointer = std::alloc::alloc_zeroed(layout);
        if pointer.is_null() {
            return Err(refused());
        }
        Ok(Vec::from_raw_parts(pointer, len, len))
    }
}
