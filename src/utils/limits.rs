use crate::utils::error::{Error, Result, Unsupported};

pub const PREALLOC_MAX: usize = 1 << 20;

pub const MAX_CODEC_MEMORY: u32 = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemoryLimit(Option<u64>);

impl MemoryLimit {
    pub(crate) const DEFAULT_BYTES: u64 = 1 << 30;

    pub const UNLIMITED: MemoryLimit = MemoryLimit(None);

    pub const fn new(bytes: Option<u64>) -> Self { MemoryLimit(bytes) }

    pub const fn bytes(self) -> Option<u64> { self.0 }

    pub fn allow(self, needed: u64, what: &'static str) -> Result<()> {
        match self.0 {
            Some(limit) if needed > limit => Err(Error::MemoryLimit { needed, limit, what }),
            _ => Ok(()),
        }
    }

    pub fn budget(self) -> Budget { Budget { limit: self, used: 0 } }
}

impl Default for MemoryLimit {
    fn default() -> Self { MemoryLimit(Some(Self::DEFAULT_BYTES)) }
}

#[derive(Debug, Clone)]
pub struct Budget {
    limit: MemoryLimit,
    used: u64,
}

impl Budget {
    pub(crate) fn charge(&mut self, bytes: u64, what: &'static str) -> Result<()> {
        self.used = self.used.saturating_add(bytes);
        self.limit.allow(self.used, what)
    }

    pub(crate) fn charge_each(&mut self, count: usize, each: usize, what: &'static str) -> Result<()> { self.charge((count as u64).saturating_mul(each as u64), what) }
}

const MAX_LINK_TARGET: u64 = 32 * 1024;

pub(crate) fn link_target(declared: u64, name: &str) -> Result<()> {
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

    unsafe {
        let pointer = std::alloc::alloc_zeroed(layout);
        if pointer.is_null() {
            return Err(refused());
        }
        Ok(Vec::from_raw_parts(pointer, len, len))
    }
}
