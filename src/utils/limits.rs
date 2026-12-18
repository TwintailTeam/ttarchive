use crate::utils::error::{Error, Result, Unsupported};

pub const PREALLOC_MAX: usize = 1 << 20;

pub const MAX_CODEC_MEMORY: u32 = 1 << 30;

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
    let mut probe: Vec<u8> = Vec::new();
    probe.try_reserve_exact(len).map_err(|_| Error::malformed(format!("this build cannot set aside the {len} bytes the archive asks a codec for")))?;
    drop(probe);
    Ok(vec![0u8; len])
}
