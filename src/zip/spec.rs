pub(crate) const LOCAL_HEADER_SIG: u32 = 0x0403_4b50;
pub(crate) const CENTRAL_HEADER_SIG: u32 = 0x0201_4b50;
pub(crate) const EOCD_SIG: u32 = 0x0605_4b50;
pub(crate) const ZIP64_EOCD_SIG: u32 = 0x0606_4b50;
pub(crate) const ZIP64_LOCATOR_SIG: u32 = 0x0706_4b50;
pub(crate) const DATA_DESCRIPTOR_SIG: u32 = 0x0807_4b50;

pub(crate) const LOCAL_HEADER_LEN: usize = 30;
pub(crate) const EOCD_LEN: usize = 22;
pub(crate) const ZIP64_LOCATOR_LEN: usize = 20;

pub(crate) const U16_MAX: u16 = 0xFFFF;
pub(crate) const U32_MAX: u32 = 0xFFFF_FFFF;

pub(crate) const MAX_COMMENT_LEN: usize = 0xFFFF;

pub(crate) mod flags {
    pub(crate) const ENCRYPTED: u16 = 1 << 0;
    pub(crate) const LZMA_END_MARKER: u16 = 1 << 1;
    pub(crate) const DATA_DESCRIPTOR: u16 = 1 << 3;
    pub(crate) const STRONG_ENCRYPTION: u16 = 1 << 6;
    pub(crate) const UTF8: u16 = 1 << 11;
}

pub(crate) mod extra_id {
    pub(crate) const ZIP64: u16 = 0x0001;
    pub(crate) const NTFS: u16 = 0x000a;
    pub(crate) const EXTENDED_TIMESTAMP: u16 = 0x5455;
    pub(crate) const INFOZIP_UNIX1: u16 = 0x5855;
    pub(crate) const UNICODE_COMMENT: u16 = 0x6375;
    pub(crate) const UNICODE_PATH: u16 = 0x7075;
    pub(crate) const INFOZIP_UNIX2: u16 = 0x7875;
    pub(crate) const AES: u16 = 0x9901;
}

pub(crate) mod host {
    pub(crate) const MSDOS: u8 = 0;
    pub(crate) const UNIX: u8 = 3;
    pub(crate) const NTFS: u8 = 10;
    pub(crate) const DARWIN: u8 = 19;

    pub(crate) fn has_unix_mode(host: u8) -> bool { matches!(host, UNIX | DARWIN) }
}

pub(crate) mod version {
    pub(crate) const ZIP64: u16 = 45;
    pub(crate) const BZIP2: u16 = 46;
    pub(crate) const LZMA: u16 = 63;
}

pub(crate) fn make_version_made_by(host: u8, spec: u8) -> u16 { ((host as u16) << 8) | spec as u16 }
