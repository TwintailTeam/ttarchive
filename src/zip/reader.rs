use std::io::{Read, Seek};

use crate::codecs::{self, Method};
use crate::crypto::Password;
use crate::crypto::stream::{DecryptReader, Rest};
use crate::crypto::winzip_aes::Strength;
use crate::pipeline::entry::{Entry, ZipDetail};
use crate::utils::error::{Error, Result, Unsupported};
use crate::utils::io::{CrcReader, SectionReader};
use crate::utils::progress::Reporter;
use crate::zip::parsers::{central, eocd, local};
use crate::zip::spec::{CENTRAL_HEADER_SIG, flags};
use crate::zip::volumes::{Scheme, VolumeLayout};

pub struct ZipReader<R> {
    source: R,
    entries: Vec<Entry>,
    comment: Vec<u8>,
    layout: VolumeLayout,
    prefix: u64,
}

/// How many bytes sit in front of the archive that its offsets do not count.
///
/// A self-extracting stub, a shebang line or any other file an archive was
/// appended to moves everything without the offsets inside knowing. The gap
/// between where the directory claims to end and where the record after it
/// really is gives the length, accepted only if the directory is there.
fn prefix_len<R: Read + Seek>(source: &mut R, directory: &eocd::Directory, recorded: u64) -> Result<u64> {
    let Some(gap) = recorded.checked_add(directory.size).and_then(|end| directory.directory_end.checked_sub(end)).filter(|gap| *gap > 0) else {
        return Ok(0);
    };
    if directory.entries == 0 || starts_central(source, recorded)? {
        return Ok(0);
    }
    Ok(if starts_central(source, recorded + gap)? { gap } else { 0 })
}

fn starts_central<R: Read + Seek>(source: &mut R, at: u64) -> Result<bool> {
    let mut signature = [0u8; 4];
    source.seek(std::io::SeekFrom::Start(at))?;
    match source.read_exact(&mut signature) {
        Ok(()) => Ok(signature == CENTRAL_HEADER_SIG.to_le_bytes()),
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(false),
        Err(e) => Err(Error::Io(e)),
    }
}

impl<R: Read + Seek> ZipReader<R> {
    pub fn new(mut source: R) -> Result<Self> {
        let len = source.seek(std::io::SeekFrom::End(0))?;
        Self::with_layout(source, VolumeLayout::single(len))
    }

    pub fn with_layout(mut source: R, layout: VolumeLayout) -> Result<Self> {
        let directory = eocd::find(&mut source, &layout)?;

        let recorded = layout.global_offset(directory.directory_disk, directory.offset)?;
        let prefix = if layout.scheme() == Scheme::Single { prefix_len(&mut source, &directory, recorded)? } else { 0 };
        let directory_offset = recorded + prefix;
        eocd::validate_range(directory_offset, directory.size, layout.total_len())?;

        let size = usize::try_from(directory.size).map_err(|_| Error::malformed_at(format!("central directory of {} bytes is more than this build can address", directory.size), directory_offset))?;
        let mut buf = crate::utils::limits::zeroed(size)?;
        source.seek(std::io::SeekFrom::Start(directory_offset))?;
        source.read_exact(&mut buf).map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { Error::malformed_at("central directory is truncated", directory_offset) } else { Error::Io(e) })?;

        let entries = central::parse_all(&buf, directory_offset, directory.entries)?;

        Ok(ZipReader { source, entries, comment: directory.comment, layout, prefix })
    }

    pub fn layout(&self) -> &VolumeLayout { &self.layout }

    pub fn entries(&self) -> &[Entry] { &self.entries }

    pub fn len(&self) -> usize { self.entries.len() }

    pub fn is_empty(&self) -> bool { self.entries.is_empty() }

    pub fn comment(&self) -> &[u8] { &self.comment }

    pub fn index_of(&self, name: &str) -> Option<usize> { self.entries.iter().position(|e| e.name == name) }

    pub fn into_inner(self) -> R { self.source }

    pub fn check_readable(entry: &Entry, password: Option<&Password>) -> Result<Method> {
        let zip = zip_detail(entry)?;
        if zip.flags & flags::STRONG_ENCRYPTION != 0 && zip.aes.is_none() {
            return Err(Error::Unsupported(Unsupported::StrongEncryption));
        }
        if zip.is_encrypted() && password.is_none() {
            return Err(Error::PasswordRequired { entry: entry.name.clone() });
        }
        zip.method()
    }

    pub fn encryption_of(entry: &Entry) -> EntryEncryption {
        let Ok(zip) = zip_detail(entry) else { return EntryEncryption::None };
        if !zip.is_encrypted() {
            return EntryEncryption::None;
        }
        match &zip.aes {
            Some(aes) => EntryEncryption::Aes(aes.strength),
            None => EntryEncryption::ZipCrypto,
        }
    }

    pub fn entry_range(&mut self, index: usize) -> Result<EntryRange> {
        let entry = self.entries.get(index).ok_or_else(|| Error::malformed(format!("entry index {index} out of range")))?;

        let zip = zip_detail(entry)?;

        let header_offset = self.layout.global_offset(zip.disk_start, zip.local_header_offset)?.checked_add(self.prefix).ok_or_else(|| Error::malformed("local header offset overflows"))?;
        let header = local::read_at(&mut self.source, header_offset)?;

        let compressed_size = if zip.has_data_descriptor() || header.compressed_size == 0 { zip.compressed_size } else { header.compressed_size };

        let check_byte = if zip.has_data_descriptor() { (header.mod_time >> 8) as u8 } else { (zip.crc32 >> 24) as u8 };

        let verify_crc = zip.aes.as_ref().is_none_or(|aes| aes.version == 1);

        Ok(EntryRange { offset: header.data_offset, compressed_size, uncompressed_size: entry.size, crc32: zip.crc32, method_code: zip.effective_method_code(), encryption: Self::encryption_of(entry), check_byte, verify_crc, flags: zip.flags })
    }

    pub fn entry_reader(&mut self, index: usize) -> Result<EntryReader<'_>> { self.entry_reader_with(index, None) }

    pub fn entry_reader_with(&mut self, index: usize, password: Option<&Password>) -> Result<EntryReader<'_>> {
        let entry = self.entries.get(index).ok_or_else(|| Error::malformed(format!("entry index {index} out of range")))?.clone();

        let method = Self::check_readable(&entry, password)?;
        let range = self.entry_range(index)?;

        let section = SectionReader::new(&mut self.source, range.offset, range.compressed_size)?;
        let (plain, rest) = open_decrypted(section, &range, password)?;
        let decoded = codecs::decoder(method, plain, entry.size, range.flags)?;

        Ok(EntryReader { inner: CrcReader::new(decoded), rest, expected_crc: range.crc32, expected_size: entry.size, name: entry.name, verify_crc: range.verify_crc, finished: false })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryRange {
    pub offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
    pub method_code: u16,
    pub encryption: EntryEncryption,
    pub check_byte: u8,
    pub verify_crc: bool,
    pub flags: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryEncryption {
    None,
    ZipCrypto,
    Aes(Strength),
}

pub struct EntryReader<'a> {
    inner: CrcReader<Box<dyn Read + 'a>>,
    rest: Rest<'a>,
    expected_crc: u32,
    expected_size: u64,
    name: String,
    verify_crc: bool,
    finished: bool,
}

impl EntryReader<'_> {
    fn verify(&mut self) -> std::io::Result<()> {
        if self.finished {
            return Ok(());
        }
        self.finished = true;

        // Before anything else is said about the entry: a decoder that
        // stopped short of the entry's end has not yet reached the code that
        // says whether its bytes are the ones that were encrypted.
        self.rest.settle()?;

        let found = self.inner.count();
        if found != self.expected_size {
            return Err(Error::SizeMismatch { entry: self.name.clone(), expected: self.expected_size, found }.into());
        }

        let crc = self.inner.crc();
        if self.verify_crc && crc != self.expected_crc {
            return Err(Error::ChecksumMismatch { entry: self.name.clone(), expected: self.expected_crc, found: crc }.into());
        }

        Ok(())
    }
}

impl Read for EntryReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n == 0 {
            self.verify()?;
        }
        Ok(n)
    }
}

pub fn read_range<R: Read + Seek>(source: R, range: &EntryRange, name: &str, out: &mut impl std::io::Write, reporter: &Reporter, buffer: &mut [u8], password: Option<&Password>) -> Result<()> { read_range_within(source, range, name, out, reporter, buffer, password, crate::utils::limits::MemoryLimit::default()) }

/// [`read_range`], with the memory its decoder may set aside held to `limit`.
#[allow(clippy::too_many_arguments)]
pub fn read_range_within<R: Read + Seek>(source: R, range: &EntryRange, name: &str, out: &mut impl std::io::Write, reporter: &Reporter, buffer: &mut [u8], password: Option<&Password>, limit: crate::utils::limits::MemoryLimit) -> Result<()> {
    let method = Method::from_code(range.method_code)?;
    let section = SectionReader::new(source, range.offset, range.compressed_size)?;
    let (plain, mut rest) = open_decrypted(section, range, password)?;
    let mut decoded = CrcReader::new(codecs::decoder_within(method, plain, range.uncompressed_size, range.flags, limit)?);

    let mut written = 0u64;
    loop {
        let n = match decoded.read(buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::from(e)),
        };
        written += n as u64;
        if written > range.uncompressed_size {
            return Err(Error::SizeMismatch { entry: name.to_owned(), expected: range.uncompressed_size, found: written });
        }
        out.write_all(&buffer[..n])?;
        reporter.add_bytes(n as u64);
    }

    // The decoder has stopped where its stream ends, which need not be where
    // the entry does. An AES entry's authentication code follows its last
    // byte, so the rest is read here for the code to be reached and checked.
    rest.settle()?;

    if written != range.uncompressed_size {
        return Err(Error::SizeMismatch { entry: name.to_owned(), expected: range.uncompressed_size, found: written });
    }

    let crc = decoded.crc();
    if range.verify_crc && crc != range.crc32 {
        return Err(Error::ChecksumMismatch { entry: name.to_owned(), expected: range.crc32, found: crc });
    }

    Ok(())
}

fn open_decrypted<'a, R: Read + 'a>(source: R, range: &EntryRange, password: Option<&Password>) -> Result<(Box<dyn Read + 'a>, Rest<'a>)> {
    match range.encryption {
        EntryEncryption::None => Ok((Box::new(source), Rest::none())),

        EntryEncryption::ZipCrypto => {
            let password = password.ok_or(Error::WrongPassword)?;
            Ok((Box::new(DecryptReader::zipcrypto(source, password, range.compressed_size, range.check_byte)?), Rest::none()))
        }

        EntryEncryption::Aes(strength) => {
            let password = password.ok_or(Error::WrongPassword)?;
            let (lent, rest) = Rest::of(DecryptReader::winzip_aes(source, password, range.compressed_size, strength)?);
            Ok((Box::new(lent), rest))
        }
    }
}

fn zip_detail(entry: &Entry) -> Result<&ZipDetail> { entry.zip().ok_or_else(|| Error::malformed(format!("entry {:?} is not a zip entry", entry.name))) }
