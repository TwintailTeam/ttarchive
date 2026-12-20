use std::io::{Read, Seek, SeekFrom, Write};

use crate::platform::{EntryKind, EntryMeta, mode};
use crate::tar::header::{self, BLOCK, Format, Header, Kind};
use crate::tar::pax::{self, Attributes};
use crate::tar::sparse;
use crate::utils::error::Result;

const PAX_NAME: &str = "PaxHeaders/pax";

const SPARSE_NAME: &str = "GNUSparseFile/data";

pub struct TarWriter<W: Write> {
    inner: W,
    written: u64,
    format: Format,
    head: Header,
}

impl<W: Write> TarWriter<W> {
    pub fn new(inner: W) -> Self { TarWriter { inner, written: 0, format: Format::Pax, head: Header::default() } }

    pub fn with_format(inner: W, format: Format) -> Self { TarWriter { inner, written: 0, format, head: Header::default() } }

    fn emit(&mut self, bytes: &[u8]) -> Result<()> {
        self.inner.write_all(bytes)?;
        self.written += bytes.len() as u64;
        Ok(())
    }

    fn pad_to_block(&mut self, size: u64) -> Result<()> {
        let pad = header::padding(size);
        if pad > 0 {
            self.emit(&vec![0u8; pad])?;
        }
        Ok(())
    }

    fn emit_metadata(&mut self, kind: Kind, name: &str, payload: &[u8]) -> Result<()> {
        let head = Header { name: name.as_bytes().to_vec(), mode: 0o644, size: payload.len() as u64, kind, format: self.format, ..Header::default() };

        self.emit(&header::write(&head))?;
        self.emit(payload)?;
        self.pad_to_block(payload.len() as u64)
    }

    pub fn start_entry(&mut self, name: &str, meta: &EntryMeta, size: u64, linkname: &str) -> Result<()> {
        let kind = match meta.kind {
            EntryKind::Directory => Kind::Directory,
            EntryKind::Symlink => Kind::Symlink,
            EntryKind::File => Kind::Regular,
        };

        self.write_header(name, meta, size, linkname, kind)
    }

    pub fn add_hard_link(&mut self, name: &str, meta: &EntryMeta, linkname: &str) -> Result<()> { self.write_header(name, meta, 0, linkname, Kind::HardLink) }

    fn write_header(&mut self, name: &str, meta: &EntryMeta, size: u64, linkname: &str, kind: Kind) -> Result<()> {
        let slashed = if kind == Kind::Directory && !name.ends_with('/') { Some(format!("{name}/")) } else { None };
        let stored: &str = slashed.as_deref().unwrap_or(name);

        let mut extended = Attributes::default();

        let name_fits = header::split_ustar_name(stored.as_bytes()).is_some();
        if !name_fits {
            match self.format {
                Format::Gnu => self.emit_metadata(Kind::GnuLongName, "././@LongLink", &with_nul(stored.as_bytes()))?,
                _ => extended.set("path", stored.as_bytes().to_vec()),
            }
        }

        if linkname.len() > header::LINKNAME.1 {
            match self.format {
                Format::Gnu => self.emit_metadata(Kind::GnuLongLink, "././@LongLink", &with_nul(linkname.as_bytes()))?,
                _ => extended.set("linkpath", linkname.as_bytes().to_vec()),
            }
        }

        let mut head = std::mem::take(&mut self.head);

        head.name.clear();
        head.name.extend_from_slice(stored.as_bytes());
        head.linkname.clear();
        head.linkname.extend_from_slice(linkname.as_bytes());

        head.uid = meta.uid.unwrap_or(0) as u64;
        head.gid = meta.gid.unwrap_or(0) as u64;
        head.mode = meta.effective_mode() & mode::PERM_MASK;
        head.size = if kind == Kind::Regular { size } else { 0 };
        head.mtime = meta.mtime.unwrap_or(0);
        head.kind = kind;
        head.devmajor = 0;
        head.devminor = 0;
        head.format = self.format;

        self.owner_name("uname", meta.user.as_deref(), header::UNAME.1, &mut extended, &mut head.uname);
        self.owner_name("gname", meta.group.as_deref(), header::GNAME.1, &mut extended, &mut head.gname);

        if !extended.is_empty() {
            let payload = pax::encode(&extended);
            self.emit_metadata(Kind::PaxNext, PAX_NAME, &payload)?;
        }

        let block = header::write(&head);
        self.head = head;

        self.emit(&block)
    }

    fn owner_name(&self, key: &str, name: Option<&str>, width: usize, extended: &mut Attributes, out: &mut Vec<u8>) {
        out.clear();

        let Some(name) = name.filter(|name| !name.is_empty()) else { return };
        if name.len() <= width {
            out.extend_from_slice(name.as_bytes());
            return;
        }
        if self.format != Format::Gnu {
            extended.set(key, name.as_bytes().to_vec());
        }
    }

    pub fn add_sparse(&mut self, name: &str, meta: &EntryMeta, data: &[u8]) -> Result<bool> {
        if self.add_sparse_from(name, meta, &mut std::io::Cursor::new(data), data.len() as u64)? {
            return Ok(true);
        }
        self.add_entry(name, meta, data, "")?;
        Ok(false)
    }

    /// Store `size` bytes of `file` with their long runs of zeros left out.
    ///
    /// The file is read twice, once to find the holes and once to copy what
    /// lies between them, so it is never held in memory. Returns `false`,
    /// having written nothing, when the file has too few zeros to gain from
    /// it; the caller then stores it the ordinary way.
    pub fn add_sparse_from<F: Read + Seek>(&mut self, name: &str, meta: &EntryMeta, file: &mut F, size: u64) -> Result<bool> {
        let mut buffer = vec![0u8; crate::utils::io::COPY_BUF];

        file.seek(SeekFrom::Start(0))?;
        let mut scanner = sparse::Scanner::default();
        let mut left = size;
        while left > 0 {
            let want = left.min(buffer.len() as u64) as usize;
            let n = match file.read(&mut buffer[..want]) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e.into()),
            };
            scanner.feed(&buffer[..n]);
            left -= n as u64;
        }

        let map = scanner.finish(size);
        if !sparse::worth_it(&map) {
            return Ok(false);
        }

        let head = sparse::to_data(&map);
        let stored = head.len() as u64 + map.stored_size();

        let mut extended = Attributes::default();
        extended.set("GNU.sparse.major", b"1".to_vec());
        extended.set("GNU.sparse.minor", b"0".to_vec());
        extended.set("GNU.sparse.name", name.as_bytes().to_vec());
        extended.set("GNU.sparse.realsize", size.to_string().into_bytes());
        extended.set("size", stored.to_string().into_bytes());
        let mut uname = Vec::new();
        let mut gname = Vec::new();
        self.owner_name("uname", meta.user.as_deref(), header::UNAME.1, &mut extended, &mut uname);
        self.owner_name("gname", meta.group.as_deref(), header::GNAME.1, &mut extended, &mut gname);

        self.emit_metadata(Kind::PaxNext, PAX_NAME, &pax::encode(&extended))?;

        let header = Header { name: SPARSE_NAME.as_bytes().to_vec(), mode: meta.effective_mode() & mode::PERM_MASK, uid: meta.uid.unwrap_or(0) as u64, gid: meta.gid.unwrap_or(0) as u64, size: stored, mtime: meta.mtime.unwrap_or(0), kind: Kind::Regular, uname, gname, format: self.format, ..Header::default() };

        self.emit(&header::write(&header))?;
        self.emit(&head)?;

        for segment in &map.segments {
            if segment.length == 0 {
                continue;
            }
            file.seek(SeekFrom::Start(segment.offset))?;

            let mut left = segment.length;
            while left > 0 {
                let want = left.min(buffer.len() as u64) as usize;
                let n = match file.read(&mut buffer[..want]) {
                    // The file shrank since it was scanned. The header has
                    // gone out, so the missing bytes are stored as zeros.
                    Ok(0) => {
                        buffer[..want].fill(0);
                        want
                    }
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                };
                self.emit(&buffer[..n])?;
                left -= n as u64;
            }
        }

        self.pad_to_block(stored)?;
        Ok(true)
    }

    pub fn write_data(&mut self, data: &[u8]) -> Result<()> { self.emit(data) }

    pub fn finish_entry(&mut self, size: u64) -> Result<()> { self.pad_to_block(size) }

    pub fn add_entry(&mut self, name: &str, meta: &EntryMeta, data: &[u8], linkname: &str) -> Result<()> {
        self.start_entry(name, meta, data.len() as u64, linkname)?;
        if meta.kind == EntryKind::File {
            self.write_data(data)?;
            self.finish_entry(data.len() as u64)?;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<W> {
        self.emit(&[0u8; BLOCK * 2])?;

        let tail = self.written % (BLOCK as u64 * 20);
        if tail != 0 {
            self.emit(&vec![0u8; (BLOCK as u64 * 20 - tail) as usize])?;
        }

        self.inner.flush()?;
        Ok(self.inner)
    }
}

fn with_nul(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.push(0);
    out
}
