use crate::utils::error::{Error, Result};

#[cold]
fn too_far(distance: usize, held: usize, what: &str) -> Error { Error::malformed(format!("lzma {what} reaches {distance} bytes back, past the {held} held")) }

const DRAIN_THRESHOLD: usize = 64 * 1024;

const DRAIN_WHOLE: usize = 16 * 1024 * 1024;

const SLACK: usize = 32;

const WILD: usize = 16;

/// From this length up a match is copied in one move where it can be.
const LONG: usize = 96;

const GROWTH: usize = 64 * 1024;

pub(crate) struct Window {
    buf: Vec<u8>,
    filled: usize,
    read: usize,
    total: u64,
    dict_size: usize,
    floor: usize,
}

impl Window {
    pub(crate) fn new(dict_size: usize) -> Self { Window { buf: vec![0u8; SLACK], filled: 0, read: 0, total: 0, dict_size, floor: 0 } }

    pub(crate) fn total(&self) -> u64 { self.total }

    pub(crate) fn pending(&self) -> usize { self.filled - self.read }

    pub(crate) fn is_empty(&self) -> bool { self.history() == 0 }

    pub(crate) fn reset_dictionary(&mut self) { self.floor = self.filled; }

    #[inline]
    pub(crate) fn history(&self) -> usize { self.filled - self.floor }

    pub(crate) fn set_dictionary_size(&mut self, size: usize) { self.dict_size = size; }

    pub(crate) fn since(&self, from: u64) -> &[u8] {
        let behind = (self.total - from) as usize;
        &self.buf[self.filled - behind..self.filled]
    }

    pub(crate) fn take(&mut self, buf: &mut [u8]) -> usize {
        let n = self.pending().min(buf.len());
        buf[..n].copy_from_slice(&self.buf[self.read..self.read + n]);
        self.read += n;
        n
    }

    pub(crate) fn drain(&mut self) {
        let keep = self.dict_size.min(self.history());
        let droppable = self.filled - keep;
        let removable = self.read.min(droppable);

        // Dropping what has been read means moving everything kept down to
        // the front, so it is done only once a good part of that much can
        // go: a whole dictionary's worth while the dictionary is small, a
        // quarter of it once it is large. A fixed step would move a
        // gigabyte dictionary once for every few megabytes decoded.
        let threshold = self.dict_size.clamp(DRAIN_THRESHOLD, DRAIN_WHOLE).max(self.dict_size / 4);
        if removable >= threshold {
            self.buf.drain(..removable);
            self.filled -= removable;
            self.read -= removable;
            self.floor = self.floor.saturating_sub(removable);
        }
    }

    #[inline]
    fn room(&mut self, extra: usize) {
        let want = self.filled + extra + SLACK;
        if self.buf.len() < want {
            self.grow(want);
        }
    }

    #[cold]
    #[inline(never)]
    fn grow(&mut self, want: usize) { self.buf.resize(want.max(self.buf.len() + self.buf.len().clamp(SLACK, GROWTH)), 0); }

    #[inline]
    pub(crate) fn push(&mut self, byte: u8) {
        self.room(1);
        self.buf[self.filled] = byte;
        self.filled += 1;
        self.total += 1;
    }

    pub(crate) fn reserve(&mut self, extra: usize) { self.buf.reserve(extra + SLACK); }

    pub(crate) fn repeat(&mut self, byte: u8, count: usize) {
        self.room(count);
        self.buf[self.filled..self.filled + count].fill(byte);
        self.filled += count;
        self.total += count as u64;
    }

    pub(crate) fn extend(&mut self, data: &[u8]) {
        self.room(data.len());
        self.buf[self.filled..self.filled + data.len()].copy_from_slice(data);
        self.filled += data.len();
        self.total += data.len() as u64;
    }

    #[inline]
    pub(crate) fn extend_padded(&mut self, data: &[u8], len: usize) {
        debug_assert!(data.len() >= len);
        self.room(len.max(WILD));

        // Whole blocks are moved even where the last one runs past `len`:
        // a move of a fixed size needs no call and no loop over its bytes,
        // and what it writes beyond is slack that the next write covers.
        let at = self.filled;
        let padded = len.div_ceil(WILD) * WILD;
        if data.len() >= padded {
            for (to, from) in self.buf[at..at + padded].chunks_exact_mut(WILD).zip(data[..padded].chunks_exact(WILD)) {
                to.copy_from_slice(from);
            }
        } else {
            self.buf[at..at + len].copy_from_slice(&data[..len]);
        }

        self.filled += len;
        self.total += len as u64;
    }

    pub(crate) fn extend_from_reader(&mut self, reader: &mut impl std::io::Read, len: usize) -> std::io::Result<()> {
        self.room(len);
        reader.read_exact(&mut self.buf[self.filled..self.filled + len])?;
        self.filled += len;
        self.total += len as u64;
        Ok(())
    }

    #[inline]
    pub(crate) fn back(&self, distance: u32) -> Result<u8> {
        let distance = distance as usize;
        if distance == 0 || distance > self.history() {
            return Err(too_far(distance, self.history(), "reference"));
        }
        Ok(self.buf[self.filled - distance])
    }

    #[inline]
    pub(crate) fn last(&self) -> u8 { if self.history() == 0 { 0 } else { self.buf[self.filled - 1] } }

    #[inline(always)]
    pub(crate) fn copy_match(&mut self, distance: u32, len: u32) -> Result<()> {
        let distance = distance as usize;
        if distance == 0 || distance > self.history() {
            return Err(too_far(distance, self.history(), "match"));
        }

        let len = len as usize;
        self.room(len);

        let at = self.filled;

        // Most matches are short and not next to what they copy. Those go
        // as one or two moves of a fixed size, which may write past the
        // match into the slack kept after it.
        if distance >= WILD && len <= 2 * WILD {
            self.buf.copy_within(at - distance..at - distance + WILD, at);
            if len > WILD {
                self.buf.copy_within(at - distance + WILD..at - distance + 2 * WILD, at + WILD);
            }
            self.filled = at + len;
            self.total += len as u64;
            return Ok(());
        }

        self.spread(distance, len);
        Ok(())
    }

    #[inline(never)]
    fn spread(&mut self, distance: usize, len: usize) {
        let start = self.filled - distance;
        let at = self.filled;

        if distance >= len && len > LONG {
            // Nothing the match copies is its own output, and it is long
            // enough for one large move to beat many small ones.
            self.buf.copy_within(start..start + len, at);
        } else if distance >= WILD {
            let mut done = 0usize;
            while done < len {
                self.buf.copy_within(start + done..start + done + WILD, at + done);
                done += WILD;
            }
        } else if distance == 1 {
            let byte = self.buf[start];
            self.buf[at..at + len].fill(byte);
        } else {
            let mut produced = 0usize;
            while produced < len {
                let take = (distance + produced).min(len - produced);
                self.buf.copy_within(start..start + take, at + produced);
                produced += take;
            }
        }

        self.filled += len;
        self.total += len as u64;
    }
}
