use std::io::{self, Read};
use std::sync::OnceLock;

use crate::codecs::deflate::huffman::{self, BASE, END, LITERAL, MAX_BITS, Table, fixed_distance_lengths, fixed_literal_lengths};
use crate::utils::error::{Error, Result};

const WINDOW: usize = 32_768;
const WINDOW64: usize = 65_536;
const OUT_CHUNK: usize = 65_536;
const IN_CHUNK: usize = 32_768;

/// How wide the first level of each decoding table may be.
const LITERAL_ROOT: u32 = 10;
const DISTANCE_ROOT: u32 = 8;
const CODE_LENGTH_ROOT: u32 = 7;

/// The fast loop reads input eight bytes at a time, up to twice a symbol, and
/// leaves the last of each buffer to the careful path.
const FAST_INPUT: usize = 16;

pub const LENGTH_BASE: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];

pub const LENGTH_EXTRA: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];

pub const DIST_BASE: [u16; 30] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12_289, 16_385, 24_577];

pub const DIST_EXTRA: [u8; 30] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];

const LENGTH_BASE64: [u16; 29] = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 3];

const LENGTH_EXTRA64: [u8; 29] = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 16];

const DIST_BASE64: [u32; 32] = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12_289, 16_385, 24_577, 32_769, 49_153];

const DIST_EXTRA64: [u8; 32] = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13, 14, 14];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Variant {
    #[default]
    Deflate,
    Deflate64,
}

impl Variant {
    const fn window(self) -> usize {
        match self {
            Variant::Deflate => WINDOW,
            Variant::Deflate64 => WINDOW64,
        }
    }

    const fn distance_codes(self) -> usize {
        match self {
            Variant::Deflate => 30,
            Variant::Deflate64 => 32,
        }
    }

    /// The table entry for a literal/length symbol.
    fn literal_entry(self, symbol: usize) -> u32 {
        match (symbol, self) {
            (0..=255, _) => huffman::literal(symbol as u8),
            (256, _) => END,
            (257..=285, Variant::Deflate) => huffman::base(LENGTH_BASE[symbol - 257], LENGTH_EXTRA[symbol - 257]),
            (257..=285, Variant::Deflate64) => huffman::base(LENGTH_BASE64[symbol - 257], LENGTH_EXTRA64[symbol - 257]),
            _ => huffman::unusable(symbol),
        }
    }

    /// The table entry for a distance symbol.
    fn distance_entry(self, symbol: usize) -> u32 {
        match self {
            _ if symbol >= self.distance_codes() => huffman::unusable(symbol),
            Variant::Deflate => huffman::base(DIST_BASE[symbol], DIST_EXTRA[symbol]),
            Variant::Deflate64 => huffman::base(DIST_BASE64[symbol] as u16, DIST_EXTRA64[symbol]),
        }
    }

    /// The tables for a block coded with the fixed code, built once.
    fn fixed_tables(self) -> &'static (Table, Table) {
        static TABLES: [OnceLock<(Table, Table)>; 2] = [OnceLock::new(), OnceLock::new()];

        TABLES[self as usize].get_or_init(|| {
            let (mut literal, mut distance) = (Table::default(), Table::default());
            literal.build(&fixed_literal_lengths(), LITERAL_ROOT, |symbol| self.literal_entry(symbol)).expect("the fixed literal code is valid");
            distance.build(&fixed_distance_lengths(), DISTANCE_ROOT, |symbol| self.distance_entry(symbol)).expect("the fixed distance code is valid");
            (literal, distance)
        })
    }
}

pub const CODE_LENGTH_ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

#[cold]
fn reaches_back(distance: usize, held: usize) -> Error { Error::malformed(format!("back-reference distance {distance} exceeds {held} bytes of history")) }

/// What went wrong with a literal/length entry that decodes to nothing.
#[cold]
fn bad_literal(entry: u32) -> Error {
    if huffman::was_assigned(entry) {
        return Error::malformed(format!("invalid literal/length symbol {} (286 and 287 are never valid)", huffman::value(entry)));
    }
    Error::malformed("invalid huffman code")
}

/// What went wrong with a distance entry that decodes to nothing.
#[cold]
fn bad_distance(entry: u32) -> Error {
    if huffman::was_assigned(entry) {
        return Error::malformed(format!("invalid distance symbol {}", huffman::value(entry)));
    }
    Error::malformed("invalid huffman code")
}

/// Where the decoding of a block's symbols has got to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Progress {
    /// The block ended.
    EndOfBlock,

    /// The output buffer is full, perhaps in the middle of a match.
    OutputFull,

    /// There is more to decode, by whichever path the input left allows.
    More,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    BlockHeader,
    Stored(u32),
    Compressed,
    Done,
}

pub struct InflateReader<R> {
    inner: R,
    variant: Variant,
    window: usize,

    in_buf: Box<[u8]>,
    in_pos: usize,
    in_end: usize,
    in_total: usize,
    input_eof: bool,
    padding: u32,

    bit_buf: u64,
    bit_count: u32,

    out: Box<[u8]>,
    out_len: usize,
    out_read: usize,

    state: State,
    final_block: bool,

    /// The tables of the current block when it brought its own, and their
    /// storage between blocks.
    literal: Table,
    distance: Table,
    code_lengths: Table,

    /// The current block uses the fixed code instead.
    fixed: bool,

    pending_copy: Option<(usize, usize)>,
}

impl<R: Read> InflateReader<R> {
    pub fn new(inner: R) -> Self { Self::with_variant(inner, Variant::Deflate) }

    pub fn deflate64(inner: R) -> Self { Self::with_variant(inner, Variant::Deflate64) }

    pub fn with_variant(inner: R, variant: Variant) -> Self {
        let window = variant.window();
        InflateReader { inner, variant, window, in_buf: vec![0u8; IN_CHUNK].into_boxed_slice(), in_pos: 0, in_end: 0, in_total: 0, input_eof: false, padding: 0, bit_buf: 0, bit_count: 0, out: vec![0u8; window + OUT_CHUNK].into_boxed_slice(), out_len: 0, out_read: 0, state: State::BlockHeader, final_block: false, literal: Table::default(), distance: Table::default(), code_lengths: Table::default(), fixed: false, pending_copy: None }
    }

    pub fn into_inner(self) -> R { self.inner }

    pub fn into_parts(mut self) -> (R, Vec<u8>) {
        self.bit_count -= self.padding;
        self.padding = 0;
        let partial = self.bit_count % 8;
        self.bit_buf >>= partial;
        self.bit_count -= partial;

        let mut rest = Vec::with_capacity((self.bit_count / 8) as usize + (self.in_end - self.in_pos));
        while self.bit_count >= 8 {
            rest.push(self.bit_buf as u8);
            self.bit_buf >>= 8;
            self.bit_count -= 8;
        }
        rest.extend_from_slice(&self.in_buf[self.in_pos..self.in_end]);

        (self.inner, rest)
    }

    pub fn is_finished(&self) -> bool { self.state == State::Done && self.out_read == self.out_len }

    pub fn consumed(&self) -> usize { self.in_total - (self.in_end - self.in_pos) - ((self.bit_count - self.padding) / 8) as usize }

    fn fill_input(&mut self) -> Result<()> {
        if self.input_eof {
            return Ok(());
        }
        self.in_pos = 0;
        self.in_end = 0;
        loop {
            match self.inner.read(&mut self.in_buf[self.in_end..]) {
                Ok(0) => {
                    self.input_eof = true;
                    break;
                }
                Ok(n) => {
                    self.in_end += n;
                    self.in_total += n;
                    break;
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::from(e)),
            }
        }
        Ok(())
    }

    #[inline]
    fn need(&mut self, n: u32) -> Result<()> {
        if self.bit_count < n && self.bit_count <= 56 && self.in_end - self.in_pos >= 8 {
            let window = self.in_buf[self.in_pos..self.in_pos + 8].try_into().unwrap_or([0; 8]);
            let whole = ((64 - self.bit_count) / 8) as usize;
            let keep = if whole == 8 { u64::MAX } else { (1u64 << (whole * 8)) - 1 };

            self.bit_buf |= (u64::from_le_bytes(window) & keep) << self.bit_count;
            self.bit_count += 8 * whole as u32;
            self.in_pos += whole;

            if self.bit_count >= n {
                return Ok(());
            }
        }

        self.need_slowly(n)
    }

    fn need_slowly(&mut self, n: u32) -> Result<()> {
        while self.bit_count < n {
            if self.in_pos == self.in_end {
                self.fill_input()?;
                if self.in_pos == self.in_end {
                    self.padding += 8;
                    if self.padding > 64 {
                        return Err(Error::malformed("truncated deflate stream: ran out of input mid-symbol"));
                    }
                    self.bit_count += 8;
                    continue;
                }
            }
            self.bit_buf |= (self.in_buf[self.in_pos] as u64) << self.bit_count;
            self.in_pos += 1;
            self.bit_count += 8;
        }
        Ok(())
    }

    /// Consume `n` bits that `need` made available.
    ///
    /// Past the end of the input `need` pads the buffer with zero bits, so
    /// that a symbol near the end can be looked up at full width. Those bits
    /// sit above the real ones and may be looked at but never used: a stream
    /// that needs them is truncated, however well the zeros happen to decode.
    #[inline]
    fn drop_bits(&mut self, n: u32) -> Result<()> {
        self.bit_buf >>= n;
        self.bit_count -= n;
        if self.bit_count < self.padding {
            return Err(Error::malformed("truncated deflate stream: the input ends before its last block does"));
        }
        Ok(())
    }

    #[inline]
    fn bits(&mut self, n: u32) -> Result<u32> {
        if n == 0 {
            return Ok(0);
        }
        self.need(n)?;
        let v = (self.bit_buf & ((1u64 << n) - 1)) as u32;
        self.drop_bits(n)?;
        Ok(v)
    }

    #[inline]
    fn align_to_byte(&mut self) -> Result<()> {
        let extra = self.bit_count % 8;
        self.drop_bits(extra)
    }

    fn read_block_header(&mut self) -> Result<()> {
        if self.final_block {
            self.state = State::Done;
            return Ok(());
        }

        self.final_block = self.bits(1)? == 1;
        let btype = self.bits(2)?;

        match btype {
            0 => {
                self.align_to_byte()?;
                let len = self.bits(16)? as u16;
                let nlen = self.bits(16)? as u16;
                if len != !nlen {
                    return Err(Error::malformed(format!("stored block length check failed: len={len:#06x} nlen={nlen:#06x}")));
                }
                self.state = State::Stored(len as u32);
            }
            1 => {
                self.fixed = true;
                self.state = State::Compressed;
            }
            2 => {
                self.read_dynamic_tables()?;
                self.fixed = false;
                self.state = State::Compressed;
            }
            _ => return Err(Error::malformed("reserved deflate block type 3")),
        }
        Ok(())
    }

    fn read_dynamic_tables(&mut self) -> Result<()> {
        let hlit = self.bits(5)? as usize + 257;
        let hdist = self.bits(5)? as usize + 1;
        let hclen = self.bits(4)? as usize + 4;

        if hlit > 286 {
            return Err(Error::malformed(format!("too many literal codes: {hlit}")));
        }
        if hdist > self.variant.distance_codes() {
            return Err(Error::malformed(format!("too many distance codes: {hdist}")));
        }

        let mut code_lengths = [0u8; 19];
        for &slot in CODE_LENGTH_ORDER.iter().take(hclen) {
            code_lengths[slot] = self.bits(3)? as u8;
        }
        let mut decoder = std::mem::take(&mut self.code_lengths);
        let built = decoder.build(&code_lengths, CODE_LENGTH_ROOT, |symbol| huffman::literal(symbol as u8));
        let read = match built {
            Ok(true) => self.read_code_lengths(&decoder, hlit + hdist),
            Ok(false) => Err(Error::malformed("incomplete code-length code table")),
            Err(e) => Err(e),
        };
        self.code_lengths = decoder;
        let lengths = read?;

        if lengths[256] == 0 {
            return Err(Error::malformed("no end-of-block code in dynamic block"));
        }

        let variant = self.variant;
        self.literal.build(&lengths[..hlit], LITERAL_ROOT, |symbol| variant.literal_entry(symbol))?;
        self.distance.build(&lengths[hlit..hlit + hdist], DISTANCE_ROOT, |symbol| variant.distance_entry(symbol))?;
        Ok(())
    }

    /// Read the `total` code lengths of a dynamic block, which are themselves
    /// Huffman coded and run-length packed.
    fn read_code_lengths(&mut self, decoder: &Table, total: usize) -> Result<[u8; 320]> {
        let mut lengths = [0u8; 320];
        let mut i = 0;
        while i < total {
            self.need(CODE_LENGTH_ROOT)?;
            let (entry, used) = decoder.lookup(self.bit_buf);
            if entry & LITERAL == 0 {
                return Err(Error::malformed("invalid huffman code"));
            }
            self.drop_bits(used)?;

            match huffman::value(entry) {
                sym @ 0..=15 => {
                    lengths[i] = sym as u8;
                    i += 1;
                }
                16 => {
                    if i == 0 {
                        return Err(Error::malformed("code length repeat with no previous length"));
                    }
                    let prev = lengths[i - 1];
                    let count = 3 + self.bits(2)? as usize;
                    if i + count > total {
                        return Err(Error::malformed("code length repeat overruns table"));
                    }
                    lengths[i..i + count].fill(prev);
                    i += count;
                }
                17 => {
                    let count = 3 + self.bits(3)? as usize;
                    if i + count > total {
                        return Err(Error::malformed("zero-length run overruns table"));
                    }
                    i += count;
                }
                18 => {
                    let count = 11 + self.bits(7)? as usize;
                    if i + count > total {
                        return Err(Error::malformed("zero-length run overruns table"));
                    }
                    i += count;
                }
                sym => return Err(Error::malformed(format!("invalid code length symbol {sym}"))),
            }
        }
        Ok(lengths)
    }

    fn read_stored(&mut self, mut remaining: u32) -> Result<()> {
        while remaining > 0 && self.out_len < self.out.len() {
            if self.bit_count >= 8 {
                self.out[self.out_len] = (self.bit_buf & 0xff) as u8;
                self.out_len += 1;
                self.drop_bits(8)?;
                remaining -= 1;
                continue;
            }

            if self.in_pos == self.in_end {
                self.fill_input()?;
                if self.in_pos == self.in_end {
                    return Err(Error::malformed("truncated stored block"));
                }
            }

            let want = (remaining as usize).min(self.out.len() - self.out_len);
            let avail = (self.in_end - self.in_pos).min(want);
            self.out[self.out_len..self.out_len + avail].copy_from_slice(&self.in_buf[self.in_pos..self.in_pos + avail]);
            self.in_pos += avail;
            self.out_len += avail;
            remaining -= avail as u32;
        }

        self.state = if remaining == 0 { State::BlockHeader } else { State::Stored(remaining) };
        Ok(())
    }

    #[inline]
    fn copy_match(&mut self, length: usize, distance: usize) -> Result<usize> {
        if distance > self.out_len {
            return Err(reaches_back(distance, self.out_len));
        }

        let space = self.out.len() - self.out_len;
        let n = length.min(space);
        let src = self.out_len - distance;

        if distance >= n {
            self.out.copy_within(src..src + n, self.out_len);
        } else {
            for i in 0..n {
                self.out[self.out_len + i] = self.out[src + i];
            }
        }
        self.out_len += n;

        Ok(length - n)
    }

    fn read_compressed(&mut self) -> Result<()> {
        if self.fixed {
            let (literal, distance) = self.variant.fixed_tables();
            return self.decode_block(literal, distance);
        }

        let literal = std::mem::take(&mut self.literal);
        let distance = std::mem::take(&mut self.distance);

        let result = self.decode_block(&literal, &distance);

        self.literal = literal;
        self.distance = distance;
        result
    }

    fn decode_block(&mut self, literal: &Table, distance: &Table) -> Result<()> {
        if let Some((len, dist)) = self.pending_copy.take() {
            let left = self.copy_match(len, dist)?;
            if left > 0 {
                self.pending_copy = Some((left, dist));
                return Ok(());
            }
        }

        loop {
            let progress = if self.in_end - self.in_pos >= FAST_INPUT { self.decode_quickly(literal, distance)? } else { self.decode_carefully(literal, distance)? };
            match progress {
                Progress::EndOfBlock => {
                    self.state = State::BlockHeader;
                    return Ok(());
                }
                Progress::OutputFull => return Ok(()),
                Progress::More => {}
            }
        }
    }

    /// Decode symbols for as long as there is input to read ahead in.
    ///
    /// With sixteen bytes buffered, the bits a symbol needs can be taken eight
    /// bytes at a time with no thought for where the input ends, which is
    /// what `need` and `drop_bits` have to keep asking. The state lives in
    /// locals for the length of the loop and is put back when it stops.
    fn decode_quickly(&mut self, literal: &Table, distance: &Table) -> Result<Progress> {
        debug_assert_eq!(self.padding, 0, "input is still buffered, so none of it has been made up");

        let (mut bit_buf, mut bit_count, mut in_pos, mut out_len) = (self.bit_buf, self.bit_count, self.in_pos, self.out_len);
        let in_buf = &self.in_buf[..self.in_end];
        let out = &mut self.out[..];

        macro_rules! refill {
            () => {
                if bit_count < 56 {
                    let ahead = u64::from_le_bytes(in_buf[in_pos..in_pos + 8].try_into().unwrap_or([0; 8]));
                    bit_buf |= ahead << bit_count;
                    in_pos += ((63 - bit_count) >> 3) as usize;
                    bit_count |= 56;
                }
            };
        }

        let outcome = loop {
            if in_buf.len() - in_pos < FAST_INPUT {
                break Ok(Progress::More);
            }
            if out_len == out.len() {
                break Ok(Progress::OutputFull);
            }

            refill!();
            let (entry, used) = literal.lookup(bit_buf);
            if entry & LITERAL != 0 {
                bit_buf >>= used;
                bit_count -= used;
                out[out_len] = huffman::value(entry) as u8;
                out_len += 1;
                continue;
            }
            if entry & BASE == 0 {
                if entry & END != 0 {
                    bit_buf >>= used;
                    bit_count -= used;
                    break Ok(Progress::EndOfBlock);
                }
                break Err(bad_literal(entry));
            }
            bit_buf >>= used;
            bit_count -= used;

            let extra = huffman::extra_bits(entry);
            let length = huffman::value(entry) + (bit_buf & ((1u64 << extra) - 1)) as usize;
            bit_buf >>= extra;
            bit_count -= extra;

            // A length code and its extra bits can use up 31 of the 56 that
            // a refill promises, and a distance may want 29 more.
            if bit_count < 32 {
                refill!();
            }
            let (entry, used) = distance.lookup(bit_buf);
            if entry & BASE == 0 {
                break Err(bad_distance(entry));
            }
            bit_buf >>= used;
            bit_count -= used;

            let extra = huffman::extra_bits(entry);
            let dist = huffman::value(entry) + (bit_buf & ((1u64 << extra) - 1)) as usize;
            bit_buf >>= extra;
            bit_count -= extra;

            if dist > out_len {
                break Err(reaches_back(dist, out_len));
            }
            let n = length.min(out.len() - out_len);
            let src = out_len - dist;
            if dist >= n {
                out.copy_within(src..src + n, out_len);
            } else {
                for i in 0..n {
                    out[out_len + i] = out[src + i];
                }
            }
            out_len += n;

            if n < length {
                self.pending_copy = Some((length - n, dist));
                break Ok(Progress::OutputFull);
            }
        };

        // A refill leaves bytes it read but did not count above the counted
        // bits. They are the next bytes of input, so reading them again here
        // was harmless; nothing else expects them.
        self.bit_buf = if bit_count < 64 { bit_buf & ((1u64 << bit_count) - 1) } else { bit_buf };
        self.bit_count = bit_count;
        self.in_pos = in_pos;
        self.out_len = out_len;
        outcome
    }

    /// Decode one symbol, a match's distance included, where the input may
    /// run out at any bit.
    fn decode_carefully(&mut self, literal: &Table, distance: &Table) -> Result<Progress> {
        if self.out_len == self.out.len() {
            return Ok(Progress::OutputFull);
        }

        self.need(MAX_BITS as u32)?;
        let (entry, used) = literal.lookup(self.bit_buf);
        if entry & (LITERAL | BASE | END) == 0 {
            return Err(bad_literal(entry));
        }
        self.drop_bits(used)?;

        if entry & LITERAL != 0 {
            self.out[self.out_len] = huffman::value(entry) as u8;
            self.out_len += 1;
            return Ok(Progress::More);
        }
        if entry & END != 0 {
            return Ok(Progress::EndOfBlock);
        }
        let length = huffman::value(entry) + self.bits(huffman::extra_bits(entry))? as usize;

        self.need(MAX_BITS as u32)?;
        let (entry, used) = distance.lookup(self.bit_buf);
        if entry & BASE == 0 {
            return Err(bad_distance(entry));
        }
        self.drop_bits(used)?;
        let dist = huffman::value(entry) + self.bits(huffman::extra_bits(entry))? as usize;

        let left = self.copy_match(length, dist)?;
        if left > 0 {
            self.pending_copy = Some((left, dist));
            return Ok(Progress::OutputFull);
        }
        Ok(Progress::More)
    }

    /// Make room in a full output buffer by keeping only the window.
    ///
    /// Not before it is full: a stream of small blocks comes through here
    /// once a block, and would move the whole window each time.
    fn compact(&mut self) {
        debug_assert_eq!(self.out_read, self.out_len);

        if self.out_len < self.out.len() {
            return;
        }
        let keep = self.window;
        let from = self.out_len - keep;
        self.out.copy_within(from..self.out_len, 0);
        self.out_len = keep;
        self.out_read = keep;
    }

    fn produce(&mut self) -> Result<()> {
        while self.out_read == self.out_len && self.state != State::Done {
            self.compact();

            match self.state {
                State::BlockHeader => self.read_block_header()?,
                State::Stored(remaining) => self.read_stored(remaining)?,
                State::Compressed => self.read_compressed()?,
                State::Done => break,
            }
        }
        Ok(())
    }
}

impl<R: Read> Read for InflateReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        if self.out_read == self.out_len {
            self.produce()?;
        }

        let available = self.out_len - self.out_read;
        if available == 0 {
            return Ok(0);
        }

        let n = available.min(buf.len());
        buf[..n].copy_from_slice(&self.out[self.out_read..self.out_read + n]);
        self.out_read += n;
        Ok(n)
    }
}

pub fn decompress(data: &[u8], size_hint: usize) -> Result<Vec<u8>> { decompress_variant(data, size_hint, Variant::Deflate) }

pub fn decompress_variant(data: &[u8], size_hint: usize, variant: Variant) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(size_hint as u64));
    let mut reader = InflateReader::with_variant(data, variant);
    reader.read_to_end(&mut out)?;
    Ok(out)
}
