use std::io::{self, Write};

use crate::codecs::deflate::bitwriter::BitWriter;
use crate::codecs::deflate::huffman::{MAX_BITS, fixed_distance_lengths, fixed_literal_lengths};
use crate::codecs::deflate::inflate::{CODE_LENGTH_ORDER, DIST_BASE64, DIST_EXTRA64, LENGTH_BASE, LENGTH_BASE64, LENGTH_EXTRA, LENGTH_EXTRA64, Variant};
use crate::codecs::deflate::lz77::{MAX_MATCH, MatchFinder, Token};
use crate::codecs::lengths::assign_lengths;
use crate::codecs::{Encoder, Level};
use crate::utils::error::Result;

pub const BLOCK_SIZE: usize = 256 * 1024;

const PROBE_SIZE: usize = 32 * 1024;

const INCOMPRESSIBLE_PERCENT: usize = 2;

const NUM_LITERAL: usize = 288;
const NUM_DIST: usize = 32;
const NUM_LENGTH: usize = 29;
const NUM_CODE_LENGTH: usize = 19;
const END_OF_BLOCK: usize = 256;
const MAX_STORED: usize = 65_535;

struct Lengths {
    codes: [u8; MAX_MATCH + 1],
    base: [u16; NUM_LENGTH],
    extra: [u8; NUM_LENGTH],
}

static LENGTHS: Lengths = Lengths { codes: build_length_codes(NUM_LENGTH), base: LENGTH_BASE, extra: LENGTH_EXTRA };
static LENGTHS64: Lengths = Lengths { codes: build_length_codes(NUM_LENGTH - 1), base: LENGTH_BASE64, extra: LENGTH_EXTRA64 };

impl Lengths {
    fn of(variant: Variant) -> &'static Lengths {
        match variant {
            Variant::Deflate => &LENGTHS,
            Variant::Deflate64 => &LENGTHS64,
        }
    }

    #[inline]
    fn code(&self, len: u16) -> usize { self.codes.get(len as usize).map_or(NUM_LENGTH - 1, |code| *code as usize) }
}

const fn build_length_codes(count: usize) -> [u8; MAX_MATCH + 1] {
    let mut table = [0u8; MAX_MATCH + 1];
    let mut len = 3;
    while len <= MAX_MATCH {
        let mut idx = 0;
        let mut i = 0;
        while i < count {
            if LENGTH_BASE[i] as usize <= len {
                idx = i;
            }
            i += 1;
        }
        table[len] = idx as u8;
        len += 1;
    }
    table
}

static DIST_CODE: [u8; 768] = build_dist_codes();

const fn build_dist_codes() -> [u8; 768] {
    let mut table = [0u8; 768];

    let mut dist = 1;
    while dist <= 256 {
        let mut idx = 0;
        let mut i = 0;
        while i < NUM_DIST {
            if DIST_BASE64[i] as usize <= dist {
                idx = i;
            }
            i += 1;
        }
        table[dist - 1] = idx as u8;
        dist += 1;
    }

    let mut slot = 2;
    while slot < 512 {
        let dist = (slot << 7) + 1;
        let mut idx = 0;
        let mut i = 0;
        while i < NUM_DIST {
            if DIST_BASE64[i] as usize <= dist {
                idx = i;
            }
            i += 1;
        }
        table[256 + slot] = idx as u8;
        slot += 1;
    }

    table
}

#[inline]
fn dist_code(gap: usize) -> usize { if gap < 256 { DIST_CODE[gap] as usize } else { DIST_CODE[256 + (gap >> 7)] as usize } }

fn canonical_codes(lengths: &[u8]) -> Vec<u16> {
    let mut counts = [0u16; MAX_BITS + 1];
    for &l in lengths {
        if l > 0 {
            counts[l as usize] += 1;
        }
    }

    let mut next_code = [0u16; MAX_BITS + 2];
    let mut code = 0u16;
    for len in 1..=MAX_BITS {
        code = (code + counts[len - 1]) << 1;
        next_code[len] = code;
    }

    lengths
        .iter()
        .map(|&l| {
            if l == 0 {
                return 0;
            }
            let c = next_code[l as usize];
            next_code[l as usize] += 1;
            c.reverse_bits() >> (16 - l as u32)
        })
        .collect()
}

struct Freqs {
    literal: [u32; NUM_LITERAL],
    distance: [u32; NUM_DIST],
}

impl Freqs {
    fn of_bytes(data: &[u8]) -> Self {
        let mut f = Freqs { literal: [0; NUM_LITERAL], distance: [0; NUM_DIST] };
        for &byte in data {
            f.literal[byte as usize] += 1;
        }
        f.literal[END_OF_BLOCK] += 1;
        f
    }

    fn count(tokens: &[Token], lengths: &Lengths) -> Self {
        let mut f = Freqs { literal: [0; NUM_LITERAL], distance: [0; NUM_DIST] };
        for &t in tokens {
            match t {
                Token::Literal(b) => f.literal[b as usize] += 1,
                Token::Match { len, gap } => {
                    f.literal[257 + lengths.code(len)] += 1;
                    f.distance[dist_code(gap as usize)] += 1;
                }
            }
        }
        f.literal[END_OF_BLOCK] += 1;
        f
    }
}

fn payload_bits(freqs: &Freqs, lengths: &Lengths, lit_len: &[u8], dist_len: &[u8]) -> u64 {
    let mut bits = 0u64;
    for (symbol, (&count, &length)) in freqs.literal.iter().zip(lit_len).enumerate() {
        let extra = if symbol > END_OF_BLOCK { lengths.extra.get(symbol - END_OF_BLOCK - 1).copied().unwrap_or(0) } else { 0 };
        bits += count as u64 * (length + extra) as u64;
    }
    for (symbol, (&count, &length)) in freqs.distance.iter().zip(dist_len).enumerate() {
        bits += count as u64 * (length + DIST_EXTRA64[symbol]) as u64;
    }
    bits
}

#[derive(Default)]
struct Drift {
    settled: [u32; Drift::KINDS],
    settled_total: u32,
    recent: [u32; Drift::KINDS],
    fresh: u32,
}

impl Drift {
    const KINDS: usize = 10;
    const CHECK_EVERY: u32 = 512;
    const SHORTEST_BLOCK: usize = 5000;

    #[inline]
    fn observe(&mut self, token: Token) -> usize {
        let (kind, bytes) = match token {
            Token::Literal(byte) => ((((byte >> 5) & 0x6) | (byte & 1)) as usize, 1),
            Token::Match { len, .. } => (if len < 9 { 8 } else { 9 }, len as usize),
        };
        self.recent[kind] += 1;
        self.fresh += 1;
        bytes
    }

    fn has_turned(&mut self, block_len: usize) -> bool {
        if self.settled_total > 0 {
            let mut total_delta = 0u64;
            for kind in 0..Drift::KINDS {
                let expected = self.settled[kind] as u64 * self.fresh as u64;
                let actual = self.recent[kind] as u64 * self.settled_total as u64;
                total_delta += expected.abs_diff(actual);
            }

            let seen = self.settled_total as u64 + self.fresh as u64;
            let mut cutoff = self.fresh as u64 * 200 / 512 * self.settled_total as u64;
            if block_len < 10_000 && seen < 8192 {
                cutoff += cutoff * (8192 - seen) / 8192;
            }

            if total_delta + (block_len as u64 / 4096) * self.settled_total as u64 >= cutoff {
                return true;
            }
        }

        for kind in 0..Drift::KINDS {
            self.settled[kind] += self.recent[kind];
            self.recent[kind] = 0;
        }
        self.settled_total += self.fresh;
        self.fresh = 0;
        false
    }
}

struct CodeLengthStream {
    items: Vec<(u8, u8, u8)>,
    freqs: [u32; NUM_CODE_LENGTH],
}

impl CodeLengthStream {
    fn build(all_lengths: &[u8]) -> Self {
        let mut items = Vec::with_capacity(all_lengths.len());
        let mut freqs = [0u32; NUM_CODE_LENGTH];

        let mut i = 0;
        while i < all_lengths.len() {
            let value = all_lengths[i];
            let mut run = 1;
            while i + run < all_lengths.len() && all_lengths[i + run] == value {
                run += 1;
            }

            if value == 0 {
                while run >= 11 {
                    let n = run.min(138);
                    items.push((18, (n - 11) as u8, 7));
                    freqs[18] += 1;
                    run -= n;
                }
                while run >= 3 {
                    let n = run.min(10);
                    items.push((17, (n - 3) as u8, 3));
                    freqs[17] += 1;
                    run -= n;
                }
            } else {
                items.push((value, 0, 0));
                freqs[value as usize] += 1;
                run -= 1;

                while run >= 3 {
                    let n = run.min(6);
                    items.push((16, (n - 3) as u8, 2));
                    freqs[16] += 1;
                    run -= n;
                }
            }

            for _ in 0..run {
                items.push((value, 0, 0));
                freqs[value as usize] += 1;
            }

            i += {
                let mut n = 1;
                while i + n < all_lengths.len() && all_lengths[i + n] == value {
                    n += 1;
                }
                n
            };
        }

        CodeLengthStream { items, freqs }
    }
}

struct DynamicHeader {
    hlit: usize,
    hdist: usize,
    hclen: usize,
    lit_lengths: Vec<u8>,
    dist_lengths: Vec<u8>,
    cl_lengths: Vec<u8>,
    stream: CodeLengthStream,
}

impl DynamicHeader {
    fn build(freqs: &Freqs) -> Self {
        let mut lit_lengths = assign_lengths(&freqs.literal, MAX_BITS);
        let mut dist_lengths = assign_lengths(&freqs.distance, MAX_BITS);

        if dist_lengths.iter().all(|&l| l == 0) {
            dist_lengths[0] = 1;
            dist_lengths[1] = 1;
        }

        let hlit = lit_lengths.iter().rposition(|&l| l != 0).map_or(256, |p| p.max(256)) + 1;
        let hdist = dist_lengths.iter().rposition(|&l| l != 0).unwrap_or(0) + 1;
        lit_lengths.truncate(hlit);
        dist_lengths.truncate(hdist);

        let mut all = Vec::with_capacity(hlit + hdist);
        all.extend_from_slice(&lit_lengths);
        all.extend_from_slice(&dist_lengths);
        let stream = CodeLengthStream::build(&all);

        let cl_lengths = assign_lengths(&stream.freqs, 7);

        let mut hclen = NUM_CODE_LENGTH;
        while hclen > 4 && cl_lengths[CODE_LENGTH_ORDER[hclen - 1]] == 0 {
            hclen -= 1;
        }

        DynamicHeader { hlit, hdist, hclen, lit_lengths, dist_lengths, cl_lengths, stream }
    }

    fn header_bits(&self) -> u64 {
        let mut bits = 5 + 5 + 4 + 3 * self.hclen as u64;
        for &(sym, _, extra) in &self.stream.items {
            bits += self.cl_lengths[sym as usize] as u64 + extra as u64;
        }
        bits
    }
}

static FIXED_LIT_LENGTHS: [u8; NUM_LITERAL] = fixed_literal_lengths();
static FIXED_DIST_LENGTHS: [u8; 32] = fixed_distance_lengths();
static FIXED_LIT_CODES: [u16; NUM_LITERAL] = fixed_codes(&FIXED_LIT_LENGTHS);
static FIXED_DIST_CODES: [u16; 32] = fixed_codes(&FIXED_DIST_LENGTHS);

const fn fixed_codes<const N: usize>(lengths: &[u8; N]) -> [u16; N] {
    let mut next_code = [0u16; MAX_BITS + 2];
    let mut len = 2;
    while len <= MAX_BITS {
        let mut shorter = 0u16;
        let mut i = 0;
        while i < N {
            if lengths[i] as usize == len - 1 {
                shorter += 1;
            }
            i += 1;
        }
        next_code[len] = (next_code[len - 1] + shorter) << 1;
        len += 1;
    }

    let mut codes = [0u16; N];
    let mut i = 0;
    while i < N {
        let l = lengths[i] as usize;
        if l > 0 {
            codes[i] = next_code[l].reverse_bits() >> (16 - l);
            next_code[l] += 1;
        }
        i += 1;
    }
    codes
}

struct BlockWriter {
    bits: BitWriter,
    lengths: &'static Lengths,
    finder: MatchFinder,
    tokens: Vec<Token>,
}

impl BlockWriter {
    fn holding(finder: MatchFinder, variant: Variant) -> Self { BlockWriter { bits: BitWriter::with_capacity(BLOCK_SIZE / 2), lengths: Lengths::of(variant), finder, tokens: Vec::new() } }

    fn write_block(&mut self, data: &[u8], start: usize, end: usize, is_final: bool, level: Level) {
        let block = &data[start..end];

        if block.is_empty() {
            if is_final {
                self.write_fixed(&[], true);
            }
            return;
        }

        if level == Level::None {
            self.write_stored(block, is_final);
            return;
        }

        let mut tokens = std::mem::take(&mut self.tokens);
        tokens.clear();

        let mut from = start;
        if block.len() >= PROBE_SIZE * 2 {
            from = self.finder.tokenize(data, start, start + PROBE_SIZE, end, &mut tokens);
            let matched: usize = tokens
                .iter()
                .map(|t| match t {
                    Token::Match { len, .. } => *len as usize,
                    Token::Literal(_) => 0,
                })
                .sum();

            if matched * 100 < PROBE_SIZE * INCOMPRESSIBLE_PERCENT {
                self.finder.skip(end - from);
                self.tokens = tokens;
                self.write_unmatched(block, is_final);
                return;
            }
        }

        self.finder.tokenize(data, from, end, end, &mut tokens);

        let mut drift = Drift::default();
        let (mut first_token, mut first_byte, mut byte) = (0usize, 0usize, 0usize);
        for (i, &token) in tokens.iter().enumerate() {
            byte += drift.observe(token);

            if drift.fresh >= Drift::CHECK_EVERY && byte - first_byte >= Drift::SHORTEST_BLOCK && block.len() - byte >= Drift::SHORTEST_BLOCK && drift.has_turned(byte - first_byte) {
                self.write_coded(&tokens[first_token..=i], &block[first_byte..byte], false);
                first_token = i + 1;
                first_byte = byte;
                drift = Drift::default();
            }
        }
        self.write_coded(&tokens[first_token..], &block[first_byte..], is_final);

        self.tokens = tokens;
    }

    fn write_coded(&mut self, tokens: &[Token], bytes: &[u8], is_final: bool) {
        let freqs = Freqs::count(tokens, self.lengths);

        let fixed_bits = 3 + payload_bits(&freqs, self.lengths, &FIXED_LIT_LENGTHS, &FIXED_DIST_LENGTHS);

        let dynamic = DynamicHeader::build(&freqs);
        let dynamic_bits = 3 + dynamic.header_bits() + payload_bits(&freqs, self.lengths, &dynamic.lit_lengths, &dynamic.dist_lengths);

        let stored_bits = stored_bits(bytes.len());

        let best = stored_bits.min(fixed_bits).min(dynamic_bits);
        if tokens.len() < bytes.len() && sampled_entropy_bits(bytes) < best {
            let plain = Freqs::of_bytes(bytes);
            let header = DynamicHeader::build(&plain);
            if 3 + header.header_bits() + payload_bits(&plain, self.lengths, &header.lit_lengths, &header.dist_lengths) < best {
                self.write_literal_block(bytes, &header, is_final);
                return;
            }
        }

        if stored_bits <= fixed_bits && stored_bits <= dynamic_bits {
            self.write_stored(bytes, is_final);
        } else if fixed_bits <= dynamic_bits {
            self.write_fixed(tokens, is_final);
        } else {
            self.write_dynamic(tokens, &dynamic, is_final);
        }
    }

    fn write_unmatched(&mut self, data: &[u8], is_final: bool) {
        let mut drift = Drift::default();
        let mut first = 0usize;
        for (i, &byte) in data.iter().enumerate() {
            drift.observe(Token::Literal(byte));

            let seen = i + 1;
            if drift.fresh >= Drift::CHECK_EVERY && seen - first >= Drift::SHORTEST_BLOCK && data.len() - seen >= Drift::SHORTEST_BLOCK && drift.has_turned(seen - first) {
                self.write_literals(&data[first..seen], false);
                first = seen;
                drift = Drift::default();
            }
        }
        self.write_literals(&data[first..], is_final);
    }

    fn write_literals(&mut self, data: &[u8], is_final: bool) {
        let freqs = Freqs::of_bytes(data);
        let header = DynamicHeader::build(&freqs);

        let coded_bits = 3 + header.header_bits() + payload_bits(&freqs, self.lengths, &header.lit_lengths, &header.dist_lengths);
        if stored_bits(data.len()) <= coded_bits {
            self.write_stored(data, is_final);
            return;
        }
        self.write_literal_block(data, &header, is_final);
    }

    fn write_literal_block(&mut self, data: &[u8], header: &DynamicHeader, is_final: bool) {
        self.write_dynamic_header(header, is_final);
        let codes = canonical_codes(&header.lit_lengths);
        for &byte in data {
            self.bits.write_bits(codes[byte as usize] as u32, header.lit_lengths[byte as usize] as u32);
        }
        self.bits.write_bits(codes[END_OF_BLOCK] as u32, header.lit_lengths[END_OF_BLOCK] as u32);
    }

    fn write_stored(&mut self, data: &[u8], is_final: bool) {
        let mut remaining = data;
        loop {
            let n = remaining.len().min(MAX_STORED);
            let last = is_final && n == remaining.len();

            self.bits.write_bits(last as u32, 1);
            self.bits.write_bits(0, 2);
            self.bits.align_to_byte();
            self.bits.write_bits(n as u32 & 0xffff, 16);
            self.bits.write_bits(!(n as u32) & 0xffff, 16);
            self.bits.write_bytes(&remaining[..n]);

            remaining = &remaining[n..];
            if remaining.is_empty() {
                break;
            }
        }
    }

    fn write_fixed(&mut self, tokens: &[Token], is_final: bool) {
        self.bits.write_bits(is_final as u32, 1);
        self.bits.write_bits(1, 2);
        emit_tokens(&mut self.bits, tokens, self.lengths, &FIXED_LIT_CODES, &FIXED_LIT_LENGTHS, &FIXED_DIST_CODES, &FIXED_DIST_LENGTHS);
    }

    fn write_dynamic(&mut self, tokens: &[Token], header: &DynamicHeader, is_final: bool) {
        self.write_dynamic_header(header, is_final);

        let lit_codes = canonical_codes(&header.lit_lengths);
        let dist_codes = canonical_codes(&header.dist_lengths);
        emit_tokens(&mut self.bits, tokens, self.lengths, &lit_codes, &header.lit_lengths, &dist_codes, &header.dist_lengths);
    }

    fn write_dynamic_header(&mut self, header: &DynamicHeader, is_final: bool) {
        self.bits.write_bits(is_final as u32, 1);
        self.bits.write_bits(2, 2);

        self.bits.write_bits((header.hlit - 257) as u32, 5);
        self.bits.write_bits((header.hdist - 1) as u32, 5);
        self.bits.write_bits((header.hclen - 4) as u32, 4);

        for &slot in CODE_LENGTH_ORDER.iter().take(header.hclen) {
            self.bits.write_bits(header.cl_lengths[slot] as u32, 3);
        }

        let cl_codes = canonical_codes(&header.cl_lengths);
        for &(sym, extra_value, extra_bits) in &header.stream.items {
            self.bits.write_bits(cl_codes[sym as usize] as u32, header.cl_lengths[sym as usize] as u32);
            if extra_bits > 0 {
                self.bits.write_bits(extra_value as u32, extra_bits as u32);
            }
        }
    }
}

fn sampled_entropy_bits(data: &[u8]) -> u64 {
    const STEP: usize = 4;

    fn log2_q8(n: u32) -> u64 {
        let whole = n.ilog2();
        let fraction = ((n as u64) << 8 >> whole) - 256;
        ((whole as u64) << 8) + fraction
    }

    let mut counts = [0u32; 256];
    for &byte in data.iter().step_by(STEP) {
        counts[byte as usize] += 1;
    }
    let total: u32 = counts.iter().sum();
    if total == 0 {
        return 0;
    }

    let total_log = log2_q8(total);
    let sampled: u64 = counts.iter().filter(|&&count| count > 0).map(|&count| count as u64 * (total_log - log2_q8(count))).sum();
    (sampled >> 8) * data.len() as u64 / total as u64
}

fn stored_bits(len: usize) -> u64 { len.div_ceil(MAX_STORED).max(1) as u64 * (3 + 32 + 7) + len as u64 * 8 }

fn emit_tokens(bits: &mut BitWriter, tokens: &[Token], lengths: &Lengths, lit_codes: &[u16], lit_lengths: &[u8], dist_codes: &[u16], dist_lengths: &[u8]) {
    for &t in tokens {
        match t {
            Token::Literal(b) => {
                bits.write_bits(lit_codes[b as usize] as u32, lit_lengths[b as usize] as u32);
            }
            Token::Match { len, gap } => {
                let lc = lengths.code(len);
                let sym = 257 + lc;
                bits.write_bits(lit_codes[sym] as u32, lit_lengths[sym] as u32);
                let extra = lengths.extra[lc] as u32;
                if extra > 0 {
                    bits.write_bits(len as u32 - lengths.base[lc] as u32, extra);
                }

                let dc = dist_code(gap as usize);
                bits.write_bits(dist_codes[dc] as u32, dist_lengths[dc] as u32);
                let extra = DIST_EXTRA64[dc] as u32;
                if extra > 0 {
                    bits.write_bits(gap as u32 + 1 - DIST_BASE64[dc], extra);
                }
            }
        }
    }

    bits.write_bits(lit_codes[END_OF_BLOCK] as u32, lit_lengths[END_OF_BLOCK] as u32);
}

pub struct DeflateEncoder<W: Write> {
    inner: W,
    level: Level,
    window: usize,
    blocks: BlockWriter,

    buffer: Vec<u8>,

    history: usize,

    written: u64,
}

impl<W: Write> DeflateEncoder<W> {
    pub fn new(inner: W, level: Level) -> Self { Self::with_variant(inner, level, Variant::Deflate) }

    pub fn with_variant(inner: W, level: Level, variant: Variant) -> Self { DeflateEncoder { inner, level, window: variant.window(), blocks: BlockWriter::holding(MatchFinder::new(level, variant), variant), buffer: Vec::with_capacity(BLOCK_SIZE + variant.window()), history: 0, written: 0 } }

    pub fn finish_inner(mut self) -> Result<W> {
        self.write_last_block()?;
        Ok(self.inner)
    }

    fn write_last_block(&mut self) -> io::Result<()> {
        self.blocks.write_block(&self.buffer, self.history, self.buffer.len(), true, self.level);

        let bytes = self.blocks.bits.take();
        if !bytes.is_empty() {
            self.inner.write_all(&bytes)?;
            self.written += bytes.len() as u64;
        }
        Ok(())
    }

    fn emit_pending(&mut self) -> io::Result<()> {
        self.blocks.write_block(&self.buffer, self.history, self.buffer.len(), false, self.level);

        let keep = if self.level == Level::None { 0 } else { self.buffer.len().min(self.window) };
        let from = self.buffer.len() - keep;
        self.buffer.copy_within(from.., 0);
        self.buffer.truncate(keep);
        self.history = keep;

        self.flush_bits()
    }

    fn flush_bits(&mut self) -> io::Result<()> {
        let bytes = self.blocks.bits.drain_complete_bytes();
        if !bytes.is_empty() {
            self.inner.write_all(&bytes)?;
            self.written += bytes.len() as u64;
        }
        Ok(())
    }
}

impl<W: Write> Write for DeflateEncoder<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut rest = buf;
        while !rest.is_empty() {
            if self.buffer.len() - self.history == BLOCK_SIZE {
                self.emit_pending()?;
            }
            let (now, later) = rest.split_at(rest.len().min(BLOCK_SIZE - (self.buffer.len() - self.history)));
            self.buffer.extend_from_slice(now);
            rest = later;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> { self.inner.flush() }
}

impl<W: Write> Encoder for DeflateEncoder<W> {
    fn finish(mut self: Box<Self>) -> Result<u64> {
        self.write_last_block()?;
        self.inner.flush()?;
        Ok(self.written)
    }
}

pub fn compress_chunk(data: &[u8], level: Level, is_final: bool) -> Vec<u8> { compress_chunk_after(data, 0, level, is_final) }

pub fn compress_chunk_after(data: &[u8], history: usize, level: Level, is_final: bool) -> Vec<u8> { compress_chunk_variant(data, history, level, is_final, Variant::Deflate) }

pub fn compress_chunk_variant(data: &[u8], history: usize, level: Level, is_final: bool, variant: Variant) -> Vec<u8> {
    let reach = history.min(variant.window());
    let data = &data[history - reach..];

    let mut blocks = BlockWriter::holding(MatchFinder::for_input(level, data.len(), variant), variant);
    let mut out = Vec::new();

    let mut offset = reach;
    while offset < data.len() {
        let end = (offset + BLOCK_SIZE).min(data.len());
        let last = is_final && end == data.len();
        blocks.write_block(data, offset, end, last, level);
        out.extend_from_slice(&blocks.bits.drain_complete_bytes());
        offset = end;
    }

    if data.len() == reach && is_final {
        blocks.write_block(data, reach, reach, true, level);
    }

    if !is_final {
        blocks.write_stored(&[], false);
    }

    out.extend_from_slice(&blocks.bits.take());
    out
}

pub fn compress(data: &[u8], level: Level) -> Vec<u8> { compress_chunk_after(data, 0, level, true) }

pub fn compress_variant(data: &[u8], level: Level, variant: Variant) -> Vec<u8> { compress_chunk_variant(data, 0, level, true, variant) }
