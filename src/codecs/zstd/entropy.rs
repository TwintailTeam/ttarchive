use crate::codecs::lengths::assign_lengths;
use crate::codecs::zstd::sequences::{DEFAULT_LITERAL_LENGTH, DEFAULT_LITERAL_LENGTH_LOG, DEFAULT_MATCH_LENGTH, DEFAULT_MATCH_LENGTH_LOG, DEFAULT_OFFSET, DEFAULT_OFFSET_LOG, LITERAL_LENGTH_BASE, LITERAL_LENGTH_EXTRA, MATCH_LENGTH_BASE, MATCH_LENGTH_EXTRA};

const HUFFMAN_MAX_BITS: u32 = 11;
const WEIGHT_TABLE_LOG: u32 = 6;
const MIN_TABLE_LOG: u32 = 5;

const LITERAL_LENGTH_MAX_LOG: u32 = 9;
const MATCH_LENGTH_MAX_LOG: u32 = 9;
const OFFSET_MAX_LOG: u32 = 8;

/// The fewest literals worth a Huffman table of their own, and the fewest
/// worth coding with a table an earlier block already sent.
const FRESH_TABLE_MINIMUM: usize = 63;
const KEPT_TABLE_MINIMUM: usize = 6;

/// Below this many literals one stream is used; four need a jump table and
/// only pay for themselves by letting a decoder run them side by side.
const FOUR_STREAM_MINIMUM: usize = 256;

/// One sequence: `lit_len` literals, then `match_len` bytes copied from
/// earlier output.
///
/// `offset` is the value the format codes, not the distance: 1, 2 and 3 name
/// the repeat offsets, and anything larger is the distance plus three.
#[derive(Clone, Copy)]
pub(crate) struct Seq {
    pub(crate) lit_len: u32,
    pub(crate) match_len: u32,
    pub(crate) offset: u32,
}

#[inline(always)]
fn highbit(value: u32) -> u32 { 31 - value.leading_zeros() }

/// Writes a bitstream that will be read from its last bit backwards.
///
/// Bits collect in `acc` and only [`BitSink::flush`] moves them out, so a
/// caller may add up to 57 bits between flushes.
struct BitSink<'a> {
    buf: &'a mut Vec<u8>,
    pos: usize,
    acc: u64,
    held: u32,
}

impl<'a> BitSink<'a> {
    fn new(buf: &'a mut Vec<u8>, bound: usize) -> Self {
        let pos = buf.len();
        buf.resize(pos + bound + 9, 0);
        BitSink { buf, pos, acc: 0, held: 0 }
    }

    #[inline(always)]
    fn add(&mut self, value: u64, count: u32) {
        debug_assert!(self.held + count <= 64 && (count == 64 || value >> count == 0));
        self.acc |= value << self.held;
        self.held += count;
    }

    #[inline(always)]
    fn flush(&mut self) {
        let whole = self.held >> 3;
        self.buf[self.pos..self.pos + 8].copy_from_slice(&self.acc.to_le_bytes());
        self.pos += whole as usize;
        self.acc = self.acc.checked_shr(whole * 8).unwrap_or(0);
        self.held &= 7;
    }

    fn finish(mut self) {
        self.flush();
        self.add(1, 1);
        self.flush();
        if self.held > 0 {
            self.pos += 1;
        }
        self.buf.truncate(self.pos);
    }
}

#[derive(Default)]
struct ForwardWriter {
    out: Vec<u8>,
    acc: u64,
    held: u32,
}

impl ForwardWriter {
    fn add(&mut self, value: u32, count: u32) {
        self.acc |= u64::from(value) << self.held;
        self.held += count;
        while self.held >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.held -= 8;
        }
    }

    fn finish(mut self) -> Vec<u8> {
        if self.held > 0 {
            self.out.push(self.acc as u8);
        }
        self.out
    }
}

/// An FSE table laid out for encoding: the inverse of [`super::fse::Table`].
#[derive(Clone)]
struct CTable {
    log: u32,
    next: Vec<u16>,
    delta_bits: Vec<u32>,
    delta_state: Vec<i32>,
}

impl CTable {
    fn build(norm: &[i16], log: u32) -> Self {
        let size = 1usize << log;
        let mask = size - 1;
        let step = (size >> 1) + (size >> 3) + 3;

        let mut cumul = vec![0u32; norm.len() + 1];
        let mut spread = vec![0u8; size];
        let mut high = size;
        for (symbol, &count) in norm.iter().enumerate() {
            if count == -1 {
                cumul[symbol + 1] = cumul[symbol] + 1;
                high -= 1;
                spread[high] = symbol as u8;
            } else {
                cumul[symbol + 1] = cumul[symbol] + count as u32;
            }
        }

        let mut position = 0usize;
        for (symbol, &count) in norm.iter().enumerate() {
            for _ in 0..count.max(0) {
                spread[position] = symbol as u8;
                position = (position + step) & mask;
                while position >= high {
                    position = (position + step) & mask;
                }
            }
        }
        debug_assert_eq!(position, 0, "a normalised distribution fills its table exactly");

        let mut next = vec![0u16; size];
        for (state, &symbol) in spread.iter().enumerate() {
            let slot = &mut cumul[symbol as usize];
            next[*slot as usize] = (size + state) as u16;
            *slot += 1;
        }

        let mut delta_bits = vec![0u32; norm.len()];
        let mut delta_state = vec![0i32; norm.len()];
        let mut total = 0i32;
        for (symbol, &count) in norm.iter().enumerate() {
            match count {
                0 => delta_bits[symbol] = ((log + 1) << 16).wrapping_sub(1 << log),
                -1 | 1 => {
                    delta_bits[symbol] = (log << 16).wrapping_sub(1 << log);
                    delta_state[symbol] = total - 1;
                    total += 1;
                }
                count => {
                    let count = count as u32;
                    let max_bits_out = log - highbit(count - 1);
                    delta_bits[symbol] = (max_bits_out << 16).wrapping_sub(count << max_bits_out);
                    delta_state[symbol] = total - count as i32;
                    total += count as i32;
                }
            }
        }

        CTable { log, next, delta_bits, delta_state }
    }

    /// A table that only ever codes `symbol`, in no bits at all.
    fn constant(symbol: u8) -> Self {
        let mut norm = vec![0i16; symbol as usize + 1];
        norm[symbol as usize] = 1;
        CTable::build(&norm, 0)
    }

    /// The state to start from when `symbol` is the last one the decoder
    /// will read.
    ///
    /// Of the states that code the symbol it picks one that costs the most
    /// bits to leave, so a decoder that runs until its stream is used up
    /// always asks for at least one bit more after the last symbol.
    #[inline(always)]
    fn start(&self, symbol: u8) -> u32 {
        let delta = self.delta_bits[symbol as usize];
        let bits = delta.wrapping_add(1 << 15) >> 16;
        let value = (bits << 16).wrapping_sub(delta);
        u32::from(self.next[((value >> bits) as i32 + self.delta_state[symbol as usize]) as usize])
    }

    #[inline(always)]
    fn encode(&self, state: &mut u32, symbol: u8, sink: &mut BitSink<'_>) {
        let bits = state.wrapping_add(self.delta_bits[symbol as usize]) >> 16;
        sink.add(u64::from(*state & ((1u32 << bits) - 1)), bits);
        *state = u32::from(self.next[((*state >> bits) as i32 + self.delta_state[symbol as usize]) as usize]);
    }

    #[inline(always)]
    fn flush(&self, state: u32, sink: &mut BitSink<'_>) { sink.add(u64::from(state & ((1u32 << self.log) - 1)), self.log); }
}

/// The table log that suits `total` symbols drawn from an alphabet reaching
/// `max_symbol`.
///
/// Fewer symbols earn a coarser table, since a finer one costs more to
/// describe than it saves. It is never so coarse that a symbol present could
/// be left without a slot.
fn table_log(max_log: u32, total: u32, max_symbol: u32, minus: u32) -> u32 {
    let from_total = highbit(total.max(2) - 1).saturating_sub(minus);
    let needed = (highbit(total.max(1)) + 1).min(highbit(max_symbol.max(1)) + 2);
    max_log.min(from_total).max(needed).max(MIN_TABLE_LOG)
}

/// Scale `counts` to sum to the table size, giving every symbol present at
/// least one slot.
///
/// `low_prob` marks the rarest symbols as "less than one", which the format
/// writes as -1 and which keeps them out of the way at the end of the table.
fn normalize(counts: &[u32], total: u32, log: u32, low_prob: bool) -> Vec<i16> {
    const REST_TO_BEAT: [u64; 8] = [0, 473_195, 504_333, 520_860, 550_000, 700_000, 750_000, 830_000];

    let scale = 62 - u64::from(log);
    let step = (1u64 << 62) / u64::from(total);
    let v_step = 1u64 << (scale - 20);
    let low_threshold = total >> log;
    let low_value: i16 = if low_prob { -1 } else { 1 };

    let mut norm = vec![0i16; counts.len()];
    let mut left = 1i32 << log;
    let mut largest = 0usize;
    let mut largest_share = 0i16;

    for (symbol, &count) in counts.iter().enumerate() {
        if count == 0 {
            continue;
        }
        if count <= low_threshold {
            norm[symbol] = low_value;
            left -= 1;
            continue;
        }

        let scaled = u64::from(count) * step;
        let mut share = (scaled >> scale) as i16;
        if share < 8 && scaled - ((share as u64) << scale) > v_step * REST_TO_BEAT[share as usize] {
            share += 1;
        }
        if share > largest_share {
            largest_share = share;
            largest = symbol;
        }
        norm[symbol] = share;
        left -= i32::from(share);
    }

    if -left >= i32::from(norm[largest] >> 1) {
        return normalize_evenly(counts, total, log);
    }
    norm[largest] += left as i16;
    norm
}

/// The fallback for distributions [`normalize`] cannot round in one pass:
/// round everything down, then take from or give to the largest shares until
/// the table is full.
fn normalize_evenly(counts: &[u32], total: u32, log: u32) -> Vec<i16> {
    let size = 1i64 << log;
    let mut norm: Vec<i16> = counts.iter().map(|&count| if count == 0 { 0 } else { ((i64::from(count) * size) / i64::from(total)).max(1) as i16 }).collect();
    let mut sum: i64 = norm.iter().map(|&share| i64::from(share)).sum();

    while sum > size {
        let (largest, _) = norm.iter().enumerate().max_by_key(|&(_, &share)| share).expect("a distribution has at least one symbol");
        norm[largest] -= 1;
        sum -= 1;
    }
    if sum < size {
        let (largest, _) = counts.iter().enumerate().max_by_key(|&(_, &count)| count).expect("a distribution has at least one symbol");
        norm[largest] += (size - sum) as i16;
    }
    norm
}

/// Write the description of a normalised distribution, as a decoder's
/// [`super::fse::Table::parse`] reads it.
fn describe_table(norm: &[i16], log: u32) -> Vec<u8> {
    let alphabet = norm.iter().rposition(|&count| count != 0).map_or(0, |last| last + 1);

    let mut writer = ForwardWriter::default();
    writer.add(log - MIN_TABLE_LOG, 4);

    let mut remaining = (1i32 << log) + 1;
    let mut threshold = 1i32 << log;
    let mut bits = log + 1;
    let mut symbol = 0usize;
    let mut previous_was_zero = false;

    while remaining > 1 && symbol < alphabet {
        if previous_was_zero {
            let from = symbol;
            while symbol < alphabet && norm[symbol] == 0 {
                symbol += 1;
            }
            let mut run = symbol - from;
            while run >= 24 {
                writer.add(0xFFFF, 16);
                run -= 24;
            }
            while run >= 3 {
                writer.add(3, 2);
                run -= 3;
            }
            writer.add(run as u32, 2);
        }

        let count = i32::from(norm[symbol]);
        symbol += 1;

        let max = 2 * threshold - 1 - remaining;
        remaining -= count.abs();

        let mut value = count + 1;
        if value >= threshold {
            value += max;
        }
        writer.add(value as u32, bits - u32::from(value < max));

        previous_was_zero = count == 0;
        while remaining < threshold {
            bits -= 1;
            threshold >>= 1;
        }
    }

    writer.finish()
}

/// How many bits coding `counts` costs with the table `norm` describes.
///
/// `None` when the table has no slot for a symbol that occurs.
fn cost_with(counts: &[u32], norm: impl Fn(usize) -> i32, log: u32) -> Option<f32> {
    let mut bits = 0f32;
    for (symbol, &count) in counts.iter().enumerate() {
        if count == 0 {
            continue;
        }
        let share = norm(symbol);
        if share == 0 {
            return None;
        }
        bits += count as f32 * (log as f32 - (share.unsigned_abs() as f32).log2());
    }
    Some(bits + log as f32)
}

/// A Huffman code for literals: each byte's code and length, and the
/// description a decoder rebuilds it from.
struct HuffmanCode {
    /// The code in the low 16 bits and its length above them. Zero for a byte
    /// the code cannot write.
    codes: [u32; 256],
    description: Vec<u8>,
}

impl HuffmanCode {
    fn build(freqs: &[u32; 256]) -> Option<Self> {
        let highest = freqs.iter().rposition(|&f| f > 0)?;
        let lengths = assign_lengths(&freqs[..=highest], HUFFMAN_MAX_BITS as usize);
        let longest = u32::from(*lengths.iter().max()?);
        if longest == 0 || longest > HUFFMAN_MAX_BITS {
            return None;
        }

        let weights: Vec<u8> = lengths.iter().map(|&length| if length == 0 { 0 } else { (longest + 1 - u32::from(length)) as u8 }).collect();

        let filled: u32 = weights.iter().filter(|&&w| w > 0).map(|&w| 1u32 << (w - 1)).sum();
        if filled != 1 << longest || weights.iter().filter(|&&w| w == 1).count() < 2 {
            return None;
        }

        let mut codes = [0u32; 256];
        let mut position = 0u32;
        for weight in 1..=longest as u8 {
            for (symbol, _) in weights.iter().enumerate().filter(|&(_, &w)| w == weight) {
                let length = longest + 1 - u32::from(weight);
                codes[symbol] = (position >> (weight - 1)) | (length << 16);
                position += 1 << (weight - 1);
            }
        }

        let description = describe_weights(&weights[..highest])?;
        Some(HuffmanCode { codes, description })
    }

    /// The bits `freqs` cost in this code, or `None` if it cannot write one
    /// of the bytes.
    fn cost(&self, freqs: &[u32; 256]) -> Option<u64> {
        let mut bits = 0u64;
        for (symbol, &count) in freqs.iter().enumerate() {
            if count == 0 {
                continue;
            }
            let length = self.codes[symbol] >> 16;
            if length == 0 {
                return None;
            }
            bits += u64::from(count) * u64::from(length);
        }
        Some(bits)
    }
}

/// Describe a Huffman code by the weight of every symbol but the last, whose
/// weight a decoder works out from the rest.
///
/// Up to 128 weights fit as four bits each. More than that, or fewer when it
/// is shorter, go FSE-compressed. `None` when neither form can hold them.
fn describe_weights(weights: &[u8]) -> Option<Vec<u8>> {
    let direct = (weights.len() <= 128).then(|| {
        let mut out = Vec::with_capacity(1 + weights.len().div_ceil(2));
        out.push((127 + weights.len()) as u8);
        for pair in weights.chunks(2) {
            out.push((pair[0] << 4) | pair.get(1).copied().unwrap_or(0));
        }
        out
    });

    let compressed = compress_weights(weights).filter(|coded| coded.len() < 128).map(|coded| {
        let mut out = Vec::with_capacity(1 + coded.len());
        out.push(coded.len() as u8);
        out.extend_from_slice(&coded);
        out
    });

    match (direct, compressed) {
        (Some(direct), Some(compressed)) => Some(if compressed.len() < direct.len() { compressed } else { direct }),
        (direct, compressed) => direct.or(compressed),
    }
}

fn compress_weights(weights: &[u8]) -> Option<Vec<u8>> {
    if weights.len() < 2 {
        return None;
    }

    let mut counts = [0u32; HUFFMAN_MAX_BITS as usize + 1];
    for &weight in weights {
        counts[weight as usize] += 1;
    }
    let most = *counts.iter().max()?;
    if most as usize == weights.len() || most == 1 {
        return None;
    }

    let max_symbol = counts.iter().rposition(|&c| c > 0)? as u32;
    let total = weights.len() as u32;
    let log = table_log(WEIGHT_TABLE_LOG, total, max_symbol, 2);
    let norm = normalize(&counts[..=max_symbol as usize], total, log, true);
    let table = CTable::build(&norm, log);

    let mut out = describe_table(&norm, log);
    let mut sink = BitSink::new(&mut out, weights.len() + 8);

    let mut states = [None::<u32>; 2];
    for (index, &weight) in weights.iter().enumerate().rev() {
        match &mut states[index & 1] {
            Some(state) => {
                table.encode(state, weight, &mut sink);
                sink.flush();
            }
            slot => *slot = Some(table.start(weight)),
        }
    }
    table.flush(states[1]?, &mut sink);
    table.flush(states[0]?, &mut sink);
    sink.finish();

    Some(out)
}

fn histogram(data: &[u8]) -> ([u32; 256], u32) {
    let mut lanes = [[0u32; 256]; 4];
    let mut chunks = data.chunks_exact(4);
    for chunk in &mut chunks {
        lanes[0][chunk[0] as usize] += 1;
        lanes[1][chunk[1] as usize] += 1;
        lanes[2][chunk[2] as usize] += 1;
        lanes[3][chunk[3] as usize] += 1;
    }
    for &byte in chunks.remainder() {
        lanes[0][byte as usize] += 1;
    }

    let mut freqs = [0u32; 256];
    let mut largest = 0u32;
    for (symbol, slot) in freqs.iter_mut().enumerate() {
        *slot = lanes[0][symbol] + lanes[1][symbol] + lanes[2][symbol] + lanes[3][symbol];
        largest = largest.max(*slot);
    }
    (freqs, largest)
}

fn write_plain_literals_header(out: &mut Vec<u8>, kind: u32, len: usize) {
    if len < 32 {
        out.push(kind as u8 | (len as u8) << 3);
    } else if len < 4096 {
        let header = kind | (1 << 2) | ((len as u32) << 4);
        out.extend_from_slice(&header.to_le_bytes()[..2]);
    } else {
        let header = kind | (3 << 2) | ((len as u32) << 4);
        out.extend_from_slice(&header.to_le_bytes()[..3]);
    }
}

fn raw_literals(out: &mut Vec<u8>, literals: &[u8]) {
    write_plain_literals_header(out, 0, literals.len());
    out.extend_from_slice(literals);
}

fn huffman_stream(codes: &[u32; 256], data: &[u8], out: &mut Vec<u8>) {
    let mut sink = BitSink::new(out, (data.len() * HUFFMAN_MAX_BITS as usize).div_ceil(8));
    for group in data.rchunks(4) {
        for &byte in group.iter().rev() {
            let code = codes[byte as usize];
            sink.add(u64::from(code & 0xFFFF), code >> 16);
        }
        sink.flush();
    }
    sink.finish();
}

const fn length_codes<const N: usize>(bases: &[u32], shift: u32) -> [u8; N] {
    let mut table = [0u8; N];
    let mut value = 0usize;
    while value < N {
        let mut code = 0usize;
        while code + 1 < bases.len() && bases[code + 1] <= value as u32 + shift {
            code += 1;
        }
        table[value] = code as u8;
        value += 1;
    }
    table
}

static LITERAL_LENGTH_CODE: [u8; 64] = length_codes(&LITERAL_LENGTH_BASE, 0);
static MATCH_LENGTH_CODE: [u8; 128] = length_codes(&MATCH_LENGTH_BASE, 3);

#[inline(always)]
fn literal_length_code(length: u32) -> u8 { if length < 64 { LITERAL_LENGTH_CODE[length as usize] } else { (highbit(length) + 19) as u8 } }

#[inline(always)]
fn match_length_code(length: u32) -> u8 {
    let base = length - 3;
    if base < 128 { MATCH_LENGTH_CODE[base as usize] } else { (highbit(base) + 36) as u8 }
}

/// A table this encoder described to the decoder, kept so a later block can
/// reuse it for nothing.
struct Described {
    table: CTable,
    norm: Vec<i16>,
    log: u32,
}

/// One of the three symbol streams a sequence is coded in.
struct Channel {
    default_norm: &'static [i32],
    default_log: u32,
    max_log: u32,
    predefined: CTable,
    /// The described table the decoder holds, if the last table it was given
    /// for this channel was a described one.
    held: Option<Described>,
    /// What `held` becomes if the block being built is the one written.
    pending: Option<Option<Described>>,
    constant: Option<CTable>,
    codes: Vec<u8>,
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Predefined = 0,
    Rle = 1,
    Described = 2,
    Repeat = 3,
}

impl Channel {
    fn new(default_norm: &'static [i32], default_log: u32, max_log: u32) -> Self {
        let norm: Vec<i16> = default_norm.iter().map(|&count| count as i16).collect();
        Channel { default_norm, default_log, max_log, predefined: CTable::build(&norm, default_log), held: None, pending: None, constant: None, codes: Vec::new() }
    }

    /// Pick how this block's symbols are coded, writing any table
    /// description to `out`.
    fn choose(&mut self, out: &mut Vec<u8>) -> Mode {
        let total = self.codes.len() as u32;
        let last = *self.codes.last().expect("a block with sequences has codes");

        let mut counts = [0u32; 64];
        for &code in &self.codes {
            counts[code as usize] += 1;
        }
        let max_symbol = counts.iter().rposition(|&c| c > 0).expect("a block with sequences has codes");
        let counts = &mut counts[..=max_symbol];

        let default_norm = self.default_norm;
        let predefined = if max_symbol < default_norm.len() { cost_with(counts, |symbol| default_norm[symbol], self.default_log) } else { None };

        if counts[max_symbol] == total {
            if total <= 2 && predefined.is_some() {
                self.pending = Some(None);
                return Mode::Predefined;
            }
            out.push(max_symbol as u8);
            self.constant = Some(CTable::constant(max_symbol as u8));
            self.pending = Some(None);
            return Mode::Rle;
        }

        let repeat = self.held.as_ref().and_then(|held| cost_with(counts, |symbol| held.norm.get(symbol).map_or(0, |&share| i32::from(share)), held.log));

        // The last symbol is carried by the starting state and costs nothing,
        // so it is left out of the distribution the table is fitted to.
        let trimmed = u32::from(counts[last as usize] > 1);
        counts[last as usize] -= trimmed;
        let fitted_total = total - trimmed;
        let log = table_log(self.max_log, fitted_total, max_symbol as u32, 2);
        let norm = normalize(counts, fitted_total, log, fitted_total >= 2048);
        let description = describe_table(&norm, log);
        counts[last as usize] += trimmed;
        let described = cost_with(counts, |symbol| i32::from(norm[symbol]), log).map(|bits| bits + 8.0 * description.len() as f32);

        let best = [predefined, repeat, described].into_iter().flatten().fold(f32::INFINITY, f32::min);

        if predefined == Some(best) {
            self.pending = Some(None);
            Mode::Predefined
        } else if repeat == Some(best) {
            self.pending = None;
            Mode::Repeat
        } else {
            out.extend_from_slice(&description);
            self.pending = Some(Some(Described { table: CTable::build(&norm, log), norm, log }));
            Mode::Described
        }
    }

    fn table(&self, mode: Mode) -> &CTable {
        match mode {
            Mode::Predefined => &self.predefined,
            Mode::Rle => self.constant.as_ref().expect("an RLE channel has its constant table"),
            Mode::Described => &self.pending.as_ref().and_then(Option::as_ref).expect("a described channel has its new table").table,
            Mode::Repeat => &self.held.as_ref().expect("a repeated channel has the table it repeats").table,
        }
    }

    fn commit(&mut self) {
        if let Some(next) = self.pending.take() {
            self.held = next;
        }
    }
}

/// The entropy stage of the encoder: literals to Huffman codes, sequences to
/// three interleaved FSE streams.
///
/// A decoder keeps the tables one block sends and lets the next reuse them,
/// so this keeps the same tables. A block is only a candidate until
/// [`Entropy::commit`]: one that turns out no smaller than its input is
/// written raw instead, and the decoder never sees its tables.
pub(crate) struct Entropy {
    huffman: Option<HuffmanCode>,
    huffman_pending: Option<HuffmanCode>,
    literal_length: Channel,
    offset: Channel,
    match_length: Channel,
}

impl Entropy {
    pub(crate) fn new() -> Self { Entropy { huffman: None, huffman_pending: None, literal_length: Channel::new(&DEFAULT_LITERAL_LENGTH, DEFAULT_LITERAL_LENGTH_LOG, LITERAL_LENGTH_MAX_LOG), offset: Channel::new(&DEFAULT_OFFSET, DEFAULT_OFFSET_LOG, OFFSET_MAX_LOG), match_length: Channel::new(&DEFAULT_MATCH_LENGTH, DEFAULT_MATCH_LENGTH_LOG, MATCH_LENGTH_MAX_LOG) } }

    /// Append the body of a compressed block to `out`.
    pub(crate) fn encode_block(&mut self, literals: &[u8], sequences: &[Seq], out: &mut Vec<u8>) {
        self.encode_literals(literals, out);
        self.encode_sequences(sequences, out);
    }

    /// Record that the block just encoded was written, so the decoder now
    /// holds its tables.
    pub(crate) fn commit(&mut self) {
        if let Some(next) = self.huffman_pending.take() {
            self.huffman = Some(next);
        }
        self.literal_length.commit();
        self.offset.commit();
        self.match_length.commit();
    }

    /// Forget the block just encoded: it was written some other way.
    pub(crate) fn discard(&mut self) {
        self.huffman_pending = None;
        self.literal_length.pending = None;
        self.offset.pending = None;
        self.match_length.pending = None;
    }

    fn encode_literals(&mut self, literals: &[u8], out: &mut Vec<u8>) {
        self.huffman_pending = None;
        let len = literals.len();

        let minimum = if self.huffman.is_some() { KEPT_TABLE_MINIMUM } else { FRESH_TABLE_MINIMUM };
        if len <= minimum {
            return raw_literals(out, literals);
        }

        let (freqs, largest) = histogram(literals);
        if largest as usize == len {
            write_plain_literals_header(out, 1, len);
            out.push(literals[0]);
            return;
        }
        if largest as usize <= (len >> 7) + 4 {
            return raw_literals(out, literals);
        }

        let fresh = HuffmanCode::build(&freqs);
        let fresh_bits = fresh.as_ref().and_then(|code| code.cost(&freqs).map(|bits| bits + 8 * code.description.len() as u64));
        let kept_bits = self.huffman.as_ref().and_then(|code| code.cost(&freqs));

        let reuse = match (kept_bits, fresh_bits) {
            (Some(kept), Some(fresh)) => kept <= fresh,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => return raw_literals(out, literals),
        };

        let code = if reuse { self.huffman.as_ref() } else { fresh.as_ref() }.expect("the chosen code exists");

        let single = len < FOUR_STREAM_MINIMUM;
        let (header_len, format, size_bits) = match len {
            0..1024 => (3, if single { 0 } else { 1 }, 10),
            1024..16384 => (4, 2, 14),
            _ => (5, 3, 18),
        };

        let mark = out.len();
        out.resize(mark + header_len, 0);
        if !reuse {
            out.extend_from_slice(&code.description);
        }

        if single {
            huffman_stream(&code.codes, literals, out);
        } else {
            let jump = out.len();
            out.resize(jump + 6, 0);
            let quarter = len.div_ceil(4);
            for (index, part) in literals.chunks(quarter).enumerate() {
                let before = out.len();
                huffman_stream(&code.codes, part, out);
                if index < 3 {
                    let size = (out.len() - before) as u16;
                    out[jump + 2 * index..jump + 2 * index + 2].copy_from_slice(&size.to_le_bytes());
                }
            }
        }

        let compressed = out.len() - mark - header_len;
        let gain = (len >> 6) + 2;
        if compressed + gain >= len {
            out.truncate(mark);
            return raw_literals(out, literals);
        }

        let kind = if reuse { 3u64 } else { 2 };
        let header = kind | (format << 2) | ((len as u64) << 4) | ((compressed as u64) << (4 + size_bits));
        out[mark..mark + header_len].copy_from_slice(&header.to_le_bytes()[..header_len]);

        if !reuse {
            self.huffman_pending = fresh;
        }
    }

    fn encode_sequences(&mut self, sequences: &[Seq], out: &mut Vec<u8>) {
        let count = sequences.len();
        if count < 128 {
            out.push(count as u8);
        } else if count < 0x7F00 {
            out.push(0x80 | (count >> 8) as u8);
            out.push(count as u8);
        } else {
            let value = count - 0x7F00;
            out.push(0xFF);
            out.push(value as u8);
            out.push((value >> 8) as u8);
        }
        if count == 0 {
            return;
        }

        let Entropy { literal_length, offset, match_length, .. } = self;

        literal_length.codes.clear();
        offset.codes.clear();
        match_length.codes.clear();
        for sequence in sequences {
            literal_length.codes.push(literal_length_code(sequence.lit_len));
            offset.codes.push(highbit(sequence.offset) as u8);
            match_length.codes.push(match_length_code(sequence.match_len));
        }

        let modes_at = out.len();
        out.push(0);
        let literal_mode = literal_length.choose(out);
        let offset_mode = offset.choose(out);
        let match_mode = match_length.choose(out);
        out[modes_at] = ((literal_mode as u8) << 6) | ((offset_mode as u8) << 4) | ((match_mode as u8) << 2);

        let literal_table = literal_length.table(literal_mode);
        let offset_table = offset.table(offset_mode);
        let match_table = match_length.table(match_mode);
        let literal_codes = &literal_length.codes[..count];
        let offset_codes = &offset.codes[..count];
        let match_codes = &match_length.codes[..count];

        let mut sink = BitSink::new(out, count * 12 + 8);

        let extras = |index: usize| {
            let sequence = &sequences[index];
            let (literal_code, match_code, offset_code) = (literal_codes[index] as usize, match_codes[index] as usize, u32::from(offset_codes[index]));
            let literal = (u64::from(sequence.lit_len - LITERAL_LENGTH_BASE[literal_code]), u32::from(LITERAL_LENGTH_EXTRA[literal_code]));
            let matched = (u64::from(sequence.match_len - MATCH_LENGTH_BASE[match_code]), u32::from(MATCH_LENGTH_EXTRA[match_code]));
            let offset = (u64::from(sequence.offset - (1 << offset_code)), offset_code);
            (literal, matched, offset)
        };

        let last = count - 1;
        let mut match_state = match_table.start(match_codes[last]);
        let mut offset_state = offset_table.start(offset_codes[last]);
        let mut literal_state = literal_table.start(literal_codes[last]);

        let (literal, matched, far) = extras(last);
        sink.add(literal.0, literal.1);
        sink.add(matched.0, matched.1);
        sink.flush();
        sink.add(far.0, far.1);
        sink.flush();

        for index in (0..last).rev() {
            offset_table.encode(&mut offset_state, offset_codes[index], &mut sink);
            match_table.encode(&mut match_state, match_codes[index], &mut sink);
            literal_table.encode(&mut literal_state, literal_codes[index], &mut sink);

            let (literal, matched, far) = extras(index);
            sink.add(literal.0, literal.1);
            sink.flush();
            sink.add(matched.0, matched.1);
            sink.add(far.0, far.1);
            sink.flush();
        }

        match_table.flush(match_state, &mut sink);
        offset_table.flush(offset_state, &mut sink);
        literal_table.flush(literal_state, &mut sink);
        sink.finish();
    }
}
