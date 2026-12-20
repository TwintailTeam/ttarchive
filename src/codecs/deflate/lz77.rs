use crate::codecs::Level;

pub(crate) const MIN_MATCH: usize = 3;
pub(crate) const MAX_MATCH: usize = 258;
pub(crate) const MAX_DISTANCE: usize = 32_768;

const HASH_BITS: u32 = 16;

const HASH_BYTES: usize = 4;
const SHORT_HASH_BITS: u32 = 15;
const NIL: i32 = -1;

/// A match of the minimum length this far back costs more than its literals.
const TOO_FAR: usize = 4096;

/// Where stream positions stop fitting an `i32` comfortably, and the tables
/// are rebuilt from the window to start counting again.
const REBASE_AT: usize = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Token {
    Literal(u8),
    Match { len: u16, dist: u16 },
}

#[derive(Debug, Clone, Copy)]
struct Config {
    max_chain: u32,
    good_length: usize,
    nice_length: usize,
    max_lazy: usize,
    insert_all: bool,
}

impl Config {
    fn for_level(level: Level) -> Self {
        match level {
            Level::None => Config { max_chain: 0, good_length: 0, nice_length: 0, max_lazy: 0, insert_all: false },
            Level::Fast => Config { max_chain: 16, good_length: 8, nice_length: 32, max_lazy: 0, insert_all: false },
            Level::Default => Config { max_chain: 96, good_length: 16, nice_length: 128, max_lazy: 32, insert_all: true },
            Level::Best => Config { max_chain: 1024, good_length: 128, nice_length: 258, max_lazy: 258, insert_all: true },
        }
    }
}

/// Finds matches by hash chain, across calls as well as within one.
///
/// Every position is known by its place in the stream rather than in the
/// slice it arrived in, so a caller may hand over the stream in pieces, each
/// with the window before it still in front, and matches reach back across
/// the joins.
pub(crate) struct MatchFinder {
    head: Vec<i32>,
    prev: Vec<i32>,

    /// The last position at which each three-byte sequence was seen. Empty,
    /// with `short_bits` zero, at the level that does not look for them.
    short: Vec<i32>,
    config: Config,
    hash_bits: u32,
    short_bits: u32,
    mask: usize,

    /// The stream position of the next byte to be tokenized.
    next: usize,

    /// The first stream position not yet entered in the hash table.
    hashed: usize,
}

impl MatchFinder {
    pub(crate) fn new(level: Level) -> Self {
        if level == Level::None {
            return MatchFinder::sized_placeholder();
        }
        MatchFinder::sized(level, HASH_BITS, MAX_DISTANCE)
    }

    /// A finder for a stream of `len` bytes in all, with smaller tables when
    /// the stream is too short to fill the usual ones.
    pub(crate) fn for_input(level: Level, len: usize) -> Self {
        if level == Level::None {
            return MatchFinder::sized_placeholder();
        }
        let wanted = len.max(256).next_power_of_two().trailing_zeros().min(HASH_BITS);
        MatchFinder::sized(level, wanted.max(10), MAX_DISTANCE.min(len.max(256).next_power_of_two()))
    }

    pub(crate) fn sized_placeholder() -> Self { MatchFinder { head: Vec::new(), prev: Vec::new(), short: Vec::new(), config: Config::for_level(Level::None), hash_bits: 0, short_bits: 0, mask: 0, next: 0, hashed: 0 } }

    fn sized(level: Level, hash_bits: u32, window: usize) -> Self {
        let short_bits = if level == Level::Fast { 0 } else { SHORT_HASH_BITS.min(hash_bits) };
        MatchFinder { head: vec![NIL; 1usize << hash_bits], prev: vec![NIL; window], short: if short_bits == 0 { Vec::new() } else { vec![NIL; 1usize << short_bits] }, config: Config::for_level(level), hash_bits, short_bits, mask: window - 1, next: 0, hashed: 0 }
    }

    #[inline]
    fn match_length(data: &[u8], a: usize, b: usize, limit: usize) -> usize {
        let mut n = 0;
        while n + 8 <= limit {
            let x = u64::from_le_bytes(data[a + n..a + n + 8].try_into().unwrap());
            let y = u64::from_le_bytes(data[b + n..b + n + 8].try_into().unwrap());
            if x != y {
                return n + ((x ^ y).trailing_zeros() / 8) as usize;
            }
            n += 8;
        }
        while n < limit && data[a + n] == data[b + n] {
            n += 1;
        }
        n
    }

    /// The longest match for `data[pos..end]` that beats `min_len`, walking
    /// the chain that starts at `candidate`.
    ///
    /// `offset` is what turns a place in `data` into a stream position.
    #[inline]
    fn find(&self, data: &[u8], pos: usize, end: usize, min_len: usize, mut candidate: i32, offset: isize) -> Option<(usize, usize)> {
        let limit = (end - pos).min(MAX_MATCH);
        let mut best_len = min_len.max(MIN_MATCH - 1);
        if best_len >= limit {
            return None;
        }

        let here = pos as isize + offset;
        let lowest = (here - self.prev.len() as isize).max(offset).max(0) as i32;
        let mut best_dist = 0usize;
        let mut want = data[pos + best_len];

        let mut chain = if best_len >= self.config.good_length { (self.config.max_chain / 4).max(1) } else { self.config.max_chain };

        while candidate >= lowest && chain > 0 {
            let cpos = (candidate as isize - offset) as usize;

            if data[cpos + best_len] == want {
                let len = Self::match_length(data, cpos, pos, limit);
                if len > best_len {
                    best_len = len;
                    best_dist = pos - cpos;
                    if len >= limit || len >= self.config.nice_length {
                        break;
                    }
                    want = data[pos + best_len];
                    if len >= self.config.good_length {
                        chain = chain.min((self.config.max_chain / 4).max(1));
                    }
                }
            }

            // A chain only ever leads backwards. A link that does not was
            // overwritten by a position one window later, and what it held is
            // out of reach anyway.
            let older = self.prev[candidate as usize & self.mask];
            if older >= candidate {
                break;
            }
            candidate = older;
            chain -= 1;
        }

        if best_dist == 0 || (best_len == MIN_MATCH && best_dist > TOO_FAR) {
            return None;
        }
        Some((best_len, best_dist))
    }

    /// Enter `pos` in both tables, and return what each held for it: the
    /// head of the chain of positions that share its four bytes, and the last
    /// position that shared its three.
    #[inline]
    fn insert(&mut self, data: &[u8], pos: usize, offset: isize) -> (i32, i32) {
        let key = u32::from_le_bytes(data[pos..pos + HASH_BYTES].try_into().unwrap());
        let here = (pos as isize + offset) as i32;

        let slot = (key.wrapping_mul(0x9E37_79B1) >> (32 - self.hash_bits)) as usize;
        let previous = std::mem::replace(&mut self.head[slot], here);
        self.prev[here as usize & self.mask] = previous;

        if self.short_bits == 0 {
            return (previous, NIL);
        }
        let slot = ((key & 0x00ff_ffff).wrapping_mul(0x9E37_79B1) >> (32 - self.short_bits)) as usize;
        (previous, std::mem::replace(&mut self.short[slot], here))
    }

    /// A match found by its first three bytes, close by. The chains are keyed
    /// on four, so a match of the minimum length is beyond them.
    #[inline]
    fn find_short(&self, data: &[u8], pos: usize, end: usize, candidate: i32, offset: isize) -> Option<(usize, usize)> {
        let here = pos as isize + offset;
        let lowest = (here - TOO_FAR.min(self.prev.len()) as isize).max(offset).max(0) as i32;
        if candidate < lowest || end - pos < MIN_MATCH {
            return None;
        }
        let cpos = (candidate as isize - offset) as usize;
        if data[cpos..cpos + MIN_MATCH] != data[pos..pos + MIN_MATCH] {
            return None;
        }
        Some((Self::match_length(data, cpos, pos, (end - pos).min(MAX_MATCH)), pos - cpos))
    }

    /// Pass over `count` bytes without looking for matches in them.
    ///
    /// They are entered in the table by the next call that tokenizes, as far
    /// as they are still within its window.
    pub(crate) fn skip(&mut self, count: usize) { self.next += count; }

    /// Work out where `data[start]` sits in the stream, and enter whatever
    /// lies before it that has not been entered yet.
    fn resume(&mut self, data: &[u8], start: usize, end: usize) -> isize {
        let window = self.prev.len();

        if self.next < start.min(window) {
            // A fresh finder given history: the stream is taken to begin
            // where the slice does.
            self.next = start;
        }
        if self.next + (end - start) >= REBASE_AT {
            self.head.fill(NIL);
            self.prev.fill(NIL);
            self.short.fill(NIL);
            self.next = start.min(window);
            self.hashed = 0;
        }

        let offset = self.next as isize - start as isize;
        let behind = self.next - start.min(window).min(self.next);
        let mut at = self.hashed.max(behind);
        while at < self.next {
            let pos = (at as isize - offset) as usize;
            if pos + HASH_BYTES > end {
                break;
            }
            self.insert(data, pos, offset);
            at += 1;
        }
        self.hashed = at;

        offset
    }

    /// Turn `data[start..]` into tokens, stopping at the first token boundary
    /// at or past `stop`, and say where that was.
    ///
    /// `data[..start]` is the stream just before, as much of it as the caller
    /// kept; matches reach into it. None runs past `end`, which is where the
    /// caller's block ends, so a match may carry the position beyond `stop`
    /// but never beyond `end`.
    pub(crate) fn tokenize(&mut self, data: &[u8], start: usize, stop: usize, end: usize, out: &mut Vec<Token>) -> usize {
        if self.config.max_chain == 0 {
            out.extend(data[start..stop].iter().map(|&b| Token::Literal(b)));
            return stop;
        }

        let offset = self.resume(data, start, end);
        let hash_end = end.saturating_sub(HASH_BYTES - 1);
        let mut pos = start;

        while pos < stop {
            if pos >= hash_end {
                out.push(Token::Literal(data[pos]));
                pos += 1;
                continue;
            }

            let (candidate, nearby) = self.insert(data, pos, offset);
            let found = self.find(data, pos, end, MIN_MATCH - 1, candidate, offset).or_else(|| self.find_short(data, pos, end, nearby, offset));
            let Some((mut len, mut dist)) = found else {
                out.push(Token::Literal(data[pos]));
                pos += 1;
                continue;
            };

            // Before settling on a match, see whether starting one byte later
            // finds a longer one, and keep asking for as long as it does.
            let mut probed = 0usize;
            while len < self.config.max_lazy && pos + 1 < hash_end {
                let (next_candidate, _) = self.insert(data, pos + 1, offset);
                match self.find(data, pos + 1, end, len, next_candidate, offset) {
                    Some((next_len, next_dist)) => {
                        out.push(Token::Literal(data[pos]));
                        pos += 1;
                        len = next_len;
                        dist = next_dist;
                    }
                    None => {
                        probed = 1;
                        break;
                    }
                }
            }

            out.push(Token::Match { len: len as u16, dist: dist as u16 });

            let match_end = pos + len;
            if self.config.insert_all {
                let mut p = pos + 1 + probed;
                let last = match_end.min(hash_end);
                while p < last {
                    self.insert(data, p, offset);
                    p += 1;
                }
            } else if probed == 0 && match_end - 1 < hash_end {
                self.insert(data, match_end - 1, offset);
            }
            pos = match_end;
        }

        // When nothing here could be hashed, `hashed` stays where the
        // catching up left it, short of `start` perhaps, and the next call
        // takes it from there. Nothing is ever entered twice.
        self.next = (pos as isize + offset) as usize;
        if hash_end > start {
            self.hashed = (pos.min(hash_end) as isize + offset) as usize;
        }
        pos
    }
}
