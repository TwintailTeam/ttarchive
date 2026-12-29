use crate::codecs::Level;
use crate::codecs::deflate::inflate::Variant;

pub(crate) const MIN_MATCH: usize = 3;
pub(crate) const MAX_MATCH: usize = 258;
const MAX_MATCH64: usize = 65_535;

const HASH_BITS: u32 = 16;

const HASH_BYTES: usize = 4;
const SHORT_HASH_BITS: u32 = 15;
const NIL: i32 = -1;

const TOO_FAR: usize = 4096;

const REBASE_AT: usize = 1 << 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Token {
    Literal(u8),
    Match { len: u16, gap: u16 },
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

pub(crate) struct MatchFinder {
    head: Vec<i32>,
    prev: Vec<i32>,

    short: Vec<i32>,
    config: Config,
    hash_bits: u32,
    short_bits: u32,
    mask: usize,
    longest: usize,

    next: usize,

    hashed: usize,
}

impl MatchFinder {
    pub(crate) fn new(level: Level, variant: Variant) -> Self {
        if level == Level::None {
            return MatchFinder::sized_placeholder();
        }
        MatchFinder::sized(level, HASH_BITS, variant.window(), variant)
    }

    pub(crate) fn for_input(level: Level, len: usize, variant: Variant) -> Self {
        if level == Level::None {
            return MatchFinder::sized_placeholder();
        }
        let wanted = len.max(256).next_power_of_two().trailing_zeros().min(HASH_BITS);
        MatchFinder::sized(level, wanted.max(10), variant.window().min(len.max(256).next_power_of_two()), variant)
    }

    fn sized_placeholder() -> Self { MatchFinder { head: Vec::new(), prev: Vec::new(), short: Vec::new(), config: Config::for_level(Level::None), hash_bits: 0, short_bits: 0, mask: 0, longest: 0, next: 0, hashed: 0 } }

    fn sized(level: Level, hash_bits: u32, window: usize, variant: Variant) -> Self {
        let longest = match variant {
            Variant::Deflate => MAX_MATCH,
            Variant::Deflate64 => MAX_MATCH64,
        };
        let short_bits = if level == Level::Fast { 0 } else { SHORT_HASH_BITS.min(hash_bits) };
        MatchFinder { head: vec![NIL; 1usize << hash_bits], prev: vec![NIL; window], short: if short_bits == 0 { Vec::new() } else { vec![NIL; 1usize << short_bits] }, config: Config::for_level(level), hash_bits, short_bits, mask: window - 1, longest, next: 0, hashed: 0 }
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

    #[inline]
    fn find(&self, data: &[u8], pos: usize, end: usize, min_len: usize, mut candidate: i32, offset: isize) -> Option<(usize, usize)> {
        let limit = (end - pos).min(self.longest);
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
        Some((Self::match_length(data, cpos, pos, (end - pos).min(self.longest)), pos - cpos))
    }

    pub(crate) fn skip(&mut self, count: usize) { self.next += count; }

    fn resume(&mut self, data: &[u8], start: usize, end: usize) -> isize {
        let window = self.prev.len();

        if self.next < start.min(window) {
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

            out.push(Token::Match { len: len as u16, gap: (dist - 1) as u16 });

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

        self.next = (pos as isize + offset) as usize;
        if hash_end > start {
            self.hashed = (pos.min(hash_end) as isize + offset) as usize;
        }
        pos
    }
}
