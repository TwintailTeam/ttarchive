use crate::codecs::zstd::entropy::Seq;

/// The shortest match any finder reports.
const MIN_MATCH: usize = 4;

/// After this many bytes without a match the fast finders start to skip
/// ahead, one byte further for every `1 << SKIP_SHIFT` literals pending.
const SKIP_SHIFT: u32 = 8;

/// A match this long ends a search: a longer one would save little, and
/// looking for it through a run of repeats costs the length again per try.
const SUFFICIENT: usize = 256;

/// A finder reads eight bytes at a position and one past it, so it stops
/// this far short of the end and leaves the rest as literals.
const LOOKAHEAD: usize = 9;

#[inline(always)]
fn read32(buf: &[u8], at: usize) -> u32 { u32::from_le_bytes(buf[at..at + 4].try_into().expect("four bytes")) }

#[inline(always)]
fn read64(buf: &[u8], at: usize) -> u64 { u64::from_le_bytes(buf[at..at + 8].try_into().expect("eight bytes")) }

#[inline(always)]
fn hash4(value: u32, log: u32) -> usize { (value.wrapping_mul(2_654_435_761) >> (32 - log)) as usize }

#[inline(always)]
fn hash5(value: u64, log: u32) -> usize { ((value << 24).wrapping_mul(889_523_592_379) >> (64 - log)) as usize }

#[inline(always)]
fn hash6(value: u64, log: u32) -> usize { ((value << 16).wrapping_mul(227_718_039_650_203) >> (64 - log)) as usize }

#[inline(always)]
fn hash8(value: u64, log: u32) -> usize { (value.wrapping_mul(0xCF1B_BCDC_B7A5_6463) >> (64 - log)) as usize }

/// How many bytes at `ahead` repeat those at `behind`, stopping at `end`.
#[inline(always)]
fn common(buf: &[u8], mut ahead: usize, mut behind: usize, end: usize) -> usize {
    let from = ahead;
    while ahead + 8 <= end {
        let diff = read64(buf, ahead) ^ read64(buf, behind);
        if diff != 0 {
            return ahead - from + (diff.trailing_zeros() >> 3) as usize;
        }
        ahead += 8;
        behind += 8;
    }
    while ahead < end && buf[ahead] == buf[behind] {
        ahead += 1;
        behind += 1;
    }
    ahead - from
}

/// The value the format writes for a match `distance` back, after
/// `lit_len` literals, given the three most recent distances.
///
/// A distance that repeats a recent one is written as 1, 2 or 3; anything
/// else as itself plus three. `repeats` is updated the way a decoder updates
/// its own copy.
#[inline(always)]
fn code_offset(repeats: &mut [u32; 3], lit_len: u32, distance: u32) -> u32 {
    let [first, second, third] = *repeats;

    if lit_len > 0 {
        if distance == first {
            return 1;
        }
        if distance == second {
            *repeats = [second, first, third];
            return 2;
        }
        if distance == third {
            *repeats = [third, first, second];
            return 3;
        }
    } else {
        // With no literals before it a match cannot name the most recent
        // distance, so the three codes shift along by one.
        if distance == second {
            *repeats = [second, first, third];
            return 1;
        }
        if distance == third {
            *repeats = [third, first, second];
            return 2;
        }
        if distance == first - 1 && distance != 0 {
            *repeats = [distance, first, second];
            return 3;
        }
    }

    *repeats = [distance, first, second];
    distance + 3
}

/// What a block parses into: its literals end to end, and the sequences
/// that say where the matches go between them.
pub(crate) struct Parsed {
    pub(crate) literals: Vec<u8>,
    pub(crate) sequences: Vec<Seq>,
    /// The three most recent match distances, as the decoder will hold them
    /// once it has read every sequence stored so far.
    pub(crate) repeats: [u32; 3],
}

impl Parsed {
    pub(crate) fn new() -> Self { Parsed { literals: Vec::new(), sequences: Vec::new(), repeats: [1, 4, 8] } }

    pub(crate) fn clear(&mut self) {
        self.literals.clear();
        self.sequences.clear();
    }

    /// Store the literals from `anchor` to `start` and a match of
    /// `match_len` bytes found `distance` back from `start`.
    #[inline(always)]
    fn push(&mut self, buf: &[u8], anchor: usize, start: usize, match_len: usize, distance: usize) {
        let lit_len = (start - anchor) as u32;
        self.literals.extend_from_slice(&buf[anchor..start]);
        let offset = code_offset(&mut self.repeats, lit_len, distance as u32);
        self.sequences.push(Seq { lit_len, match_len: match_len as u32, offset });
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Strategy {
    /// One table of recent positions and the first match that turns up.
    Fast,
    /// Two tables, one keyed on eight bytes and one on five, so a long match
    /// is preferred when there is one.
    Double,
    /// Every earlier position with the same four bytes, chained together and
    /// searched to a fixed depth, then compared against the matches one and
    /// two bytes further on before any is taken.
    Lazy,
}

/// Finds the matches in a block.
///
/// Positions are indices into the buffer the caller passes, held as `u32`.
/// A caller that drops bytes from the front of its buffer says so with
/// [`Matcher::slide`], and positions never grow past what a buffer can hold
/// however much data has gone through.
pub(crate) struct Matcher {
    strategy: Strategy,
    attempts: usize,
    /// The eight-byte table of [`Strategy::Double`].
    long: Vec<u32>,
    long_log: u32,
    /// The only table of [`Strategy::Fast`], the five-byte table of
    /// [`Strategy::Double`], and the chain heads of [`Strategy::Lazy`].
    short: Vec<u32>,
    short_log: u32,
    chain: Vec<u32>,
    chain_mask: usize,
    /// The first position [`Strategy::Lazy`] has not chained yet.
    unchained: usize,
}

fn log_for(bytes: usize) -> u32 { usize::BITS - bytes.max(2).saturating_sub(1).leading_zeros() }

impl Matcher {
    /// A finder for the given search depth, with tables sized for `bytes` of
    /// input and matches reaching back at most `1 << window_log`.
    ///
    /// The depth is [`crate::codecs::Level::search_depth`]: 8 and below is
    /// the fast finder, up to 32 the double one, and beyond that the lazy
    /// one, which tries half that many candidates at each position. Twice as
    /// many would cost nearly twice the time for half a percent.
    pub(crate) fn new(depth: usize, bytes: usize, window_log: u32) -> Self {
        let fit = log_for(bytes).clamp(10, window_log);
        let (strategy, long_log, short_log, chain_log) = match depth {
            0..=8 => (Strategy::Fast, 0, fit.min(15), 0),
            9..=32 => (Strategy::Double, fit.min(18), fit.min(17), 0),
            _ => (Strategy::Lazy, 0, fit.min(20), fit),
        };

        let table = |log: u32| if log == 0 { Vec::new() } else { vec![0u32; 1 << log] };
        Matcher { strategy, attempts: depth / 2, long: table(long_log), long_log, short: table(short_log), short_log, chain: table(chain_log), chain_mask: (1usize << chain_log) - 1, unchained: 0 }
    }

    /// Tell the finder the buffer lost its first `by` bytes.
    ///
    /// `by` must be a multiple of the window size, which keeps every chain
    /// slot naming the position it named before.
    pub(crate) fn slide(&mut self, by: usize) {
        debug_assert_eq!(by & self.chain_mask, 0);
        let by = by as u32;
        for slot in self.long.iter_mut().chain(self.short.iter_mut()).chain(self.chain.iter_mut()) {
            *slot = slot.saturating_sub(by);
        }
        self.unchained = self.unchained.saturating_sub(by as usize);
    }

    /// Parse `buf[start..end]`, with everything before `start` available to
    /// match against as far back as `max_distance`.
    pub(crate) fn parse(&mut self, buf: &[u8], start: usize, end: usize, max_distance: usize, parsed: &mut Parsed) {
        let anchor = if end - start > 2 * LOOKAHEAD {
            match self.strategy {
                Strategy::Fast => self.parse_fast(buf, start, end, max_distance, parsed),
                Strategy::Double => self.parse_double(buf, start, end, max_distance, parsed),
                Strategy::Lazy => self.parse_lazy(buf, start, end, max_distance, parsed),
            }
        } else {
            start
        };
        parsed.literals.extend_from_slice(&buf[anchor..end]);
    }

    fn parse_fast(&mut self, buf: &[u8], start: usize, end: usize, max_distance: usize, parsed: &mut Parsed) -> usize {
        let log = self.short_log;
        let table = &mut self.short[..];
        let limit = end - LOOKAHEAD;
        let mut anchor = start;
        let mut at = start;

        while at < limit {
            let here = read64(buf, at);
            let slot = hash6(here, log);
            let candidate = table[slot] as usize;
            table[slot] = at as u32;

            let repeat = parsed.repeats[0] as usize;
            let (match_start, match_len, distance);

            if repeat <= at + 1 && read32(buf, at + 1) == read32(buf, at + 1 - repeat) {
                match_start = at + 1;
                match_len = MIN_MATCH + common(buf, at + 1 + MIN_MATCH, at + 1 + MIN_MATCH - repeat, end);
                distance = repeat;
            } else if candidate < at && at - candidate <= max_distance && read32(buf, candidate) == here as u32 {
                let (mut from, mut source) = (at, candidate);
                let mut length = MIN_MATCH + common(buf, at + MIN_MATCH, candidate + MIN_MATCH, end);
                while from > anchor && source > 0 && buf[from - 1] == buf[source - 1] {
                    from -= 1;
                    source -= 1;
                    length += 1;
                }
                match_start = from;
                match_len = length;
                distance = from - source;
            } else {
                at += ((at - anchor) >> SKIP_SHIFT) + 1;
                continue;
            }

            parsed.push(buf, anchor, match_start, match_len, distance);
            let found_at = at;
            at = match_start + match_len;
            anchor = at;

            if at <= limit {
                table[hash6(read64(buf, found_at + 2), log)] = (found_at + 2) as u32;
                table[hash6(read64(buf, at - 2), log)] = (at - 2) as u32;

                while at <= limit {
                    let second = parsed.repeats[1] as usize;
                    if second > at || read32(buf, at) != read32(buf, at - second) {
                        break;
                    }
                    let length = MIN_MATCH + common(buf, at + MIN_MATCH, at + MIN_MATCH - second, end);
                    table[hash6(read64(buf, at), log)] = at as u32;
                    parsed.push(buf, at, at, length, second);
                    at += length;
                    anchor = at;
                }
            }
        }

        anchor
    }

    fn parse_double(&mut self, buf: &[u8], start: usize, end: usize, max_distance: usize, parsed: &mut Parsed) -> usize {
        let (long_log, short_log) = (self.long_log, self.short_log);
        let long = &mut self.long[..];
        let short = &mut self.short[..];
        let limit = end - LOOKAHEAD;
        let mut anchor = start;
        let mut at = start;

        while at < limit {
            let here = read64(buf, at);
            let long_slot = hash8(here, long_log);
            let short_slot = hash5(here, short_log);
            let long_candidate = long[long_slot] as usize;
            let short_candidate = short[short_slot] as usize;
            long[long_slot] = at as u32;
            short[short_slot] = at as u32;

            let repeat = parsed.repeats[0] as usize;
            let (match_start, match_len, distance);

            if repeat <= at + 1 && read32(buf, at + 1) == read32(buf, at + 1 - repeat) {
                match_start = at + 1;
                match_len = MIN_MATCH + common(buf, at + 1 + MIN_MATCH, at + 1 + MIN_MATCH - repeat, end);
                distance = repeat;
            } else {
                let (mut from, mut source, mut length);

                if long_candidate < at && at - long_candidate <= max_distance && read64(buf, long_candidate) == here {
                    from = at;
                    source = long_candidate;
                    length = 8 + common(buf, at + 8, long_candidate + 8, end);
                } else if short_candidate < at && at - short_candidate <= max_distance && read32(buf, short_candidate) == here as u32 {
                    // A five-byte match is in hand. One byte on there may be
                    // an eight-byte one, which is usually the better trade.
                    let next = read64(buf, at + 1);
                    let next_slot = hash8(next, long_log);
                    let next_candidate = long[next_slot] as usize;
                    long[next_slot] = (at + 1) as u32;

                    if next_candidate <= at && at + 1 - next_candidate <= max_distance && read64(buf, next_candidate) == next {
                        from = at + 1;
                        source = next_candidate;
                        length = 8 + common(buf, at + 9, next_candidate + 8, end);
                    } else {
                        from = at;
                        source = short_candidate;
                        length = MIN_MATCH + common(buf, at + MIN_MATCH, short_candidate + MIN_MATCH, end);
                    }
                } else {
                    at += ((at - anchor) >> SKIP_SHIFT) + 1;
                    continue;
                }

                while from > anchor && source > 0 && buf[from - 1] == buf[source - 1] {
                    from -= 1;
                    source -= 1;
                    length += 1;
                }
                match_start = from;
                match_len = length;
                distance = from - source;
            }

            parsed.push(buf, anchor, match_start, match_len, distance);
            let found_at = at;
            at = match_start + match_len;
            anchor = at;

            if at <= limit {
                let early = read64(buf, found_at + 2);
                long[hash8(early, long_log)] = (found_at + 2) as u32;
                short[hash5(early, short_log)] = (found_at + 2) as u32;
                long[hash8(read64(buf, at - 2), long_log)] = (at - 2) as u32;
                short[hash5(read64(buf, at - 1), short_log)] = (at - 1) as u32;

                while at <= limit {
                    let second = parsed.repeats[1] as usize;
                    if second > at || read32(buf, at) != read32(buf, at - second) {
                        break;
                    }
                    let length = MIN_MATCH + common(buf, at + MIN_MATCH, at + MIN_MATCH - second, end);
                    let here = read64(buf, at);
                    long[hash8(here, long_log)] = at as u32;
                    short[hash5(here, short_log)] = at as u32;
                    parsed.push(buf, at, at, length, second);
                    at += length;
                    anchor = at;
                }
            }
        }

        anchor
    }

    /// Chain every position up to and including `at`, then follow the chain
    /// from `at` for the longest match of at least [`MIN_MATCH`] bytes.
    ///
    /// Returns the length and the distance, or a length of zero.
    #[inline(always)]
    fn longest(&mut self, buf: &[u8], at: usize, end: usize, max_distance: usize) -> (usize, usize) {
        let log = self.short_log;
        let mask = self.chain_mask;

        for position in self.unchained..at {
            let slot = hash4(read32(buf, position), log);
            self.chain[position & mask] = self.short[slot];
            self.short[slot] = position as u32;
        }

        let slot = hash4(read32(buf, at), log);
        let mut candidate = self.short[slot] as usize;
        self.chain[at & mask] = candidate as u32;
        self.short[slot] = at as u32;
        self.unchained = at + 1;

        // A chain slot is reused once the position that owned it is a whole
        // table behind, so the walk stops short of that.
        let lowest = at.saturating_sub(max_distance.min(mask));
        let mut best = MIN_MATCH - 1;
        let mut distance = 0usize;
        let mut attempts = self.attempts;

        while candidate > lowest && candidate < at && attempts > 0 {
            attempts -= 1;

            if at + best < end && buf[candidate + best] == buf[at + best] && read32(buf, candidate) == read32(buf, at) {
                let length = common(buf, at, candidate, end);
                if length > best {
                    best = length;
                    distance = at - candidate;
                    if length >= SUFFICIENT || at + length == end {
                        break;
                    }
                }
            }

            candidate = self.chain[candidate & mask] as usize;
        }

        if distance == 0 { (0, 0) } else { (best, distance) }
    }

    fn parse_lazy(&mut self, buf: &[u8], start: usize, end: usize, max_distance: usize, parsed: &mut Parsed) -> usize {
        // What a match is worth against another found one or two bytes
        // later: four points a byte, less the bits its offset costs.
        let price = |distance: usize| (usize::BITS - 1 - (distance + 3).leading_zeros()) as isize;

        let limit = end - LOOKAHEAD;
        let mut anchor = start;
        let mut at = start;

        while at < limit {
            let repeat = parsed.repeats[0] as usize;

            // (start, length, distance, whether it repeats the last distance)
            let mut best = (at + 1, 0usize, 0usize, true);
            if repeat <= at + 1 && read32(buf, at + 1) == read32(buf, at + 1 - repeat) {
                best.1 = MIN_MATCH + common(buf, at + 1 + MIN_MATCH, at + 1 + MIN_MATCH - repeat, end);
                best.2 = repeat;
            }

            let (length, distance) = self.longest(buf, at, end, max_distance);
            if length > best.1 {
                best = (at, length, distance, false);
            }

            if best.1 < MIN_MATCH {
                at += ((at - anchor) >> SKIP_SHIFT) + 1;
                continue;
            }

            let mut steps = 0;
            while at < limit && steps < 2 && best.1 < SUFFICIENT {
                at += 1;
                steps += 1;
                let (handicap_repeat, handicap_found) = if steps == 1 { (1, 4) } else { (1, 7) };
                let held = best.1 as isize * 4 - if best.3 { 0 } else { price(best.2) };

                if !best.3 && repeat <= at && read32(buf, at) == read32(buf, at - repeat) {
                    let length = MIN_MATCH + common(buf, at + MIN_MATCH, at + MIN_MATCH - repeat, end);
                    let scale = if steps == 1 { 3 } else { 4 };
                    let held = best.1 as isize * scale - price(best.2);
                    if length as isize * scale > held + handicap_repeat {
                        best = (at, length, repeat, true);
                        steps = 0;
                        continue;
                    }
                }

                let (length, distance) = self.longest(buf, at, end, max_distance);
                if length >= MIN_MATCH && length as isize * 4 - price(distance) > held + handicap_found {
                    best = (at, length, distance, false);
                    steps = 0;
                }
            }

            let (mut from, mut length, distance, repeats) = best;
            if !repeats {
                while from > anchor && from > distance && buf[from - 1] == buf[from - 1 - distance] {
                    from -= 1;
                    length += 1;
                }
            }

            parsed.push(buf, anchor, from, length, distance);
            at = from + length;
            anchor = at;

            while at <= limit {
                let second = parsed.repeats[1] as usize;
                if second > at || read32(buf, at) != read32(buf, at - second) {
                    break;
                }
                let length = MIN_MATCH + common(buf, at + MIN_MATCH, at + MIN_MATCH - second, end);
                parsed.push(buf, at, at, length, second);
                at += length;
                anchor = at;
            }
        }

        anchor
    }
}
