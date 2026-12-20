use std::io::Write;

use crate::codecs::Level;
use crate::codecs::lzma::decode::Properties;
use crate::codecs::lzma::range::{MOVE_BITS, PROB_BITS, PROB_INIT, Prob, TOP, probs};
pub use crate::codecs::sliding::{Feed, Sliding};
use crate::utils::error::Result;

const STATES: usize = 12;
const MAX_POS_BITS: u32 = 4;
const LEN_TO_POS_STATES: usize = 4;
const ALIGN_BITS: u32 = 4;
const END_POS_MODEL_INDEX: u32 = 14;
const FULL_DISTANCES: u32 = 1 << (END_POS_MODEL_INDEX >> 1);

pub const MATCH_MIN_LEN: u32 = 2;
pub const MATCH_MAX_LEN: u32 = 273;

const HASH_BITS: u32 = 18;
const HASH_SIZE: usize = 1 << HASH_BITS;
const NONE: u32 = u32::MAX;
const REBASE: usize = u32::MAX as usize;

const SKIP_SHIFT: u32 = 6;
const SKIP_LIMIT: usize = 512;

pub struct RangeEncoder<W> {
    out: W,
    low: u64,
    range: u32,
    cache: u8,
    pending: u64,
}

impl<W: Write> RangeEncoder<W> {
    pub fn new(out: W) -> Self { RangeEncoder { out, low: 0, range: u32::MAX, cache: 0, pending: 1 } }

    fn shift_low(&mut self) -> Result<()> {
        if self.low < 0xFF00_0000 || self.low > 0xFFFF_FFFF {
            let carry = (self.low >> 32) as u8;
            let mut byte = self.cache;
            loop {
                self.out.write_all(&[byte.wrapping_add(carry)])?;
                byte = 0xFF;
                self.pending -= 1;
                if self.pending == 0 {
                    break;
                }
            }
            self.cache = ((self.low >> 24) & 0xFF) as u8;
        }
        self.pending += 1;
        self.low = (self.low << 8) & 0xFFFF_FFFF;
        Ok(())
    }

    #[inline]
    fn bit(&mut self, prob: &mut Prob, bit: u32) -> Result<()> {
        let value = *prob as u32;
        let bound = (self.range >> PROB_BITS) * value;

        if bit == 0 {
            self.range = bound;
            *prob = (value + (((1 << PROB_BITS) - value) >> MOVE_BITS)) as Prob;
        } else {
            self.low += bound as u64;
            self.range -= bound;
            *prob = (value - (value >> MOVE_BITS)) as Prob;
        }

        while self.range < TOP {
            self.range <<= 8;
            self.shift_low()?;
        }
        Ok(())
    }

    fn direct_bits(&mut self, value: u32, count: u32) -> Result<()> {
        for index in (0..count).rev() {
            self.range >>= 1;
            if (value >> index) & 1 != 0 {
                self.low += self.range as u64;
            }
            while self.range < TOP {
                self.range <<= 8;
                self.shift_low()?;
            }
        }
        Ok(())
    }

    fn tree(&mut self, table: &mut [Prob], bits: u32, symbol: u32) -> Result<()> {
        let mut node = 1u32;
        for index in (0..bits).rev() {
            let bit = (symbol >> index) & 1;
            self.bit(&mut table[node as usize], bit)?;
            node = (node << 1) | bit;
        }
        Ok(())
    }

    fn tree_reverse(&mut self, table: &mut [Prob], bits: u32, symbol: u32) -> Result<()> {
        let mut node = 1u32;
        let mut left = symbol;
        for _ in 0..bits {
            let bit = left & 1;
            left >>= 1;
            self.bit(&mut table[node as usize], bit)?;
            node = (node << 1) | bit;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<W> {
        for _ in 0..5 {
            self.shift_low()?;
        }
        self.out.flush()?;
        Ok(self.out)
    }
}

#[derive(Clone)]
struct LenEncoder {
    choice: Prob,
    choice2: Prob,
    low: Vec<Prob>,
    mid: Vec<Prob>,
    high: Vec<Prob>,
}

impl LenEncoder {
    fn new() -> Self { LenEncoder { choice: PROB_INIT, choice2: PROB_INIT, low: probs((1 << MAX_POS_BITS) * 8), mid: probs((1 << MAX_POS_BITS) * 8), high: probs(256) } }

    fn encode<W: Write>(&mut self, rc: &mut RangeEncoder<W>, symbol: u32, pos_state: usize) -> Result<()> {
        if symbol < 8 {
            rc.bit(&mut self.choice, 0)?;
            return rc.tree(&mut self.low[pos_state * 8..pos_state * 8 + 8], 3, symbol);
        }

        rc.bit(&mut self.choice, 1)?;
        if symbol < 16 {
            rc.bit(&mut self.choice2, 0)?;
            return rc.tree(&mut self.mid[pos_state * 8..pos_state * 8 + 8], 3, symbol - 8);
        }

        rc.bit(&mut self.choice2, 1)?;
        rc.tree(&mut self.high, 8, symbol - 16)
    }
}

#[derive(Clone)]
struct Model {
    literal: Vec<Prob>,
    is_match: Vec<Prob>,
    is_rep: Vec<Prob>,
    is_rep_g0: Vec<Prob>,
    is_rep_g1: Vec<Prob>,
    is_rep_g2: Vec<Prob>,
    is_rep0_long: Vec<Prob>,
    pos_slot: Vec<Prob>,
    pos_special: Vec<Prob>,
    pos_align: Vec<Prob>,
    len: LenEncoder,
    rep_len: LenEncoder,
}

impl Model {
    fn new(props: Properties) -> Self { Model { literal: probs(0x300 << (props.lc + props.lp)), is_match: probs(STATES << MAX_POS_BITS), is_rep: probs(STATES), is_rep_g0: probs(STATES), is_rep_g1: probs(STATES), is_rep_g2: probs(STATES), is_rep0_long: probs(STATES << MAX_POS_BITS), pos_slot: probs(LEN_TO_POS_STATES * 64), pos_special: probs(1 + FULL_DISTANCES as usize - END_POS_MODEL_INDEX as usize), pos_align: probs(1 << ALIGN_BITS), len: LenEncoder::new(), rep_len: LenEncoder::new() } }
}

#[derive(Debug, Clone, Copy)]
struct Match {
    dist_code: u32,
    len: u32,
    rep: Option<usize>,
}

pub struct Finder {
    head: Vec<u32>,
    chain: Vec<u32>,
    mask: usize,
    depth: usize,
    base: usize,
}

impl Finder {
    pub fn new(len: usize, window: usize, depth: usize) -> Self {
        // The chain is indexed by the low bits of a position, so its length
        // is a power of two; it has to be the one at or above what it must
        // cover. The one below left the far end of an input that is not
        // itself a power of two out of reach.
        let wanted = len.clamp(1, window.max(1));
        let span = wanted.checked_next_power_of_two().unwrap_or(1 << (usize::BITS - 1));
        Finder { head: vec![NONE; HASH_SIZE], chain: vec![NONE; span], mask: span - 1, depth, base: 0 }
    }

    #[inline]
    fn hash(feed: &Feed, at: usize) -> usize {
        let quad = u32::from_le_bytes(feed.slice(at, at + 4).try_into().unwrap());
        (quad.wrapping_mul(2_654_435_761) >> (32 - HASH_BITS)) as usize
    }

    pub fn insert(&mut self, feed: &Feed, at: usize) {
        if at + 4 > feed.end() {
            return;
        }
        if at - self.base >= REBASE {
            self.head.fill(NONE);
            self.chain.fill(NONE);
            self.base = at;
        }

        let slot = Self::hash(feed, at);
        self.chain[at & self.mask] = self.head[slot];
        self.head[slot] = (at - self.base) as u32;
    }

    fn longest(&self, feed: &Feed, at: usize, window: usize, best_already: u32) -> Option<(u32, u32)> {
        if at + 4 > feed.end() {
            return None;
        }

        let limit = (MATCH_MAX_LEN as usize).min(feed.end() - at);
        let mut best_len = best_already.max(MATCH_MIN_LEN - 1) as usize;
        if best_len >= limit {
            return None;
        }
        let mut best_dist = 0u32;

        let oldest = at.saturating_sub(window.min(self.chain.len())).max(feed.base());
        let mut candidate = self.head[Self::hash(feed, at)];
        let mut tries = self.depth;
        let floor = best_len;
        let mut seen = best_len;
        let mut want = feed.get(at + seen);
        best_len = 0;

        while candidate != NONE && tries > 0 {
            let pos = self.base + candidate as usize;
            if pos < oldest {
                break;
            }
            tries -= 1;
            candidate = self.chain[pos & self.mask];

            if feed.get(pos + seen) != want {
                continue;
            }

            let len = common_prefix(feed, pos, at, limit);
            if len <= floor {
                continue;
            }

            let distance = (at - pos) as u32;
            if len > best_len && (best_dist == 0 || len > best_len + 1 || !change_pair(best_dist, distance)) {
                best_len = len;
                best_dist = distance;
            }

            if len > seen {
                seen = len;
                if len >= limit {
                    break;
                }
                want = feed.get(at + seen);
            }
        }

        if best_dist == 0 || (best_len == MATCH_MIN_LEN as usize && best_dist >= 0x80) {
            return None;
        }

        Some((best_dist, best_len as u32))
    }
}

fn change_pair(small: u32, big: u32) -> bool { (big >> 7) > small }

fn pos_slot_of(dist: u32) -> u32 {
    if dist < 4 {
        return dist;
    }
    let high = 31 - dist.leading_zeros();
    (high << 1) | ((dist >> (high - 1)) & 1)
}

#[inline]
fn common_prefix(feed: &Feed, a: usize, b: usize, limit: usize) -> usize {
    let left = feed.slice(a, a + limit);
    let right = feed.slice(b, b + limit);
    let mut n = 0usize;

    while n + 8 <= limit {
        let x = u64::from_le_bytes(left[n..n + 8].try_into().unwrap());
        let y = u64::from_le_bytes(right[n..n + 8].try_into().unwrap());
        if x != y {
            return n + ((x ^ y).trailing_zeros() / 8) as usize;
        }
        n += 8;
    }

    while n < limit && left[n] == right[n] {
        n += 1;
    }
    n
}

fn match_length(feed: &Feed, at: usize, distance: usize) -> u32 {
    if distance == 0 || distance > at - feed.base() {
        return 0;
    }
    let limit = (MATCH_MAX_LEN as usize).min(feed.end() - at);
    common_prefix(feed, at - distance, at, limit) as u32
}

#[derive(Clone)]
pub struct Encoder {
    props: Properties,
    model: Model,
    state: usize,
    reps: [u32; 4],
}

impl Encoder {
    pub fn new(props: Properties) -> Self { Encoder { props, model: Model::new(props), state: 0, reps: [0; 4] } }

    fn literal_state(state: usize) -> usize {
        if state < 4 {
            0
        } else if state < 10 {
            state - 3
        } else {
            state - 6
        }
    }

    fn encode_literal<W: Write>(&mut self, rc: &mut RangeEncoder<W>, feed: &Feed, at: usize) -> Result<()> {
        let previous = if at == 0 || at == feed.base() { 0 } else { feed.get(at - 1) };
        let low_bits = (at as u32) & ((1 << self.props.lp) - 1);
        let context = ((low_bits << self.props.lc) + (previous as u32 >> (8 - self.props.lc))) as usize;

        let table = &mut self.model.literal[0x300 * context..0x300 * (context + 1)];
        let target = feed.get(at) as u32;

        let mut symbol = 1u32;
        let mut index = 0u32;

        if self.state >= 7 {
            let mut matched = feed.get(at - (self.reps[0] as usize + 1)) as u32;
            while index < 8 {
                let match_bit = (matched >> 7) & 1;
                matched = (matched << 1) & 0xff;

                let bit = (target >> (7 - index)) & 1;
                rc.bit(&mut table[(((1 + match_bit) << 8) + symbol) as usize], bit)?;
                symbol = (symbol << 1) | bit;
                index += 1;

                if match_bit != bit {
                    break;
                }
            }
        }

        while index < 8 {
            let bit = (target >> (7 - index)) & 1;
            rc.bit(&mut table[symbol as usize], bit)?;
            symbol = (symbol << 1) | bit;
            index += 1;
        }

        self.state = Self::literal_state(self.state);
        Ok(())
    }

    fn encode_distance<W: Write>(&mut self, rc: &mut RangeEncoder<W>, dist_code: u32, len_symbol: u32) -> Result<()> {
        let len_state = (len_symbol as usize).min(LEN_TO_POS_STATES - 1);
        let slot = pos_slot_of(dist_code);

        rc.tree(&mut self.model.pos_slot[len_state * 64..len_state * 64 + 64], 6, slot)?;

        if slot < 4 {
            return Ok(());
        }

        let direct_bits = (slot >> 1) - 1;
        let base = (2 | (slot & 1)) << direct_bits;

        if slot < END_POS_MODEL_INDEX {
            let offset = (base - slot) as usize;
            rc.tree_reverse(&mut self.model.pos_special[offset..], direct_bits, dist_code - base)
        } else {
            rc.direct_bits((dist_code - base) >> ALIGN_BITS, direct_bits - ALIGN_BITS)?;
            rc.tree_reverse(&mut self.model.pos_align, ALIGN_BITS, (dist_code - base) & ((1 << ALIGN_BITS) - 1))
        }
    }

    fn best_at(&self, feed: &Feed, at: usize, finder: &Finder) -> Option<Match> {
        let window = self.props.dict_size as usize;

        let mut best: Option<Match> = None;

        for (index, &rep) in self.reps.iter().enumerate() {
            let distance = rep as usize + 1;
            let len = match_length(feed, at, distance);
            if len >= MATCH_MIN_LEN && best.is_none_or(|b| len > b.len) {
                best = Some(Match { dist_code: rep, len, rep: Some(index) });
            }
        }

        let rep_len = best.map_or(0, |b| b.len);
        let Some((distance, len_main)) = finder.longest(feed, at, window, rep_len).filter(|&(_, len)| len >= MATCH_MIN_LEN) else {
            return best;
        };
        let back_main = distance - 1;

        if rep_len >= MATCH_MIN_LEN && (rep_len + 1 >= len_main || (rep_len + 2 >= len_main && back_main > (1 << 9)) || (rep_len + 3 >= len_main && back_main > (1 << 15))) {
            return best;
        }

        Some(Match { dist_code: back_main, len: len_main, rep: None })
    }

    pub fn encode<W: Write>(&mut self, data: &[u8], out: W, depth: usize) -> Result<W> {
        let mut finder = Finder::new(data.len(), self.props.dict_size as usize, depth);
        self.encode_range(&Feed::whole(data), 0, data.len(), &mut finder, out)
    }

    pub fn encode_range<W: Write>(&mut self, feed: &Feed, from: usize, to: usize, finder: &mut Finder, out: W) -> Result<W> {
        let mut rc = RangeEncoder::new(out);
        self.encode_span(feed, from, to, finder, &mut rc)?;
        rc.finish()
    }

    pub fn encode_span<W: Write>(&mut self, feed: &Feed, from: usize, to: usize, finder: &mut Finder, rc: &mut RangeEncoder<W>) -> Result<()> {
        let pos_mask = (1u32 << self.props.pb) - 1;
        let mut at = from;
        let mut barren = 0usize;
        let mut skip = 0usize;
        let mut peeked_at = usize::MAX;
        let mut peeked: Option<Match> = None;

        while at < to {
            let pos_state = ((at as u32) & pos_mask) as usize;
            let match_index = (self.state << MAX_POS_BITS) + pos_state;

            let searched = skip == 0;
            let mut chosen = if !searched {
                skip -= 1;
                None
            } else if peeked_at == at {
                peeked
            } else {
                self.best_at(feed, at, finder)
            };
            peeked_at = usize::MAX;

            finder.insert(feed, at);

            if let Some(current) = chosen
                && current.len < MATCH_MAX_LEN
                && at + 1 < to
            {
                let next = self.best_at(feed, at + 1, finder);
                if next.is_some_and(|peek| peek.len > current.len + 1) {
                    chosen = None;
                    peeked_at = at + 1;
                    peeked = next;
                }
            }

            let chosen = chosen.filter(|m| m.len >= MATCH_MIN_LEN).map(|mut m| {
                m.len = m.len.min((to - at) as u32);
                m
            });
            let chosen = chosen.filter(|m| m.len >= MATCH_MIN_LEN);

            let Some(found) = chosen else {
                rc.bit(&mut self.model.is_match[match_index], 0)?;
                self.encode_literal(rc, feed, at)?;
                at += 1;
                barren += 1;
                if searched {
                    skip = (barren >> SKIP_SHIFT).min(SKIP_LIMIT);
                }
                continue;
            };

            barren = 0;
            skip = 0;

            rc.bit(&mut self.model.is_match[match_index], 1)?;
            let len_symbol = found.len - MATCH_MIN_LEN;

            match found.rep {
                Some(index) => {
                    rc.bit(&mut self.model.is_rep[self.state], 1)?;

                    if index == 0 {
                        rc.bit(&mut self.model.is_rep_g0[self.state], 0)?;
                        rc.bit(&mut self.model.is_rep0_long[match_index], 1)?;
                    } else {
                        rc.bit(&mut self.model.is_rep_g0[self.state], 1)?;
                        if index == 1 {
                            rc.bit(&mut self.model.is_rep_g1[self.state], 0)?;
                            self.reps.swap(0, 1);
                        } else {
                            rc.bit(&mut self.model.is_rep_g1[self.state], 1)?;
                            rc.bit(&mut self.model.is_rep_g2[self.state], if index == 2 { 0 } else { 1 })?;

                            let picked = if index == 2 {
                                self.reps[2]
                            } else {
                                let third = self.reps[3];
                                self.reps[3] = self.reps[2];
                                third
                            };
                            self.reps[2] = self.reps[1];
                            self.reps[1] = self.reps[0];
                            self.reps[0] = picked;
                        }
                    }

                    self.model.rep_len.encode(rc, len_symbol, pos_state)?;
                    self.state = if self.state < 7 { 8 } else { 11 };
                }

                None => {
                    rc.bit(&mut self.model.is_rep[self.state], 0)?;
                    self.model.len.encode(rc, len_symbol, pos_state)?;
                    self.state = if self.state < 7 { 7 } else { 10 };

                    self.encode_distance(rc, found.dist_code, len_symbol)?;

                    self.reps[3] = self.reps[2];
                    self.reps[2] = self.reps[1];
                    self.reps[1] = self.reps[0];
                    self.reps[0] = found.dist_code;
                }
            }

            for step in 1..found.len as usize {
                finder.insert(feed, at + step);
            }
            at += found.len as usize;
        }

        Ok(())
    }

    pub fn encode_end_marker<W: Write>(&mut self, at: usize, rc: &mut RangeEncoder<W>) -> Result<()> {
        let pos_state = ((at as u32) & ((1u32 << self.props.pb) - 1)) as usize;
        let match_index = (self.state << MAX_POS_BITS) + pos_state;

        rc.bit(&mut self.model.is_match[match_index], 1)?;
        rc.bit(&mut self.model.is_rep[self.state], 0)?;
        self.model.len.encode(rc, 0, pos_state)?;
        self.state = if self.state < 7 { 7 } else { 10 };
        self.encode_distance(rc, u32::MAX, 0)
    }
}

pub fn dictionary_at(len: usize, level: Level) -> u32 {
    let ceiling = match level {
        Level::None | Level::Fast => 1 << 20,
        Level::Default => 1 << 23,
        Level::Best => 1 << 26,
    };
    let wanted = len.min(ceiling).next_power_of_two().clamp(1 << 16, ceiling) as u32;
    wanted.max(1 << 12)
}

pub fn properties_byte(props: Properties) -> u8 { ((props.pb * 5 + props.lp) * 9 + props.lc) as u8 }

pub fn compress_raw(data: &[u8], props: Properties, depth: usize) -> Result<Vec<u8>> {
    let mut encoder = Encoder::new(props);
    encoder.encode(data, Vec::new(), depth)
}
