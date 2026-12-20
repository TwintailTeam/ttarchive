use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::codecs::Level;
use crate::codecs::lzma::decode::Properties;
use crate::codecs::lzma::finder::{Matcher, Matches, memcmplen};
use crate::codecs::lzma::range::{MOVE_BITS, PROB_BITS, PROB_INIT, Prob, TOP, probs};
pub use crate::codecs::lzma::finder::Finder;
pub use crate::codecs::sliding::{Feed, Sliding};
use crate::utils::error::{Error, Result};

const STATES: usize = 12;
const MAX_POS_BITS: u32 = 4;
const LEN_TO_POS_STATES: usize = 4;
const ALIGN_BITS: u32 = 4;
const ALIGN_SIZE: usize = 1 << ALIGN_BITS;
const START_POS_MODEL_INDEX: u32 = 4;
const END_POS_MODEL_INDEX: u32 = 14;
const FULL_DISTANCES: u32 = 1 << (END_POS_MODEL_INDEX >> 1);

pub const MATCH_MIN_LEN: u32 = 2;
pub const MATCH_MAX_LEN: u32 = 273;

const LEN_SYMBOLS: usize = (MATCH_MAX_LEN - MATCH_MIN_LEN + 1) as usize;
const POS_STATES: usize = 1 << MAX_POS_BITS;

const REPS: u32 = 4;

/// The `back` that stands for a literal where the others stand for a repeat
/// (0 to 3) or a distance (4 and up).
const LITERAL: u32 = u32::MAX;

/// How far ahead one run of the optimal parser plans.
const OPTS: usize = 1 << 12;

const INFINITY_PRICE: u32 = 1 << 30;

/// How many matches may be coded before the distance prices are worked out
/// afresh from the probabilities, which have moved on in the meantime.
const DIST_PRICE_LIFE: u32 = 1 << 7;

const PRICE_SHIFT: u32 = 4;
const PROB_MAX: u32 = (1 << PROB_BITS) - 1;

/// What it costs, in sixteenths of a bit, to code a bit whose probability of
/// being zero is the index times sixteen out of 2048. The range coder itself
/// never needs this; the parser does, to weigh one way of coding a stretch
/// against another before committing to either.
const PRICES: [u8; 1 << (PROB_BITS - PRICE_SHIFT)] = {
    let mut table = [0u8; 1 << (PROB_BITS - PRICE_SHIFT)];
    let mut i = (1u32 << PRICE_SHIFT) / 2;
    while i < (1 << PROB_BITS) {
        let mut w = i;
        let mut bit_count = 0u32;
        let mut round = 0;
        while round < PRICE_SHIFT {
            w *= w;
            bit_count <<= 1;
            while w >= (1 << 16) {
                w >>= 1;
                bit_count += 1;
            }
            round += 1;
        }
        table[(i >> PRICE_SHIFT) as usize] = ((PROB_BITS << PRICE_SHIFT) - 15 - bit_count) as u8;
        i += 1 << PRICE_SHIFT;
    }
    table
};

#[inline(always)]
fn price_0(prob: Prob) -> u32 { PRICES[(prob >> PRICE_SHIFT) as usize] as u32 }

#[inline(always)]
fn price_1(prob: Prob) -> u32 { PRICES[((prob as u32 ^ PROB_MAX) >> PRICE_SHIFT) as usize] as u32 }

#[inline(always)]
fn price_of(prob: Prob, bit: u32) -> u32 { PRICES[((prob as u32 ^ (0u32.wrapping_sub(bit) & PROB_MAX)) >> PRICE_SHIFT) as usize] as u32 }

fn tree_price(table: &[Prob], bits: u32, symbol: u32) -> u32 {
    let mut price = 0;
    let mut symbol = symbol + (1 << bits);
    while symbol != 1 {
        let bit = symbol & 1;
        symbol >>= 1;
        price += price_of(table[symbol as usize], bit);
    }
    price
}

fn tree_reverse_price(table: &[Prob], bits: u32, symbol: u32) -> u32 {
    let mut price = 0;
    let mut node = 1u32;
    let mut left = symbol;
    for _ in 0..bits {
        let bit = left & 1;
        left >>= 1;
        price += price_of(table[node as usize], bit);
        node = (node << 1) | bit;
    }
    price
}

pub struct RangeEncoder<W> {
    out: W,
    held: Vec<u8>,
    low: u64,
    range: u32,
    cache: u8,
    pending: u64,
}

impl<W: Write> RangeEncoder<W> {
    pub fn new(out: W) -> Self { RangeEncoder { out, held: Vec::new(), low: 0, range: u32::MAX, cache: 0, pending: 1 } }

    /// Bytes go to a buffer of the coder's own, so that coding a bit cannot
    /// fail and need not be checked; [`RangeEncoder::hand_over`] passes them
    /// on once a span is done.
    #[inline]
    fn shift_low(&mut self) {
        if self.low < 0xFF00_0000 || self.low > 0xFFFF_FFFF {
            let carry = (self.low >> 32) as u8;
            let mut byte = self.cache;
            loop {
                self.held.push(byte.wrapping_add(carry));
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
    }

    fn hand_over(&mut self) -> Result<()> {
        if !self.held.is_empty() {
            self.out.write_all(&self.held)?;
            self.held.clear();
        }
        Ok(())
    }

    /// How long the output would be if the coder were finished now.
    fn finished_len(&self) -> usize { self.held.len() + self.pending as usize + 4 }

    #[inline(always)]
    fn bit(&mut self, prob: &mut Prob, bit: u32) {
        let value = *prob as u32;
        let bound = (self.range >> PROB_BITS) * value;

        // The two outcomes are told apart by a mask and not by a branch. A
        // bit of incompressible data is a coin toss, and a branch on it is
        // mispredicted half the time, eight times for every literal.
        let one = 0u32.wrapping_sub(bit);
        self.low += (bound & one) as u64;
        self.range = (bound & !one) | (self.range.wrapping_sub(bound) & one);
        let up = ((1 << PROB_BITS) - value) >> MOVE_BITS;
        let down = value >> MOVE_BITS;
        *prob = (value + (up & !one) - (down & one)) as Prob;

        while self.range < TOP {
            self.range <<= 8;
            self.shift_low();
        }
    }

    fn direct_bits(&mut self, value: u32, count: u32) {
        for index in (0..count).rev() {
            self.range >>= 1;
            if (value >> index) & 1 != 0 {
                self.low += self.range as u64;
            }
            while self.range < TOP {
                self.range <<= 8;
                self.shift_low();
            }
        }
    }

    #[inline]
    fn tree(&mut self, table: &mut [Prob], bits: u32, symbol: u32) {
        let mut node = 1u32;
        for index in (0..bits).rev() {
            let bit = (symbol >> index) & 1;
            self.bit(&mut table[node as usize], bit);
            node = (node << 1) | bit;
        }
    }

    fn tree_reverse(&mut self, table: &mut [Prob], bits: u32, symbol: u32) {
        let mut node = 1u32;
        let mut left = symbol;
        for _ in 0..bits {
            let bit = left & 1;
            left >>= 1;
            self.bit(&mut table[node as usize], bit);
            node = (node << 1) | bit;
        }
    }

    pub fn finish(mut self) -> Result<W> {
        for _ in 0..5 {
            self.shift_low();
        }
        self.hand_over()?;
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

    /// The price of every length in every position state, as of the last
    /// time each state's row was worked out, and how many more lengths may
    /// be coded in that state before it is worked out again.
    prices: Vec<u32>,
    counters: [u32; POS_STATES],
    table_size: usize,
}

impl LenEncoder {
    fn new() -> Self { LenEncoder { choice: PROB_INIT, choice2: PROB_INIT, low: probs(POS_STATES * 8), mid: probs(POS_STATES * 8), high: probs(256), prices: Vec::new(), counters: [0; POS_STATES], table_size: 0 } }

    fn encode<W: Write>(&mut self, rc: &mut RangeEncoder<W>, symbol: u32, pos_state: usize) {
        if symbol < 8 {
            rc.bit(&mut self.choice, 0);
            rc.tree(&mut self.low[pos_state * 8..pos_state * 8 + 8], 3, symbol);
        } else {
            rc.bit(&mut self.choice, 1);
            if symbol < 16 {
                rc.bit(&mut self.choice2, 0);
                rc.tree(&mut self.mid[pos_state * 8..pos_state * 8 + 8], 3, symbol - 8);
            } else {
                rc.bit(&mut self.choice2, 1);
                rc.tree(&mut self.high, 8, symbol - 16);
            }
        }

        if self.table_size != 0 {
            self.counters[pos_state] -= 1;
            if self.counters[pos_state] == 0 {
                self.price_state(pos_state);
            }
        }
    }

    /// Start pricing lengths up to `nice_len`, the longest the parser weighs.
    fn start_pricing(&mut self, nice_len: usize, pos_states: usize) {
        self.table_size = nice_len + 1 - MATCH_MIN_LEN as usize;
        self.prices = vec![0; POS_STATES * LEN_SYMBOLS];
        for pos_state in 0..pos_states {
            self.price_state(pos_state);
        }
    }

    fn price_state(&mut self, pos_state: usize) {
        let a0 = price_0(self.choice);
        let a1 = price_1(self.choice);
        let b0 = a1 + price_0(self.choice2);
        let b1 = a1 + price_1(self.choice2);

        let size = self.table_size;
        let low = &self.low[pos_state * 8..pos_state * 8 + 8];
        let mid = &self.mid[pos_state * 8..pos_state * 8 + 8];
        let row = &mut self.prices[pos_state * LEN_SYMBOLS..pos_state * LEN_SYMBOLS + size];

        for (symbol, slot) in row.iter_mut().enumerate() {
            *slot = if symbol < 8 {
                a0 + tree_price(low, 3, symbol as u32)
            } else if symbol < 16 {
                b0 + tree_price(mid, 3, symbol as u32 - 8)
            } else {
                b1 + tree_price(&self.high, 8, symbol as u32 - 16)
            };
        }
        self.counters[pos_state] = size as u32;
    }

    #[inline(always)]
    fn price(&self, len: usize, pos_state: usize) -> u32 { self.prices[pos_state * LEN_SYMBOLS + len - MATCH_MIN_LEN as usize] }

    /// The prices of every length in one position state, the shortest first.
    #[inline(always)]
    fn row(&self, pos_state: usize) -> &[u32; LEN_SYMBOLS] { self.prices[pos_state * LEN_SYMBOLS..(pos_state + 1) * LEN_SYMBOLS].try_into().expect("a whole row") }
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

#[inline(always)]
fn pos_slot_of(dist: u32) -> u32 {
    if dist < 4 {
        return dist;
    }
    let high = 31 - dist.leading_zeros();
    (high << 1) | ((dist >> (high - 1)) & 1)
}

#[inline(always)]
fn after_literal(state: usize) -> usize {
    if state < 4 {
        0
    } else if state < 10 {
        state - 3
    } else {
        state - 6
    }
}

#[inline(always)]
fn after_match(state: usize) -> usize { if state < 7 { 7 } else { 10 } }

#[inline(always)]
fn after_long_rep(state: usize) -> usize { if state < 7 { 8 } else { 11 } }

#[inline(always)]
fn after_short_rep(state: usize) -> usize { if state < 7 { 9 } else { 11 } }

/// One position in the stretch the parser is planning: the cheapest way
/// found so far to have coded everything up to it, and how to get back to
/// the position that way came from.
#[derive(Clone, Copy, Default)]
struct Optimal {
    price: u32,
    pos_prev: u32,
    back_prev: u32,
    pos_prev_2: u32,
    back_prev_2: u32,
    backs: [u32; 4],
    state: u8,
    prev_1_is_literal: bool,
    prev_2: bool,
}

impl Optimal {
    #[inline(always)]
    fn make_literal(&mut self) {
        self.back_prev = LITERAL;
        self.prev_1_is_literal = false;
    }

    #[inline(always)]
    fn make_short_rep(&mut self) {
        self.back_prev = 0;
        self.prev_1_is_literal = false;
    }

    #[inline(always)]
    fn is_short_rep(&self) -> bool { self.back_prev == 0 }
}

/// What the parser decided at the start of a stretch.
enum Opening {
    /// One symbol, without weighing anything.
    Decided(u32, usize),
    /// The stretch is worth planning, at least this far.
    Plan(usize),
}

/// Whether the two bytes at `a` and at `b` differ.
#[inline(always)]
fn differ_in_two(data: &[u8], a: usize, b: usize) -> bool { data[a] != data[b] || data[a + 1] != data[b + 1] }

#[inline(always)]
fn change_pair(small: u32, big: u32) -> bool { (big >> 7) > small }

#[derive(Clone)]
pub struct Encoder {
    props: Properties,
    model: Model,
    state: usize,
    reps: [u32; 4],

    pos_mask: u32,
    lp_mask: u32,

    /// The finder runs ahead of what has been coded by this many positions.
    read_ahead: usize,
    matches: Box<Matches>,
    longest: usize,

    /// `(fast, nice_len)` once the price tables are set up for a finder.
    tuned: Option<(bool, usize)>,
    fast: bool,
    nice_len: usize,

    opts: Vec<Optimal>,
    opts_end: usize,
    opts_cur: usize,

    slot_prices: [[u32; 64]; LEN_TO_POS_STATES],
    dist_prices: [[u32; FULL_DISTANCES as usize]; LEN_TO_POS_STATES],
    align_prices: [u32; ALIGN_SIZE],
    dist_table_size: u32,
    match_price_count: u32,
    align_price_count: u32,

    /// A flag that calls the coding off, and whether it has.
    stop: Option<Arc<AtomicBool>>,
    stopped: bool,
}

/// How many positions are coded between two looks at the flag that calls
/// the coding off.
const STOP_EVERY: usize = 1 << 12;

impl Encoder {
    pub fn new(props: Properties) -> Self {
        let dist_bits = 32 - props.dict_size.max(2).saturating_sub(1).leading_zeros();
        Encoder {
            props,
            model: Model::new(props),
            state: 0,
            reps: [0; 4],
            pos_mask: (1u32 << props.pb) - 1,
            lp_mask: (1u32 << props.lp) - 1,
            read_ahead: 0,
            matches: Box::default(),
            longest: 0,
            tuned: None,
            fast: true,
            nice_len: MATCH_MAX_LEN as usize,
            opts: Vec::new(),
            opts_end: 0,
            opts_cur: 0,
            slot_prices: [[0; 64]; LEN_TO_POS_STATES],
            dist_prices: [[0; FULL_DISTANCES as usize]; LEN_TO_POS_STATES],
            align_prices: [0; ALIGN_SIZE],
            dist_table_size: (dist_bits * 2).clamp(START_POS_MODEL_INDEX, 64),
            match_price_count: 0,
            align_price_count: 0,
            stop: None,
            stopped: false,
        }
    }

    /// Give the coding up, within a few thousand positions, once `flag` is
    /// raised. A span being coded then ends in [`Error::Cancelled`], and
    /// what was written of it is of no use.
    pub(crate) fn stop_on(&mut self, flag: Arc<AtomicBool>) { self.stop = Some(flag); }

    /// Set up for the way `finder` searches: nothing for the fast parser,
    /// the price tables for the one that weighs its choices.
    fn tune(&mut self, finder: &Finder) {
        let wanted = (finder.is_fast(), finder.nice_len());
        if self.tuned == Some(wanted) {
            return;
        }
        self.tuned = Some(wanted);
        (self.fast, self.nice_len) = wanted;
        self.read_ahead = 0;
        self.opts_end = 0;
        self.opts_cur = 0;

        if self.fast {
            self.model.len.table_size = 0;
            self.model.rep_len.table_size = 0;
            return;
        }

        if self.opts.is_empty() {
            self.opts = vec![Optimal::default(); OPTS];
        }
        let pos_states = 1usize << self.props.pb;
        self.model.len.start_pricing(self.nice_len, pos_states);
        self.model.rep_len.start_pricing(self.nice_len, pos_states);
        self.price_distances();
        self.price_alignments();
    }

    fn price_distances(&mut self) {
        let size = self.dist_table_size as usize;

        for dist_state in 0..LEN_TO_POS_STATES {
            let table = &self.model.pos_slot[dist_state * 64..dist_state * 64 + 64];
            let slots = &mut self.slot_prices[dist_state];

            for (slot, price) in slots.iter_mut().enumerate().take(size) {
                *price = tree_price(table, 6, slot as u32);
            }
            for (slot, price) in slots.iter_mut().enumerate().take(size).skip(END_POS_MODEL_INDEX as usize) {
                *price += (((slot as u32) >> 1) - 1 - ALIGN_BITS) << PRICE_SHIFT;
            }

            self.dist_prices[dist_state][..START_POS_MODEL_INDEX as usize].copy_from_slice(&slots[..START_POS_MODEL_INDEX as usize]);
        }

        for dist in START_POS_MODEL_INDEX..FULL_DISTANCES {
            let slot = pos_slot_of(dist);
            let footer_bits = (slot >> 1) - 1;
            let base = (2 | (slot & 1)) << footer_bits;
            let footer = tree_reverse_price(&self.model.pos_special[(base - slot) as usize..], footer_bits, dist - base);

            for dist_state in 0..LEN_TO_POS_STATES {
                self.dist_prices[dist_state][dist as usize] = self.slot_prices[dist_state][slot as usize] + footer;
            }
        }

        self.match_price_count = 0;
    }

    fn price_alignments(&mut self) {
        for (symbol, price) in self.align_prices.iter_mut().enumerate() {
            *price = tree_reverse_price(&self.model.pos_align, ALIGN_BITS, symbol as u32);
        }
        self.align_price_count = 0;
    }

    #[inline(always)]
    fn literal_table(&self, position: u32, previous: u8) -> usize { ((((position & self.lp_mask) << self.props.lc) + (previous as u32 >> (8 - self.props.lc))) as usize) * 0x300 }

    fn literal_price(&self, position: u32, previous: u8, matched: bool, match_byte: u8, symbol: u8) -> u32 {
        let at = self.literal_table(position, previous);
        let table = &self.model.literal[at..at + 0x300];
        let mut price = 0;

        if !matched {
            let mut symbol = symbol as u32 | 0x100;
            while symbol != 1 {
                let bit = symbol & 1;
                symbol >>= 1;
                price += price_of(table[symbol as usize], bit);
            }
            return price;
        }

        let mut offset = 0x100u32;
        let mut symbol = symbol as u32 + 0x100;
        let mut match_byte = match_byte as u32;
        while symbol < 0x1_0000 {
            match_byte <<= 1;
            let match_bit = match_byte & offset;
            let index = offset + match_bit + (symbol >> 8);
            let bit = (symbol >> 7) & 1;
            price += price_of(table[index as usize], bit);
            symbol <<= 1;
            offset &= !(match_byte ^ symbol);
        }
        price
    }

    #[inline(always)]
    fn short_rep_price(&self, state: usize, pos_state: usize) -> u32 { price_0(self.model.is_rep_g0[state]) + price_0(self.model.is_rep0_long[(state << MAX_POS_BITS) + pos_state]) }

    #[inline(always)]
    fn pure_rep_price(&self, rep: usize, state: usize, pos_state: usize) -> u32 {
        if rep == 0 {
            return price_0(self.model.is_rep_g0[state]) + price_1(self.model.is_rep0_long[(state << MAX_POS_BITS) + pos_state]);
        }
        let price = price_1(self.model.is_rep_g0[state]);
        if rep == 1 { price + price_0(self.model.is_rep_g1[state]) } else { price + price_1(self.model.is_rep_g1[state]) + price_of(self.model.is_rep_g2[state], rep as u32 - 2) }
    }

    #[inline(always)]
    fn rep_price(&self, rep: usize, len: usize, state: usize, pos_state: usize) -> u32 { self.model.rep_len.price(len, pos_state) + self.pure_rep_price(rep, state, pos_state) }

    /// What a distance costs after each of the four classes of length:
    /// two, three, four, and anything longer.
    #[inline(always)]
    fn dist_row(&self, dist: u32) -> [u32; LEN_TO_POS_STATES] {
        if dist < FULL_DISTANCES {
            let dist = dist as usize;
            return [self.dist_prices[0][dist], self.dist_prices[1][dist], self.dist_prices[2][dist], self.dist_prices[3][dist]];
        }
        let slot = pos_slot_of(dist) as usize;
        let align = self.align_prices[(dist & (ALIGN_SIZE as u32 - 1)) as usize];
        [self.slot_prices[0][slot] + align, self.slot_prices[1][slot] + align, self.slot_prices[2][slot] + align, self.slot_prices[3][slot] + align]
    }

    fn encode_literal<W: Write>(&mut self, rc: &mut RangeEncoder<W>, data: &[u8], idx: usize, position: u32) {
        let previous = if idx == 0 { 0 } else { data[idx - 1] };
        let at = self.literal_table(position, previous);
        let table = &mut self.model.literal[at..at + 0x300];
        let target = data[idx] as u32;

        let mut symbol = 1u32;
        let mut index = 0u32;

        if self.state >= 7 && idx > self.reps[0] as usize {
            let mut matched = data[idx - (self.reps[0] as usize + 1)] as u32;
            while index < 8 {
                let match_bit = (matched >> 7) & 1;
                matched = (matched << 1) & 0xff;

                let bit = (target >> (7 - index)) & 1;
                rc.bit(&mut table[(((1 + match_bit) << 8) + symbol) as usize], bit);
                symbol = (symbol << 1) | bit;
                index += 1;

                if match_bit != bit {
                    break;
                }
            }
        }

        while index < 8 {
            let bit = (target >> (7 - index)) & 1;
            rc.bit(&mut table[symbol as usize], bit);
            symbol = (symbol << 1) | bit;
            index += 1;
        }

        self.state = after_literal(self.state);
    }

    fn encode_distance<W: Write>(&mut self, rc: &mut RangeEncoder<W>, dist_code: u32, len_symbol: u32) {
        let len_state = (len_symbol as usize).min(LEN_TO_POS_STATES - 1);
        let slot = pos_slot_of(dist_code);

        rc.tree(&mut self.model.pos_slot[len_state * 64..len_state * 64 + 64], 6, slot);

        if slot < START_POS_MODEL_INDEX {
            return;
        }

        let direct_bits = (slot >> 1) - 1;
        let base = (2 | (slot & 1)) << direct_bits;

        if slot < END_POS_MODEL_INDEX {
            let offset = (base - slot) as usize;
            rc.tree_reverse(&mut self.model.pos_special[offset..], direct_bits, dist_code - base);
        } else {
            rc.direct_bits((dist_code - base) >> ALIGN_BITS, direct_bits - ALIGN_BITS);
            rc.tree_reverse(&mut self.model.pos_align, ALIGN_BITS, (dist_code - base) & ((1 << ALIGN_BITS) - 1));
            self.align_price_count += 1;
        }
    }

    /// Code one symbol: a literal, a repeat of one of the last four
    /// distances (`back` 0 to 3, one byte long for a short repeat), or a
    /// match at distance code `back - 4`.
    fn encode_symbol<W: Write>(&mut self, rc: &mut RangeEncoder<W>, data: &[u8], idx: usize, position: u32, back: u32, len: usize) {
        let pos_state = (position & self.pos_mask) as usize;
        let match_index = (self.state << MAX_POS_BITS) + pos_state;

        if back == LITERAL {
            rc.bit(&mut self.model.is_match[match_index], 0);
            self.encode_literal(rc, data, idx, position);
            return;
        }

        rc.bit(&mut self.model.is_match[match_index], 1);
        let len_symbol = len as u32 - MATCH_MIN_LEN.min(len as u32);

        if back >= REPS {
            let dist_code = back - REPS;
            rc.bit(&mut self.model.is_rep[self.state], 0);
            self.model.len.encode(rc, len_symbol, pos_state);
            self.state = after_match(self.state);
            self.encode_distance(rc, dist_code, len_symbol);

            self.reps = [dist_code, self.reps[0], self.reps[1], self.reps[2]];
            self.match_price_count += 1;
            return;
        }

        rc.bit(&mut self.model.is_rep[self.state], 1);

        if back == 0 {
            rc.bit(&mut self.model.is_rep_g0[self.state], 0);
            rc.bit(&mut self.model.is_rep0_long[match_index], u32::from(len != 1));
        } else {
            rc.bit(&mut self.model.is_rep_g0[self.state], 1);
            if back == 1 {
                rc.bit(&mut self.model.is_rep_g1[self.state], 0);
                self.reps.swap(0, 1);
            } else {
                rc.bit(&mut self.model.is_rep_g1[self.state], 1);
                rc.bit(&mut self.model.is_rep_g2[self.state], back - 2);

                let picked = self.reps[back as usize];
                if back == 3 {
                    self.reps[3] = self.reps[2];
                }
                self.reps[2] = self.reps[1];
                self.reps[1] = self.reps[0];
                self.reps[0] = picked;
            }
        }

        if len == 1 {
            self.state = after_short_rep(self.state);
        } else {
            self.model.rep_len.encode(rc, len_symbol, pos_state);
            self.state = after_long_rep(self.state);
        }
    }

    /// Take in the position the finder stands at and keep what it finds,
    /// cut to what is left of the span: nothing coded here may reach past
    /// `to`, though the finder itself compares as far as the data goes.
    fn read_matches<M: Matcher>(&mut self, finder: &mut M, data: &[u8], base: usize, to: usize) -> usize {
        let cap = to - (finder.position() - base);
        let mut longest = finder.find(data, base, &mut self.matches) as usize;
        self.read_ahead += 1;

        if longest > cap {
            if cap < MATCH_MIN_LEN as usize {
                self.matches.count = 0;
                longest = 0;
            } else {
                let mut kept = 0;
                while kept < self.matches.count && (self.matches.len[kept] as usize) < cap {
                    kept += 1;
                }
                if kept < self.matches.count {
                    self.matches.len[kept] = cap as u32;
                    self.matches.count = kept + 1;
                }
                longest = cap;
            }
        }

        self.longest = longest;
        longest
    }

    fn skip<M: Matcher>(&mut self, finder: &mut M, data: &[u8], base: usize, count: usize) {
        finder.skip(data, base, count);
        self.read_ahead += count;
    }

    /// The parser of xz's and 7-Zip's fast mode: take the longest match
    /// unless a repeat is nearly as long, or the next byte starts a better
    /// one.
    fn optimum_fast<M: Matcher>(&mut self, finder: &mut M, data: &[u8], base: usize, idx: usize, to: usize) -> (u32, usize) {
        let nice_len = self.nice_len;

        let mut len_main = if self.read_ahead == 0 { self.read_matches(finder, data, base, to) } else { self.longest };
        let mut count = self.matches.count;

        let avail = (to - idx).min(MATCH_MAX_LEN as usize);
        if avail < 2 {
            return (LITERAL, 1);
        }

        let mut rep_len = 0usize;
        let mut rep_index = 0usize;
        for rep in 0..REPS as usize {
            let dist = self.reps[rep] as usize + 1;
            if dist > idx || differ_in_two(data, idx, idx - dist) {
                continue;
            }
            let len = memcmplen(data, idx - dist, idx, 2, avail);
            if len >= nice_len {
                self.skip(finder, data, base, len - 1);
                return (rep as u32, len);
            }
            if len > rep_len {
                rep_index = rep;
                rep_len = len;
            }
        }

        if len_main >= nice_len {
            let back = self.matches.dist[count - 1] + REPS;
            self.skip(finder, data, base, len_main - 1);
            return (back, len_main);
        }

        let mut back_main = 0u32;
        if len_main >= 2 {
            back_main = self.matches.dist[count - 1];

            while count > 1 && len_main == self.matches.len[count - 2] as usize + 1 {
                if !change_pair(self.matches.dist[count - 2], back_main) {
                    break;
                }
                count -= 1;
                len_main = self.matches.len[count - 1] as usize;
                back_main = self.matches.dist[count - 1];
            }

            if len_main == 2 && back_main >= 0x80 {
                len_main = 1;
            }
        }

        if rep_len >= 2 && (rep_len + 1 >= len_main || (rep_len + 2 >= len_main && back_main > (1 << 9)) || (rep_len + 3 >= len_main && back_main > (1 << 15))) {
            self.skip(finder, data, base, rep_len - 1);
            return (rep_index as u32, rep_len);
        }

        if len_main < 2 || avail <= 2 {
            return (LITERAL, 1);
        }

        let next_longest = self.read_matches(finder, data, base, to);
        if next_longest >= 2 {
            let new_dist = self.matches.dist[self.matches.count - 1];
            if (next_longest >= len_main && new_dist < back_main) || (next_longest == len_main + 1 && !change_pair(back_main, new_dist)) || next_longest > len_main + 1 || (next_longest + 1 >= len_main && len_main >= 3 && change_pair(new_dist, back_main)) {
                return (LITERAL, 1);
            }
        }

        let limit = (len_main - 1).max(2);
        let next = idx + 1;
        for &rep in &self.reps {
            let dist = rep as usize + 1;
            if dist <= next && data[next..next + limit] == data[next - dist..next - dist + limit] {
                return (LITERAL, 1);
            }
        }

        self.skip(finder, data, base, len_main - 2);
        (back_main + REPS, len_main)
    }

    /// The parser of xz's and 7-Zip's normal mode: price every way of coding
    /// the next stretch, each against the probabilities as they stand, and
    /// follow the cheapest chain back from its end.
    fn optimum_normal<M: Matcher>(&mut self, finder: &mut M, data: &[u8], base: usize, idx: usize, to: usize, position: u32) -> (u32, usize) {
        if self.opts_end != self.opts_cur {
            let planned = &self.opts[self.opts_cur];
            let len = planned.pos_prev as usize - self.opts_cur;
            let back = planned.back_prev;
            self.opts_cur = planned.pos_prev as usize;
            return (back, len);
        }

        if self.read_ahead == 0 {
            if self.match_price_count >= DIST_PRICE_LIFE {
                self.price_distances();
            }
            if self.align_price_count >= ALIGN_SIZE as u32 {
                self.price_alignments();
            }
        }

        let mut len_end = match self.open_plan(finder, data, base, idx, to, position) {
            Opening::Decided(back, len) => return (back, len),
            Opening::Plan(len_end) => len_end,
        };

        let mut reps = self.reps;
        let mut cur = 1usize;
        while cur < len_end {
            if self.read_matches(finder, data, base, to) >= self.nice_len {
                break;
            }
            let avail = (to - (idx + cur)).min(OPTS - 1 - cur);
            len_end = self.extend_plan(&mut reps, data, idx + cur, len_end, position.wrapping_add(cur as u32), cur, avail);
            cur += 1;
        }

        self.trace_back(cur)
    }

    fn open_plan<M: Matcher>(&mut self, finder: &mut M, data: &[u8], base: usize, idx: usize, to: usize, position: u32) -> Opening {
        let nice_len = self.nice_len;

        let len_main = if self.read_ahead == 0 { self.read_matches(finder, data, base, to) } else { self.longest };
        let count = self.matches.count;

        let avail = (to - idx).min(MATCH_MAX_LEN as usize);
        if avail < 2 {
            return Opening::Decided(LITERAL, 1);
        }

        let mut rep_lens = [0usize; REPS as usize];
        let mut rep_max = 0usize;
        for rep in 0..REPS as usize {
            let dist = self.reps[rep] as usize + 1;
            if dist > idx || differ_in_two(data, idx, idx - dist) {
                continue;
            }
            rep_lens[rep] = memcmplen(data, idx - dist, idx, 2, avail);
            if rep_lens[rep] > rep_lens[rep_max] {
                rep_max = rep;
            }
        }

        if rep_lens[rep_max] >= nice_len {
            let len = rep_lens[rep_max];
            self.skip(finder, data, base, len - 1);
            return Opening::Decided(rep_max as u32, len);
        }

        if len_main >= nice_len {
            let back = self.matches.dist[count - 1] + REPS;
            self.skip(finder, data, base, len_main - 1);
            return Opening::Decided(back, len_main);
        }

        let current = data[idx];
        let match_byte = data[idx - self.reps[0] as usize - 1];

        if len_main < 2 && current != match_byte && rep_lens[rep_max] < 2 {
            return Opening::Decided(LITERAL, 1);
        }

        let state = self.state;
        let pos_state = (position & self.pos_mask) as usize;
        let is_match = self.model.is_match[(state << MAX_POS_BITS) + pos_state];

        self.opts[0].state = state as u8;
        self.opts[1].price = price_0(is_match) + self.literal_price(position, data[idx - 1], state >= 7, match_byte, current);
        self.opts[1].make_literal();

        let match_price = price_1(is_match);
        let rep_match_price = match_price + price_1(self.model.is_rep[state]);

        if match_byte == current {
            let short_rep_price = rep_match_price + self.short_rep_price(state, pos_state);
            if short_rep_price < self.opts[1].price {
                self.opts[1].price = short_rep_price;
                self.opts[1].make_short_rep();
            }
        }

        let len_end = len_main.max(rep_lens[rep_max]);
        if len_end < 2 {
            return Opening::Decided(self.opts[1].back_prev, 1);
        }

        self.opts[1].pos_prev = 0;
        self.opts[0].backs = self.reps;
        for opt in &mut self.opts[2..=len_end] {
            opt.price = INFINITY_PRICE;
        }

        for (rep, &rep_len) in rep_lens.iter().enumerate() {
            if rep_len < 2 {
                continue;
            }
            let price = rep_match_price + self.pure_rep_price(rep, state, pos_state);
            let lens = self.model.rep_len.row(pos_state);
            for len in (2..=rep_len).rev() {
                let total = price + lens[len - 2];
                let opt = &mut self.opts[len];
                if total < opt.price {
                    opt.price = total;
                    opt.pos_prev = 0;
                    opt.back_prev = rep as u32;
                    opt.prev_1_is_literal = false;
                }
            }
        }

        let normal_match_price = match_price + price_0(self.model.is_rep[state]);
        let mut len = if rep_lens[0] >= 2 { rep_lens[0] + 1 } else { 2 };
        if len <= len_main {
            let mut i = 0usize;
            while len > self.matches.len[i] as usize {
                i += 1;
            }
            let lens = self.model.len.row(pos_state);
            let mut dist = self.matches.dist[i];
            let mut dists = self.dist_row(dist);
            loop {
                let total = normal_match_price + dists[(len - 2).min(LEN_TO_POS_STATES - 1)] + lens[len - 2];
                let opt = &mut self.opts[len];
                if total < opt.price {
                    opt.price = total;
                    opt.pos_prev = 0;
                    opt.back_prev = dist + REPS;
                    opt.prev_1_is_literal = false;
                }
                if len == self.matches.len[i] as usize {
                    i += 1;
                    if i == count {
                        break;
                    }
                    dist = self.matches.dist[i];
                    dists = self.dist_row(dist);
                }
                len += 1;
            }
        }

        Opening::Plan(len_end)
    }

    /// Price every way on from position `cur` of the plan, which stands at
    /// `idx` in the data, with `avail` bytes it may still reach.
    #[allow(clippy::too_many_arguments)]
    #[inline(always)]
    fn extend_plan(&mut self, reps: &mut [u32; 4], data: &[u8], idx: usize, mut len_end: usize, position: u32, cur: usize, avail_full: usize) -> usize {
        let mut count = self.matches.count;
        let mut new_len = self.longest;
        let nice_len = self.nice_len;

        let here = self.opts[cur];
        let mut pos_prev = here.pos_prev as usize;
        let mut state;

        if here.prev_1_is_literal {
            pos_prev -= 1;
            if here.prev_2 {
                state = self.opts[here.pos_prev_2 as usize].state as usize;
                state = if here.back_prev_2 < REPS { after_long_rep(state) } else { after_match(state) };
            } else {
                state = self.opts[pos_prev].state as usize;
            }
            state = after_literal(state);
        } else {
            state = self.opts[pos_prev].state as usize;
        }

        if pos_prev == cur - 1 {
            state = if here.is_short_rep() { after_short_rep(state) } else { after_literal(state) };
        } else {
            let back;
            if here.prev_1_is_literal && here.prev_2 {
                pos_prev = here.pos_prev_2 as usize;
                back = here.back_prev_2;
                state = after_long_rep(state);
            } else {
                back = here.back_prev;
                state = if back < REPS { after_long_rep(state) } else { after_match(state) };
            }

            let from = self.opts[pos_prev].backs;
            if back < REPS {
                let back = back as usize;
                reps[0] = from[back];
                reps[1..=back].copy_from_slice(&from[..back]);
                reps[back + 1..].copy_from_slice(&from[back + 1..]);
            } else {
                *reps = [back - REPS, from[0], from[1], from[2]];
            }
        }

        self.opts[cur].state = state as u8;
        self.opts[cur].backs = *reps;

        let cur_price = here.price;
        let current = data[idx];
        let rep0 = reps[0] as usize + 1;
        let match_byte = data[idx - rep0];
        let pos_state = (position & self.pos_mask) as usize;
        let is_match = self.model.is_match[(state << MAX_POS_BITS) + pos_state];

        let cur_and_1_price = cur_price + price_0(is_match) + self.literal_price(position, data[idx - 1], state >= 7, match_byte, current);

        let mut next_is_literal = false;
        {
            let next = &mut self.opts[cur + 1];
            if cur_and_1_price < next.price {
                next.price = cur_and_1_price;
                next.pos_prev = cur as u32;
                next.make_literal();
                next_is_literal = true;
            }
        }

        let match_price = cur_price + price_1(is_match);
        let rep_match_price = match_price + price_1(self.model.is_rep[state]);

        if match_byte == current && !((self.opts[cur + 1].pos_prev as usize) < cur && self.opts[cur + 1].back_prev == 0) {
            let short_rep_price = rep_match_price + self.short_rep_price(state, pos_state);
            let next = &mut self.opts[cur + 1];
            if short_rep_price <= next.price {
                next.price = short_rep_price;
                next.pos_prev = cur as u32;
                next.make_short_rep();
                next_is_literal = true;
            }
        }

        if avail_full < 2 {
            return len_end;
        }
        let avail = avail_full.min(nice_len);

        // A literal, then the last distance again.
        if !next_is_literal && match_byte != current {
            let limit = avail_full.min(nice_len + 1);
            let len_test = memcmplen(data, idx - rep0, idx, 1, limit) - 1;

            if len_test >= 2 {
                let state_2 = after_literal(state);
                let pos_state_next = (position.wrapping_add(1) & self.pos_mask) as usize;
                let next_rep_match_price = cur_and_1_price + price_1(self.model.is_match[(state_2 << MAX_POS_BITS) + pos_state_next]) + price_1(self.model.is_rep[state_2]);

                let offset = cur + 1 + len_test;
                while len_end < offset {
                    len_end += 1;
                    self.opts[len_end].price = INFINITY_PRICE;
                }

                let total = next_rep_match_price + self.rep_price(0, len_test, state_2, pos_state_next);
                let opt = &mut self.opts[offset];
                if total < opt.price {
                    opt.price = total;
                    opt.pos_prev = cur as u32 + 1;
                    opt.back_prev = 0;
                    opt.prev_1_is_literal = true;
                    opt.prev_2 = false;
                }
            }
        }

        let mut start_len = 2usize;

        for (rep, &code) in reps.iter().enumerate() {
            let dist = code as usize + 1;
            if dist > idx || differ_in_two(data, idx, idx - dist) {
                continue;
            }
            let back_idx = idx - dist;
            let len_test = memcmplen(data, back_idx, idx, 2, avail);

            while len_end < cur + len_test {
                len_end += 1;
                self.opts[len_end].price = INFINITY_PRICE;
            }

            let price = rep_match_price + self.pure_rep_price(rep, state, pos_state);
            let lens = self.model.rep_len.row(pos_state);
            for len in (2..=len_test).rev() {
                let total = price + lens[len - 2];
                let opt = &mut self.opts[cur + len];
                if total < opt.price {
                    opt.price = total;
                    opt.pos_prev = cur as u32;
                    opt.back_prev = rep as u32;
                    opt.prev_1_is_literal = false;
                }
            }

            if rep == 0 {
                start_len = len_test + 1;
            }

            // The repeat, a literal, then the same distance again.
            let mut len_test_2 = len_test + 1;
            let limit = avail_full.min(len_test_2 + nice_len);
            if len_test_2 < limit {
                len_test_2 = memcmplen(data, back_idx, idx, len_test_2, limit);
            }
            len_test_2 = len_test_2.saturating_sub(len_test + 1);

            if len_test_2 >= 2 {
                let mut state_2 = after_long_rep(state);
                let mut pos_state_next = (position.wrapping_add(len_test as u32) & self.pos_mask) as usize;
                let cur_and_len_literal_price = price + self.model.rep_len.price(len_test, pos_state) + price_0(self.model.is_match[(state_2 << MAX_POS_BITS) + pos_state_next]) + self.literal_price(position.wrapping_add(len_test as u32), data[idx + len_test - 1], true, data[back_idx + len_test], data[idx + len_test]);

                state_2 = after_literal(state_2);
                pos_state_next = (position.wrapping_add(len_test as u32 + 1) & self.pos_mask) as usize;
                let next_rep_match_price = cur_and_len_literal_price + price_1(self.model.is_match[(state_2 << MAX_POS_BITS) + pos_state_next]) + price_1(self.model.is_rep[state_2]);

                let offset = cur + len_test + 1 + len_test_2;
                while len_end < offset {
                    len_end += 1;
                    self.opts[len_end].price = INFINITY_PRICE;
                }

                let total = next_rep_match_price + self.rep_price(0, len_test_2, state_2, pos_state_next);
                let opt = &mut self.opts[offset];
                if total < opt.price {
                    opt.price = total;
                    opt.pos_prev = (cur + len_test + 1) as u32;
                    opt.back_prev = 0;
                    opt.prev_1_is_literal = true;
                    opt.prev_2 = true;
                    opt.pos_prev_2 = cur as u32;
                    opt.back_prev_2 = rep as u32;
                }
            }
        }

        if new_len > avail {
            new_len = avail;
            count = 0;
            while new_len > self.matches.len[count] as usize {
                count += 1;
            }
            self.matches.len[count] = new_len as u32;
            count += 1;
        }

        if new_len >= start_len {
            let normal_match_price = match_price + price_0(self.model.is_rep[state]);

            while len_end < cur + new_len {
                len_end += 1;
                self.opts[len_end].price = INFINITY_PRICE;
            }

            let mut i = 0usize;
            while start_len > self.matches.len[i] as usize {
                i += 1;
            }

            let lens = self.model.len.row(pos_state);
            let mut cur_back = self.matches.dist[i];
            let mut dists = self.dist_row(cur_back);

            let mut len_test = start_len;
            loop {
                let cur_and_len_price = normal_match_price + dists[(len_test - 2).min(LEN_TO_POS_STATES - 1)] + lens[len_test - 2];
                {
                    let opt = &mut self.opts[cur + len_test];
                    if cur_and_len_price < opt.price {
                        opt.price = cur_and_len_price;
                        opt.pos_prev = cur as u32;
                        opt.back_prev = cur_back + REPS;
                        opt.prev_1_is_literal = false;
                    }
                }

                if len_test == self.matches.len[i] as usize {
                    // The match, a literal, then the same distance again.
                    let back_idx = idx - cur_back as usize - 1;
                    let mut len_test_2 = len_test + 1;
                    let limit = avail_full.min(len_test_2 + nice_len);
                    if len_test_2 < limit {
                        len_test_2 = memcmplen(data, back_idx, idx, len_test_2, limit);
                    }
                    len_test_2 = len_test_2.saturating_sub(len_test + 1);

                    if len_test_2 >= 2 {
                        let mut state_2 = after_match(state);
                        let mut pos_state_next = (position.wrapping_add(len_test as u32) & self.pos_mask) as usize;
                        let cur_and_len_literal_price = cur_and_len_price + price_0(self.model.is_match[(state_2 << MAX_POS_BITS) + pos_state_next]) + self.literal_price(position.wrapping_add(len_test as u32), data[idx + len_test - 1], true, data[back_idx + len_test], data[idx + len_test]);

                        state_2 = after_literal(state_2);
                        pos_state_next = (pos_state_next + 1) & self.pos_mask as usize;
                        let next_rep_match_price = cur_and_len_literal_price + price_1(self.model.is_match[(state_2 << MAX_POS_BITS) + pos_state_next]) + price_1(self.model.is_rep[state_2]);

                        let offset = cur + len_test + 1 + len_test_2;
                        while len_end < offset {
                            len_end += 1;
                            self.opts[len_end].price = INFINITY_PRICE;
                        }

                        let total = next_rep_match_price + self.rep_price(0, len_test_2, state_2, pos_state_next);
                        let opt = &mut self.opts[offset];
                        if total < opt.price {
                            opt.price = total;
                            opt.pos_prev = (cur + len_test + 1) as u32;
                            opt.back_prev = 0;
                            opt.prev_1_is_literal = true;
                            opt.prev_2 = true;
                            opt.pos_prev_2 = cur as u32;
                            opt.back_prev_2 = cur_back + REPS;
                        }
                    }

                    i += 1;
                    if i == count {
                        break;
                    }
                    cur_back = self.matches.dist[i];
                    dists = self.dist_row(cur_back);
                }
                len_test += 1;
            }
        }

        len_end
    }

    /// Turn the chain of cheapest steps that ends at `cur` round, so that it
    /// can be followed from the start, and give its first step.
    fn trace_back(&mut self, mut cur: usize) -> (u32, usize) {
        self.opts_end = cur;

        let mut pos_mem = self.opts[cur].pos_prev as usize;
        let mut back_mem = self.opts[cur].back_prev;

        loop {
            let here = self.opts[cur];
            if here.prev_1_is_literal {
                self.opts[pos_mem].make_literal();
                self.opts[pos_mem].pos_prev = pos_mem as u32 - 1;

                if here.prev_2 {
                    let before = &mut self.opts[pos_mem - 1];
                    before.prev_1_is_literal = false;
                    before.pos_prev = here.pos_prev_2;
                    before.back_prev = here.back_prev_2;
                }
            }

            let pos_prev = pos_mem;
            let back_cur = back_mem;

            back_mem = self.opts[pos_prev].back_prev;
            pos_mem = self.opts[pos_prev].pos_prev as usize;

            self.opts[pos_prev].back_prev = back_cur;
            self.opts[pos_prev].pos_prev = cur as u32;
            cur = pos_prev;

            if cur == 0 {
                break;
            }
        }

        self.opts_cur = self.opts[0].pos_prev as usize;
        (self.opts[0].back_prev, self.opts[0].pos_prev as usize)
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
        self.encode_while(feed, from, to, finder, rc, usize::MAX);
        if self.stopped {
            return Err(Error::Cancelled);
        }
        rc.hand_over()
    }

    /// [`Encoder::encode_span`] with the matches found on other threads,
    /// ahead of the parsing: `threads` in all, this one included. The
    /// output is the same bytes for any number of them.
    ///
    /// The search is most of an encoder's work, about two thirds of it at
    /// the default level, and what is found at a position does not depend
    /// on what the parser does with it, so it can be done ahead and shared
    /// out; see [`Finder::ahead`]. The parsing and the coding stay on this
    /// thread and set the pace from about four threads up, at a little
    /// under half the time one thread takes.
    ///
    /// The fast levels are left to one thread. Their search is a short
    /// walk down a hash chain, which costs less than handing its results
    /// from one thread to another.
    pub fn encode_span_on<W: Write>(&mut self, feed: &Feed, from: usize, to: usize, finder: &mut Finder, rc: &mut RangeEncoder<W>, threads: usize) -> Result<()> {
        let helpers = threads.saturating_sub(1).min(HELPERS_MAX);
        if helpers == 0 || finder.is_fast() || to <= from || to - from < SPAN_WORTH_HELP || !finder.has_room_ahead(to - from) {
            return self.encode_span(feed, from, to, finder, rc);
        }

        let base = feed.base();
        let data = feed.slice(base, feed.end());
        self.begin(finder, from);
        let stop = self.stop.clone();
        finder.ahead(data, base, to, helpers, stop.as_deref(), |ahead| self.run(data, base, from, to, ahead, rc, usize::MAX))?;
        rc.hand_over()
    }

    /// Code from `from` towards `to`, stopping early, between symbols, once
    /// the coder holds `enough` bytes. Returns where it stopped.
    pub(crate) fn encode_until<W: Write>(&mut self, feed: &Feed, from: usize, to: usize, finder: &mut Finder, rc: &mut RangeEncoder<W>, enough: usize) -> usize { self.encode_while(feed, from, to, finder, rc, enough) }

    fn encode_while<W: Write>(&mut self, feed: &Feed, from: usize, to: usize, finder: &mut Finder, rc: &mut RangeEncoder<W>, enough: usize) -> usize {
        if from >= to {
            return from;
        }

        let base = feed.base();
        let data = feed.slice(base, feed.end());
        self.begin(finder, from);
        self.run(data, base, from, to, finder, rc, enough)
    }

    /// Make ready to code from `from` with `finder`: set the parser up for
    /// it, and have it start afresh there unless that is where it and the
    /// parser left off.
    fn begin(&mut self, finder: &mut Finder, from: usize) {
        self.tune(finder);
        if self.read_ahead != 0 || self.opts_cur != self.opts_end || finder.position() != from {
            self.read_ahead = 0;
            self.opts_cur = 0;
            self.opts_end = 0;
            finder.start_at(from);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn run<W: Write, M: Matcher>(&mut self, data: &[u8], base: usize, from: usize, to: usize, finder: &mut M, rc: &mut RangeEncoder<W>, enough: usize) -> usize {
        let to_idx = to - base;
        let mut idx = from - base;

        // The first byte of all has nothing before it to be matched against
        // or to set its context, so it is a literal whatever follows.
        if idx == 0 {
            self.encode_symbol(rc, data, 0, base as u32, LITERAL, 1);
            finder.skip(data, base, 1);
            idx = 1;
        }

        let mut look = idx;

        while idx < to_idx {
            if idx >= look {
                if self.stop.as_ref().is_some_and(|flag| flag.load(Ordering::Relaxed)) {
                    self.stopped = true;
                    break;
                }
                look = idx + STOP_EVERY;
            }

            let position = (base.wrapping_add(idx)) as u32;
            let (back, len) = if self.fast { self.optimum_fast(finder, data, base, idx, to_idx) } else { self.optimum_normal(finder, data, base, idx, to_idx, position) };

            self.encode_symbol(rc, data, idx, position, back, len);
            idx += len;
            self.read_ahead -= len;

            if rc.finished_len() >= enough && self.read_ahead == 0 && self.opts_cur == self.opts_end {
                break;
            }
        }

        base + idx
    }

    pub fn encode_end_marker<W: Write>(&mut self, at: usize, rc: &mut RangeEncoder<W>) -> Result<()> {
        let pos_state = ((at as u32) & self.pos_mask) as usize;
        let match_index = (self.state << MAX_POS_BITS) + pos_state;

        rc.bit(&mut self.model.is_match[match_index], 1);
        rc.bit(&mut self.model.is_rep[self.state], 0);
        self.model.len.encode(rc, 0, pos_state);
        self.state = after_match(self.state);
        self.encode_distance(rc, u32::MAX, 0);
        rc.hand_over()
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

/// Roughly the bytes one encoder holds while it packs `len` bytes at
/// `level`: the match finder's tables, the window a writer keeps of the
/// dictionary and of what it has yet to pack, and the parser's own tables.
/// `usize::MAX` for `len` gives the most the level can come to, which is
/// what a writer that does not know its input's length grows to.
///
/// The tables are set aside at once but only become real memory as they
/// are written to, so an input shorter than the dictionary costs less than
/// its writer was sized for. [`compress_raw`] and the .lzma one-shot read
/// their input where it lies and keep no window, so they hold less than
/// this by the dictionary's size.
pub fn encoder_memory(len: usize, level: Level) -> usize {
    let dictionary = dictionary_at(len, level) as usize;
    let window = dictionary + dictionary / 4 + (1 << 17) + len.min(PENDING);
    Finder::memory(len, dictionary, level.search_depth()) + window + OPTS * size_of::<Optimal>() + (1 << 16)
}

/// The most threads that are put to searching ahead of the parser. Past
/// this the parser cannot keep up with what they find.
const HELPERS_MAX: usize = 4;

/// A span shorter than this is not worth starting threads for.
const SPAN_WORTH_HELP: usize = 1 << 16;

/// The most input a writer holds that it has not packed yet: a chunk's
/// worth it is waiting to fill, and the piece it was last handed.
const PENDING: usize = 3 << 20;

pub fn properties_byte(props: Properties) -> u8 { ((props.pb * 5 + props.lp) * 9 + props.lc) as u8 }

pub fn compress_raw(data: &[u8], props: Properties, depth: usize) -> Result<Vec<u8>> {
    let mut encoder = Encoder::new(props);
    encoder.encode(data, Vec::new(), depth)
}
