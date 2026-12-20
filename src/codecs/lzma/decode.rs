use std::io::Read;

use crate::codecs::lzma::range::{Hot, PROB_INIT, Prob, RangeDecoder, probs};
use crate::codecs::lzma::window::Window;
use crate::utils::error::{Error, Result};

const MAX_POS_BITS: u32 = 4;
const STATES: usize = 12;
const LEN_TO_POS_STATES: usize = 4;
const ALIGN_BITS: u32 = 4;
const END_POS_MODEL_INDEX: u32 = 14;
const FULL_DISTANCES: u32 = 1 << (END_POS_MODEL_INDEX >> 1);
pub const MATCH_MIN_LEN: u32 = 2;
const END_MARKER: u32 = u32::MAX;

const OUT_CHUNK: usize = 64 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Properties {
    pub lc: u32,
    pub lp: u32,
    pub pb: u32,
    pub dict_size: u32,
}

impl Properties {
    pub fn from_byte(byte: u8, dict_size: u32) -> Result<Self> {
        if byte >= 9 * 5 * 5 {
            return Err(Error::malformed(format!("invalid lzma properties byte {byte:#04x}")));
        }
        let mut value = byte as u32;
        let lc = value % 9;
        value /= 9;
        let lp = value % 5;
        let pb = value / 5;

        Ok(Properties { lc, lp, pb, dict_size: dict_size.max(1 << 12) })
    }

    pub fn from_bytes(bytes: [u8; 5]) -> Result<Self> {
        let dict = u32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        Properties::from_byte(bytes[0], dict)
    }
}

struct LenDecoder {
    choice: Prob,
    choice2: Prob,
    low: Vec<Prob>,
    mid: Vec<Prob>,
    high: Vec<Prob>,
}

impl LenDecoder {
    fn new() -> Self { LenDecoder { choice: PROB_INIT, choice2: PROB_INIT, low: probs((1 << MAX_POS_BITS) * 8), mid: probs((1 << MAX_POS_BITS) * 8), high: probs(256) } }

    #[inline(always)]
    fn decode<R: Read>(&mut self, rc: &mut Hot<'_, R>, pos_state: usize) -> u32 {
        if rc.bit(&mut self.choice) == 0 {
            return rc.tree::<3>(&mut self.low[pos_state * 8..pos_state * 8 + 8]);
        }
        if rc.bit(&mut self.choice2) == 0 {
            return 8 + rc.tree::<3>(&mut self.mid[pos_state * 8..pos_state * 8 + 8]);
        }
        16 + rc.tree::<8>(&mut self.high)
    }
}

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
    len: LenDecoder,
    rep_len: LenDecoder,
}

impl Model {
    fn new(props: Properties) -> Self { Model { literal: probs(0x300 << (props.lc + props.lp)), is_match: probs(STATES << MAX_POS_BITS), is_rep: probs(STATES), is_rep_g0: probs(STATES), is_rep_g1: probs(STATES), is_rep_g2: probs(STATES), is_rep0_long: probs(STATES << MAX_POS_BITS), pos_slot: probs(LEN_TO_POS_STATES * 64), pos_special: probs(1 + FULL_DISTANCES as usize - END_POS_MODEL_INDEX as usize), pos_align: probs(1 << ALIGN_BITS), len: LenDecoder::new(), rep_len: LenDecoder::new() } }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    Limit,
    Marker,
}

#[cold]
fn unclean_start() -> Error { Error::malformed("lzma stream does not open with the zero byte every range coder writes first") }

#[cold]
fn past_dictionary(distance: u32, dictionary: u32) -> Error { Error::malformed(format!("lzma match distance {distance} exceeds the declared {dictionary} byte dictionary")) }

pub struct LzmaCore {
    props: Properties,
    model: Model,
    state: usize,
    reps: [u32; 4],
}

impl LzmaCore {
    pub fn new(props: Properties) -> Self { LzmaCore { props, model: Model::new(props), state: 0, reps: [0; 4] } }

    pub fn reset(&mut self, props: Properties) {
        self.props = props;
        self.model = Model::new(props);
        self.state = 0;
        self.reps = [0; 4];
    }

    /// Decode until `limit` bytes have been produced in all, or the end
    /// marker is met. No match may reach past `end`, the size the stream
    /// declares; `limit` is only where this call pauses.
    pub(crate) fn decode<R: Read>(&mut self, rc: &mut RangeDecoder<R>, window: &mut Window, limit: u64, end: u64) -> Result<Stop> {
        let mut hot = rc.hot();
        let outcome = self.run(&mut hot, window, limit, end);
        hot.commit();
        outcome
    }

    /// Settle a stream whose declared size has all been produced.
    ///
    /// An encoder that stops there flushes, which leaves the decoder at rest.
    /// One that writes an end marker as well, as the LZMA SDK does when asked
    /// to, leaves exactly that marker to read. Anything else means the size
    /// in the header is not the size of what was encoded.
    pub(crate) fn close<R: Read>(&mut self, rc: &mut RangeDecoder<R>, window: &mut Window) -> Result<()> {
        if rc.is_starved() {
            return Err(rc.starvation());
        }
        if rc.is_settled() {
            return Ok(());
        }

        let size = window.total();
        match self.decode(rc, window, size + 1, size)? {
            Stop::Marker => Ok(()),
            Stop::Limit => Err(Error::malformed("lzma stream carries more data than the size it declares")),
        }
    }

    fn run<R: Read>(&mut self, rc: &mut Hot<'_, R>, window: &mut Window, limit: u64, end: u64) -> Result<Stop> {
        while window.total() < limit {
            if rc.is_starved() {
                return Err(rc.starvation());
            }
            let pos_state = (window.total() as usize) & ((1 << self.props.pb) - 1);
            let match_index = (self.state << MAX_POS_BITS) + pos_state;

            if rc.bit(&mut self.model.is_match[match_index]) == 0 {
                self.literal(rc, window)?;
                continue;
            }

            let len;
            if rc.bit(&mut self.model.is_rep[self.state]) != 0 {
                if window.is_empty() {
                    return Err(Error::malformed("lzma stream repeats a distance before producing anything"));
                }

                if rc.bit(&mut self.model.is_rep_g0[self.state]) == 0 {
                    if rc.bit(&mut self.model.is_rep0_long[match_index]) == 0 {
                        let byte = window.back(self.reps[0] + 1)?;
                        window.push(byte);
                        self.state = if self.state < 7 { 9 } else { 11 };
                        continue;
                    }
                } else if rc.bit(&mut self.model.is_rep_g1[self.state]) == 0 {
                    self.reps.swap(0, 1);
                } else {
                    let picked = if rc.bit(&mut self.model.is_rep_g2[self.state]) == 0 {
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

                len = self.model.rep_len.decode(rc, pos_state);
                self.state = if self.state < 7 { 8 } else { 11 };
            } else {
                self.reps[3] = self.reps[2];
                self.reps[2] = self.reps[1];
                self.reps[1] = self.reps[0];

                len = self.model.len.decode(rc, pos_state);
                self.state = if self.state < 7 { 7 } else { 10 };

                let distance = self.distance(rc, len);
                if distance == END_MARKER {
                    if rc.is_starved() {
                        return Err(rc.starvation());
                    }
                    if !rc.is_settled() {
                        return Err(Error::malformed("lzma end marker is not where the encoded data ends"));
                    }
                    return Ok(Stop::Marker);
                }
                if distance >= self.props.dict_size {
                    return Err(past_dictionary(distance, self.props.dict_size));
                }
                self.reps[0] = distance;
            }

            let len = len + MATCH_MIN_LEN;
            if len as u64 > end - window.total() {
                return Err(Error::malformed("lzma match runs past the size the stream declares"));
            }
            window.copy_match(self.reps[0] + 1, len)?;
        }

        if rc.is_starved() {
            return Err(rc.starvation());
        }
        Ok(Stop::Limit)
    }

    #[inline(always)]
    fn literal<R: Read>(&mut self, rc: &mut Hot<'_, R>, window: &mut Window) -> Result<()> {
        let previous = window.last();
        let low_bits = (window.total() as u32) & ((1 << self.props.lp) - 1);
        let context = ((low_bits << self.props.lc) + (previous as u32 >> (8 - self.props.lc))) as usize;

        let matched = if self.state >= 7 { Some(window.back(self.reps[0] + 1)?) } else { None };

        let table = &mut self.model.literal[0x300 * context..0x300 * (context + 1)];
        let mut symbol = 1u32;

        match matched {
            Some(byte) => {
                let mut match_byte = byte as u32;
                let mut offs = 0x100u32;
                for _ in 0..8 {
                    match_byte <<= 1;
                    let chosen = offs;
                    offs &= match_byte;
                    let bit = rc.bit_fed(&mut table[(offs + chosen + symbol) as usize]);
                    symbol = (symbol << 1) | bit;
                    offs ^= chosen & 0u32.wrapping_sub(bit ^ 1);
                }
            }
            None => {
                for _ in 0..8 {
                    symbol = (symbol << 1) | rc.bit_fed(&mut table[symbol as usize]);
                }
            }
        }

        window.push(symbol as u8);
        self.state = if self.state < 4 {
            0
        } else if self.state < 10 {
            self.state - 3
        } else {
            self.state - 6
        };
        Ok(())
    }

    #[inline(always)]
    fn distance<R: Read>(&mut self, rc: &mut Hot<'_, R>, len: u32) -> u32 {
        let len_state = (len as usize).min(LEN_TO_POS_STATES - 1);
        let slot = rc.tree::<6>(&mut self.model.pos_slot[len_state * 64..len_state * 64 + 64]);

        if slot < 4 {
            return slot;
        }

        let direct_bits = (slot >> 1) - 1;
        let mut dist = (2 | (slot & 1)) << direct_bits;

        if slot < END_POS_MODEL_INDEX {
            let base = (dist - slot) as usize;
            let special = &mut self.model.pos_special[base..];
            dist += match direct_bits {
                1 => rc.tree_reverse::<1>(special),
                2 => rc.tree_reverse::<2>(special),
                3 => rc.tree_reverse::<3>(special),
                4 => rc.tree_reverse::<4>(special),
                _ => rc.tree_reverse::<5>(special),
            };
        } else {
            dist += rc.direct_bits(direct_bits - ALIGN_BITS) << ALIGN_BITS;
            dist += rc.tree_reverse::<ALIGN_BITS>(&mut self.model.pos_align);
        }

        dist
    }
}

pub struct LzmaDecoder<R> {
    rc: RangeDecoder<R>,
    core: LzmaCore,
    window: Window,
    expected: Option<u64>,
    finished: bool,
    failed: bool,
}

impl<R: Read> LzmaDecoder<R> {
    pub fn consumed(&self) -> usize { self.rc.consumed() }

    pub fn into_parts(self) -> (R, Vec<u8>) { self.rc.into_parts() }

    pub fn new(inner: R, props: Properties, expected: Option<u64>) -> Result<Self> {
        let rc = RangeDecoder::new(inner)?;
        if !rc.starts_clean() {
            return Err(unclean_start());
        }
        Ok(LzmaDecoder { rc, core: LzmaCore::new(props), window: Window::new(props.dict_size as usize), expected, finished: false, failed: false })
    }

    fn step(&mut self) -> Result<()> {
        let produced = self.window.total();
        let limit = match self.expected {
            Some(want) if produced >= want => {
                self.core.close(&mut self.rc, &mut self.window)?;
                self.finished = true;
                return Ok(());
            }
            Some(want) => want.min(produced + OUT_CHUNK as u64),
            None => produced + OUT_CHUNK as u64,
        };

        if self.core.decode(&mut self.rc, &mut self.window, limit, self.expected.unwrap_or(u64::MAX))? == Stop::Marker {
            if let Some(want) = self.expected
                && self.window.total() != want
            {
                return Err(Error::malformed(format!("lzma stream ends after {} bytes, short of the {want} it declares", self.window.total())));
            }
            self.finished = true;
        }
        Ok(())
    }

    /// The dictionary the stream declares, in bytes.
    ///
    /// Nothing is set aside for it up front: the window grows with what is
    /// decoded, so this is the most the decoder will come to hold, not what it
    /// holds now.
    pub fn dictionary_size(&self) -> u32 { self.core.props.dict_size }
}

impl<R: Read> Read for LzmaDecoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        if self.failed {
            return Err(Error::malformed("the lzma stream already failed and cannot be read further").into());
        }

        while self.window.pending() == 0 && !self.finished {
            self.window.drain();
            if let Err(error) = self.step() {
                self.failed = true;
                return Err(error.into());
            }
        }

        Ok(self.window.take(buf))
    }
}
