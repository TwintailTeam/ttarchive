use crate::codecs::zstd::bits::BackwardBits;
use crate::codecs::zstd::fse::{self, State};
use crate::utils::error::{Error, Result};

const MAX_BITS: u32 = 11;
const SYMBOLS: usize = 256;
const MAX_WEIGHTS: usize = SYMBOLS - 1;

pub(crate) struct Table {
    entries: Vec<u16>,
    max_bits: u32,
}

impl Table {
    fn from_weights(weights: &[u8]) -> Result<Self> {
        // A weight is a code length counted from the far end, so none can
        // pass the longest code. An FSE-coded description can name any value
        // up to 255, which would not even fit the sum below.
        if let Some(&weight) = weights.iter().find(|&&w| u32::from(w) > MAX_BITS) {
            return Err(Error::malformed(format!("zstd huffman weight {weight} exceeds the {MAX_BITS} the format allows")));
        }

        let total: u32 = weights.iter().map(|&w| if w > 0 { 1u32 << (w - 1) } else { 0 }).sum();
        if total == 0 {
            return Err(Error::malformed("zstd huffman table has no symbols"));
        }

        let max_bits = u32::BITS - total.leading_zeros();
        let size = 1u32 << max_bits;
        let gap = size - total;
        if !gap.is_power_of_two() {
            return Err(Error::malformed("zstd huffman weights leave a gap that is not one symbol's worth"));
        }

        let mut weights = weights.to_vec();
        weights.push((u32::BITS - gap.leading_zeros()) as u8);

        if weights.iter().filter(|&&w| w == 1).count() < 2 {
            return Err(Error::malformed("zstd huffman weights give no two symbols the longest code"));
        }

        Self::from_complete(&weights)
    }

    fn from_complete(weights: &[u8]) -> Result<Self> {
        let total: u32 = weights.iter().map(|&w| if w > 0 { 1u32 << (w - 1) } else { 0 }).sum();
        if total == 0 || !total.is_power_of_two() {
            return Err(Error::malformed("zstd huffman weights do not add up to a whole table"));
        }

        let max_bits = total.trailing_zeros();
        let size = total;
        let weights = weights.to_vec();

        if max_bits > MAX_BITS {
            return Err(Error::malformed(format!("zstd huffman code of {max_bits} bits exceeds the 11 allowed")));
        }

        let mut entries = vec![0u16; size as usize];

        let heaviest = weights.iter().copied().max().unwrap_or(0);
        let mut position = 0usize;
        for weight in 1..=heaviest {
            let length = max_bits + 1 - weight as u32;
            let run = 1usize << (weight - 1);
            for (symbol, &w) in weights.iter().enumerate() {
                if w != weight {
                    continue;
                }
                if position + run > entries.len() {
                    return Err(Error::malformed("zstd huffman weights overflow the table"));
                }
                let packed = symbol as u16 | ((length as u16) << 8);
                for slot in &mut entries[position..position + run] {
                    *slot = packed;
                }
                position += run;
            }
        }

        if position != entries.len() {
            return Err(Error::malformed("zstd huffman weights do not fill the table"));
        }

        Ok(Table { entries, max_bits })
    }

    pub(crate) fn parse(data: &[u8]) -> Result<(Self, usize)> {
        let header = *data.first().ok_or_else(|| Error::malformed("zstd huffman description is empty"))?;

        if header >= 128 {
            let count = header as usize - 127;
            let bytes = count.div_ceil(2);
            if data.len() < 1 + bytes {
                return Err(Error::malformed("zstd huffman weights run past the section"));
            }
            let mut weights = Vec::with_capacity(count);
            for i in 0..count {
                let byte = data[1 + i / 2];
                weights.push(if i % 2 == 0 { byte >> 4 } else { byte & 0x0f });
            }
            return Ok((Table::from_weights(&weights)?, 1 + bytes));
        }

        let size = header as usize;
        if data.len() < 1 + size {
            return Err(Error::malformed("zstd huffman weight stream runs past the section"));
        }
        let body = &data[1..1 + size];

        let (table, used) = fse::Table::parse(body, fse::MAX_WEIGHT_TABLE_LOG, 255)?;
        let mut bits = BackwardBits::new(&body[used..])?;

        let mut even = State::new(&table, &mut bits);
        let mut odd = State::new(&table, &mut bits);
        if bits.is_exhausted() {
            return Err(Error::malformed("zstd huffman weight stream is too short to start its two states"));
        }

        let mut weights = Vec::with_capacity(SYMBOLS);
        loop {
            if weights.len() + 2 > MAX_WEIGHTS {
                return Err(Error::malformed("zstd huffman description describes more than 256 symbols"));
            }

            weights.push(even.symbol(&table));
            even.advance(&table, &mut bits);
            if bits.is_exhausted() {
                weights.push(odd.symbol(&table));
                break;
            }

            if weights.len() + 2 > MAX_WEIGHTS {
                return Err(Error::malformed("zstd huffman description describes more than 256 symbols"));
            }

            weights.push(odd.symbol(&table));
            odd.advance(&table, &mut bits);
            if bits.is_exhausted() {
                weights.push(even.symbol(&table));
                break;
            }
        }

        Ok((Table::from_weights(&weights)?, 1 + size))
    }

    pub(crate) fn decoder(&self) -> Decoder<'_> { Decoder { entries: &self.entries[..1usize << self.max_bits], max_bits: self.max_bits } }

    pub(crate) fn decode_into(&self, bits: &mut BackwardBits<'_>, out: &mut [u8]) {
        let decoder = self.decoder();
        for slot in out.iter_mut() {
            *slot = decoder.next(bits);
        }
    }
}

pub(crate) struct Decoder<'a> {
    entries: &'a [u16],
    max_bits: u32,
}

impl Decoder<'_> {
    #[inline(always)]
    pub(crate) fn next(&self, bits: &mut BackwardBits<'_>) -> u8 {
        let entry = self.entries[bits.peek(self.max_bits) as usize];
        bits.consume((entry >> 8) as u32);
        entry as u8
    }
}
