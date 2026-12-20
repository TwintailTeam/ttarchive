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

    fn symbol_at(&self, slot: usize) -> u8 { self.entries[slot] as u8 }

    fn length_at(&self, slot: usize) -> u8 { (self.entries[slot] >> 8) as u8 }

    fn slots(&self) -> usize { self.entries.len() }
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

pub(crate) const MAX_DIRECT_SYMBOLS: usize = 129;

impl Table {
    pub(crate) fn build(freqs: &[u32; SYMBOLS]) -> Option<Vec<u8>> {
        let highest = freqs.iter().rposition(|&f| f > 0)?;
        if highest >= MAX_DIRECT_SYMBOLS {
            return None;
        }

        let used = freqs.iter().filter(|&&f| f > 0).count();
        if used < 2 {
            return None;
        }

        let lengths = crate::codecs::lengths::assign_lengths(&freqs[..=highest], MAX_BITS as usize);
        let longest = *lengths.iter().max()? as u32;

        let weights: Vec<u8> = lengths.iter().map(|&len| if len == 0 { 0 } else { (longest + 1 - len as u32) as u8 }).collect();

        Some(weights)
    }

    pub(crate) fn codes(weights: &[u8]) -> Result<Vec<(u16, u8)>> {
        let table = Table::from_complete(weights)?;

        let mut codes = vec![(0u16, 0u8); SYMBOLS];
        let mut next = vec![0u32; (table.max_bits + 2) as usize];

        let mut counts = vec![0u32; (table.max_bits + 2) as usize];
        for slot in 0..table.slots() {
            if slot == 0 || table.symbol_at(slot) != table.symbol_at(slot - 1) {
                counts[table.length_at(slot) as usize] += 1;
            }
        }

        let mut code = 0u32;
        for length in (1..=table.max_bits).rev() {
            next[length as usize] = code;
            code = (code + counts[length as usize]) >> 1;
        }

        let mut seen = vec![false; SYMBOLS];
        for slot in 0..table.slots() {
            let symbol = table.symbol_at(slot) as usize;
            let length = table.length_at(slot);
            if seen[symbol] || length == 0 {
                continue;
            }
            seen[symbol] = true;
            codes[symbol] = (next[length as usize] as u16, length);
            next[length as usize] += 1;
        }

        Ok(codes)
    }

    pub(crate) fn describe(weights: &[u8]) -> Vec<u8> {
        let count = weights.len() - 1;
        let mut out = Vec::with_capacity(2 + count / 2);
        out.push((127 + count) as u8);

        for pair in weights[..count].chunks(2) {
            let high = pair[0] << 4;
            let low = pair.get(1).copied().unwrap_or(0);
            out.push(high | low);
        }

        out
    }
}
