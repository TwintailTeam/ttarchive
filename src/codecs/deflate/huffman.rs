use crate::utils::error::{Error, Result};

pub(crate) const FAST_BITS: u32 = 10;

pub(crate) const MAX_BITS: usize = 15;

type Entry = u16;

const SYMBOL_MASK: u16 = 0x0FFF;

#[inline]
const fn entry(symbol: u16, length: u8) -> Entry { ((length as u16) << 12) | (symbol & SYMBOL_MASK) }

#[derive(Debug, Clone)]
pub(crate) struct Decoder {
    fast: Box<[Entry]>,
    counts: [u16; MAX_BITS + 1],
    symbols: Box<[u16]>,
    complete: bool,
}

impl Decoder {
    pub(crate) fn new(lengths: &[u8]) -> Result<Self> {
        let mut counts = [0u16; MAX_BITS + 1];
        for &l in lengths {
            if l as usize > MAX_BITS {
                return Err(Error::malformed(format!("huffman code length {l} exceeds 15")));
            }
            counts[l as usize] += 1;
        }
        counts[0] = 0;

        let mut left = 1i32;
        for &count in &counts[1..=MAX_BITS] {
            left <<= 1;
            left -= count as i32;
            if left < 0 {
                return Err(Error::malformed("over-subscribed huffman code table"));
            }
        }

        // An incomplete set is legal in exactly two shapes, the ones zlib
        // accepts: no codes at all, which a block of nothing but literals
        // uses for its distances, and a single code of one bit. Using a code
        // the table does not have is caught when it is decoded.
        let total_codes: u32 = counts[1..=MAX_BITS].iter().map(|&c| c as u32).sum();
        let lone_bit = total_codes == 1 && counts[1] == 1;
        if left > 0 && total_codes != 0 && !lone_bit {
            return Err(Error::malformed("incomplete huffman code table"));
        }

        let mut offsets = [0u16; MAX_BITS + 2];
        for (len, &count) in counts.iter().enumerate().take(MAX_BITS + 1).skip(1) {
            offsets[len + 1] = offsets[len] + count;
        }

        let total = offsets[MAX_BITS + 1] as usize;
        let mut symbols = vec![0u16; total].into_boxed_slice();
        let mut next = offsets;
        for (sym, &l) in lengths.iter().enumerate() {
            if l != 0 {
                symbols[next[l as usize] as usize] = sym as u16;
                next[l as usize] += 1;
            }
        }

        let mut fast = vec![0 as Entry; 1 << FAST_BITS].into_boxed_slice();
        let mut code = 0u32;
        let mut index = 0usize;
        for (len, &at_len) in counts.iter().enumerate().take(MAX_BITS + 1).skip(1) {
            let count = at_len as usize;
            if len as u32 <= FAST_BITS {
                for i in 0..count {
                    let sym = symbols[index + i];
                    let reversed = reverse_bits(code + i as u32, len as u32);
                    let e = entry(sym, len as u8);
                    let stride = 1usize << len;
                    let mut slot = reversed as usize;
                    while slot < fast.len() {
                        fast[slot] = e;
                        slot += stride;
                    }
                }
            }
            index += count;
            code = (code + count as u32) << 1;
        }

        Ok(Decoder { fast, counts, symbols, complete: left == 0 })
    }

    /// Whether every bit pattern decodes to a symbol.
    pub(crate) fn is_complete(&self) -> bool { self.complete }

    #[inline]
    pub(crate) fn decode(&self, bits: u64) -> Result<(u16, u32)> {
        let e = self.fast[(bits & ((1 << FAST_BITS) - 1)) as usize];
        if e != 0 {
            return Ok((e & SYMBOL_MASK, (e >> 12) as u32));
        }
        self.decode_slow(bits)
    }

    #[cold]
    fn decode_slow(&self, bits: u64) -> Result<(u16, u32)> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;

        for len in 1..=MAX_BITS {
            code |= ((bits >> (len - 1)) & 1) as i32;
            let count = self.counts[len] as i32;
            if code - first < count {
                let sym = self.symbols[(index + (code - first)) as usize];
                return Ok((sym, len as u32));
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }

        Err(Error::malformed("invalid huffman code"))
    }
}

#[inline]
fn reverse_bits(v: u32, n: u32) -> u32 { v.reverse_bits() >> (32 - n) }

pub(crate) const fn fixed_literal_lengths() -> [u8; 288] {
    let mut l = [8u8; 288];
    let mut i = 144;
    while i < 256 {
        l[i] = 9;
        i += 1;
    }
    while i < 280 {
        l[i] = 7;
        i += 1;
    }
    l
}

pub(crate) const fn fixed_distance_lengths() -> [u8; 32] { [5u8; 32] }
