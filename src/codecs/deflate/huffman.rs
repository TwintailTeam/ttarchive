use crate::utils::error::{Error, Result};

pub(crate) const MAX_BITS: usize = 15;

const MAX_SYMBOLS: usize = 288;

pub(crate) const LITERAL: u32 = 1 << 4;

pub(crate) const BASE: u32 = 1 << 5;

pub(crate) const END: u32 = 1 << 6;

const LINK: u32 = 1 << 7;

const BITS_MASK: u32 = 0xf;

#[inline]
pub(crate) const fn literal(byte: u8) -> u32 { LITERAL | (byte as u32) << 16 }

#[inline]
pub(crate) const fn base(value: u16, extra: u8) -> u32 { BASE | (extra as u32) << 8 | (value as u32) << 16 }

#[inline]
pub(crate) const fn unusable(symbol: usize) -> u32 { (symbol as u32) << 16 }

#[inline]
pub(crate) const fn value(entry: u32) -> usize { (entry >> 16) as usize }

#[inline]
pub(crate) const fn extra_bits(entry: u32) -> u32 { (entry >> 8) & 0x1f }

#[inline]
pub(crate) const fn was_assigned(entry: u32) -> bool { entry & BITS_MASK != 0 }

#[derive(Debug, Default)]
pub(crate) struct Table {
    entries: Vec<u32>,
    root_bits: u32,
}

impl Table {
    pub(crate) fn build(&mut self, lengths: &[u8], widest_root: u32, entry_for: impl Fn(usize) -> u32) -> Result<bool> {
        debug_assert!(lengths.len() <= MAX_SYMBOLS);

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

        let total_codes: u32 = counts[1..=MAX_BITS].iter().map(|&c| c as u32).sum();
        let lone_bit = total_codes == 1 && counts[1] == 1;
        if left > 0 && total_codes != 0 && !lone_bit {
            return Err(Error::malformed("incomplete huffman code table"));
        }
        let complete = left == 0;

        let longest = (1..=MAX_BITS).rev().find(|&len| counts[len] != 0).unwrap_or(0);
        let root = (longest as u32).clamp(1, widest_root);

        let mut offsets = [0u16; MAX_BITS + 2];
        for len in 1..=MAX_BITS {
            offsets[len + 1] = offsets[len] + counts[len];
        }
        let mut sorted = [0u16; MAX_SYMBOLS];
        let mut next = offsets;
        for (symbol, &l) in lengths.iter().enumerate() {
            if l != 0 {
                sorted[next[l as usize] as usize] = symbol as u16;
                next[l as usize] += 1;
            }
        }

        if !complete {
            self.entries.clear();
        }
        self.entries.resize(1 << root, 0);
        self.root_bits = root;

        let mut code = 0u32;
        let mut index = 0usize;
        for (len, &count) in counts.iter().enumerate().take(root as usize + 1).skip(1) {
            for _ in 0..count {
                let entry = entry_for(sorted[index] as usize) | len as u32;
                let mut slot = (code.reverse_bits() >> (32 - len)) as usize;
                while slot < 1 << root {
                    self.entries[slot] = entry;
                    slot += 1 << len;
                }
                code += 1;
                index += 1;
            }
            code <<= 1;
        }

        let mut remaining = counts;
        let mut len = root as usize + 1;
        let mut open: Option<(u32, usize, u32)> = None;
        while len <= longest {
            if remaining[len] == 0 {
                len += 1;
                code <<= 1;
                continue;
            }

            let below = len as u32 - root;
            let prefix = code >> below;
            let (start, bits) = match open {
                Some((opened, start, bits)) if opened == prefix => (start, bits),
                _ => {
                    let mut bits = below;
                    let mut room = 1i32 << bits;
                    while ((root + bits) as usize) < longest {
                        room -= remaining[(root + bits) as usize] as i32;
                        if room <= 0 {
                            break;
                        }
                        bits += 1;
                        room <<= 1;
                    }

                    let start = self.entries.len();
                    self.entries.resize(start + (1 << bits), 0);
                    self.entries[(prefix.reverse_bits() >> (32 - root)) as usize] = LINK | bits | (start as u32) << 16;
                    open = Some((prefix, start, bits));
                    (start, bits)
                }
            };

            let entry = entry_for(sorted[index] as usize) | below;
            let mut slot = ((code & ((1 << below) - 1)).reverse_bits() >> (32 - below)) as usize;
            while slot < 1 << bits {
                self.entries[start + slot] = entry;
                slot += 1 << below;
            }
            code += 1;
            index += 1;
            remaining[len] -= 1;
        }

        Ok(complete)
    }

    #[inline(always)]
    pub(crate) fn lookup(&self, bits: u64) -> (u32, u32) {
        let entry = self.entries[bits as usize & ((1usize << self.root_bits) - 1)];
        if entry & LINK == 0 {
            return (entry, entry & BITS_MASK);
        }

        let within = (bits >> self.root_bits) as usize & ((1usize << (entry & BITS_MASK)) - 1);
        let entry = self.entries[value(entry) + within];
        (entry, self.root_bits + (entry & BITS_MASK))
    }
}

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
