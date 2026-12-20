use std::io::{self, Read};

use crate::codecs::legacy::bits::BitReader;
use crate::utils::error::Error;

pub(crate) const FLAG_LARGE_DICTIONARY: u16 = 1 << 1;
pub(crate) const FLAG_LITERAL_TREE: u16 = 1 << 2;

const MAX_CODE_BITS: u32 = 16;

/// The furthest back a distance reaches with the larger dictionary: six high
/// bits and seven low ones, plus one.
const WINDOW: usize = 8192;

/// A Shannon-Fano tree as a table: every 16 bits the stream could show next
/// lead to the symbol whose code they begin with, and that code's length.
struct Tree {
    /// `symbol | length << 8`, or 0 where no code matches.
    lookup: Box<[u16]>,
}

impl Tree {
    fn read<R: Read>(bits: &mut BitReader<R>, symbols: usize) -> io::Result<Self> {
        let Some(count) = bits.bits(8)? else { return Err(Error::malformed("implode tree has no length byte").into()) };
        let mut lengths = Vec::with_capacity(symbols);

        for _ in 0..count + 1 {
            let Some(byte) = bits.bits(8)? else { return Err(Error::malformed("implode tree runs past the end of the entry").into()) };
            let run = (byte >> 4) as usize + 1;
            let length = (byte & 0x0f) as u8 + 1;
            for _ in 0..run {
                if lengths.len() == symbols {
                    return Err(Error::malformed("implode tree describes more symbols than the alphabet holds").into());
                }
                lengths.push(length);
            }
        }

        if lengths.len() != symbols {
            return Err(Error::malformed(format!("implode tree describes {} of {symbols} symbols", lengths.len())).into());
        }

        Ok(Tree::from_lengths(&lengths))
    }

    fn from_lengths(lengths: &[u8]) -> Self {
        let mut order: Vec<usize> = (0..lengths.len()).collect();
        order.sort_by_key(|&symbol| (lengths[symbol], symbol));

        let mut codes = vec![0u16; lengths.len()];
        let mut code = 0u32;
        let mut increment = 0u32;
        let mut previous_length = 0u8;

        for &symbol in order.iter().rev() {
            code += increment;
            if lengths[symbol] != previous_length {
                previous_length = lengths[symbol];
                increment = 1 << (16 - previous_length as u32);
            }
            let length = lengths[symbol] as u32;
            codes[symbol] = reverse_bits(code >> (16 - length), length) as u16;
        }

        // Shortest codes first, and among equals the lowest symbol: where a
        // malformed tree gives two symbols the same code, or one a code that
        // begins with another's, that is the one a bit-by-bit search finds.
        // A slot already taken means a code this one begins with got there
        // first, and then it holds every slot this one would fill.
        let mut lookup = vec![0u16; 1 << MAX_CODE_BITS].into_boxed_slice();
        for &symbol in &order {
            let length = lengths[symbol] as usize;
            let first = codes[symbol] as usize;
            if lookup[first] != 0 {
                continue;
            }
            let entry = symbol as u16 | (length as u16) << 8;
            for slot in lookup[first..].iter_mut().step_by(1 << length) {
                *slot = entry;
            }
        }

        Tree { lookup }
    }

    /// The next symbol, or `None` where the bits are no symbol's code or the
    /// stream ends inside one.
    #[inline]
    fn decode<R: Read>(&self, bits: &mut BitReader<R>) -> io::Result<Option<usize>> {
        let (ahead, have) = bits.peek(MAX_CODE_BITS)?;
        let entry = self.lookup[ahead as usize];
        let length = (entry >> 8) as u32;
        if entry == 0 || length > have {
            return Ok(None);
        }
        bits.skip(length);
        Ok(Some((entry & 0xff) as usize))
    }
}

struct Trees {
    literals: Option<Tree>,
    lengths: Tree,
    distances: Tree,
}

/// Implode, decoded as it is read: its two or three trees, the last 8 KiB of
/// output for matches to copy from, and the match being copied are all it
/// holds.
pub(crate) struct Decoder<R> {
    pub(crate) bits: BitReader<R>,
    literal_tree: bool,
    distance_low_bits: u32,
    min_length: usize,
    trees: Option<Trees>,
    /// The last of what earlier calls decoded, and how much that was in all.
    window: Box<[u8; WINDOW]>,
    written: u64,
    /// A match that is partly copied: how far back it reads and what is left.
    distance: usize,
    pending: usize,
    ended: bool,
}

impl<R: Read> Decoder<R> {
    pub(crate) fn new(input: R, flags: u16) -> Self {
        let large = flags & FLAG_LARGE_DICTIONARY != 0;
        let literal_tree = flags & FLAG_LITERAL_TREE != 0;
        Decoder { bits: BitReader::new(input), literal_tree, distance_low_bits: if large { 7 } else { 6 }, min_length: if literal_tree { 3 } else { 2 }, trees: None, window: Box::new([0u8; WINDOW]), written: 0, distance: 0, pending: 0, ended: false }
    }

    fn read_trees(&mut self) -> io::Result<Trees> {
        let literals = if self.literal_tree { Some(Tree::read(&mut self.bits, 256)?) } else { None };
        let lengths = Tree::read(&mut self.bits, 64)?;
        let distances = Tree::read(&mut self.bits, 64)?;
        Ok(Trees { literals, lengths, distances })
    }

    /// Decode into `buf` until it is full or the stream gives out.
    pub(crate) fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.trees.is_none() {
            self.trees = Some(self.read_trees()?);
        }

        let filled = self.decode(buf)?;
        self.remember(&buf[..filled]);
        Ok(filled)
    }

    /// Keep the end of what a call decoded, for the matches of the next.
    fn remember(&mut self, made: &[u8]) {
        let kept = &made[made.len().saturating_sub(WINDOW)..];
        let mut at = (self.written + (made.len() - kept.len()) as u64) as usize & (WINDOW - 1);
        for &byte in kept {
            self.window[at] = byte;
            at = (at + 1) & (WINDOW - 1);
        }
        self.written += made.len() as u64;
    }

    /// The byte `back` bytes before the first of this call. PKZIP's sliding
    /// window started out full of zeros, so a match that reaches back past
    /// the first byte of all copies zeros from there. unzip and 7-Zip do the
    /// same.
    #[inline]
    fn earlier(&self, back: usize) -> u8 { if back as u64 > self.written { 0 } else { self.window[(self.written - back as u64) as usize & (WINDOW - 1)] } }

    /// Literals, and matches in what has been decoded. A match reads from
    /// `buf` as far back as this call has got, and from the window before
    /// that.
    fn decode(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut filled = 0usize;
        loop {
            if self.pending > 0 {
                let count = self.pending.min(buf.len() - filled);
                let distance = self.distance;
                if distance <= filled {
                    for at in filled..filled + count {
                        buf[at] = buf[at - distance];
                    }
                } else {
                    for at in filled..filled + count {
                        buf[at] = if distance <= at { buf[at - distance] } else { self.earlier(distance - at) };
                    }
                }
                filled += count;
                self.pending -= count;
            }
            if filled == buf.len() || self.ended {
                return Ok(filled);
            }

            let trees = self.trees.as_ref().expect("the trees are read before the first symbol");
            let Some(is_literal) = self.bits.bit()? else {
                self.ended = true;
                continue;
            };

            if is_literal == 1 {
                let symbol = match &trees.literals {
                    Some(tree) => tree.decode(&mut self.bits)?.map(|symbol| symbol as u8),
                    None => self.bits.bits(8)?.map(|value| value as u8),
                };
                match symbol {
                    Some(byte) => {
                        buf[filled] = byte;
                        filled += 1;
                    }
                    None => self.ended = true,
                }
                continue;
            }

            let Some(low) = self.bits.bits(self.distance_low_bits)? else {
                self.ended = true;
                continue;
            };
            let Some(high) = trees.distances.decode(&mut self.bits)? else {
                self.ended = true;
                continue;
            };
            let Some(mut length) = trees.lengths.decode(&mut self.bits)? else {
                self.ended = true;
                continue;
            };
            if length == 63 {
                let Some(extra) = self.bits.bits(8)? else {
                    self.ended = true;
                    continue;
                };
                length += extra as usize;
            }

            self.distance = ((high << self.distance_low_bits) | low as usize) + 1;
            self.pending = length + self.min_length;
        }
    }
}

fn reverse_bits(value: u32, count: u32) -> u32 { value.reverse_bits() >> (32 - count) }
