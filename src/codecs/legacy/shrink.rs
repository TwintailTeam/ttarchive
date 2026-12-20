use std::io::{self, Read};

use crate::codecs::legacy::bits::BitReader;
use crate::utils::error::Error;

const MIN_CODE_BITS: u32 = 9;
const MAX_CODE_BITS: u32 = 13;
const TABLE_SIZE: usize = 1 << MAX_CODE_BITS;
const ESCAPE: u16 = 256;
const FIRST_FREE: usize = 257;

const FREE: u16 = u16::MAX;
const ROOT: u16 = u16::MAX - 1;

/// Room for the longest string the table can hold and one byte more.
const PIECE: usize = TABLE_SIZE + 2;

struct Table {
    parent: Box<[u16; TABLE_SIZE]>,
    value: Box<[u8; TABLE_SIZE]>,
    is_prefix: Box<[bool; TABLE_SIZE]>,
    next: usize,
}

impl Table {
    fn new() -> Self {
        let mut parent = Box::new([FREE; TABLE_SIZE]);
        let mut value = Box::new([0u8; TABLE_SIZE]);
        for (code, slot) in parent.iter_mut().enumerate().take(256) {
            *slot = ROOT;
            value[code] = code as u8;
        }
        parent[ESCAPE as usize] = ROOT;
        Table { parent, value, is_prefix: Box::new([false; TABLE_SIZE]), next: FIRST_FREE }
    }

    /// Give the lowest free code to the string of `parent` with `value` after
    /// it. A table with no free code is left as it is: APPNOTE lets a writer
    /// clear whenever it likes and does not say it must, so one that never
    /// does goes on with the strings it has. unzip and 7-Zip call that a
    /// data error.
    fn allocate(&mut self, parent: u16, value: u8) {
        while self.next < TABLE_SIZE && self.parent[self.next] != FREE {
            self.next += 1;
        }
        if self.next < TABLE_SIZE {
            self.parent[self.next] = parent;
            self.value[self.next] = value;
            self.next += 1;
        }
    }

    fn partial_clear(&mut self) {
        self.is_prefix.fill(false);
        for &parent in &self.parent[FIRST_FREE..TABLE_SIZE] {
            if parent != FREE && parent != ROOT {
                self.is_prefix[parent as usize] = true;
            }
        }

        for code in FIRST_FREE..TABLE_SIZE {
            if !self.is_prefix[code] {
                self.parent[code] = FREE;
            }
        }
        self.next = FIRST_FREE;
    }

    /// Write the string `code` stands for so that it ends just before `end`
    /// in `out`, and return where it starts.
    ///
    /// A string is found last byte first, each code naming the byte it adds
    /// to its parent's string, so it is written backwards from its end. The
    /// longest a table can hold is shorter than `out`; one that will not fit
    /// goes round in a circle.
    fn expand(&self, code: u16, out: &mut [u8; PIECE], end: usize) -> io::Result<usize> {
        let mut at = end;
        let mut current = code as usize;

        while at > 0 {
            let parent = self.parent[current];
            if parent == FREE {
                return Err(Error::malformed("shrink code refers to an empty table slot").into());
            }
            at -= 1;
            out[at] = self.value[current];
            if parent == ROOT {
                return Ok(at);
            }
            current = parent as usize;
        }

        Err(Error::malformed("shrink dictionary contains a cycle").into())
    }
}

/// Shrink, decoded a code at a time: the table of 8,192 strings and the one
/// string being handed out are all it holds.
pub(crate) struct Decoder<R> {
    pub(crate) bits: BitReader<R>,
    table: Table,
    code_bits: u32,
    previous: Option<u16>,
    /// The string of the code decoded last, which ends where this does, and
    /// where the part of it that has not gone out yet begins.
    piece: Box<[u8; PIECE]>,
    from: usize,
    ended: bool,
}

impl<R: Read> Decoder<R> {
    pub(crate) fn new(input: R) -> Self { Decoder { bits: BitReader::new(input), table: Table::new(), code_bits: MIN_CODE_BITS, previous: None, piece: Box::new([0u8; PIECE]), from: PIECE, ended: false } }

    /// Decode into `buf` until it is full or the stream has no more codes.
    pub(crate) fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut filled = 0usize;

        loop {
            if self.from < PIECE {
                let count = (PIECE - self.from).min(buf.len() - filled);
                if count <= 8 {
                    // Most strings are a few bytes, less than a call to copy them costs.
                    for (slot, &byte) in buf[filled..filled + count].iter_mut().zip(&self.piece[self.from..self.from + count]) {
                        *slot = byte;
                    }
                } else {
                    buf[filled..filled + count].copy_from_slice(&self.piece[self.from..self.from + count]);
                }
                self.from += count;
                filled += count;
            }
            if filled == buf.len() || self.ended {
                return Ok(filled);
            }

            let Some(raw) = self.bits.bits(self.code_bits)? else {
                self.ended = true;
                continue;
            };
            let code = raw as u16;

            let Some(previous) = self.previous else {
                if code >= 256 {
                    return Err(Error::malformed("shrink stream does not begin with a literal").into());
                }
                self.previous = Some(code);
                self.piece[PIECE - 1] = code as u8;
                self.from = PIECE - 1;
                continue;
            };

            if code == ESCAPE {
                match self.bits.bits(self.code_bits)? {
                    Some(1) => {
                        if self.code_bits == MAX_CODE_BITS {
                            return Err(Error::malformed("shrink stream widens codes past 13 bits").into());
                        }
                        self.code_bits += 1;
                    }
                    Some(2) => self.table.partial_clear(),
                    Some(other) => return Err(Error::malformed(format!("unknown shrink control code {other}")).into()),
                    None => self.ended = true,
                }
                continue;
            }

            // A code the table does not have yet is the one about to be
            // added: the last string again, and its own first byte after it.
            self.from = if self.table.parent[code as usize] == FREE {
                let from = self.table.expand(previous, &mut self.piece, PIECE - 1)?;
                self.piece[PIECE - 1] = self.piece[from];
                from
            } else {
                self.table.expand(code, &mut self.piece, PIECE)?
            };

            self.table.allocate(previous, self.piece[self.from]);
            self.previous = Some(code);
        }
    }
}
