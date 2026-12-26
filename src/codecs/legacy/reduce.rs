use std::io::{self, Read};

use crate::codecs::legacy::bits::BitReader;
use crate::utils::error::Error;

const ESCAPE: u8 = 0x90;

const LENGTH_MASK: [u8; 5] = [0, 0x7f, 0x3f, 0x1f, 0x0f];
const DISTANCE_SHIFT: [u32; 5] = [0, 7, 6, 5, 4];
const DISTANCE_MASK: [u32; 5] = [0, 0x01, 0x03, 0x07, 0x0f];

const WINDOW: usize = 4096;

const SET_MAX: usize = 32;

const AHEAD: usize = 4096;

fn index_bits(set_size: usize) -> u32 {
    match set_size {
        0 => 0,
        1 => 1,
        n => (usize::BITS - (n - 1).leading_zeros()).max(1),
    }
}

struct Followers {
    sets: Box<[[u8; SET_MAX]; 256]>,
    sizes: [u8; 256],
    widths: [u8; 256],
}

enum Stage {
    Running,
    Ended,
    Failed(io::Error),
}

pub(crate) struct Decoder<R> {
    pub(crate) bits: BitReader<R>,
    factor: usize,
    followers: Option<Followers>,
    last: u8,
    stage: Stage,
    ahead: Box<[u8; AHEAD]>,
    ahead_pos: usize,
    ahead_len: usize,
    window: Box<[u8; WINDOW]>,
    written: u64,
    distance: usize,
    pending: usize,
    ended: bool,
}

impl<R: Read> Decoder<R> {
    pub(crate) fn new(input: R, method: u16) -> crate::utils::error::Result<Self> {
        let factor = match method {
            2..=5 => (method - 1) as usize,
            other => return Err(Error::malformed(format!("method {other} is not one of the reduce methods"))),
        };
        Ok(Decoder { bits: BitReader::new(input), factor, followers: None, last: 0, stage: Stage::Running, ahead: Box::new([0u8; AHEAD]), ahead_pos: 0, ahead_len: 0, window: Box::new([0u8; WINDOW]), written: 0, distance: 0, pending: 0, ended: false })
    }

    fn read_followers(&mut self) -> io::Result<Followers> {
        let mut followers = Followers { sets: Box::new([[0u8; SET_MAX]; 256]), sizes: [0u8; 256], widths: [0u8; 256] };
        for value in (0..256).rev() {
            let count = self.bits.need(6, "a reduce follower set size")? as usize;
            if count > SET_MAX {
                return Err(Error::malformed(format!("reduce follower set of {count} entries; 32 is the maximum")).into());
            }
            for slot in &mut followers.sets[value][..count] {
                *slot = self.bits.need(8, "a reduce follower")? as u8;
            }
            followers.sizes[value] = count as u8;
            followers.widths[value] = index_bits(count) as u8;
        }
        Ok(followers)
    }

    fn unpack(&mut self) {
        let followers = self.followers.as_ref().expect("the follower sets are read before the first byte");
        let mut last = self.last;
        let mut len = 0usize;

        let stopped = loop {
            if len == AHEAD {
                break Stage::Running;
            }

            let (bits, have) = match self.bits.peek(9) {
                Ok(seen) => seen,
                Err(error) => break Stage::Failed(error),
            };
            let size = followers.sizes[last as usize] as u32;
            let (byte, used) = if size == 0 {
                (bits as u8, 8)
            } else if bits & 1 == 1 {
                ((bits >> 1) as u8, 9)
            } else {
                let width = followers.widths[last as usize] as u32;
                let index = (bits >> 1) & ((1 << width) - 1);
                if index >= size {
                    if have < 1 + width {
                        break Stage::Ended;
                    }
                    break Stage::Failed(Error::malformed("reduce follower index is outside its set").into());
                }
                (followers.sets[last as usize][index as usize], 1 + width)
            };
            if have < used {
                break Stage::Ended;
            }
            self.bits.skip(used);

            self.ahead[len] = byte;
            len += 1;
            last = byte;
        };

        self.last = last;
        self.stage = stopped;
        self.ahead_pos = 0;
        self.ahead_len = len;
    }

    #[inline]
    fn next(&mut self) -> io::Result<Option<u8>> {
        while self.ahead_pos == self.ahead_len {
            match std::mem::replace(&mut self.stage, Stage::Ended) {
                Stage::Running => self.unpack(),
                Stage::Ended => return Ok(None),
                Stage::Failed(error) => return Err(error),
            }
        }
        let byte = self.ahead[self.ahead_pos];
        self.ahead_pos += 1;
        Ok(Some(byte))
    }

    pub(crate) fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.followers.is_none() {
            self.followers = Some(self.read_followers()?);
        }

        let filled = self.decode(buf)?;
        self.remember(&buf[..filled]);
        Ok(filled)
    }

    fn remember(&mut self, made: &[u8]) {
        let kept = &made[made.len().saturating_sub(WINDOW)..];
        let mut at = (self.written + (made.len() - kept.len()) as u64) as usize & (WINDOW - 1);
        for &byte in kept {
            self.window[at] = byte;
            at = (at + 1) & (WINDOW - 1);
        }
        self.written += made.len() as u64;
    }

    #[inline]
    fn earlier(&self, back: usize) -> u8 { if back as u64 > self.written { 0 } else { self.window[(self.written - back as u64) as usize & (WINDOW - 1)] } }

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

            let mut run = 0usize;
            for (slot, &byte) in buf[filled..].iter_mut().zip(&self.ahead[self.ahead_pos..self.ahead_len]) {
                if byte == ESCAPE {
                    break;
                }
                *slot = byte;
                run += 1;
            }
            if run > 0 {
                self.ahead_pos += run;
                filled += run;
                continue;
            }

            let Some(byte) = self.next()? else {
                self.ended = true;
                continue;
            };
            if byte != ESCAPE {
                buf[filled] = byte;
                filled += 1;
                continue;
            }

            let Some(control) = self.next()? else {
                self.ended = true;
                continue;
            };
            if control == 0 {
                buf[filled] = ESCAPE;
                filled += 1;
                continue;
            }

            let mut length = (control & LENGTH_MASK[self.factor]) as usize;
            if length == LENGTH_MASK[self.factor] as usize {
                let Some(extra) = self.next()? else {
                    self.ended = true;
                    continue;
                };
                length += extra as usize;
            }

            let Some(low) = self.next()? else {
                self.ended = true;
                continue;
            };
            let high = (control as u32 >> DISTANCE_SHIFT[self.factor]) & DISTANCE_MASK[self.factor];
            self.distance = ((high << 8) | low as u32) as usize + 1;
            self.pending = length + 3;
        }
    }
}
