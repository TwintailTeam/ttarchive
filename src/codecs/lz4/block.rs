use std::sync::atomic::{AtomicBool, Ordering};

use crate::codecs::zstd::matcher::{common, hash4, hash5, read32, read64};
use crate::utils::error::{Error, Result};

pub(crate) const WINDOW: usize = 64 * 1024;

const MAX_DISTANCE: usize = WINDOW - 1;
const MIN_MATCH: usize = 4;
const LAST_LITERALS: usize = 5;
const MATCH_LIMIT: usize = 12;

const MOST_INPUT: usize = 0x7E00_0000;

const WILD: usize = 16;
const MOST_EXPANSION: usize = 255;

const FAST_LOG: u32 = 14;
const CHAIN_LOG: u32 = 16;
const SKIP_SHIFT: u32 = 6;
const PATIENCE: u32 = 8;
const GOOD: usize = 20;
const SHORTENED: usize = 3;
const SUFFICIENT: usize = 512;
const CHECK_EVERY: usize = 1 << 16;

pub fn decompress_block(data: &[u8], size: usize) -> Result<Vec<u8>> { decompress_block_with(data, size, &[]) }

pub fn decompress_block_with(data: &[u8], size: usize, dictionary: &[u8]) -> Result<Vec<u8>> {
    let known = tail(dictionary);
    let room = size.min(data.len().saturating_mul(MOST_EXPANSION));

    let mut out = vec![0u8; known.len() + room];
    out[..known.len()].copy_from_slice(known);
    let end = decode(data, &mut out, known.len(), 0)?;
    out.truncate(end);
    out.drain(..known.len());
    Ok(out)
}

pub fn compress_block(data: &[u8], depth: usize) -> Result<Vec<u8>> { compress_block_with(data, depth, &[]) }

pub fn compress_block_with(data: &[u8], depth: usize, dictionary: &[u8]) -> Result<Vec<u8>> {
    if data.len() > MOST_INPUT {
        return Err(Error::malformed(format!("an lz4 block takes at most {MOST_INPUT} bytes, not {}", data.len())));
    }
    let mut out = Vec::with_capacity(data.len() / 2 + WILD);
    let known = tail(dictionary);
    if known.is_empty() {
        encode(data, 0, depth, &NEVER, &mut out)?;
    } else {
        encode(&[known, data].concat(), known.len(), depth, &NEVER, &mut out)?;
    }
    Ok(out)
}

pub(crate) static NEVER: AtomicBool = AtomicBool::new(false);

pub(crate) fn tail(history: &[u8]) -> &[u8] { &history[history.len().saturating_sub(WINDOW)..] }

#[cold]
fn cut_short(what: &str) -> Error { Error::malformed(format!("lz4 block ends inside {what}")) }

#[cold]
fn overfull(room: usize) -> Error { Error::malformed(format!("lz4 block decodes past the {room} bytes it may hold")) }

#[cold]
fn bad_offset(offset: usize, held: usize) -> Error {
    match offset {
        0 => Error::malformed("lz4 match has an offset of zero"),
        _ => Error::malformed(format!("lz4 match reaches {offset} bytes back, past the {held} held")),
    }
}

#[inline]
fn extended(data: &[u8], at: &mut usize, what: &str) -> Result<usize> {
    let mut total = 0usize;
    loop {
        let byte = *data.get(*at).ok_or_else(|| cut_short(what))?;
        *at += 1;
        total = total.saturating_add(byte as usize);
        if byte != 255 {
            return Ok(total);
        }
    }
}

pub(crate) fn decode(data: &[u8], out: &mut [u8], start: usize, floor: usize) -> Result<usize> {
    let mut from = 0usize;
    let mut at = start;

    loop {
        let token = *data.get(from).ok_or_else(|| cut_short("a sequence"))?;
        from += 1;

        let mut literals = (token >> 4) as usize;
        if literals < 15 && data.len() - from >= WILD && out.len() - at >= WILD {
            out[at..at + WILD].copy_from_slice(&data[from..from + WILD]);
        } else {
            if literals == 15 {
                literals = literals.saturating_add(extended(data, &mut from, "a literal length")?);
            }
            if literals > data.len() - from {
                return Err(cut_short("its literals"));
            }
            if literals > out.len() - at {
                return Err(overfull(out.len() - start));
            }
            out[at..at + literals].copy_from_slice(&data[from..from + literals]);
        }
        from += literals;
        at += literals;

        if from == data.len() {
            return Ok(at);
        }

        let offset = match data.get(from..from + 2) {
            Some(bytes) => u16::from_le_bytes([bytes[0], bytes[1]]) as usize,
            None => return Err(cut_short("a match offset")),
        };
        from += 2;
        if offset == 0 || offset > at - floor {
            return Err(bad_offset(offset, at - floor));
        }

        let mut length = (token & 0x0F) as usize + MIN_MATCH;
        if length == 15 + MIN_MATCH {
            length = length.saturating_add(extended(data, &mut from, "a match length")?);
        }

        let behind = at - offset;
        if offset >= WILD && length <= 2 * WILD && out.len() - at >= 2 * WILD {
            out.copy_within(behind..behind + WILD, at);
            if length > WILD {
                out.copy_within(behind + WILD..behind + 2 * WILD, at + WILD);
            }
        } else {
            if length > out.len() - at {
                return Err(overfull(out.len() - start));
            }
            repeat(out, behind, at, length);
        }
        at += length;
    }
}

#[inline(never)]
fn repeat(out: &mut [u8], behind: usize, at: usize, length: usize) {
    let offset = at - behind;
    if offset == 1 {
        let byte = out[behind];
        out[at..at + length].fill(byte);
        return;
    }
    let mut done = 0usize;
    while done < length {
        let take = (offset + done).min(length - done);
        out.copy_within(behind..behind + take, at + done);
        done += take;
    }
}

fn put_length(out: &mut Vec<u8>, mut rest: usize) {
    while rest >= 255 {
        out.push(255);
        rest -= 255;
    }
    out.push(rest as u8);
}

fn put_literals(out: &mut Vec<u8>, literals: &[u8], match_code: usize) {
    out.push(((literals.len().min(15) << 4) | match_code.min(15)) as u8);
    if literals.len() >= 15 {
        put_length(out, literals.len() - 15);
    }
    out.extend_from_slice(literals);
}

fn put_sequence(out: &mut Vec<u8>, literals: &[u8], distance: usize, length: usize) {
    let code = length - MIN_MATCH;
    put_literals(out, literals, code);
    out.extend_from_slice(&(distance as u16).to_le_bytes());
    if code >= 15 {
        put_length(out, code - 15);
    }
}

pub(crate) fn encode(buf: &[u8], start: usize, depth: usize, stop: &AtomicBool, out: &mut Vec<u8>) -> Result<()> {
    let anchor = if buf.len() - start <= MATCH_LIMIT {
        start
    } else if depth <= 1 {
        encode_quickly(buf, start, stop, out)?
    } else {
        encode_closely(buf, start, depth, stop, out)?
    };
    put_literals(out, &buf[anchor..], 0);
    Ok(())
}

fn table_log(len: usize, most: u32) -> u32 { (usize::BITS - len.leading_zeros()).clamp(8, most) }

fn encode_quickly(buf: &[u8], start: usize, stop: &AtomicBool, out: &mut Vec<u8>) -> Result<usize> {
    let last_start = buf.len() - MATCH_LIMIT;
    let match_end = buf.len() - LAST_LITERALS;
    let log = table_log(buf.len(), FAST_LOG);
    let mut table = vec![0u32; 1 << log];

    for at in (0..start.min(last_start)).step_by(3) {
        table[hash5(read64(buf, at), log)] = at as u32 + 1;
    }

    let mut anchor = start;
    let mut at = start;
    let mut check = start;
    let mut misses = 0usize;

    while at <= last_start {
        if at >= check {
            if stop.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            check = at + CHECK_EVERY;
        }

        let slot = &mut table[hash5(read64(buf, at), log)];
        let seen = std::mem::replace(slot, at as u32 + 1) as usize;
        if seen == 0 || at + 1 - seen > MAX_DISTANCE || read32(buf, seen - 1) != read32(buf, at) {
            misses += 1;
            at += 1 + (misses >> SKIP_SHIFT);
            continue;
        }
        misses = 0;

        let mut behind = seen - 1;
        let mut length = MIN_MATCH + common(buf, at + MIN_MATCH, behind + MIN_MATCH, match_end);
        while at > anchor && behind > 0 && buf[at - 1] == buf[behind - 1] {
            at -= 1;
            behind -= 1;
            length += 1;
        }

        put_sequence(out, &buf[anchor..at], at - behind, length);
        at += length;
        anchor = at;
        if at <= last_start {
            table[hash5(read64(buf, at - 2), log)] = at as u32 - 1;
        }
    }
    Ok(anchor)
}

struct Chains {
    log: u32,
    heads: Vec<u32>,
    links: Vec<u16>,
}

impl Chains {
    fn new(len: usize) -> Self {
        let log = table_log(len, CHAIN_LOG);
        Chains { log, heads: vec![0; 1 << log], links: vec![0; WINDOW] }
    }

    fn insert(&mut self, buf: &[u8], at: usize) -> usize {
        let head = &mut self.heads[hash4(read32(buf, at), self.log)];
        let gap = match std::mem::replace(head, at as u32 + 1) as usize {
            0 => 0,
            seen if at + 1 - seen > MAX_DISTANCE => 0,
            seen => at + 1 - seen,
        };
        self.links[at % WINDOW] = gap as u16;
        gap
    }

    fn longest(&self, buf: &[u8], at: usize, gap: usize, end: usize, depth: usize, mut best: (usize, usize)) -> (usize, usize) {
        let mut distance = gap;
        let mut lead = 0usize;

        for _ in 0..depth {
            if distance == 0 || distance > MAX_DISTANCE.min(at) || at + best.0 >= end {
                break;
            }
            let behind = at - distance;
            let probe = best.0.max(MIN_MATCH - 1) - (MIN_MATCH - 1);
            if read32(buf, behind + probe) == read32(buf, at + probe) {
                let length = common(buf, at, behind, end);
                if length > best.0 && length >= MIN_MATCH {
                    best = (length, distance);
                    if length >= SUFFICIENT {
                        break;
                    }
                    lead = self.rarest(behind, length.min(distance), lead);
                }
            }
            match self.links[(behind + lead) % WINDOW] as usize {
                0 => break,
                gap => distance += gap,
            }
        }
        best
    }

    fn rarest(&self, behind: usize, length: usize, lead: usize) -> usize {
        let mut widest = (self.links[(behind + lead) % WINDOW], lead);
        for lead in 0..=length.saturating_sub(MIN_MATCH) {
            let gap = self.links[(behind + lead) % WINDOW];
            if gap == 0 {
                return lead;
            }
            if gap > widest.0 {
                widest = (gap, lead);
            }
        }
        widest.1
    }
}

fn length_cost(code: usize) -> u32 { if code < 15 { 0 } else { ((code - 15) / 255 + 1) as u32 } }

fn encode_closely(buf: &[u8], start: usize, depth: usize, stop: &AtomicBool, out: &mut Vec<u8>) -> Result<usize> {
    let last_start = buf.len() - MATCH_LIMIT;
    let match_end = buf.len() - LAST_LITERALS;
    let mut chains = Chains::new(buf.len());

    for at in 0..start.min(last_start) {
        chains.insert(buf, at);
    }

    let count = last_start + 1 - start;
    let mut lengths = vec![0u32; count];
    let mut distances = vec![0u16; count];
    let enough = depth.saturating_mul(4).clamp(MIN_MATCH * 8, SUFFICIENT);
    let mut carried = (0usize, 0usize);
    let mut misses = 0usize;
    let mut check = 0usize;
    let mut index = 0usize;

    while index < count {
        if index >= check {
            if stop.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            check = index + CHECK_EVERY;
        }

        let at = start + index;
        let gap = chains.insert(buf, at);
        if carried.0 < enough {
            let depth = if carried.0 >= GOOD { depth.div_ceil(8) } else { depth };
            carried = chains.longest(buf, at, gap, match_end, depth, carried);
        }
        if carried.0 < MIN_MATCH {
            carried = (0, 0);
            misses += 1;
            index += 1 + (misses >> PATIENCE);
            continue;
        }

        let (length, distance) = carried;
        let mut back = 0usize;
        while misses >> PATIENCE > 0 && back < index && back + distance < at && lengths[index - back - 1] == 0 && buf[at - back - 1] == buf[at - back - 1 - distance] {
            back += 1;
            lengths[index - back] = (length + back) as u32;
            distances[index - back] = distance as u16;
        }
        misses = 0;

        lengths[index] = length as u32;
        distances[index] = distance as u16;
        carried.0 -= 1;
        index += 1;
    }

    choose(&mut lengths, buf.len() - start);

    let mut anchor = start;
    let mut at = start;
    while at <= last_start {
        let length = lengths[at - start] as usize;
        if length == 0 {
            at += 1;
            continue;
        }
        put_sequence(out, &buf[anchor..at], distances[at - start] as usize, length);
        at += length;
        anchor = at;
    }
    Ok(anchor)
}

fn choose(lengths: &mut [u32], len: usize) {
    let mut costs = vec![0u32; len + 1];
    let mut run = 0usize;

    for at in (0..len).rev() {
        let literal = costs[at + 1] + 1 + length_cost(run + 1) - length_cost(run);
        let longest = lengths.get(at).map_or(0, |length| *length as usize);
        let mut best = (literal, 0usize);

        if longest >= MIN_MATCH {
            let mut consider = |length: usize| {
                let cost = costs[at + length] + 3 + length_cost(length - MIN_MATCH);
                if cost < best.0 || (cost == best.0 && length > best.1) {
                    best = (cost, length);
                }
            };
            consider(longest);
            let code = longest - MIN_MATCH;
            if code >= 15 {
                consider(longest - (code - 15) % 255 - 1);
            }
            for shorter in longest.saturating_sub(SHORTENED).max(MIN_MATCH)..longest {
                consider(shorter);
            }
        }

        costs[at] = best.0;
        if let Some(length) = lengths.get_mut(at) {
            *length = best.1 as u32;
        }
        run = if best.1 == 0 { run + 1 } else { 0 };
    }
}
