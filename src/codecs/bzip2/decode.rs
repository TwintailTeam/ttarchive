use std::collections::VecDeque;
use std::io::{self, Read};

use crate::codecs::bzip2::crc::{self, Crc};
use crate::codecs::lzma::lzma2::Crew;
use crate::utils::error::{Error, Result};

pub(crate) const BLOCK_MAGIC: u64 = 0x3141_5926_5359;
pub(crate) const STREAM_MAGIC: u64 = 0x1772_4538_5090;

const MAX_CODE_LEN: usize = 23;
const GROUP_SIZE: usize = 50;
const MAX_BLOCK: usize = 9 * 100_000;
const BLOCKS_AT_ONCE: usize = 4;
const BLOCK_AHEAD_BYTES: u64 = (MAX_BLOCK * 4 + MAX_BLOCK * 256 / 5) as u64;

const RUN_A: u16 = 0;
const RUN_B: u16 = 1;

const IN_BUF: usize = 64 * 1024;

const RANDOM_GAPS: [u16; 512] = [
    619, 720, 127, 481, 931, 816, 813, 233, 566, 247, 985, 724, 205, 454, 863, 491, 741, 242, 949, 214, 733, 859, 335, 708, 621, 574, 73, 654, 730, 472, 419, 436, 278, 496, 867, 210, 399, 680, 480, 51, 878, 465, 811, 169, 869, 675, 611, 697, 867, 561, 862, 687, 507, 283, 482, 129, 807, 591, 733, 623, 150, 238, 59, 379, 684, 877, 625, 169, 643, 105, 170, 607, 520, 932, 727, 476, 693, 425, 174, 647, 73, 122, 335, 530, 442, 853, 695, 249, 445, 515, 909, 545, 703, 919, 874, 474, 882, 500, 594, 612, 641, 801, 220, 162, 819, 984, 589, 513, 495, 799, 161, 604, 958, 533, 221, 400, 386, 867, 600, 782,
    382, 596, 414, 171, 516, 375, 682, 485, 911, 276, 98, 553, 163, 354, 666, 933, 424, 341, 533, 870, 227, 730, 475, 186, 263, 647, 537, 686, 600, 224, 469, 68, 770, 919, 190, 373, 294, 822, 808, 206, 184, 943, 795, 384, 383, 461, 404, 758, 839, 887, 715, 67, 618, 276, 204, 918, 873, 777, 604, 560, 951, 160, 578, 722, 79, 804, 96, 409, 713, 940, 652, 934, 970, 447, 318, 353, 859, 672, 112, 785, 645, 863, 803, 350, 139, 93, 354, 99, 820, 908, 609, 772, 154, 274, 580, 184, 79, 626, 630, 742, 653, 282, 762, 623, 680, 81, 927, 626, 789, 125, 411, 521, 938, 300, 821, 78, 343, 175, 128, 250, 170,
    774, 972, 275, 999, 639, 495, 78, 352, 126, 857, 956, 358, 619, 580, 124, 737, 594, 701, 612, 669, 112, 134, 694, 363, 992, 809, 743, 168, 974, 944, 375, 748, 52, 600, 747, 642, 182, 862, 81, 344, 805, 988, 739, 511, 655, 814, 334, 249, 515, 897, 955, 664, 981, 649, 113, 974, 459, 893, 228, 433, 837, 553, 268, 926, 240, 102, 654, 459, 51, 686, 754, 806, 760, 493, 403, 415, 394, 687, 700, 946, 670, 656, 610, 738, 392, 760, 799, 887, 653, 978, 321, 576, 617, 626, 502, 894, 679, 243, 440, 680, 879, 194, 572, 640, 724, 926, 56, 204, 700, 707, 151, 457, 449, 797, 195, 791, 558, 945, 679, 297,
    59, 87, 824, 713, 663, 412, 693, 342, 606, 134, 108, 571, 364, 631, 212, 174, 643, 304, 329, 343, 97, 430, 751, 497, 314, 983, 374, 822, 928, 140, 206, 73, 263, 980, 736, 876, 478, 430, 305, 170, 514, 364, 692, 829, 82, 855, 953, 676, 246, 369, 970, 294, 750, 807, 827, 150, 790, 288, 923, 804, 378, 215, 828, 592, 281, 565, 555, 710, 82, 896, 831, 547, 261, 524, 462, 293, 465, 502, 56, 661, 821, 976, 991, 658, 869, 905, 758, 745, 193, 768, 550, 608, 933, 378, 286, 215, 979, 792, 961, 61, 688, 793, 644, 986, 403, 106, 366, 905, 644, 372, 567, 466, 434, 645, 210, 389, 550, 919, 135, 780,
    773, 635, 389, 707, 100, 626, 958, 165, 504, 920, 176, 193, 713, 857, 265, 203, 50, 668, 108, 645, 990, 626, 197, 510, 357, 358, 850, 858, 364, 936, 638,
];

fn derandomise(block: &mut [u8]) {
    let mut gaps = RANDOM_GAPS.iter().cycle();
    let mut at = 0usize;
    loop {
        at += *gaps.next().expect("a cycle never ends") as usize;
        match block.get_mut(at - 2) {
            Some(byte) => *byte ^= 1,
            None => return,
        }
    }
}

struct BitReader<R> {
    inner: R,
    data: Box<[u8]>,
    pos: usize,
    filled: usize,
    buf: u64,
    count: u32,
}

impl<R: Read> BitReader<R> {
    fn new(inner: R) -> Self { BitReader { inner, data: vec![0u8; IN_BUF].into_boxed_slice(), pos: 0, filled: 0, buf: 0, count: 0 } }

    #[cold]
    fn refill(&mut self) -> Result<bool> {
        loop {
            match self.inner.read(&mut self.data) {
                Ok(0) => return Ok(false),
                Ok(n) => {
                    self.pos = 0;
                    self.filled = n;
                    return Ok(true);
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::from(e)),
            }
        }
    }

    #[inline]
    fn bits(&mut self, n: u32) -> Result<u32> {
        if self.count < n && self.count <= 56 && self.filled - self.pos >= 8 {
            let window = self.data[self.pos..self.pos + 8].try_into().unwrap_or([0; 8]);
            let whole = ((64 - self.count) / 8) as usize;
            let group = u64::from_be_bytes(window) >> ((8 - whole) * 8);

            self.buf = self.buf.checked_shl(8 * whole as u32).unwrap_or(0) | group;
            self.count += 8 * whole as u32;
            self.pos += whole;
        }

        while self.count < n {
            if self.pos == self.filled && !self.refill()? {
                return Err(Error::malformed("truncated bzip2 stream"));
            }
            self.buf = (self.buf << 8) | self.data[self.pos] as u64;
            self.pos += 1;
            self.count += 8;
        }
        self.count -= n;
        let value = (self.buf >> self.count) & ((1u64 << n) - 1);
        Ok(value as u32)
    }

    #[inline]
    fn bit(&mut self) -> Result<bool> { Ok(self.bits(1)? == 1) }

    fn magic(&mut self) -> Result<u64> {
        let high = self.bits(24)? as u64;
        let low = self.bits(24)? as u64;
        Ok((high << 24) | low)
    }

    fn next_byte(&mut self) -> Result<Option<u8>> {
        if self.count >= 8 {
            self.count -= 8;
            return Ok(Some((self.buf >> self.count) as u8));
        }
        if self.pos == self.filled && !self.refill()? {
            return Ok(None);
        }
        let byte = self.data[self.pos];
        self.pos += 1;
        Ok(Some(byte))
    }
}

struct Table {
    min_len: u32,
    max_len: u32,
    limit: [i32; MAX_CODE_LEN + 2],
    base: [i32; MAX_CODE_LEN + 2],
    perm: Vec<u16>,
}

impl Table {
    fn new(lengths: &[u8]) -> Result<Self> {
        let min_len = lengths.iter().copied().min().unwrap_or(1) as u32;
        let max_len = lengths.iter().copied().max().unwrap_or(1) as u32;
        if min_len == 0 || max_len as usize > MAX_CODE_LEN {
            return Err(Error::malformed(format!("bzip2 huffman code lengths out of range: {min_len}..={max_len}")));
        }

        let mut perm = Vec::with_capacity(lengths.len());
        for len in min_len..=max_len {
            for (symbol, &l) in lengths.iter().enumerate() {
                if l as u32 == len {
                    perm.push(symbol as u16);
                }
            }
        }

        let mut base = [0i32; MAX_CODE_LEN + 2];
        for &l in lengths {
            base[l as usize + 1] += 1;
        }
        for i in 1..base.len() {
            base[i] += base[i - 1];
        }

        let mut limit = [0i32; MAX_CODE_LEN + 2];
        let mut vec = 0i32;
        for len in min_len as usize..=max_len as usize {
            vec += base[len + 1] - base[len];
            limit[len] = vec - 1;
            vec <<= 1;
        }
        for len in min_len as usize + 1..=max_len as usize {
            base[len] = ((limit[len - 1] + 1) << 1) - base[len];
        }

        Ok(Table { min_len, max_len, limit, base, perm })
    }

    fn decode<R: Read>(&self, reader: &mut BitReader<R>) -> Result<u16> {
        let mut len = self.min_len;
        let mut code = reader.bits(len)? as i32;
        while len <= self.max_len && code > self.limit[len as usize] {
            len += 1;
            code = (code << 1) | reader.bits(1)? as i32;
        }
        if len > self.max_len {
            return Err(Error::malformed("invalid bzip2 huffman code"));
        }
        let index = code - self.base[len as usize];
        self.perm.get(index as usize).copied().ok_or_else(|| Error::malformed("bzip2 huffman code decodes to no symbol"))
    }
}

struct GroupCursor {
    next_selector: usize,
    left: usize,
    table: usize,
}

impl GroupCursor {
    fn next<R: Read>(&mut self, reader: &mut BitReader<R>, tables: &[Table], selectors: &[u8]) -> Result<u16> {
        if self.left == 0 {
            let selector = *selectors.get(self.next_selector).ok_or_else(|| Error::malformed("bzip2 block ran out of huffman selectors"))?;
            if selector as usize >= tables.len() {
                return Err(Error::malformed("bzip2 selector names no table"));
            }
            self.table = selector as usize;
            self.next_selector += 1;
            self.left = GROUP_SIZE;
        }
        self.left -= 1;
        tables[self.table].decode(reader)
    }
}

pub struct Bzip2Reader<R> {
    reader: BitReader<R>,
    block_limit: usize,
    out: Vec<u8>,
    out_read: usize,
    stream_crc: u32,
    started: bool,
    done: bool,
    failed: bool,
    threads: usize,
    crew: Option<Crew<Job>>,
    pending: Option<Job>,
    queue: VecDeque<Vec<u8>>,
    held: Option<Error>,
}

struct Job {
    tt: Vec<u32>,
    length: usize,
    orig_ptr: usize,
    randomised: bool,
    block_crc: u32,
}

pub(crate) fn readers_within(limit: crate::utils::limits::MemoryLimit, threads: usize) -> usize { (1..=threads.clamp(1, BLOCKS_AT_ONCE)).rev().find(|blocks| limit.allow(2 * *blocks as u64 * BLOCK_AHEAD_BYTES, "the bzip2 blocks held while others are decoded").is_ok()).unwrap_or(1) }

impl<R: Read> Bzip2Reader<R> {
    pub fn new(inner: R) -> Self { Bzip2Reader { reader: BitReader::new(inner), block_limit: MAX_BLOCK, out: Vec::new(), out_read: 0, stream_crc: 0, started: false, done: false, failed: false, threads: 1, crew: None, pending: None, queue: VecDeque::new(), held: None } }

    pub fn with_threads(inner: R, threads: usize) -> Self { Bzip2Reader { threads: threads.clamp(1, BLOCKS_AT_ONCE), ..Bzip2Reader::new(inner) } }

    fn read_stream_header(&mut self, first: u8) -> Result<()> {
        let z = self.reader.bits(8)?;
        let h = self.reader.bits(8)?;
        if (first as u32, z, h) != (b'B' as u32, b'Z' as u32, b'h' as u32) {
            return Err(Error::malformed("not a bzip2 stream: missing BZh signature"));
        }

        let level = self.reader.bits(8)?;
        if !(b'1' as u32..=b'9' as u32).contains(&level) {
            return Err(Error::malformed(format!("bzip2 block size digit must be 1-9, found {:?}", char::from_u32(level).unwrap_or('?'))));
        }
        self.block_limit = (level - b'0' as u32) as usize * 100_000;
        self.started = true;
        Ok(())
    }

    fn start_next_stream(&mut self) -> Result<bool> {
        self.reader.count -= self.reader.count % 8;

        let first = loop {
            match self.reader.next_byte()? {
                None => return Ok(false),
                Some(0) => continue,
                Some(byte) => break byte,
            }
        };

        self.stream_crc = 0;
        match self.read_stream_header(first) {
            Ok(()) => Ok(true),
            Err(Error::Malformed { .. }) => Ok(false),
            Err(other) => Err(other),
        }
    }

    fn read_job(&mut self) -> Result<Option<Job>> {
        if !self.started {
            let first = self.reader.bits(8)? as u8;
            self.read_stream_header(first)?;
        }

        let magic = self.reader.magic()?;
        if magic == STREAM_MAGIC {
            let declared = self.reader.bits(32)?;
            if declared != self.stream_crc {
                return Err(Error::malformed(format!(
                    "bzip2 stream checksum mismatch: stream declares {declared:#010x}, \
                     blocks total {:#010x}",
                    self.stream_crc
                )));
            }
            self.done = !self.start_next_stream()?;
            return Ok(None);
        }
        if magic != BLOCK_MAGIC {
            return Err(Error::malformed(format!("bad bzip2 block marker {magic:#014x}")));
        }

        let block_crc = self.reader.bits(32)?;

        let randomised = self.reader.bit()?;

        let orig_ptr = self.reader.bits(24)? as usize;

        let (symbol_map, alpha_size) = self.read_symbol_map()?;
        let tables = self.read_tables(alpha_size)?;
        let selectors = tables.1;
        let tables = tables.0;

        let mut tt = vec![0u32; self.block_limit];
        let block_len = self.read_mtf_rle2(&mut tt, &tables, &selectors, &symbol_map, alpha_size)?;

        if orig_ptr >= block_len {
            return Err(Error::malformed(format!("bzip2 BWT origin pointer {orig_ptr} is outside the {block_len} byte block")));
        }

        self.stream_crc = crc::combine(self.stream_crc, block_crc);

        Ok(Some(Job { tt, length: block_len, orig_ptr, randomised, block_crc }))
    }

    fn next_block(&mut self) -> Result<()> {
        loop {
            if let Some(block) = self.queue.pop_front() {
                self.out = block;
                self.out_read = 0;
                return Ok(());
            }
            if let Some(error) = self.held.take() {
                return Err(error);
            }
            if self.done && self.pending.is_none() && self.crew.is_none() {
                self.out = Vec::new();
                self.out_read = 0;
                return Ok(());
            }

            let mut ready = Vec::new();
            let job = match self.read_job() {
                Ok(job) => job,
                Err(error) => {
                    let mut first = None;
                    if let Some(job) = self.pending.take() {
                        match invert(job) {
                            Ok(block) => ready.push(block),
                            Err(failure) => first = Some(failure),
                        }
                    }
                    if first.is_none()
                        && let Some(crew) = self.crew.as_mut()
                        && let Err(failure) = crew.wait(&mut ready)
                    {
                        first = Some(failure);
                    }
                    self.crew = None;
                    self.held = Some(first.unwrap_or(error));
                    self.queue.extend(ready);
                    continue;
                }
            };

            let outcome = match job {
                Some(job) if self.threads <= 1 => invert(job).map(|block| ready.push(block)),
                Some(job) => match (self.crew.is_some(), self.pending.take()) {
                    (false, None) => {
                        self.pending = Some(job);
                        continue;
                    }
                    (false, Some(first)) => {
                        let crew = self.crew.insert(Crew::new(|job, _| invert(job), self.threads));
                        crew.hand_over(first, false, &mut ready).and_then(|()| crew.hand_over(job, false, &mut ready))
                    }
                    (true, _) => match self.crew.as_mut() {
                        Some(crew) => crew.hand_over(job, false, &mut ready),
                        None => Err(Error::malformed("internal: the bzip2 block crew went missing")),
                    },
                },
                None => {
                    if let Some(job) = self.pending.take() {
                        invert(job).map(|block| ready.push(block))
                    } else if self.done {
                        let waited = match self.crew.as_mut() {
                            Some(crew) => crew.wait(&mut ready),
                            None => Ok(()),
                        };
                        self.crew = None;
                        waited
                    } else {
                        Ok(())
                    }
                }
            };

            self.queue.extend(ready);
            if let Err(error) = outcome {
                self.crew = None;
                self.held = Some(error);
            }
        }
    }

    fn read_symbol_map(&mut self) -> Result<(Vec<u8>, usize)> {
        let used_groups = self.reader.bits(16)?;
        let mut symbols = Vec::with_capacity(256);
        for group in 0..16 {
            if used_groups & (0x8000 >> group) == 0 {
                continue;
            }
            let bits = self.reader.bits(16)?;
            for bit in 0..16 {
                if bits & (0x8000 >> bit) != 0 {
                    symbols.push((group * 16 + bit) as u8);
                }
            }
        }

        if symbols.is_empty() {
            return Err(Error::malformed("bzip2 block uses no symbols at all"));
        }
        let alpha_size = symbols.len() + 2;
        Ok((symbols, alpha_size))
    }

    fn read_tables(&mut self, alpha_size: usize) -> Result<(Vec<Table>, Vec<u8>)> {
        let group_count = self.reader.bits(3)? as usize;
        if !(2..=6).contains(&group_count) {
            return Err(Error::malformed(format!("bzip2 block declares {group_count} huffman tables; 2 to 6 are legal")));
        }

        let selector_count = self.reader.bits(15)? as usize;
        if selector_count == 0 {
            return Err(Error::malformed("bzip2 block declares no huffman selectors"));
        }

        let mut order: Vec<u8> = (0..group_count as u8).collect();
        let mut selectors = Vec::with_capacity(selector_count);
        for _ in 0..selector_count {
            let mut j = 0usize;
            while self.reader.bit()? {
                j += 1;
                if j >= group_count {
                    return Err(Error::malformed("bzip2 selector index out of range"));
                }
            }
            let picked = order.remove(j);
            order.insert(0, picked);
            selectors.push(picked);
        }

        let mut tables = Vec::with_capacity(group_count);
        for _ in 0..group_count {
            let mut length = self.reader.bits(5)? as i32;
            let mut lengths = vec![0u8; alpha_size];
            for slot in lengths.iter_mut() {
                loop {
                    if !(1..=20).contains(&length) {
                        return Err(Error::malformed(format!("bzip2 huffman code length {length} outside 1..=20")));
                    }
                    if !self.reader.bit()? {
                        break;
                    }
                    length += if self.reader.bit()? { -1 } else { 1 };
                }
                *slot = length as u8;
            }
            tables.push(Table::new(&lengths)?);
        }

        Ok((tables, selectors))
    }

    fn read_mtf_rle2(&mut self, tt: &mut [u32], tables: &[Table], selectors: &[u8], symbol_map: &[u8], alpha_size: usize) -> Result<usize> {
        let end_of_block = (alpha_size - 1) as u16;
        let mut mtf: Vec<u8> = symbol_map.to_vec();

        let mut cursor = GroupCursor { next_selector: 0, left: 0, table: 0 };

        let mut length = 0usize;
        let mut symbol = cursor.next(&mut self.reader, tables, selectors)?;

        while symbol != end_of_block {
            if symbol == RUN_A || symbol == RUN_B {
                let mut run = 0i64;
                let mut place = 1i64;
                loop {
                    run += if symbol == RUN_A { place } else { 2 * place };
                    place *= 2;
                    if place > MAX_BLOCK as i64 * 2 {
                        return Err(Error::malformed("bzip2 zero run length overflows the block"));
                    }
                    symbol = cursor.next(&mut self.reader, tables, selectors)?;
                    if symbol != RUN_A && symbol != RUN_B {
                        break;
                    }
                }

                let byte = mtf[0];
                if length + run as usize > self.block_limit {
                    return Err(Error::malformed("bzip2 block is longer than its header allows"));
                }
                for _ in 0..run {
                    tt[length] = byte as u32;
                    length += 1;
                }
                continue;
            }

            let index = symbol as usize - 1;
            if index >= mtf.len() {
                return Err(Error::malformed("bzip2 move-to-front index out of range"));
            }
            let byte = mtf[index];
            mtf.copy_within(..index, 1);
            mtf[0] = byte;

            if length >= self.block_limit {
                return Err(Error::malformed("bzip2 block is longer than its header allows"));
            }
            tt[length] = byte as u32;
            length += 1;

            symbol = cursor.next(&mut self.reader, tables, selectors)?;
        }

        Ok(length)
    }
}

fn invert(mut job: Job) -> Result<Vec<u8>> {
    let block = if job.randomised {
        let mut bwt = inverse_bwt(&mut job.tt, job.length, job.orig_ptr);
        derandomise(&mut bwt);
        decode_rle1(&bwt)?
    } else {
        inverse_bwt_rle1(&mut job.tt, job.length, job.orig_ptr)?
    };

    let mut crc = Crc::new();
    crc.update(&block);
    let found = crc.finish();
    if found != job.block_crc {
        return Err(Error::malformed(format!("bzip2 block checksum mismatch: expected {:#010x}, computed {found:#010x}", job.block_crc)));
    }
    Ok(block)
}

fn link(tt: &mut [u32], length: usize) {
    let mut counts = [0u32; 256];
    for &value in &tt[..length] {
        counts[(value & 0xff) as usize] += 1;
    }

    let mut running = 0u32;
    let mut starts = [0u32; 256];
    for byte in 0..256 {
        starts[byte] = running;
        running += counts[byte];
    }

    for i in 0..length {
        let byte = (tt[i] & 0xff) as usize;
        let slot = starts[byte] as usize;
        starts[byte] += 1;
        tt[slot] |= (i as u32) << 8;
    }
}

fn inverse_bwt(tt: &mut [u32], length: usize, orig_ptr: usize) -> Vec<u8> {
    link(tt, length);

    let mut out = vec![0u8; length];
    let mut pos = tt[orig_ptr] >> 8;
    for slot in &mut out {
        let entry = tt[pos as usize];
        *slot = (entry & 0xff) as u8;
        pos = entry >> 8;
    }
    out
}

fn inverse_bwt_rle1(tt: &mut [u32], length: usize, orig_ptr: usize) -> Result<Vec<u8>> {
    link(tt, length);

    let mut out = Vec::with_capacity(length + length / 2);
    let mut pos = tt[orig_ptr] >> 8;
    let mut run = 0u8;
    let mut last = u16::MAX;

    for _ in 0..length {
        let entry = tt[pos as usize];
        let byte = (entry & 0xff) as u8;
        pos = entry >> 8;

        if run == 4 {
            out.extend(std::iter::repeat_n(last as u8, byte as usize));
            run = 0;
            last = u16::MAX;
            continue;
        }

        if u16::from(byte) == last {
            run += 1;
        } else {
            run = 1;
            last = u16::from(byte);
        }
        out.push(byte);
    }

    if run == 4 {
        return Err(Error::malformed("bzip2 run-length escape has no count byte"));
    }

    Ok(out)
}

fn decode_rle1(input: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut i = 0usize;

    while i < input.len() {
        let byte = input[i];
        let mut run = 1usize;
        while run < 4 && i + run < input.len() && input[i + run] == byte {
            run += 1;
        }

        if run < 4 {
            out.extend(std::iter::repeat_n(byte, run));
            i += run;
            continue;
        }

        let extra = *input.get(i + 4).ok_or_else(|| Error::malformed("bzip2 run-length escape has no count byte"))?;
        out.extend(std::iter::repeat_n(byte, 4 + extra as usize));
        i += 5;
    }

    Ok(out)
}

impl<R: Read> Read for Bzip2Reader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }

        while self.out_read == self.out.len() {
            if self.failed {
                return Err(Error::malformed("the bzip2 stream already failed and cannot be read further").into());
            }
            if self.done && self.queue.is_empty() && self.pending.is_none() && self.crew.is_none() {
                return Ok(0);
            }
            if let Err(error) = self.next_block() {
                self.failed = true;
                return Err(error.into());
            }
        }

        let n = (self.out.len() - self.out_read).min(buf.len());
        buf[..n].copy_from_slice(&self.out[self.out_read..self.out_read + n]);
        self.out_read += n;
        Ok(n)
    }
}

pub fn decompress(data: &[u8], size_hint: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(size_hint as u64));
    Bzip2Reader::new(data).read_to_end(&mut out)?;
    Ok(out)
}
