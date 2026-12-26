use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc;

use crate::codecs::lzma::encode::{Feed, MATCH_MAX_LEN};
use crate::utils::error::{Error, Result};

const HASH_2_SIZE: usize = 1 << 10;
const HASH_3_SIZE: usize = 1 << 16;
const HASH_2_MASK: u32 = HASH_2_SIZE as u32 - 1;
const HASH_3_MASK: u32 = HASH_3_SIZE as u32 - 1;
const FIX_3: usize = HASH_2_SIZE;
const FIX_4: usize = HASH_2_SIZE + HASH_3_SIZE;

const MAX_WINDOW: usize = 3 << 29;

const NORMAL_FROM: usize = 16;

const THOROUGH_FROM: usize = 128;

const CRC: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut byte = 0;
    while byte < 256 {
        let mut value = byte as u32;
        let mut round = 0;
        while round < 8 {
            value = if value & 1 != 0 { (value >> 1) ^ 0xEDB8_8320 } else { value >> 1 };
            round += 1;
        }
        table[byte] = value;
        byte += 1;
    }
    table
};

#[inline(always)]
pub(crate) fn memcmplen(data: &[u8], a: usize, b: usize, len: usize, limit: usize) -> usize {
    if len >= limit {
        return len;
    }
    agreement(&data[a..a + limit], &data[b..b + limit], len)
}

#[derive(Clone)]
pub(crate) struct Matches {
    pub(crate) len: [u32; MATCH_MAX_LEN as usize + 1],
    pub(crate) dist: [u32; MATCH_MAX_LEN as usize + 1],
    pub(crate) count: usize,
}

impl Default for Matches {
    fn default() -> Self { Matches { len: [0; MATCH_MAX_LEN as usize + 1], dist: [0; MATCH_MAX_LEN as usize + 1], count: 0 } }
}

impl Matches {
    #[inline(always)]
    fn push(&mut self, len: usize, dist: u32) {
        self.len[self.count] = len as u32;
        self.dist[self.count] = dist;
        self.count += 1;
    }
}

pub struct Finder {
    hash: Vec<u32>,
    hash_mask: u32,

    son: Vec<u32>,
    cyclic_pos: u32,
    cyclic_size: u32,

    ring: u32,

    tree: bool,
    fast: bool,
    nice_len: u32,
    depth: u32,

    next: usize,
    pos: u32,
    started: bool,

    shorts: Vec<Vec<u32>>,
}

impl Finder {
    pub fn new(len: usize, window: usize, depth: usize) -> Self {
        let (cyclic_size, hash_mask) = Self::shape(len, window);
        let fast = depth < NORMAL_FROM;

        let (nice_len, cycles) = if fast {
            (MATCH_MAX_LEN, depth.max(1))
        } else if depth < THOROUGH_FROM {
            (64, 16 + depth)
        } else {
            (128, 16 + depth / 2)
        };

        let ring = cyclic_size + MARGIN as u32;
        let sons = if fast { ring as usize } else { ring as usize * 2 };
        Finder { hash: vec![0; FIX_4 + hash_mask as usize + 1], hash_mask, son: vec![0; sons], cyclic_pos: 0, cyclic_size, ring, tree: !fast, fast, nice_len, depth: cycles.min(u32::MAX as usize) as u32, next: 0, pos: cyclic_size, started: false, shorts: Vec::new() }
    }

    fn shape(len: usize, window: usize) -> (u32, u32) {
        let keep = len.min(window).clamp(1, MAX_WINDOW);

        let mut hash = keep as u32 - 1;
        hash |= hash >> 1;
        hash |= hash >> 2;
        hash |= hash >> 4;
        hash |= hash >> 8;
        hash >>= 1;
        hash |= 0xFFFF;
        if hash > 1 << 24 {
            hash >>= 1;
        }

        (keep as u32 + 1, hash)
    }

    pub fn memory(len: usize, window: usize, depth: usize) -> usize {
        let (cyclic_size, hash_mask) = Self::shape(len, window);
        let ring = cyclic_size as usize + MARGIN;
        let sons = if depth < NORMAL_FROM { ring } else { ring * 2 };
        (FIX_4 + hash_mask as usize + 1 + sons) * size_of::<u32>()
    }

    pub(crate) fn is_fast(&self) -> bool { self.fast }

    pub(crate) fn nice_len(&self) -> usize { self.nice_len as usize }

    pub(crate) fn position(&self) -> usize { self.next }

    pub(crate) fn start_at(&mut self, at: usize) {
        if self.started {
            self.hash.fill(0);
            self.son.fill(0);
            self.pos = self.cyclic_size;
            self.cyclic_pos = 0;
        }
        self.started = true;
        self.next = at;
    }

    #[doc(hidden)]
    pub fn nearing_wrap(mut self, room: u32) -> Self {
        self.pos = (u32::MAX - room).max(self.cyclic_size);
        self
    }

    pub fn insert(&mut self, feed: &Feed, at: usize) {
        if !self.started || self.next != at {
            self.start_at(at);
        }
        self.skip(feed.slice(feed.base(), feed.end()), feed.base(), 1);
    }

    #[inline(always)]
    fn hashes(&self, data: &[u8], cur: usize) -> (usize, usize, usize) {
        let (two, three, four) = hashes(self.hash_mask, data, cur);
        (two, FIX_3 + three, FIX_4 + four)
    }

    #[inline(always)]
    fn search(&self) -> Search { Search { tree: self.tree, nice_len: self.nice_len, depth: self.depth, cyclic_size: self.cyclic_size, ring: self.ring } }

    #[inline(always)]
    fn walk(&self) -> Walk { Walk { cyclic_pos: self.cyclic_pos, cyclic_size: self.cyclic_size, ring: self.ring, depth: self.depth } }

    #[inline(always)]
    fn look_ahead(&self, data: &[u8], cur: usize) {
        let Some(ahead) = data.get(cur + 1..cur + 6) else { return };

        let temp = CRC[ahead[1] as usize] ^ ahead[2] as u32;
        let four = (temp ^ ((ahead[3] as u32) << 8) ^ (CRC[ahead[4] as usize] << 5)) & self.hash_mask;
        prefetch(&self.hash[FIX_4 + four as usize]);

        let temp = CRC[ahead[0] as usize] ^ ahead[1] as u32;
        let four = (temp ^ ((ahead[2] as u32) << 8) ^ (CRC[ahead[3] as usize] << 5)) & self.hash_mask;
        let delta = (self.pos + 1).wrapping_sub(self.hash[FIX_4 + four as usize]);
        if delta < self.cyclic_size && delta as usize <= cur + 1 {
            let next_cyclic = if self.cyclic_pos + 1 == self.ring { 0 } else { self.cyclic_pos + 1 };
            let pair = slot(next_cyclic, self.ring, delta) << usize::from(self.tree);
            prefetch(&self.son[pair]);
            prefetch(&data[cur + 1 - delta as usize]);
        }
    }

    #[inline(always)]
    fn advance(&mut self) {
        self.cyclic_pos += 1;
        if self.cyclic_pos == self.ring {
            self.cyclic_pos = 0;
        }
        self.next += 1;
        self.pos += 1;
        if self.pos == u32::MAX {
            self.renumber();
        }
    }

    #[cold]
    fn renumber(&mut self) {
        let down = self.pos - self.cyclic_size;
        for slot in self.hash.iter_mut().chain(self.son.iter_mut()) {
            *slot = slot.saturating_sub(down);
        }
        self.pos -= down;
    }

    pub(crate) fn find(&mut self, data: &[u8], base: usize, matches: &mut Matches) -> u32 {
        matches.count = 0;

        let cur = self.next - base;
        let avail = data.len() - cur;
        let mut len_limit = self.nice_len as usize;
        if avail < len_limit {
            len_limit = avail;
            if len_limit < 4 {
                self.advance();
                return 0;
            }
        }

        let pos = self.pos;
        let (two, three, four) = self.hashes(data, cur);
        let delta2 = pos.wrapping_sub(self.hash[two]);
        let delta3 = pos.wrapping_sub(self.hash[three]);
        let cur_match = self.hash[four];

        self.hash[two] = pos;
        self.hash[three] = pos;
        self.hash[four] = pos;
        self.look_ahead(data, cur);

        let longest = matches_at(self.search(), &mut self.son[..], self.cyclic_pos, data, cur, avail, len_limit, pos, delta2, delta3, cur_match, matches);
        self.advance();
        longest
    }

    pub(crate) fn skip(&mut self, data: &[u8], base: usize, count: usize) {
        for _ in 0..count {
            let cur = self.next - base;
            let avail = data.len() - cur;
            let mut len_limit = self.nice_len as usize;
            if avail < len_limit {
                len_limit = avail;
                if len_limit < 4 {
                    self.advance();
                    continue;
                }
            }

            let pos = self.pos;
            let (two, three, four) = self.hashes(data, cur);
            let cur_match = self.hash[four];
            self.hash[two] = pos;
            self.hash[three] = pos;
            self.hash[four] = pos;
            self.look_ahead(data, cur);

            if self.tree {
                let walk = self.walk();
                tree_insert(&mut self.son[..], walk, data, cur, len_limit, cur_match, pos);
            } else {
                self.son[self.cyclic_pos as usize] = cur_match;
            }
            self.advance();
        }
    }

    pub(crate) fn has_room_ahead(&self, span: usize) -> bool { (self.cyclic_size as u64 + span as u64) < u32::MAX as u64 }

    pub(crate) fn ahead<R>(&mut self, data: &[u8], base: usize, to: usize, helpers: usize, stop: Option<&AtomicBool>, parse: impl FnOnce(&mut Ahead) -> R) -> Result<R> {
        let from = self.next;
        let span = to - from;
        if self.pos as u64 + span as u64 >= u32::MAX as u64 {
            self.renumber();
        }

        let (search, hash_mask, pos, cyclic_pos, nice_len) = (self.search(), self.hash_mask, self.pos, self.cyclic_pos, self.nice_len as usize);
        let bits = (hash_mask + 1).trailing_zeros();
        let helpers = helpers.clamp(1, hash_mask as usize + 1);

        let (short, mut main) = self.hash.split_at_mut(FIX_4);
        self.shorts.resize_with(helpers - 1, Vec::new);
        for copy in &mut self.shorts {
            copy.clear();
            copy.extend_from_slice(short);
        }
        let mut shorts = std::iter::once(short).chain(self.shorts.iter_mut().map(|copy| &mut copy[..]));
        let son = shared(&mut self.son);

        let (result, reached, lost) = std::thread::scope(|scope| {
            let mut lanes = Vec::with_capacity(helpers);
            let mut workers = Vec::with_capacity(helpers);

            for lane in 0..helpers {
                let slots = first_slot(lane + 1, helpers, bits) - first_slot(lane, helpers, bits);
                let (mine, rest) = main.split_at_mut(slots);
                main = rest;
                let short = shorts.next().expect("a short table for each helper");

                let (found, ready) = mpsc::sync_channel(BATCHES_AHEAD);
                let (spare, spares) = mpsc::channel();
                workers.push(scope.spawn(move || help(search, lane, helpers, hash_mask, data, base, from..to, pos, cyclic_pos, short, mine, son, found, spares, stop)));
                lanes.push(Lane { found: ready, spare, batch: Vec::new(), at: 0 });
            }

            let mut ahead = Ahead { lanes, boundary: from, next: from, hash_mask, bits, nice_len, lost: false };
            let result = parse(&mut ahead);
            let (reached, lost) = (ahead.next, ahead.lost);

            drop(ahead);
            let panicked = workers.into_iter().map(|worker| worker.join().is_err()).fold(false, |any, one| any | one);
            (result, reached, lost || panicked)
        });

        self.next = to;
        self.pos += span as u32;
        self.cyclic_pos = ((cyclic_pos as u64 + span as u64) % self.ring as u64) as u32;

        if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return Err(Error::Cancelled);
        }
        if lost {
            return Err(Error::WorkerPanic);
        }
        if reached != to {
            return Err(Error::malformed("internal: the parser stopped short of the span its matches were found for"));
        }
        Ok(result)
    }
}

fn shared(son: &mut [u32]) -> &[AtomicU32] { unsafe { &*(son as *mut [u32] as *const [AtomicU32]) } }

#[derive(Clone, Copy)]
struct Search {
    tree: bool,
    nice_len: u32,
    depth: u32,
    cyclic_size: u32,
    ring: u32,
}

trait Sons {
    fn at(&self, index: usize) -> u32;
    fn put(&mut self, index: usize, value: u32);
}

impl Sons for [u32] {
    #[inline(always)]
    fn at(&self, index: usize) -> u32 { self[index] }

    #[inline(always)]
    fn put(&mut self, index: usize, value: u32) { self[index] = value; }
}

struct SharedSons<'a>(&'a [AtomicU32]);

impl Sons for SharedSons<'_> {
    #[inline(always)]
    fn at(&self, index: usize) -> u32 { self.0[index].load(Ordering::Relaxed) }

    #[inline(always)]
    fn put(&mut self, index: usize, value: u32) { self.0[index].store(value, Ordering::Relaxed); }
}

#[inline(always)]
fn hashes(hash_mask: u32, data: &[u8], cur: usize) -> (usize, usize, usize) {
    let quad = &data[cur..cur + 4];
    let temp = CRC[quad[0] as usize] ^ quad[1] as u32;
    let two = temp & HASH_2_MASK;
    let three = (temp ^ ((quad[2] as u32) << 8)) & HASH_3_MASK;
    let four = (temp ^ ((quad[2] as u32) << 8) ^ (CRC[quad[3] as usize] << 5)) & hash_mask;
    (two as usize, three as usize, four as usize)
}

#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn matches_at<S: Sons + ?Sized>(search: Search, son: &mut S, cyclic_pos: u32, data: &[u8], cur: usize, avail: usize, len_limit: usize, pos: u32, mut delta2: u32, delta3: u32, cur_match: u32, matches: &mut Matches) -> u32 {
    let walk = Walk { cyclic_pos, cyclic_size: search.cyclic_size, ring: search.ring, depth: search.depth };
    let mut len_best = 1usize;

    if delta2 < search.cyclic_size && delta2 as usize <= cur && data[cur - delta2 as usize] == data[cur] {
        len_best = 2;
        matches.push(2, delta2 - 1);
    }

    if delta2 != delta3 && delta3 < search.cyclic_size && delta3 as usize <= cur && data[cur - delta3 as usize] == data[cur] {
        len_best = 3;
        matches.push(3, delta3 - 1);
        delta2 = delta3;
    }

    let mut settled = false;
    if matches.count != 0 {
        len_best = memcmplen(data, cur - delta2 as usize, cur, len_best, len_limit);
        matches.len[matches.count - 1] = len_best as u32;

        if len_best == len_limit {
            if search.tree {
                tree_insert(son, walk, data, cur, len_limit, cur_match, pos);
            } else {
                son.put(cyclic_pos as usize, cur_match);
            }
            settled = true;
        }
    }

    if !settled {
        if len_best < 3 {
            len_best = 3;
        }
        if search.tree {
            tree_find(son, walk, data, cur, len_limit, cur_match, pos, matches, len_best);
        } else {
            chain_find(son, walk, data, cur, len_limit, cur_match, pos, matches, len_best);
        }
    }

    if matches.count == 0 {
        return 0;
    }
    let last = matches.count - 1;
    let mut longest = matches.len[last] as usize;
    if longest == search.nice_len as usize {
        let limit = avail.min(MATCH_MAX_LEN as usize);
        longest = memcmplen(data, cur - matches.dist[last] as usize - 1, cur, longest, limit);
    }
    longest as u32
}

#[derive(Clone, Copy)]
struct Walk {
    cyclic_pos: u32,
    cyclic_size: u32,
    ring: u32,
    depth: u32,
}

#[allow(clippy::too_many_arguments)]
#[inline(always)]
fn chain_find<S: Sons + ?Sized>(son: &mut S, walk: Walk, data: &[u8], cur: usize, len_limit: usize, mut cur_match: u32, pos: u32, matches: &mut Matches, mut len_best: usize) {
    let Walk { cyclic_pos, cyclic_size, ring, mut depth } = walk;
    let ahead = &data[cur..cur + len_limit];

    son.put(cyclic_pos as usize, cur_match);

    loop {
        let delta = pos.wrapping_sub(cur_match);
        if depth == 0 || delta >= cyclic_size || delta as usize > cur {
            return;
        }
        depth -= 1;

        let behind = &data[cur - delta as usize..cur - delta as usize + len_limit];
        cur_match = son.at(slot(cyclic_pos, ring, delta));

        if behind[len_best] == ahead[len_best] && behind[0] == ahead[0] {
            let len = agreement(behind, ahead, 1);
            if len_best < len {
                len_best = len;
                matches.push(len, delta - 1);
                if len == len_limit {
                    return;
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
#[inline(never)]
fn tree_find<S: Sons + ?Sized>(son: &mut S, walk: Walk, data: &[u8], cur: usize, len_limit: usize, mut cur_match: u32, pos: u32, matches: &mut Matches, mut len_best: usize) {
    let Walk { cyclic_pos, cyclic_size, ring, mut depth } = walk;
    let ahead = &data[cur..cur + len_limit];

    let mut ptr0 = ((cyclic_pos as usize) << 1) + 1;
    let mut ptr1 = (cyclic_pos as usize) << 1;
    let mut len0 = 0usize;
    let mut len1 = 0usize;

    loop {
        let delta = pos.wrapping_sub(cur_match);
        if depth == 0 || delta >= cyclic_size || delta as usize > cur {
            son.put(ptr0, 0);
            son.put(ptr1, 0);
            return;
        }
        depth -= 1;

        let pair = slot(cyclic_pos, ring, delta) << 1;
        let behind = &data[cur - delta as usize..cur - delta as usize + len_limit];
        let mut len = len0.min(len1);

        if behind[len] == ahead[len] {
            len = agreement(behind, ahead, len + 1);

            if len_best < len {
                len_best = len;
                matches.push(len, delta - 1);
            }
            if len == len_limit {
                son.put(ptr1, son.at(pair));
                son.put(ptr0, son.at(pair + 1));
                return;
            }
        }

        if behind[len] < ahead[len] {
            son.put(ptr1, cur_match);
            ptr1 = pair + 1;
            cur_match = son.at(ptr1);
            len1 = len;
        } else {
            son.put(ptr0, cur_match);
            ptr0 = pair;
            cur_match = son.at(ptr0);
            len0 = len;
        }
    }
}

fn tree_insert<S: Sons + ?Sized>(son: &mut S, walk: Walk, data: &[u8], cur: usize, len_limit: usize, mut cur_match: u32, pos: u32) {
    let Walk { cyclic_pos, cyclic_size, ring, mut depth } = walk;
    let ahead = &data[cur..cur + len_limit];

    let mut ptr0 = ((cyclic_pos as usize) << 1) + 1;
    let mut ptr1 = (cyclic_pos as usize) << 1;
    let mut len0 = 0usize;
    let mut len1 = 0usize;

    loop {
        let delta = pos.wrapping_sub(cur_match);
        if depth == 0 || delta >= cyclic_size || delta as usize > cur {
            son.put(ptr0, 0);
            son.put(ptr1, 0);
            return;
        }
        depth -= 1;

        let pair = slot(cyclic_pos, ring, delta) << 1;
        let behind = &data[cur - delta as usize..cur - delta as usize + len_limit];
        let mut len = len0.min(len1);

        if behind[len] == ahead[len] {
            len = agreement(behind, ahead, len + 1);

            if len == len_limit {
                son.put(ptr1, son.at(pair));
                son.put(ptr0, son.at(pair + 1));
                return;
            }
        }

        if behind[len] < ahead[len] {
            son.put(ptr1, cur_match);
            ptr1 = pair + 1;
            cur_match = son.at(ptr1);
            len1 = len;
        } else {
            son.put(ptr0, cur_match);
            ptr0 = pair;
            cur_match = son.at(ptr0);
            len0 = len;
        }
    }
}

const BATCH: usize = 1 << 13;

const BATCHES_AHEAD: usize = 4;

const MARGIN: usize = (BATCHES_AHEAD + 2) * BATCH;

#[inline(always)]
fn owner(four: usize, helpers: usize, bits: u32) -> usize { ((four as u64 * helpers as u64) >> bits) as usize }

fn first_slot(lane: usize, helpers: usize, bits: u32) -> usize { ((lane as u64) << bits).div_ceil(helpers as u64) as usize }

#[allow(clippy::too_many_arguments)]
fn help(search: Search, lane: usize, helpers: usize, hash_mask: u32, data: &[u8], base: usize, span: std::ops::Range<usize>, mut pos: u32, mut cyclic_pos: u32, short: &mut [u32], main: &mut [u32], son: &[AtomicU32], found: mpsc::SyncSender<Vec<u32>>, spare: mpsc::Receiver<Vec<u32>>, stop: Option<&AtomicBool>) {
    let bits = (hash_mask + 1).trailing_zeros();
    let first = first_slot(lane, helpers, bits);
    let mut son = SharedSons(son);
    let mut matches = Matches::default();
    let mut at = span.start;

    while at < span.end {
        if stop.is_some_and(|flag| flag.load(Ordering::Relaxed)) {
            return;
        }

        let end = (at + BATCH).min(span.end);
        let mut batch = spare.try_recv().unwrap_or_default();
        batch.clear();

        for position in at..end {
            let cur = position - base;
            let avail = data.len() - cur;
            let len_limit = (search.nice_len as usize).min(avail);

            if len_limit >= 4 {
                let (two, three, four) = hashes(hash_mask, data, cur);

                if owner(four, helpers, bits) == lane {
                    let delta2 = pos.wrapping_sub(short[two]);
                    let delta3 = pos.wrapping_sub(short[FIX_3 + three]);
                    let cur_match = main[four - first];
                    main[four - first] = pos;

                    matches.count = 0;
                    let longest = matches_at(search, &mut son, cyclic_pos, data, cur, avail, len_limit, pos, delta2, delta3, cur_match, &mut matches);

                    batch.push(matches.count as u32 | longest << 16);
                    for index in 0..matches.count {
                        batch.push(matches.len[index]);
                        batch.push(matches.dist[index]);
                    }
                }

                short[two] = pos;
                short[FIX_3 + three] = pos;
            }

            cyclic_pos += 1;
            if cyclic_pos == search.ring {
                cyclic_pos = 0;
            }
            pos += 1;
        }

        let _ = found.send(batch);
        at = end;
    }
}

struct Lane {
    found: mpsc::Receiver<Vec<u32>>,
    spare: mpsc::Sender<Vec<u32>>,
    batch: Vec<u32>,
    at: usize,
}

pub(crate) struct Ahead {
    lanes: Vec<Lane>,
    boundary: usize,
    next: usize,
    hash_mask: u32,
    bits: u32,
    nice_len: usize,
    lost: bool,
}

impl Ahead {
    #[inline(always)]
    fn take(&mut self, data: &[u8], base: usize, matches: Option<&mut Matches>) -> u32 {
        let position = self.next;
        self.next += 1;
        if position == self.boundary {
            self.next_batch();
        }

        let cur = position - base;
        if self.nice_len.min(data.len() - cur) < 4 || self.lost {
            return 0;
        }

        let (_, _, four) = hashes(self.hash_mask, data, cur);
        let helpers = self.lanes.len();
        let lane = &mut self.lanes[owner(four, helpers, self.bits)];

        let head = lane.batch[lane.at];
        let count = (head & 0xFFFF) as usize;
        if let Some(matches) = matches {
            let pairs = &lane.batch[lane.at + 1..lane.at + 1 + 2 * count];
            for (index, pair) in pairs.chunks_exact(2).enumerate() {
                matches.len[index] = pair[0];
                matches.dist[index] = pair[1];
            }
            matches.count = count;
        }
        lane.at += 1 + 2 * count;
        head >> 16
    }
}

impl Ahead {
    #[cold]
    fn next_batch(&mut self) {
        self.boundary += BATCH;

        for lane in &mut self.lanes {
            let _ = lane.spare.send(std::mem::take(&mut lane.batch));
            match lane.found.recv() {
                Ok(batch) => {
                    lane.batch = batch;
                    lane.at = 0;
                }
                Err(_) => self.lost = true,
            }
        }
    }
}

pub(crate) trait Matcher {
    fn position(&self) -> usize;

    fn find(&mut self, data: &[u8], base: usize, matches: &mut Matches) -> u32;

    fn skip(&mut self, data: &[u8], base: usize, count: usize);
}

impl Matcher for Finder {
    #[inline(always)]
    fn position(&self) -> usize { self.next }

    #[inline(always)]
    fn find(&mut self, data: &[u8], base: usize, matches: &mut Matches) -> u32 { Finder::find(self, data, base, matches) }

    #[inline(always)]
    fn skip(&mut self, data: &[u8], base: usize, count: usize) { Finder::skip(self, data, base, count) }
}

impl Matcher for Ahead {
    #[inline(always)]
    fn position(&self) -> usize { self.next }

    #[inline(always)]
    fn find(&mut self, data: &[u8], base: usize, matches: &mut Matches) -> u32 {
        matches.count = 0;
        self.take(data, base, Some(matches))
    }

    #[inline(always)]
    fn skip(&mut self, data: &[u8], base: usize, count: usize) {
        for _ in 0..count {
            self.take(data, base, None);
        }
    }
}

#[inline(always)]
fn prefetch<T>(slot: &T) {
    #[cfg(target_arch = "x86_64")]
    unsafe {
        core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T0 }>((slot as *const T).cast())
    };
    #[cfg(not(target_arch = "x86_64"))]
    let _ = slot;
}

#[inline(always)]
fn slot(cyclic_pos: u32, ring: u32, delta: u32) -> usize { cyclic_pos.wrapping_sub(delta).wrapping_add(if delta > cyclic_pos { ring } else { 0 }) as usize }

#[inline(always)]
fn agreement(left: &[u8], right: &[u8], mut len: usize) -> usize {
    let limit = left.len().min(right.len());

    while len + 8 <= limit {
        let x = u64::from_le_bytes(left[len..len + 8].try_into().expect("eight bytes"));
        let y = u64::from_le_bytes(right[len..len + 8].try_into().expect("eight bytes"));
        if x != y {
            return len + ((x ^ y).trailing_zeros() / 8) as usize;
        }
        len += 8;
    }

    while len < limit && left[len] == right[len] {
        len += 1;
    }
    len
}
