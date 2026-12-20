//! The match finders behind the LZMA encoder: a hash chain for the fast
//! levels and a binary tree for the rest, both keyed on four bytes with
//! two- and three-byte tables beside them for the short matches. They follow
//! the HC4 and BT4 finders of the LZMA SDK and xz.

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

/// The largest window the tables can describe: positions are kept as 32-bit
/// offsets, and one past the window has to fit as well.
const MAX_WINDOW: usize = 3 << 29;

/// Below this search depth the encoder parses greedily over a hash chain;
/// from it up, it weighs its choices over a binary tree.
const NORMAL_FROM: usize = 16;

/// From this search depth up, the search goes on for longer matches before
/// it settles for one, and looks at more candidates on the way.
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

/// How far the bytes at `a` and at `b` agree, given that the first `len` do,
/// looking no further than `limit`.
#[inline(always)]
pub(crate) fn memcmplen(data: &[u8], a: usize, b: usize, len: usize, limit: usize) -> usize {
    if len >= limit {
        return len;
    }
    agreement(&data[a..a + limit], &data[b..b + limit], len)
}

/// The matches found at one position, shortest first, each longer than the
/// one before and at the shortest distance that gives its length.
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
    /// The two-, three- and four-byte hash tables, one after another. Each
    /// slot holds the last position that hashed there, or zero for none.
    hash: Vec<u32>,
    hash_mask: u32,

    /// For the chain, the position before each one that shared its hash.
    /// For the tree, each position's two children.
    son: Vec<u32>,
    cyclic_pos: u32,
    cyclic_size: u32,

    /// How many positions `son` has room for: the window and a margin.
    /// A position's entry is not written over until that many more have
    /// been taken in, so helpers that search side by side, one of them the
    /// margin ahead of another, never take an entry the other still reads.
    ring: u32,

    tree: bool,
    fast: bool,
    nice_len: u32,
    depth: u32,

    /// The position in the stream that the finder takes in next, and the
    /// same position as the tables know it: offset so that zero can mean
    /// "none" and everything within the window stays above it.
    next: usize,
    pos: u32,
    started: bool,

    /// The copies of the two short tables that helpers searching ahead of
    /// the parser keep, all but the first, which has the tables themselves.
    shorts: Vec<Vec<u32>>,
}

impl Finder {
    /// A finder for `len` bytes of input, or `usize::MAX` when that is not
    /// known, searched within `window`. `depth` sets how hard it looks, and
    /// with that which finder this is and how the encoder parses with it.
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

    /// How large the window's table and the four-byte hash table are.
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

    /// The bytes [`Finder::new`] sets aside for the same arguments.
    pub fn memory(len: usize, window: usize, depth: usize) -> usize {
        let (cyclic_size, hash_mask) = Self::shape(len, window);
        let ring = cyclic_size as usize + MARGIN;
        let sons = if depth < NORMAL_FROM { ring } else { ring * 2 };
        (FIX_4 + hash_mask as usize + 1 + sons) * size_of::<u32>()
    }

    pub(crate) fn is_fast(&self) -> bool { self.fast }

    pub(crate) fn nice_len(&self) -> usize { self.nice_len as usize }

    /// The position the finder takes in next.
    pub(crate) fn position(&self) -> usize { self.next }

    /// Begin, or begin again, at `at`, knowing nothing of what came before.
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

    /// Make the internal positions start `room` short of where they wrap,
    /// so that a test can reach the renumbering without four gigabytes of
    /// input.
    #[doc(hidden)]
    pub fn nearing_wrap(mut self, room: u32) -> Self {
        self.pos = (u32::MAX - room).max(self.cyclic_size);
        self
    }

    /// Take in the position `at` without looking for matches there.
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

    /// The four-byte table and the tree are far larger than the cache, so
    /// the slot a position hashes to is a miss, and so is the root of the
    /// tree it leads to. Both are asked for ahead of time, while the tree
    /// of the position in hand is walked: the slot of the position after
    /// next, and, through the slot asked for last time, the root that the
    /// next position will start from.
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

    /// Positions are 32-bit, so before they run out everything is moved
    /// down. Whatever falls to zero or below was out of the window anyway.
    #[cold]
    fn renumber(&mut self) {
        let down = self.pos - self.cyclic_size;
        for slot in self.hash.iter_mut().chain(self.son.iter_mut()) {
            *slot = slot.saturating_sub(down);
        }
        self.pos -= down;
    }

    /// Find the matches at the next position and take it in. Returns the
    /// length of the longest, which may be more than the last entry says:
    /// the search stops at its "nice" length and the match is then followed
    /// as far as it goes.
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

    /// Take in `count` positions without reporting what matches there.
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

    /// Whether [`Finder::ahead`] can take a span of `span` positions: the
    /// helpers number the positions without stopping to move them down, so
    /// the whole span has to fit in what 32 bits leave above the window.
    pub(crate) fn has_room_ahead(&self, span: usize) -> bool { (self.cyclic_size as u64 + span as u64) < u32::MAX as u64 }

    /// Search from the next position up to `to` on `helpers` threads of
    /// their own, and run `parse` here with what they find.
    ///
    /// What matches at a position, and what taking it in does to the
    /// tables, does not depend on what the parser makes of it, so the
    /// search can run ahead of the parser. And the chain or tree behind one
    /// slot of the four-byte table has nothing to do with the one behind
    /// another, so the slots can be shared out: each helper goes over every
    /// position, keeps a copy of the two short tables, which every position
    /// writes to, and searches where the four-byte hash falls to it. A
    /// position's matches are then exactly those one finder would report,
    /// and the tables end as it would leave them.
    ///
    /// `parse` has to take in every position up to `to`, as it would with
    /// the finder itself, unless `stop` is raised: then the helpers leave
    /// off, `parse` may too, and the call ends in [`Error::Cancelled`] with
    /// the tables in no state to be used again.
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

            // With the parser gone no helper is kept waiting, and each
            // goes on to the end of the span.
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

/// The table of links as threads that each write only their own entries
/// may share it.
fn shared(son: &mut [u32]) -> &[AtomicU32] {
    // SAFETY: an AtomicU32 has the size, alignment and bit patterns of a
    // u32, and the exclusive borrow this is made from means nothing else
    // reads or writes the table for as long as the shared one lives.
    unsafe { &*(son as *mut [u32] as *const [AtomicU32]) }
}

/// What a finder is asked to do at each position, the same for all of
/// them.
#[derive(Clone, Copy)]
struct Search {
    tree: bool,
    nice_len: u32,
    depth: u32,
    cyclic_size: u32,
    ring: u32,
}

/// Where the chain keeps each position's forerunner, or the tree its two
/// children. One finder has the table to itself; several working ahead of
/// the parser share it, each writing only the entries of its own trees.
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

/// The three hashes of the four bytes at `cur`, each an index into its own
/// table.
#[inline(always)]
fn hashes(hash_mask: u32, data: &[u8], cur: usize) -> (usize, usize, usize) {
    let quad = &data[cur..cur + 4];
    let temp = CRC[quad[0] as usize] ^ quad[1] as u32;
    let two = temp & HASH_2_MASK;
    let three = (temp ^ ((quad[2] as u32) << 8)) & HASH_3_MASK;
    let four = (temp ^ ((quad[2] as u32) << 8) ^ (CRC[quad[3] as usize] << 5)) & hash_mask;
    (two as usize, three as usize, four as usize)
}

/// The matches at `cur`, given what the three tables held for it: the
/// distances `delta2` and `delta3` to the last position with the same two
/// and three bytes, and `cur_match`, the last with the same four. The
/// position is taken into the chain or the tree on the way. Returns the
/// length of the longest match, followed past the search's "nice" length.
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

/// Where a walk down a chain or a tree starts from and how far it goes.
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

/// Walk down the tree from its root, splitting it into what sorts below
/// the bytes at `cur` and what sorts above, which become the new root's
/// two children, and reporting every match longer than the last.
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

/// [`tree_find`] without the reporting.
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

/// How many positions a helper searches before it hands the parser what it
/// found. Long enough that the handing over costs nothing, short enough
/// that the parser is never kept waiting for long.
const BATCH: usize = 1 << 13;

/// How many batches a helper may have waiting for the parser.
const BATCHES_AHEAD: usize = 4;

/// The most positions one helper can be ahead of another. The parser takes
/// a batch from every helper before it reads any of it, so the slowest has
/// finished the batch the parser is in, and the fastest has at most
/// [`BATCHES_AHEAD`] waiting and one more in hand.
const MARGIN: usize = (BATCHES_AHEAD + 2) * BATCH;

/// Which helper has the four-byte table's slot `four`, and with it every
/// position that hashes there and the tree or chain they form. The slots
/// are shared out in runs, so that each helper has a stretch of the table
/// to itself.
#[inline(always)]
fn owner(four: usize, helpers: usize, bits: u32) -> usize { ((four as u64 * helpers as u64) >> bits) as usize }

/// The first slot of the four-byte table that helper `lane` has.
fn first_slot(lane: usize, helpers: usize, bits: u32) -> usize { (((lane as u64) << bits).div_ceil(helpers as u64)) as usize }

/// One helper: go over every position of the span, keep the short tables
/// up to date, and search at the positions whose four-byte hash is this
/// helper's. What it finds goes to the parser a batch at a time, one word
/// for the count of matches and the longest length, then each match's
/// length and distance.
#[allow(clippy::too_many_arguments)]
fn help(search: Search, lane: usize, helpers: usize, hash_mask: u32, data: &[u8], base: usize, span: std::ops::Range<usize>, mut pos: u32, mut cyclic_pos: u32, short: &mut [u32], main: &mut [u32], son: &[AtomicU32], found: mpsc::SyncSender<Vec<u32>>, spare: mpsc::Receiver<Vec<u32>>, stop: Option<&AtomicBool>) {
    let bits = (hash_mask + 1).trailing_zeros();
    let first = first_slot(lane, helpers, bits);
    let mut son = SharedSons(son);
    let mut matches = Matches::default();
    let mut at = span.start;

    while at < span.end {
        // Called off, the tables are not going to be used again, so there
        // is no end of the span to reach.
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

        // The tables have to reach the end of the span whether or not
        // anyone is still listening.
        let _ = found.send(batch);
        at = end;
    }
}

/// One helper's findings as the parser reads them.
struct Lane {
    found: mpsc::Receiver<Vec<u32>>,
    spare: mpsc::Sender<Vec<u32>>,
    batch: Vec<u32>,
    at: usize,
}

/// The matches that helpers find ahead of the parser, read in the order
/// of the positions.
pub(crate) struct Ahead {
    lanes: Vec<Lane>,
    /// Where the batch after the one in hand begins.
    boundary: usize,
    next: usize,
    hash_mask: u32,
    bits: u32,
    nice_len: usize,
    lost: bool,
}

impl Ahead {
    /// Step over the next position, copying its matches into `matches` if
    /// they are wanted. Returns the longest length.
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
    /// Take the next batch from every helper, waiting for each to finish
    /// it. No helper is then behind the batch the parser reads, which is
    /// what [`MARGIN`] counts on.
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

/// Where the encoder gets its matches: a finder it drives itself, or
/// helpers that have been over the same positions before it.
pub(crate) trait Matcher {
    /// The position taken in next.
    fn position(&self) -> usize;

    /// Find the matches at the next position and take it in.
    fn find(&mut self, data: &[u8], base: usize, matches: &mut Matches) -> u32;

    /// Take in `count` positions without reporting what matches there.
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

/// Ask for the memory around `slot` ahead of its use.
#[inline(always)]
fn prefetch<T>(slot: &T) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: the instruction is part of SSE, which every x86_64 processor
    // has, and it reads nothing: it only hints at an address, here that of
    // a live reference.
    unsafe {
        core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T0 }>((slot as *const T).cast())
    };
    #[cfg(not(target_arch = "x86_64"))]
    let _ = slot;
}

/// Where position `pos - delta` keeps its entry in `son`, which has room
/// for `ring` positions.
#[inline(always)]
fn slot(cyclic_pos: u32, ring: u32, delta: u32) -> usize { (cyclic_pos.wrapping_sub(delta).wrapping_add(if delta > cyclic_pos { ring } else { 0 })) as usize }

/// How far two equally long stretches agree, given that the first `len`
/// bytes do.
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
