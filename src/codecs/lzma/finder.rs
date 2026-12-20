//! The match finders behind the LZMA encoder: a hash chain for the fast
//! levels and a binary tree for the rest, both keyed on four bytes with
//! two- and three-byte tables beside them for the short matches. They follow
//! the HC4 and BT4 finders of the LZMA SDK and xz.

use crate::codecs::lzma::encode::{Feed, MATCH_MAX_LEN};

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

        let sons = if fast { cyclic_size as usize } else { cyclic_size as usize * 2 };
        Finder { hash: vec![0; FIX_4 + hash_mask as usize + 1], hash_mask, son: vec![0; sons], cyclic_pos: 0, cyclic_size, tree: !fast, fast, nice_len, depth: cycles.min(u32::MAX as usize) as u32, next: 0, pos: cyclic_size, started: false }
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
        let sons = if depth < NORMAL_FROM { cyclic_size as usize } else { cyclic_size as usize * 2 };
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
        let quad = &data[cur..cur + 4];
        let temp = CRC[quad[0] as usize] ^ quad[1] as u32;
        let two = temp & HASH_2_MASK;
        let three = (temp ^ ((quad[2] as u32) << 8)) & HASH_3_MASK;
        let four = (temp ^ ((quad[2] as u32) << 8) ^ (CRC[quad[3] as usize] << 5)) & self.hash_mask;
        (two as usize, FIX_3 + three as usize, FIX_4 + four as usize)
    }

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
            let next_cyclic = if self.cyclic_pos + 1 == self.cyclic_size { 0 } else { self.cyclic_pos + 1 };
            let pair = slot(next_cyclic, self.cyclic_size, delta) << usize::from(self.tree);
            prefetch(&self.son[pair]);
            prefetch(&data[cur + 1 - delta as usize]);
        }
    }

    #[inline(always)]
    fn advance(&mut self) {
        self.cyclic_pos += 1;
        if self.cyclic_pos == self.cyclic_size {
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
        let down = u32::MAX - self.cyclic_size;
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
        let mut delta2 = pos.wrapping_sub(self.hash[two]);
        let delta3 = pos.wrapping_sub(self.hash[three]);
        let cur_match = self.hash[four];

        self.hash[two] = pos;
        self.hash[three] = pos;
        self.hash[four] = pos;
        self.look_ahead(data, cur);

        let mut len_best = 1usize;

        if delta2 < self.cyclic_size && delta2 as usize <= cur && data[cur - delta2 as usize] == data[cur] {
            len_best = 2;
            matches.push(2, delta2 - 1);
        }

        if delta2 != delta3 && delta3 < self.cyclic_size && delta3 as usize <= cur && data[cur - delta3 as usize] == data[cur] {
            len_best = 3;
            matches.push(3, delta3 - 1);
            delta2 = delta3;
        }

        let mut settled = false;
        if matches.count != 0 {
            len_best = memcmplen(data, cur - delta2 as usize, cur, len_best, len_limit);
            matches.len[matches.count - 1] = len_best as u32;

            if len_best == len_limit {
                if self.tree {
                    self.tree_insert(data, cur, len_limit, cur_match, pos);
                } else {
                    self.son[self.cyclic_pos as usize] = cur_match;
                }
                settled = true;
            }
        }

        if !settled {
            if len_best < 3 {
                len_best = 3;
            }
            if self.tree {
                self.tree_find(data, cur, len_limit, cur_match, pos, matches, len_best);
            } else {
                self.chain_find(data, cur, len_limit, cur_match, pos, matches, len_best);
            }
        }

        self.advance();

        if matches.count == 0 {
            return 0;
        }
        let last = matches.count - 1;
        let mut longest = matches.len[last] as usize;
        if longest == self.nice_len as usize {
            let limit = avail.min(MATCH_MAX_LEN as usize);
            longest = memcmplen(data, cur - matches.dist[last] as usize - 1, cur, longest, limit);
        }
        longest as u32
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
                self.tree_insert(data, cur, len_limit, cur_match, pos);
            } else {
                self.son[self.cyclic_pos as usize] = cur_match;
            }
            self.advance();
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn chain_find(&mut self, data: &[u8], cur: usize, len_limit: usize, mut cur_match: u32, pos: u32, matches: &mut Matches, mut len_best: usize) {
        let (cyclic_pos, cyclic_size) = (self.cyclic_pos, self.cyclic_size);
        let son = &mut self.son[..];
        let ahead = &data[cur..cur + len_limit];

        son[cyclic_pos as usize] = cur_match;
        let mut depth = self.depth;

        loop {
            let delta = pos.wrapping_sub(cur_match);
            if depth == 0 || delta >= cyclic_size || delta as usize > cur {
                return;
            }
            depth -= 1;

            let behind = &data[cur - delta as usize..cur - delta as usize + len_limit];
            cur_match = son[slot(cyclic_pos, cyclic_size, delta)];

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
    fn tree_find(&mut self, data: &[u8], cur: usize, len_limit: usize, mut cur_match: u32, pos: u32, matches: &mut Matches, mut len_best: usize) {
        let (cyclic_pos, cyclic_size) = (self.cyclic_pos, self.cyclic_size);
        let son = &mut self.son[..];
        let ahead = &data[cur..cur + len_limit];

        let mut ptr0 = ((cyclic_pos as usize) << 1) + 1;
        let mut ptr1 = (cyclic_pos as usize) << 1;
        let mut len0 = 0usize;
        let mut len1 = 0usize;
        let mut depth = self.depth;

        loop {
            let delta = pos.wrapping_sub(cur_match);
            if depth == 0 || delta >= cyclic_size || delta as usize > cur {
                son[ptr0] = 0;
                son[ptr1] = 0;
                return;
            }
            depth -= 1;

            let pair = slot(cyclic_pos, cyclic_size, delta) << 1;
            let behind = &data[cur - delta as usize..cur - delta as usize + len_limit];
            let mut len = len0.min(len1);

            if behind[len] == ahead[len] {
                len = agreement(behind, ahead, len + 1);

                if len_best < len {
                    len_best = len;
                    matches.push(len, delta - 1);
                }
                if len == len_limit {
                    son[ptr1] = son[pair];
                    son[ptr0] = son[pair + 1];
                    return;
                }
            }

            if behind[len] < ahead[len] {
                son[ptr1] = cur_match;
                ptr1 = pair + 1;
                cur_match = son[ptr1];
                len1 = len;
            } else {
                son[ptr0] = cur_match;
                ptr0 = pair;
                cur_match = son[ptr0];
                len0 = len;
            }
        }
    }

    /// [`Finder::tree_find`] without the reporting.
    fn tree_insert(&mut self, data: &[u8], cur: usize, len_limit: usize, mut cur_match: u32, pos: u32) {
        let (cyclic_pos, cyclic_size) = (self.cyclic_pos, self.cyclic_size);
        let son = &mut self.son[..];
        let ahead = &data[cur..cur + len_limit];

        let mut ptr0 = ((cyclic_pos as usize) << 1) + 1;
        let mut ptr1 = (cyclic_pos as usize) << 1;
        let mut len0 = 0usize;
        let mut len1 = 0usize;
        let mut depth = self.depth;

        loop {
            let delta = pos.wrapping_sub(cur_match);
            if depth == 0 || delta >= cyclic_size || delta as usize > cur {
                son[ptr0] = 0;
                son[ptr1] = 0;
                return;
            }
            depth -= 1;

            let pair = slot(cyclic_pos, cyclic_size, delta) << 1;
            let behind = &data[cur - delta as usize..cur - delta as usize + len_limit];
            let mut len = len0.min(len1);

            if behind[len] == ahead[len] {
                len = agreement(behind, ahead, len + 1);

                if len == len_limit {
                    son[ptr1] = son[pair];
                    son[ptr0] = son[pair + 1];
                    return;
                }
            }

            if behind[len] < ahead[len] {
                son[ptr1] = cur_match;
                ptr1 = pair + 1;
                cur_match = son[ptr1];
                len1 = len;
            } else {
                son[ptr0] = cur_match;
                ptr0 = pair;
                cur_match = son[ptr0];
                len0 = len;
            }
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

/// Where position `pos - delta` keeps its entry in `son`.
#[inline(always)]
fn slot(cyclic_pos: u32, cyclic_size: u32, delta: u32) -> usize { (cyclic_pos.wrapping_sub(delta).wrapping_add(if delta > cyclic_pos { cyclic_size } else { 0 })) as usize }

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
