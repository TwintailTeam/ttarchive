const PRIME1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME5: u64 = 0x27D4_EB2F_1656_67C5;

pub struct XxHash64 {
    lanes: [u64; 4],
    buffer: [u8; 32],
    buffered: usize,
    total: u64,
    seed: u64,
}

impl Default for XxHash64 {
    fn default() -> Self { Self::new(0) }
}

impl XxHash64 {
    pub fn new(seed: u64) -> Self { XxHash64 { lanes: [seed.wrapping_add(PRIME1).wrapping_add(PRIME2), seed.wrapping_add(PRIME2), seed, seed.wrapping_sub(PRIME1)], buffer: [0u8; 32], buffered: 0, total: 0, seed } }

    pub fn hash(data: &[u8]) -> u64 {
        let mut state = XxHash64::new(0);
        state.update(data);
        state.finish()
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);

        if self.buffered > 0 {
            let want = (32 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + want].copy_from_slice(&data[..want]);
            self.buffered += want;
            data = &data[want..];
            if self.buffered < 32 {
                return;
            }
            let block = self.buffer;
            self.absorb(&block);
            self.buffered = 0;
        }

        let mut lanes = self.lanes;
        let mut blocks = data.chunks_exact(32);
        for block in &mut blocks {
            lanes[0] = round(lanes[0], word(block, 0));
            lanes[1] = round(lanes[1], word(block, 8));
            lanes[2] = round(lanes[2], word(block, 16));
            lanes[3] = round(lanes[3], word(block, 24));
        }
        self.lanes = lanes;
        data = blocks.remainder();

        self.buffer[..data.len()].copy_from_slice(data);
        self.buffered = data.len();
    }

    fn absorb(&mut self, block: &[u8; 32]) {
        self.lanes[0] = round(self.lanes[0], word(block, 0));
        self.lanes[1] = round(self.lanes[1], word(block, 8));
        self.lanes[2] = round(self.lanes[2], word(block, 16));
        self.lanes[3] = round(self.lanes[3], word(block, 24));
    }

    pub fn finish(&self) -> u64 {
        let mut hash = if self.total >= 32 {
            let [a, b, c, d] = self.lanes;
            let mut hash = a.rotate_left(1).wrapping_add(b.rotate_left(7)).wrapping_add(c.rotate_left(12)).wrapping_add(d.rotate_left(18));
            for lane in self.lanes {
                hash = merge(hash, lane);
            }
            hash
        } else {
            self.seed.wrapping_add(PRIME5)
        };

        hash = hash.wrapping_add(self.total);

        let mut tail = &self.buffer[..self.buffered];
        while tail.len() >= 8 {
            let value = u64::from_le_bytes(tail[..8].try_into().expect("eight bytes"));
            hash ^= round(0, value);
            hash = hash.rotate_left(27).wrapping_mul(PRIME1).wrapping_add(PRIME4);
            tail = &tail[8..];
        }
        if tail.len() >= 4 {
            let value = u32::from_le_bytes(tail[..4].try_into().expect("four bytes")) as u64;
            hash ^= value.wrapping_mul(PRIME1);
            hash = hash.rotate_left(23).wrapping_mul(PRIME2).wrapping_add(PRIME3);
            tail = &tail[4..];
        }
        for &byte in tail {
            hash ^= (byte as u64).wrapping_mul(PRIME5);
            hash = hash.rotate_left(11).wrapping_mul(PRIME1);
        }

        hash ^= hash >> 33;
        hash = hash.wrapping_mul(PRIME2);
        hash ^= hash >> 29;
        hash = hash.wrapping_mul(PRIME3);
        hash ^= hash >> 32;
        hash
    }
}

#[inline(always)]
fn word(block: &[u8], at: usize) -> u64 { u64::from_le_bytes(block[at..at + 8].try_into().unwrap_or([0; 8])) }

#[inline(always)]
fn round(lane: u64, value: u64) -> u64 { lane.wrapping_add(value.wrapping_mul(PRIME2)).rotate_left(31).wrapping_mul(PRIME1) }

#[inline(always)]
fn merge(hash: u64, lane: u64) -> u64 { (hash ^ round(0, lane)).wrapping_mul(PRIME1).wrapping_add(PRIME4) }

const PRIME32_1: u32 = 0x9E37_79B1;
const PRIME32_2: u32 = 0x85EB_CA77;
const PRIME32_3: u32 = 0xC2B2_AE3D;
const PRIME32_4: u32 = 0x27D4_EB2F;
const PRIME32_5: u32 = 0x1656_67B1;

pub struct XxHash32 {
    lanes: [u32; 4],
    buffer: [u8; 16],
    buffered: usize,
    total: u64,
    seed: u32,
}

impl Default for XxHash32 {
    fn default() -> Self { Self::new(0) }
}

impl XxHash32 {
    pub fn new(seed: u32) -> Self { XxHash32 { lanes: [seed.wrapping_add(PRIME32_1).wrapping_add(PRIME32_2), seed.wrapping_add(PRIME32_2), seed, seed.wrapping_sub(PRIME32_1)], buffer: [0u8; 16], buffered: 0, total: 0, seed } }

    pub fn hash(data: &[u8]) -> u32 {
        let mut state = XxHash32::new(0);
        state.update(data);
        state.finish()
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.total = self.total.wrapping_add(data.len() as u64);

        if self.buffered > 0 {
            let want = (16 - self.buffered).min(data.len());
            self.buffer[self.buffered..self.buffered + want].copy_from_slice(&data[..want]);
            self.buffered += want;
            data = &data[want..];
            if self.buffered < 16 {
                return;
            }
            absorb32(&mut self.lanes, &self.buffer);
            self.buffered = 0;
        }

        let mut lanes = self.lanes;
        let (blocks, rest) = data.as_chunks::<16>();
        for block in blocks {
            absorb32(&mut lanes, block);
        }
        self.lanes = lanes;

        self.buffer[..rest.len()].copy_from_slice(rest);
        self.buffered = rest.len();
    }

    pub fn finish(&self) -> u32 {
        let mut hash = if self.total >= 16 {
            let [a, b, c, d] = self.lanes;
            a.rotate_left(1).wrapping_add(b.rotate_left(7)).wrapping_add(c.rotate_left(12)).wrapping_add(d.rotate_left(18))
        } else {
            self.seed.wrapping_add(PRIME32_5)
        };

        hash = hash.wrapping_add(self.total as u32);

        let (words, tail) = self.buffer[..self.buffered].as_chunks::<4>();
        for word in words {
            hash = hash.wrapping_add(u32::from_le_bytes(*word).wrapping_mul(PRIME32_3));
            hash = hash.rotate_left(17).wrapping_mul(PRIME32_4);
        }
        for &byte in tail {
            hash = hash.wrapping_add((byte as u32).wrapping_mul(PRIME32_5));
            hash = hash.rotate_left(11).wrapping_mul(PRIME32_1);
        }

        hash ^= hash >> 15;
        hash = hash.wrapping_mul(PRIME32_2);
        hash ^= hash >> 13;
        hash = hash.wrapping_mul(PRIME32_3);
        hash ^= hash >> 16;
        hash
    }
}

#[inline(always)]
fn absorb32(lanes: &mut [u32; 4], block: &[u8; 16]) {
    for (lane, word) in lanes.iter_mut().zip(block.as_chunks::<4>().0) {
        *lane = lane.wrapping_add(u32::from_le_bytes(*word).wrapping_mul(PRIME32_2)).rotate_left(13).wrapping_mul(PRIME32_1);
    }
}
