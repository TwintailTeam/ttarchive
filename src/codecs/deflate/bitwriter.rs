/// Collects bits, least significant first, into bytes.
#[derive(Debug, Default)]
pub(crate) struct BitWriter {
    out: Vec<u8>,
    acc: u64,
    count: u32,
}

impl BitWriter {
    pub(crate) fn with_capacity(capacity: usize) -> Self { BitWriter { out: Vec::with_capacity(capacity), acc: 0, count: 0 } }

    /// Append the low `n` bits of `value`, `n` being at most 32.
    ///
    /// Fewer than 32 bits are ever left waiting, so 32 more always fit, and
    /// they leave four bytes at a time rather than one.
    #[inline]
    pub(crate) fn write_bits(&mut self, value: u32, n: u32) {
        debug_assert!(n <= 32);
        let masked = (value as u64) & ((1u64 << n) - 1);
        self.acc |= masked << self.count;
        self.count += n;
        if self.count >= 32 {
            self.out.extend_from_slice(&(self.acc as u32).to_le_bytes());
            self.acc >>= 32;
            self.count -= 32;
        }
    }

    fn flush_whole_bytes(&mut self) {
        while self.count >= 8 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc >>= 8;
            self.count -= 8;
        }
    }

    pub(crate) fn align_to_byte(&mut self) {
        self.flush_whole_bytes();
        if self.count > 0 {
            self.out.push((self.acc & 0xff) as u8);
            self.acc = 0;
            self.count = 0;
        }
    }

    pub(crate) fn write_bytes(&mut self, bytes: &[u8]) {
        debug_assert_eq!(self.count, 0, "write_bytes requires byte alignment");
        self.out.extend_from_slice(bytes);
    }

    pub(crate) fn take(&mut self) -> Vec<u8> {
        self.align_to_byte();
        std::mem::take(&mut self.out)
    }

    pub(crate) fn drain_complete_bytes(&mut self) -> Vec<u8> {
        self.flush_whole_bytes();
        std::mem::take(&mut self.out)
    }
}
