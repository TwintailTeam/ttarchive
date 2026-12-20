use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

use ttarchive::utils::io::{Limited, SectionReader};

/// A file of zeros as long as anyone asks, which is all a test of counting
/// needs and costs nothing to hold.
struct Zeros {
    at: u64,
}

impl Read for Zeros {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        buf.fill(0);
        self.at += buf.len() as u64;
        Ok(buf.len())
    }
}

impl Seek for Zeros {
    fn seek(&mut self, to: SeekFrom) -> std::io::Result<u64> {
        if let SeekFrom::Start(at) = to {
            self.at = at;
        }
        Ok(self.at)
    }
}

// A count of bytes left is 64 bits wide; a buffer's length is 32 on a 32-bit
// target. Casting the count down before comparing the two made any count
// whose low 32 bits are zero look like nothing left, so an entry of exactly
// four gibibytes read as empty. These pass on any target only if the
// comparison is made at 64 bits; on a 64-bit target they cannot fail.
const COUNTS: [u64; 4] = [1 << 32, 3 << 32, (1 << 32) + 5, u64::MAX];

#[test]
fn a_limited_reader_with_a_multiple_of_four_gibibytes_left_still_reads() {
    for left in COUNTS {
        let mut reader = Limited::new(Zeros { at: 0 }, left);
        let mut buffer = [1u8; 4096];
        assert_eq!(reader.read(&mut buffer).unwrap(), 4096, "{left} bytes left");
        assert_eq!(reader.remaining(), left - 4096);

        let mut buffered = Limited::new(BufReader::with_capacity(512, Zeros { at: 0 }), left);
        assert_eq!(buffered.fill_buf().unwrap().len(), 512, "{left} bytes left");
        buffered.consume(512);
        assert_eq!(buffered.remaining(), left - 512);
    }

    let mut nearly_done = Limited::new(Zeros { at: 0 }, 10);
    let mut buffer = [1u8; 4096];
    assert_eq!(nearly_done.read(&mut buffer).unwrap(), 10);
    assert_eq!(nearly_done.read(&mut buffer).unwrap(), 0);
}

#[test]
fn a_section_reader_over_a_multiple_of_four_gibibytes_still_reads() {
    for len in COUNTS {
        let mut section = SectionReader::new(Zeros { at: 0 }, 1000, len).unwrap();
        let mut buffer = [1u8; 4096];
        assert_eq!(section.read(&mut buffer).unwrap(), 4096, "a {len} byte section");
        assert_eq!(section.remaining(), len - 4096);
    }

    let mut short = SectionReader::new(Zeros { at: 0 }, 1000, 7).unwrap();
    let mut buffer = [1u8; 4096];
    assert_eq!(short.read(&mut buffer).unwrap(), 7);
    assert_eq!(short.read(&mut buffer).unwrap(), 0);
}
