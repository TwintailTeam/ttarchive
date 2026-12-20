use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};

use crate::codecs::lzma::decode::{LzmaCore, Properties, Stop};
use crate::codecs::lzma::encode::{Encoder, Finder, MATCH_MAX_LEN, RangeEncoder, Sliding, properties_byte};
use crate::codecs::lzma::range::RangeDecoder;
use crate::codecs::lzma::window::Window;
use crate::utils::error::{Error, Result};

const CONTROL_END: u8 = 0x00;
const CONTROL_STORED_RESET: u8 = 0x01;
const CONTROL_STORED: u8 = 0x02;

const MAX_LC_LP: u32 = 4;

pub fn dictionary_size(byte: u8) -> Result<u32> {
    if byte > 40 {
        return Err(Error::malformed(format!("invalid lzma2 dictionary size byte {byte}")));
    }
    if byte == 40 {
        return Ok(u32::MAX);
    }
    let base = 2 | (byte as u32 & 1);
    Ok(base << (byte as u32 / 2 + 11))
}

pub struct Lzma2Decoder<R> {
    inner: R,
    core: Option<LzmaCore>,
    window: Window,
    props: Option<Properties>,
    dict_size: u32,
    started: bool,
    after_stored: bool,
    finished: bool,
    failed: bool,
    spare: Box<[u8]>,
}

impl<R: Read> Lzma2Decoder<R> {
    pub fn new(inner: R, dict_size: u32) -> Self { Lzma2Decoder { inner, core: None, window: Window::new(dict_size as usize), props: None, dict_size, started: false, after_stored: false, finished: false, failed: false, spare: Vec::new().into_boxed_slice() } }

    pub fn into_inner(self) -> R { self.inner }

    /// The dictionary the stream was opened with, in bytes.
    ///
    /// Nothing is set aside for it up front: the window grows with what is
    /// decoded, so this is the most the decoder will come to hold, not what it
    /// holds now.
    pub fn dictionary_size(&self) -> u32 { self.dict_size }

    fn byte(&mut self) -> Result<Option<u8>> {
        let mut b = [0u8; 1];
        match self.inner.read(&mut b) {
            Ok(0) => Ok(None),
            Ok(_) => Ok(Some(b[0])),
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => self.byte(),
            Err(e) => Err(Error::from(e)),
        }
    }

    fn u16be(&mut self) -> Result<u32> {
        let high = self.byte()?.ok_or_else(|| Error::malformed("truncated lzma2 chunk header"))?;
        let low = self.byte()?.ok_or_else(|| Error::malformed("truncated lzma2 chunk header"))?;
        Ok(((high as u32) << 8) | low as u32)
    }

    fn chunk(&mut self) -> Result<()> {
        let Some(control) = self.byte()? else {
            return Err(Error::malformed("lzma2 stream ends without the zero byte that closes it"));
        };

        if control == CONTROL_END {
            self.finished = true;
            return Ok(());
        }

        if control == CONTROL_STORED || control == CONTROL_STORED_RESET {
            if control == CONTROL_STORED_RESET {
                self.window.reset_dictionary();
                self.started = true;
                self.core = None;
                self.props = None;
            } else if !self.started {
                return Err(Error::malformed("lzma2 stream begins with a chunk that does not reset the dictionary"));
            }

            let len = self.u16be()? as usize + 1;
            self.window.extend_from_reader(&mut self.inner, len).map_err(|e| if e.kind() == std::io::ErrorKind::UnexpectedEof { Error::malformed("lzma2 stored chunk runs past the end of the stream") } else { Error::from(e) })?;
            self.after_stored = true;
            return Ok(());
        }

        if control < 0x80 {
            return Err(Error::malformed(format!("invalid lzma2 control byte {control:#04x}")));
        }

        let reset = (control >> 5) & 0x3;
        let unpacked = (((control as u64) & 0x1f) << 16) + self.u16be()? as u64 + 1;
        let packed = self.u16be()? as u64 + 1;

        if reset >= 2 {
            let byte = self.byte()?.ok_or_else(|| Error::malformed("lzma2 chunk claims properties but has none"))?;
            let props = Properties::from_byte(byte, self.dict_size)?;
            if props.lc + props.lp > MAX_LC_LP {
                return Err(Error::malformed(format!("lzma2 chunk sets lc={} and lp={}; together they may not pass {MAX_LC_LP}", props.lc, props.lp)));
            }
            self.props = Some(props);
        }
        let props = self.props.ok_or_else(|| Error::malformed("lzma2 chunk uses properties that were never sent"))?;

        if reset == 3 {
            self.window.reset_dictionary();
        }
        if self.after_stored && reset == 0 && self.core.is_none() {
            return Err(Error::malformed("lzma2 chunk continues a state that no earlier chunk established"));
        }
        self.after_stored = false;

        if reset >= 1 || self.core.is_none() {
            match &mut self.core {
                Some(core) => core.reset(props),
                none => *none = Some(LzmaCore::new(props)),
            }
        }
        if !self.started {
            if reset != 3 {
                return Err(Error::malformed("lzma2 stream begins with a chunk that does not reset the dictionary"));
            }
            self.started = true;
        }

        let limit = self.window.total() + unpacked;
        let mut section = (&mut self.inner).take(packed);
        let spare = std::mem::take(&mut self.spare);
        let mut rc = RangeDecoder::with_buffer(&mut section, spare)?;
        if !rc.starts_clean() {
            self.spare = rc.into_buffer();
            return Err(Error::malformed("lzma2 chunk does not open with the zero byte every range coder writes first"));
        }
        let core = self.core.as_mut().expect("core was just created");

        let outcome = core.decode(&mut rc, &mut self.window, limit, limit);
        let spent = rc.consumed() as u64;
        let settled = rc.is_settled();
        self.spare = rc.into_buffer();

        if outcome? == Stop::Marker {
            return Err(Error::malformed("lzma2 chunk holds an end marker; lzma2 ends its chunks by size alone"));
        }
        if spent != packed || !settled {
            return Err(Error::malformed(format!("lzma2 chunk declares {packed} packed bytes but its data ends after {spent}")));
        }
        Ok(())
    }
}

impl<R: Read> Read for Lzma2Decoder<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.failed {
            return Err(Error::malformed("the lzma2 stream already failed and cannot be read further").into());
        }
        while self.window.pending() == 0 && !self.finished {
            self.window.drain();
            if let Err(error) = self.chunk() {
                self.failed = true;
                return Err(error.into());
            }
        }
        Ok(self.window.take(buf))
    }
}

/// The most one chunk may unpack to, and the most it may take up packed:
/// what the 21 and 16 bits its header gives the two sizes can say.
const MAX_UNPACKED: usize = 1 << 21;
const MAX_PACKED: usize = 1 << 16;

/// A chunk is closed once it has packed this much. The encoder is asked
/// between runs of the parser, and one run can add a few kilobytes more, so
/// the gap to [`MAX_PACKED`] is the room for that.
const PACKED_ENOUGH: usize = MAX_PACKED - (1 << 13);

/// The most a chunk that is stored rather than packed may hold.
const MAX_STORED: usize = 1 << 16;

const RESERVE: usize = MATCH_MAX_LEN as usize + 1;

/// How much of a stream is packed before the dictionary is reset and the
/// next block begun, for a writer that works in blocks.
///
/// A block knows nothing of the one before, which is what lets several be
/// packed at once, and what it costs is the matches that would have reached
/// back across the join. Three dictionaries to a block keeps that under a
/// hundredth of the output, and is where xz cuts its own; 7-Zip takes four.
/// A megabyte at least, so that a block is worth a thread, and 256 MiB at
/// most unless the dictionary itself is larger.
pub fn block_size(dictionary: u32) -> usize {
    let dictionary = dictionary as usize;
    dictionary.saturating_mul(BLOCK_DICTIONARIES).clamp(1 << 20, 1 << 28).max(dictionary)
}

const BLOCK_DICTIONARIES: usize = 3;

pub struct Writer<W: Write> {
    out: W,
    encoder: Encoder,
    finder: Finder,
    window: Sliding,
    props: Properties,
    props_byte: u8,
    at: usize,
    first: bool,
    fresh_state: bool,

    /// How much goes into a block, and how much of the one being written
    /// has been taken in.
    block: usize,
    held: usize,
}

impl<W: Write> Writer<W> {
    pub fn new(out: W, props: Properties, depth: usize, expected: usize) -> Self {
        let dict = props.dict_size as usize;

        Writer { out, encoder: Encoder::new(props), finder: Finder::new(expected, dict, depth), window: Sliding::new(dict + MATCH_MAX_LEN as usize), props, props_byte: properties_byte(props), at: 0, first: true, fresh_state: true, block: usize::MAX, held: 0 }
    }

    /// Reset the dictionary after every `block` bytes of input.
    ///
    /// The stream is then what [`BlockWriter`] writes with any number of
    /// threads: each block packed as a stream of its own would be, one after
    /// another, and closed once.
    pub fn in_blocks(mut self, block: usize) -> Self {
        self.block = block.max(1);
        self
    }

    pub fn push(&mut self, mut bytes: &[u8]) -> Result<()> {
        while !bytes.is_empty() {
            if self.held == self.block {
                self.begin_block();
            }

            let take = bytes.len().min(self.block - self.held);
            self.window.push(&bytes[..take]);
            self.held += take;
            bytes = &bytes[take..];
            self.drain(self.held == self.block)?;
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<W> {
        self.drain(true)?;
        self.out.write_all(&[CONTROL_END])?;
        Ok(self.out)
    }

    /// Write out what is held and stop, leaving the stream open for another
    /// block to follow.
    fn end_block(mut self) -> Result<W> {
        self.drain(true)?;
        Ok(self.out)
    }

    /// Forget everything, as a new writer would know nothing, so that the
    /// next chunk resets the dictionary and what follows it is a block that
    /// could have been packed anywhere. The tables are wiped, not set aside
    /// anew: they are as large for every block.
    fn begin_block(&mut self) {
        self.encoder = Encoder::new(self.props);
        self.finder.start_at(0);
        self.window.restart();
        self.at = 0;
        self.first = true;
        self.fresh_state = true;
        self.held = 0;
    }

    /// Write every chunk there is input for.
    ///
    /// A chunk is begun only when all it could hold is there, with the bytes
    /// a match at its very end would be compared against, or when no more is
    /// coming. That way the chunks fall in the same places however the input
    /// was handed over, and a stream pushed in pieces is the stream one push
    /// would have written.
    fn drain(&mut self, last: bool) -> Result<()> {
        loop {
            let available = self.window.end() - self.at;
            if available == 0 || (!last && available < MAX_UNPACKED + RESERVE) {
                break;
            }
            self.chunk(available.min(MAX_UNPACKED))?;
        }

        self.window.retain(self.at, self.props.dict_size as usize + MATCH_MAX_LEN as usize);
        Ok(())
    }

    /// Write one chunk of at most `room` bytes of input: as much as packs
    /// into what a chunk may hold, or, where packing does not shrink it,
    /// the bytes as they are.
    fn chunk(&mut self, room: usize) -> Result<()> {
        let props = self.props;
        let props_byte = self.props_byte;
        let from = self.at;

        let Writer { out, encoder, finder, window, first, fresh_state, .. } = self;
        let feed = window.feed();

        let mut coder = RangeEncoder::new(Vec::new());
        let end = encoder.encode_until(&feed, from, from + room, finder, &mut coder, PACKED_ENOUGH);
        let packed = coder.finish()?;
        let unpacked = end - from;

        if packed.len() <= MAX_PACKED && packed.len() < unpacked {
            let reset: u8 = if *first {
                3
            } else if *fresh_state {
                2
            } else {
                0
            };

            let size = (unpacked - 1) as u32;
            let stored = (packed.len() - 1) as u32;

            let mut header = [0u8; 6];
            header[0] = 0x80 | (reset << 5) | ((size >> 16) as u8);
            header[1] = (size >> 8) as u8;
            header[2] = size as u8;
            header[3] = (stored >> 8) as u8;
            header[4] = stored as u8;
            header[5] = props_byte;

            out.write_all(&header[..if reset >= 2 { 6 } else { 5 }])?;
            out.write_all(&packed)?;
            *fresh_state = false;
            *first = false;
        } else {
            for piece in feed.slice(from, end).chunks(MAX_STORED) {
                let control = if *first { CONTROL_STORED_RESET } else { CONTROL_STORED };
                out.write_all(&[control, ((piece.len() - 1) >> 8) as u8, (piece.len() - 1) as u8])?;
                out.write_all(piece)?;
                *first = false;
            }

            *encoder = Encoder::new(props);
            *fresh_state = true;
        }

        self.at = end;
        Ok(())
    }
}

/// Pack `block` as an LZMA2 stream that is left open: every chunk it needs,
/// the first resetting the dictionary, and no closing byte.
///
/// The flags in `stop` are looked at now and then, and the work given up
/// once any is set: the one that says the result is no longer wanted, and
/// the caller's own, if it has one.
pub(crate) fn pack_block(block: &[u8], props: Properties, depth: usize, expected: usize, stop: &[&AtomicBool]) -> Result<Vec<u8>> {
    let mut writer = Writer::new(Vec::with_capacity(block.len() / 3 + 64), props, depth, expected);

    for piece in block.chunks(ONE_SHOT_PIECE) {
        if stop.iter().any(|flag| flag.load(Ordering::Relaxed)) {
            return Err(Error::Cancelled);
        }
        writer.push(piece)?;
    }
    writer.end_block()
}

/// The byte that closes an LZMA2 stream, after the last of its blocks.
pub(crate) const END_OF_STREAM: u8 = CONTROL_END;

/// An LZMA2 writer that cuts its input into blocks and packs several at
/// once.
///
/// LZMA2 lets a stream reset its dictionary partway through, and a block
/// that starts with a reset depends on nothing before it. So the input is
/// cut every [`block_size`] bytes, the blocks are packed on as many threads
/// as were asked for, and what they pack to is written in order with one
/// closing byte after the last. This is how 7-Zip and xz use more than one
/// thread on a single stream.
///
/// Where the cuts fall depends on the dictionary alone, and each block is
/// packed the same way wherever it is packed, so the stream is the same
/// bytes for any number of threads, one included.
///
/// With one thread nothing is held back: the input is packed as it arrives.
/// With more, a block is gathered whole before it is handed over, and up to
/// a block per thread is being packed at any time, each with an encoder of
/// its own, so the writer holds about `threads` times a block, what it packs
/// to, and [`encoder_memory`](crate::codecs::lzma::encode::encoder_memory).
/// No thread is started for a stream of a single block.
pub struct BlockWriter<W: Write>(Mode<W>);

enum Mode<W: Write> {
    Inline(Box<Writer<W>>),
    Shared(Box<Shared<W>>),
}

struct Shared<W: Write> {
    out: W,
    crew: Crew<Vec<u8>>,
    block: usize,
    filling: Vec<u8>,
    done: Vec<Vec<u8>>,
}

impl<W: Write> BlockWriter<W> {
    pub fn new(out: W, props: Properties, depth: usize, expected: usize, threads: usize) -> Self {
        let block = block_size(props.dict_size);
        if threads <= 1 {
            return BlockWriter(Mode::Inline(Box::new(Writer::new(out, props, depth, expected).in_blocks(block))));
        }

        let packer = move |bytes: Vec<u8>, stop: &AtomicBool| pack_block(&bytes, props, depth, expected, &[stop]);
        BlockWriter(Mode::Shared(Box::new(Shared { out, crew: Crew::new(packer, threads), block, filling: Vec::new(), done: Vec::new() })))
    }

    /// A writer that cuts its input every `block` bytes and has `packer`
    /// turn each block into what is written for it, on up to `threads`
    /// threads. This is the machinery without the LZMA2, for tests.
    #[doc(hidden)]
    pub fn with_packer<P: Fn(&[u8]) -> Result<Vec<u8>> + Send + Sync + 'static>(out: W, block: usize, threads: usize, packer: P) -> Self { BlockWriter(Mode::Shared(Box::new(Shared { out, crew: Crew::new(move |bytes: Vec<u8>, _: &AtomicBool| packer(&bytes), threads), block: block.max(1), filling: Vec::new(), done: Vec::new() }))) }

    pub fn push(&mut self, mut bytes: &[u8]) -> Result<()> {
        let shared = match &mut self.0 {
            Mode::Inline(writer) => return writer.push(bytes),
            Mode::Shared(shared) => shared,
        };

        while !bytes.is_empty() {
            if shared.filling.len() == shared.block {
                shared.crew.hand_over(std::mem::take(&mut shared.filling), false, &mut shared.done)?;
                for packed in shared.done.drain(..) {
                    shared.out.write_all(&packed)?;
                }
            }

            let take = bytes.len().min(shared.block - shared.filling.len());
            shared.filling.extend_from_slice(&bytes[..take]);
            bytes = &bytes[take..];
        }
        Ok(())
    }

    pub fn finish(self) -> Result<W> {
        match self.0 {
            Mode::Inline(writer) => writer.finish(),
            Mode::Shared(shared) => {
                let Shared { mut out, mut crew, filling, mut done, .. } = *shared;

                if !filling.is_empty() {
                    crew.hand_over(filling, true, &mut done)?;
                }
                crew.wait(&mut done)?;
                for packed in done {
                    out.write_all(&packed)?;
                }
                out.write_all(&[CONTROL_END])?;
                Ok(out)
            }
        }
    }
}

/// What packs one block: the block, and a flag that is raised once the
/// result is no longer wanted.
type Packer<J> = dyn Fn(J, &AtomicBool) -> Result<Vec<u8>> + Send + Sync;

/// Threads that pack blocks side by side and give back what they packed
/// in the order the blocks were handed over.
///
/// No more blocks are out at a time than there are threads, and no more
/// results are kept waiting for an earlier one than that again, which is
/// what bounds the memory held. Threads are started as blocks arrive to
/// keep them busy, never before.
pub(crate) struct Crew<J: Send + 'static> {
    packer: Arc<Packer<J>>,
    threads: usize,

    jobs: Option<mpsc::Sender<(u64, J)>>,
    queue: Arc<Mutex<mpsc::Receiver<(u64, J)>>>,
    report: mpsc::Sender<(u64, Result<Vec<u8>>)>,
    results: mpsc::Receiver<(u64, Result<Vec<u8>>)>,
    workers: Vec<std::thread::JoinHandle<()>>,
    stop: Arc<AtomicBool>,

    /// Blocks handed over, blocks that have come back, and blocks given
    /// back to the caller.
    sent: u64,
    back: u64,
    given: u64,
    /// What came back ahead of a block that is still being packed.
    ready: BTreeMap<u64, Vec<u8>>,
    failed: bool,
}

impl<J: Send + 'static> Crew<J> {
    pub(crate) fn new<P: Fn(J, &AtomicBool) -> Result<Vec<u8>> + Send + Sync + 'static>(packer: P, threads: usize) -> Self {
        let (jobs, queue) = mpsc::channel();
        let (report, results) = mpsc::channel();

        Crew { packer: Arc::new(packer), threads: threads.max(1), jobs: Some(jobs), queue: Arc::new(Mutex::new(queue)), report, results, workers: Vec::new(), stop: Arc::new(AtomicBool::new(false)), sent: 0, back: 0, given: 0, ready: BTreeMap::new(), failed: false }
    }

    /// How many blocks are out: handed over and not yet given back.
    pub(crate) fn out(&self) -> u64 { self.sent - self.given }

    /// Pass a block to a thread, waiting for one to come free if all are
    /// at work. Whatever is finished and next in line by then is added to
    /// `done`.
    ///
    /// A block that is `alone`, with nothing out and nothing more to come
    /// straight after it, is packed here if no thread has been started yet:
    /// there is nothing for it to run beside.
    pub(crate) fn hand_over(&mut self, job: J, alone: bool, done: &mut Vec<Vec<u8>>) -> Result<()> {
        if self.failed {
            return Err(Error::malformed("the block packer already failed and cannot take more"));
        }

        while let Ok(packed) = self.results.try_recv() {
            self.take_back(packed, done)?;
        }
        while self.sent - self.back >= self.threads as u64 || self.ready.len() >= self.threads {
            self.receive(done)?;
        }

        let idle = self.workers.len() as u64 > self.sent - self.back;
        let here = if self.workers.is_empty() { alone && self.out() == 0 } else { false };
        if here || (!idle && self.workers.len() < self.threads && !self.enlist() && self.workers.is_empty()) {
            // Nothing is out when there are no threads, so this is next
            // in line.
            let packed = (self.packer)(job, &self.stop).inspect_err(|_| self.failed = true)?;
            done.push(packed);
            return Ok(());
        }

        let jobs = self.jobs.as_ref().ok_or_else(|| Error::malformed("internal: the block packer was already dismissed"))?;
        jobs.send((self.sent, job)).map_err(|_| Error::WorkerPanic)?;
        self.sent += 1;
        Ok(())
    }

    /// Wait until every block handed over has been added to `done`.
    pub(crate) fn wait(&mut self, done: &mut Vec<Vec<u8>>) -> Result<()> {
        while self.given < self.sent {
            self.receive(done)?;
        }
        Ok(())
    }

    /// Start one more thread. Returns whether there is one more.
    fn enlist(&mut self) -> bool {
        let (queue, report, packer, stop) = (self.queue.clone(), self.report.clone(), self.packer.clone(), self.stop.clone());

        let work = move || {
            loop {
                let job = queue.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).recv();
                let Ok((index, job)) = job else { return };

                // A panic must reach the caller as an error, and must not
                // leave it waiting for a block that will never come back.
                let packed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| packer(job, &stop))).unwrap_or(Err(Error::WorkerPanic));
                if report.send((index, packed)).is_err() {
                    return;
                }
            }
        };

        match std::thread::Builder::new().name("block packer".into()).spawn(work) {
            Ok(worker) => {
                self.workers.push(worker);
                true
            }
            Err(_) => false,
        }
    }

    /// Wait for one block to come back.
    fn receive(&mut self, done: &mut Vec<Vec<u8>>) -> Result<()> {
        if self.failed {
            return Err(Error::malformed("the block packer already failed and has nothing more to give"));
        }
        let packed = self.results.recv().map_err(|_| Error::WorkerPanic)?;
        self.take_back(packed, done)
    }

    fn take_back(&mut self, (index, packed): (u64, Result<Vec<u8>>), done: &mut Vec<Vec<u8>>) -> Result<()> {
        self.back += 1;

        let packed = packed.inspect_err(|_| {
            self.failed = true;
            self.stop.store(true, Ordering::Relaxed);
        })?;
        self.ready.insert(index, packed);

        while let Some(next) = self.ready.remove(&self.given) {
            self.given += 1;
            done.push(next);
        }
        Ok(())
    }

    /// Send the threads home and wait until they have gone.
    fn dismiss(&mut self) {
        self.jobs = None;
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

impl<J: Send + 'static> Drop for Crew<J> {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        self.dismiss();
    }
}

/// Decode a raw LZMA2 stream whose dictionary size `prop` encodes.
///
/// `prop` is the dictionary-size byte that precedes the stream in formats that
/// store one, as read by [`dictionary_size`]. `expected` sizes the first
/// allocation only; pass zero when the decoded size is unknown.
pub fn decompress(data: &[u8], prop: u8, expected: usize) -> Result<Vec<u8>> {
    let dictionary = dictionary_size(prop)?;
    let mut out = Vec::with_capacity(crate::utils::limits::prealloc(expected as u64));
    Lzma2Decoder::new(data, dictionary).read_to_end(&mut out)?;
    Ok(out)
}

pub fn compress(data: &[u8], props: Properties, depth: usize) -> Result<Vec<u8>> { compress_unless(data, props, depth, &NEVER) }

/// A flag nobody raises, for the callers that have none.
static NEVER: AtomicBool = AtomicBool::new(false);

/// [`compress`], given up within a chunk or so once `stop` is raised.
pub(crate) fn compress_unless(data: &[u8], props: Properties, depth: usize, stop: &AtomicBool) -> Result<Vec<u8>> {
    let mut writer = Writer::new(Vec::with_capacity(data.len() / 3 + 64), props, depth, data.len());

    // The writer keeps its own copy of what it has yet to pack and of the
    // dictionary behind it. Handed everything at once, it would copy all of
    // it; handed a piece at a time, it lets go of what it is done with.
    for piece in data.chunks(ONE_SHOT_PIECE) {
        if stop.load(Ordering::Relaxed) {
            return Err(Error::Cancelled);
        }
        writer.push(piece)?;
    }
    writer.finish()
}

const ONE_SHOT_PIECE: usize = 1 << 20;

pub fn dictionary_code(wanted: u32) -> u8 {
    for byte in 0..=40u8 {
        if dictionary_size(byte).is_ok_and(|size| size >= wanted) {
            return byte;
        }
    }
    40
}
