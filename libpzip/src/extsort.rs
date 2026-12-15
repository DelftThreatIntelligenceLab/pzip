//! External merge sort and spill buffers with a fixed memory budget, for the
//! bounded-memory paths (`bounded.rs`).
//!
//! A [`Sorter`] takes records of a fixed-length key and a value and returns
//! them ordered by key (bytewise), ties in insertion order. Records collect in
//! one buffer; when it is full they are sorted and written to a run file in a
//! temporary directory, compressed with zstd level 1. At the end the runs are
//! merged, in several passes if there are more than the merge budget can read
//! at once. Nothing touches the disk if everything fits.
//!
//! A [`SpillBuf`] is a byte stream that moves to a temporary file once it
//! outgrows its budget, for streams such as the flow index that grow with
//! the input.

use anyhow::{Context, Result, ensure};
use std::cmp::Ordering;
use std::collections::BinaryHeap;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering as AtomicOrdering};

/// Memory one open run takes while it is read: the zstd decoder (level-1
/// frames use a 512 KiB window) and a read buffer.
pub const RUN_READ_MEM: usize = 1 << 20;
/// Memory a run takes while it is written: the zstd level-1 encoder and a
/// write buffer.
pub const RUN_WRITE_MEM: usize = 3 << 20;
/// The longest key a sorter takes.
pub const MAX_KEY: usize = 64;

static NEXT_FILE: AtomicU64 = AtomicU64::new(0);

/// A temporary directory, removed with everything in it when dropped.
#[derive(Debug)]
pub struct TempDir {
    path: PathBuf,
}

impl TempDir {
    /// A new hidden directory inside `parent`.
    pub fn new_in(parent: &Path) -> Result<TempDir> {
        let path = parent.join(format!(
            ".pzip-tmp-{}-{}",
            std::process::id(),
            NEXT_FILE.fetch_add(1, AtomicOrdering::Relaxed)
        ));
        std::fs::create_dir(&path)
            .with_context(|| format!("creating temporary directory {}", path.display()))?;
        Ok(TempDir { path })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// A fresh file name in the directory.
    pub fn file(&self, tag: &str) -> PathBuf {
        self.path.join(format!(
            "{tag}-{}",
            NEXT_FILE.fetch_add(1, AtomicOrdering::Relaxed)
        ))
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn put_len(out: &mut Vec<u8>, mut v: usize) {
    while v >= 0x80 {
        out.push(v as u8 | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

/// Reads a length written by `put_len`; `None` at a clean end of input.
fn read_len(r: &mut impl Read) -> Result<Option<usize>> {
    let (mut v, mut shift) = (0usize, 0);
    loop {
        let mut b = [0u8];
        if r.read(&mut b)? == 0 {
            ensure!(shift == 0, "truncated sort run");
            return Ok(None);
        }
        v |= ((b[0] & 0x7f) as usize) << shift;
        if b[0] < 0x80 {
            return Ok(Some(v));
        }
        shift += 7;
        ensure!(shift < 64, "corrupt sort run");
    }
}

/// External sorter: see the module documentation.
pub struct Sorter<'t> {
    tmp: &'t TempDir,
    tag: &'static str,
    key_len: usize,
    /// Records: key, value length, value.
    buf: Vec<u8>,
    /// Offset of every record in `buf`.
    idx: Vec<usize>,
    runs: Vec<PathBuf>,
    records: u64,
}

impl<'t> Sorter<'t> {
    /// A sorter of records with `key_len`-byte keys that holds at most `mem`
    /// bytes of records (and their offsets) before it writes a run; writing
    /// a run takes `RUN_WRITE_MEM` more.
    pub fn new(tmp: &'t TempDir, tag: &'static str, key_len: usize, mem: usize) -> Sorter<'t> {
        assert!(key_len <= MAX_KEY);
        let mem = mem.max(1 << 16);
        // Untouched capacity is not resident: both get their share up front
        // and never reallocate, so the budget holds whatever the record size.
        let idx_cap = mem / 4 / std::mem::size_of::<usize>();
        Sorter {
            tmp,
            tag,
            key_len,
            buf: Vec::with_capacity(mem - mem / 4),
            idx: Vec::with_capacity(idx_cap),
            runs: Vec::new(),
            records: 0,
        }
    }

    pub fn push(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        debug_assert_eq!(key.len(), self.key_len);
        let need = key.len() + 10 + value.len();
        if self.idx.len() == self.idx.capacity() || self.buf.len() + need > self.buf.capacity() {
            self.spill()?;
            if need > self.buf.capacity() {
                // A record larger than the whole buffer: grow it just for this one.
                self.buf.reserve_exact(need);
            }
        }
        self.idx.push(self.buf.len());
        self.buf.extend_from_slice(key);
        put_len(&mut self.buf, value.len());
        self.buf.extend_from_slice(value);
        self.records += 1;
        Ok(())
    }

    /// Records pushed so far.
    pub fn len(&self) -> u64 {
        self.records
    }

    pub fn is_empty(&self) -> bool {
        self.records == 0
    }

    fn sort_buffer(&mut self) {
        // By key, ties by offset (insertion order): stable without the
        // scratch memory of a stable sort.
        radix_sort(&mut self.idx, &self.buf, self.key_len, 0);
    }

    fn spill(&mut self) -> Result<()> {
        if self.idx.is_empty() {
            return Ok(());
        }
        self.sort_buffer();
        let path = self.tmp.file(self.tag);
        let mut w = RunWriter::create(&path)?;
        for &o in &self.idx {
            w.write_raw(&self.buf[o..record_end(&self.buf, o, self.key_len)])?;
        }
        w.finish()?;
        self.runs.push(path);
        self.buf.clear();
        self.idx.clear();
        Ok(())
    }

    /// The records in order, read with at most `merge_mem` bytes: the
    /// records themselves if they fit, else at most `merge_mem /
    /// RUN_READ_MEM` runs at once (at least 2), merging in several passes
    /// if there are more.
    pub fn finish(mut self, merge_mem: usize) -> Result<Sorted<'t>> {
        // Records stay in memory only if they fit what the reader may use.
        let held = self.buf.len() + self.idx.len() * std::mem::size_of::<usize>();
        if self.runs.is_empty() && held <= merge_mem {
            self.sort_buffer();
            let Sorter {
                buf, idx, key_len, ..
            } = self;
            return Ok(Sorted {
                src: Src::Mem {
                    buf,
                    idx,
                    next: 0,
                    key_len,
                },
                key: Vec::new(),
                val: Vec::new(),
                _tmp: std::marker::PhantomData,
            });
        }
        self.spill()?;
        let fan_in = (merge_mem / RUN_READ_MEM).max(2);
        let (tmp, tag, key_len) = (self.tmp, self.tag, self.key_len);
        let mut runs = std::mem::take(&mut self.runs);
        drop(self);
        while runs.len() > fan_in {
            let mut next = Vec::with_capacity(runs.len().div_ceil(fan_in));
            for group in runs.chunks(fan_in) {
                let path = tmp.file(tag);
                let mut w = RunWriter::create(&path)?;
                let mut m = Merge::open(group, key_len)?;
                let mut rec = Vec::new();
                while m.next_raw(&mut rec)? {
                    w.write_raw(&rec)?;
                }
                w.finish()?;
                for p in group {
                    let _ = std::fs::remove_file(p);
                }
                next.push(path);
            }
            runs = next;
        }
        Ok(Sorted {
            src: Src::Runs(Merge::open(&runs, key_len)?),
            key: Vec::new(),
            val: Vec::new(),
            _tmp: std::marker::PhantomData,
        })
    }
}

/// Below this many records, `radix_sort` compares instead of bucketing.
const RADIX_MIN: usize = 32;

/// Sort record offsets by (key, offset), where every key in `idx` has the
/// same first `d` bytes: an in-place most-significant-byte radix sort
/// (American flag sort), so it needs no scratch memory. Equal keys end up in
/// offset order, as the comparison sort it replaces gave.
fn radix_sort(idx: &mut [usize], buf: &[u8], k: usize, mut d: usize) {
    loop {
        if d == k {
            idx.sort_unstable();
            return;
        }
        if idx.len() <= RADIX_MIN {
            idx.sort_unstable_by(|&a, &b| {
                buf[a + d..a + k].cmp(&buf[b + d..b + k]).then(a.cmp(&b))
            });
            return;
        }
        let mut count = [0usize; 256];
        for &o in idx.iter() {
            count[buf[o + d] as usize] += 1;
        }
        // Every key has the same byte here: nothing to move.
        if count.contains(&idx.len()) {
            d += 1;
            continue;
        }
        let mut start = [0usize; 257];
        for b in 0..256 {
            start[b + 1] = start[b] + count[b];
        }
        // Permute in place: take a misplaced offset and swap it into its
        // bucket until the one that belongs here comes back.
        let mut next = start;
        for b in 0..256 {
            while next[b] < start[b + 1] {
                let mut v = idx[next[b]];
                let mut c = buf[v + d] as usize;
                while c != b {
                    std::mem::swap(&mut v, &mut idx[next[c]]);
                    next[c] += 1;
                    c = buf[v + d] as usize;
                }
                idx[next[b]] = v;
                next[b] += 1;
            }
        }
        for b in 0..256 {
            if count[b] > 1 {
                radix_sort(&mut idx[start[b]..start[b + 1]], buf, k, d + 1);
            }
        }
        return;
    }
}

fn record_end(buf: &[u8], o: usize, key_len: usize) -> usize {
    let mut p = o + key_len;
    let (mut v, mut shift) = (0usize, 0);
    loop {
        let b = buf[p];
        p += 1;
        v |= ((b & 0x7f) as usize) << shift;
        if b < 0x80 {
            return p + v;
        }
        shift += 7;
    }
}

struct RunWriter {
    enc: zstd::stream::write::Encoder<'static, BufWriter<File>>,
}

impl RunWriter {
    fn create(path: &Path) -> Result<RunWriter> {
        let f = File::create(path).with_context(|| format!("creating {}", path.display()))?;
        Ok(RunWriter {
            enc: zstd::stream::write::Encoder::new(BufWriter::with_capacity(256 << 10, f), 1)?,
        })
    }

    fn write_raw(&mut self, rec: &[u8]) -> Result<()> {
        self.enc.write_all(rec)?;
        Ok(())
    }

    fn finish(self) -> Result<()> {
        self.enc.finish()?.flush()?;
        Ok(())
    }
}

struct RunReader {
    dec: BufReader<zstd::stream::read::Decoder<'static, BufReader<File>>>,
    path: PathBuf,
    key: Vec<u8>,
    val: Vec<u8>,
}

impl RunReader {
    fn open(path: &Path) -> Result<RunReader> {
        let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let dec = BufReader::with_capacity(
            64 << 10,
            zstd::stream::read::Decoder::with_buffer(BufReader::with_capacity(64 << 10, f))?,
        );
        Ok(RunReader {
            dec,
            path: path.to_path_buf(),
            key: Vec::new(),
            val: Vec::new(),
        })
    }

    /// Read the next record into `key`/`val`; false at the end.
    fn advance(&mut self, key_len: usize) -> Result<bool> {
        self.key.resize(key_len, 0);
        let mut got = 0;
        while got < key_len {
            let n = self.dec.read(&mut self.key[got..])?;
            if n == 0 {
                ensure!(got == 0, "truncated sort run");
                return Ok(false);
            }
            got += n;
        }
        let len = read_len(&mut self.dec)?.context("truncated sort run")?;
        self.val.resize(len, 0);
        self.dec.read_exact(&mut self.val)?;
        Ok(true)
    }
}

impl Drop for RunReader {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Heap entry: a copy of a run's current key and the run's index. Equal
/// keys pop in run order, which is insertion order.
struct Head {
    key: [u8; MAX_KEY],
    len: u8,
    run: u32,
}

impl Head {
    fn rank(&self) -> (&[u8], u32) {
        (&self.key[..self.len as usize], self.run)
    }
}

impl PartialEq for Head {
    fn eq(&self, o: &Self) -> bool {
        self.rank() == o.rank()
    }
}
impl Eq for Head {}
impl PartialOrd for Head {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Head {
    fn cmp(&self, o: &Self) -> Ordering {
        // Reversed: BinaryHeap is a max-heap.
        o.rank().cmp(&self.rank())
    }
}

struct Merge {
    runs: Vec<RunReader>,
    heap: BinaryHeap<Head>,
    key_len: usize,
    /// Run whose record was handed out last and must be advanced next.
    pending: Option<usize>,
}

impl Merge {
    fn open(paths: &[PathBuf], key_len: usize) -> Result<Merge> {
        let mut m = Merge {
            runs: Vec::with_capacity(paths.len()),
            heap: BinaryHeap::with_capacity(paths.len()),
            key_len,
            pending: None,
        };
        for p in paths {
            let mut r = RunReader::open(p)?;
            if r.advance(key_len)? {
                m.heap.push(Self::head(&r.key, m.runs.len()));
            }
            m.runs.push(r);
        }
        Ok(m)
    }

    fn head(key: &[u8], run: usize) -> Head {
        let mut h = Head {
            key: [0; MAX_KEY],
            len: key.len() as u8,
            run: run as u32,
        };
        h.key[..key.len()].copy_from_slice(key);
        h
    }

    /// The run holding the next record, or `None` at the end.
    fn step(&mut self) -> Result<Option<usize>> {
        if let Some(r) = self.pending.take() {
            let run = &mut self.runs[r];
            if run.advance(self.key_len)? {
                self.heap.push(Self::head(&run.key, r));
            }
        }
        let Some(h) = self.heap.pop() else {
            return Ok(None);
        };
        self.pending = Some(h.run as usize);
        Ok(Some(h.run as usize))
    }

    /// The next record in run format (key, length, value).
    fn next_raw(&mut self, out: &mut Vec<u8>) -> Result<bool> {
        let Some(r) = self.step()? else {
            return Ok(false);
        };
        let run = &self.runs[r];
        out.clear();
        out.extend_from_slice(&run.key);
        put_len(out, run.val.len());
        out.extend_from_slice(&run.val);
        Ok(true)
    }
}

enum Src {
    Mem {
        buf: Vec<u8>,
        idx: Vec<usize>,
        next: usize,
        key_len: usize,
    },
    Runs(Merge),
}

/// The sorted records of a [`Sorter`].
pub struct Sorted<'t> {
    src: Src,
    key: Vec<u8>,
    val: Vec<u8>,
    _tmp: std::marker::PhantomData<&'t TempDir>,
}

impl Sorted<'_> {
    /// The next record as (key, value), valid until the next call.
    pub fn next_record(&mut self) -> Result<Option<(&[u8], &[u8])>> {
        match &mut self.src {
            Src::Mem {
                buf,
                idx,
                next,
                key_len,
            } => {
                let Some(&o) = idx.get(*next) else {
                    return Ok(None);
                };
                *next += 1;
                let k = *key_len;
                let end = record_end(buf, o, k);
                let mut p = o + k;
                while buf[p] >= 0x80 {
                    p += 1;
                }
                Ok(Some((&buf[o..o + k], &buf[p + 1..end])))
            }
            Src::Runs(m) => match m.step()? {
                None => Ok(None),
                Some(r) => {
                    let run = &m.runs[r];
                    self.key.clear();
                    self.key.extend_from_slice(&run.key);
                    self.val.clear();
                    self.val.extend_from_slice(&run.val);
                    Ok(Some((&self.key, &self.val)))
                }
            },
        }
    }
}

/// A byte stream kept in memory up to `mem` bytes, then moved to a temporary
/// file. Written once, then read once from the start.
pub struct SpillBuf<'t> {
    tmp: &'t TempDir,
    mem: usize,
    buf: Vec<u8>,
    file: Option<(PathBuf, BufWriter<File>)>,
    len: u64,
}

impl<'t> SpillBuf<'t> {
    pub fn new(tmp: &'t TempDir, mem: usize) -> SpillBuf<'t> {
        SpillBuf {
            tmp,
            mem,
            buf: Vec::new(),
            file: None,
            len: 0,
        }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn extend(&mut self, b: &[u8]) -> Result<()> {
        self.len += b.len() as u64;
        if let Some((_, w)) = &mut self.file {
            w.write_all(b)?;
            return Ok(());
        }
        if self.buf.len() + b.len() > self.mem {
            let path = self.tmp.file("spill");
            let f = File::create(&path).with_context(|| format!("creating {}", path.display()))?;
            let mut w = BufWriter::with_capacity(256 << 10, f);
            w.write_all(&self.buf)?;
            w.write_all(b)?;
            self.buf = Vec::new();
            self.file = Some((path, w));
        } else {
            self.buf.extend_from_slice(b);
        }
        Ok(())
    }

    /// A reader over everything written.
    pub fn reader(self) -> Result<SpillReader> {
        Ok(match self.file {
            None => SpillReader::Mem(std::io::Cursor::new(self.buf)),
            Some((path, w)) => {
                let mut f = w.into_inner().map_err(|e| e.into_error())?;
                f.seek(SeekFrom::Start(0))?;
                drop(f);
                let f = File::open(&path)?;
                SpillReader::File(BufReader::with_capacity(256 << 10, f), path)
            }
        })
    }
}

/// Reads a [`SpillBuf`]; removes its file when dropped.
pub enum SpillReader {
    Mem(std::io::Cursor<Vec<u8>>),
    File(BufReader<File>, PathBuf),
}

impl Read for SpillReader {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        match self {
            SpillReader::Mem(c) => c.read(b),
            SpillReader::File(f, _) => f.read(b),
        }
    }
}

impl Drop for SpillReader {
    fn drop(&mut self) {
        if let SpillReader::File(_, p) = self {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synth::Rng;

    /// The radix sort gives exactly the comparison sort's order: by key,
    /// equal keys by offset. Keys with long shared prefixes, few distinct
    /// values (many ties) and all-distinct ones, of several lengths.
    #[test]
    fn radix_sort_matches_comparison_sort() {
        let mut rng = Rng::new(7);
        for (k, n, distinct) in [
            (1, 1000, 3),
            (4, 20_000, 50),
            (8, 50_000, 1 << 30),
            (39, 30_000, 2000),
            (47, 5_000, 1 << 30),
            (16, 10, 4),
        ] {
            let mut buf = Vec::new();
            let mut idx = Vec::new();
            for _ in 0..n {
                idx.push(buf.len());
                let v = rng.below(distinct);
                let mut key = vec![0u8; k];
                // A shared prefix, then the value at the end.
                let tail = v.to_be_bytes();
                let w = tail.len().min(k);
                key[k - w..].copy_from_slice(&tail[tail.len() - w..]);
                buf.extend_from_slice(&key);
                put_len(&mut buf, 3);
                buf.extend_from_slice(&[1, 2, 3]);
            }
            let mut want = idx.clone();
            want.sort_unstable_by(|&a, &b| buf[a..a + k].cmp(&buf[b..b + k]).then(a.cmp(&b)));
            radix_sort(&mut idx, &buf, k, 0);
            assert!(idx == want, "key length {k}, {n} records");
        }
    }

    fn check(mem: usize, merge_mem: usize, n: usize) {
        let tmp = TempDir::new_in(&std::env::temp_dir()).unwrap();
        let mut rng = Rng::new(n as u64);
        let mut s = Sorter::new(&tmp, "t", 4, mem);
        let mut want = Vec::new();
        for i in 0..n {
            // Few distinct keys, so ties must keep insertion order.
            let k = (rng.below(50) as u32).to_be_bytes();
            let vl = rng.below(40) as usize;
            let v = rng.bytes(vl);
            s.push(&k, &[&(i as u32).to_le_bytes()[..], &v].concat())
                .unwrap();
            want.push((k.to_vec(), i, v));
        }
        want.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.cmp(&b.1)));
        let spilled = !s.runs.is_empty();
        let mut got = s.finish(merge_mem).unwrap();
        for (k, i, v) in &want {
            let (gk, gv) = got.next_record().unwrap().expect("record missing");
            assert_eq!(gk, &k[..]);
            assert_eq!(&gv[..4], &(*i as u32).to_le_bytes());
            assert_eq!(&gv[4..], &v[..]);
        }
        assert!(got.next_record().unwrap().is_none());
        if mem < 1 << 20 && n > 10_000 {
            assert!(spilled, "small budgets must spill");
        }
        drop(got);
        assert_eq!(
            std::fs::read_dir(tmp.path()).unwrap().count(),
            0,
            "run files are removed"
        );
    }

    #[test]
    fn sorts_stably_in_memory_and_with_runs() {
        check(64 << 20, 64 << 20, 20_000);
        check(1 << 16, 64 << 20, 20_000);
        // Two runs at a time: several merge passes.
        check(1 << 16, 0, 20_000);
        check(1 << 16, 0, 0);
    }

    #[test]
    fn spill_buf_round_trips() {
        let tmp = TempDir::new_in(&std::env::temp_dir()).unwrap();
        for mem in [0, 10, 1 << 20] {
            let mut s = SpillBuf::new(&tmp, mem);
            let mut want = Vec::new();
            for i in 0..1000u32 {
                s.extend(&i.to_le_bytes()).unwrap();
                want.extend_from_slice(&i.to_le_bytes());
            }
            assert_eq!(s.len(), want.len() as u64);
            let mut got = Vec::new();
            s.reader().unwrap().read_to_end(&mut got).unwrap();
            assert_eq!(got, want);
        }
    }
}
