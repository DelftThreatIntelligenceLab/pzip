//! Compression, decompression, verification and merging within a fixed
//! memory bound (`pzip -M`).
//!
//! The in-memory paths in `archive.rs` hold the whole capture (or the
//! decompressed output) and per-packet state at once. These paths read the
//! capture and archives as files and keep everything that grows with the
//! input in external sorts (`extsort.rs`) or spill buffers, which use
//! temporary files once their share of the budget is full:
//!
//! **Compression** reads the capture twice:
//! 1. dissect every packet; sort (flow key, index) records, which groups
//!    each flow's packets;
//! 2. per flow, in key order: its statistics and first packet; sort (index →
//!    first index of its flow), (first index → flow entry) and the
//!    capture's addresses;
//! 3. read the capture again and sort every packet by (first index of its
//!    flow, index): flows in order of first appearance, then packets in
//!    order, which is the archive's storage order. In service order the key
//!    starts with the flow's service key (protocol, service port, server),
//!    and the flows, numbered and indexed in order of first appearance, are
//!    sorted the same way;
//! 4. in storage order: number the flows, write the flow index, cut blocks
//!    as `compress` does and spill them to a temporary file; sort (index →
//!    flow id) for the flow-id column;
//! 5. dedup exactly over all blocks, as `dedup::plan` does, with its index in
//!    external sorts: (hash, length, block, offset) of every chunk; keys in
//!    two or more blocks are candidates; their bytes, sorted by key, are
//!    grouped by exact comparison; shared groups sorted by first occurrence
//!    give the store ids;
//! 6. the address filter, the flow-id column, the flow index and the other
//!    global streams, each compressed in one call, then the blocks (built
//!    and compressed a few at a time), the dedup store and the directory.
//!
//! The result is byte for byte the archive `compress` writes, with two
//! exceptions that keep the bound fixed: a capture with more distinct
//! addresses than the bound can build the address filter for (about 40
//! bytes each) goes without it, and a global stream too large to compress in
//! one call within the bound is compressed in parts (zstd and deflate then
//! give different bytes). `Report::differs` says when either happened.
//!
//! **Decompression** reads blocks in storage order, a few at a time,
//! and restores the original order with an external sort (in service order
//! after sorting the flow index by service, which gives each flow its rank); verification
//! compares that output with the original file as it is produced. **Merging**
//! decompresses its inputs into a temporary pcap (sorted by time with an
//! external sort) and compresses that.
//!
//! The bound covers the resident memory of the whole process: `BASE_MEM`
//! for code, libraries and stacks, the rest divided between the phases'
//! buffers, which are sized up front and never grow past their share.

use crate::addrfilter::{self, AddrFilter};
use crate::archive::{
    Archive, BlockCfg, BlockCtx, BlockPkt, BlockRef, ChunkLookup, Coder, DirBlock, DirSummary,
    F_DEDUP, F_SERVICE_ORDER, F_TLS_STRIPPED, FlowEntry, FlowIdCoder, G_CHUNKS, G_FIDS, G_INDEX,
    MAGIC, NGLOBAL, Options, PacketOrder, ReadStats, STORE_BLOCK, Side, StreamRef, Strip, Unkeyed,
    archive_flags, build_block, encode_directory, encode_head, frag_rec, pack_block,
    payload_stream,
};
use crate::codec::{
    Codec, Trace, compress as compress_stream, compress_memory, compress_reader, par_map,
    par_map_chunked, put_ivarint, put_uvarint,
};
use crate::dedup::decode_refs;
use crate::dissect::{Keying, dissect};
use crate::extsort::{RUN_WRITE_MEM, Sorter, SpillBuf, TempDir};
use crate::filter::{Expr, FlowInfo, Match};
use crate::flow::FlowKey;
use crate::frag::{self, FRAG_KEY_LEN, FragKey, Resolved, Resolver};
use crate::pcap::{Format, GLOBAL_HEADER_LEN, PacketRef, RECORD_HEADER_LEN};
use anyhow::{Context, Result, bail, ensure};
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Memory the process takes besides what the bounded paths account for:
/// code, libraries, thread stacks, allocator overhead and small state.
pub const BASE_MEM: usize = 24 << 20;
/// The smallest sort buffer a phase works with.
const MIN_SORT: usize = 8 << 20;
/// The least decompression leaves its two sorts.
const MIN_DECODE_SORT: usize = 4 << 20;
/// Capture bytes dissected per batch in the first pass.
const BATCH_BYTES: usize = 8 << 20;
/// Memory of one batch: the packets, their dissections and the read buffer.
const BATCH_MEM: usize = 2 * BATCH_BYTES + (4 << 20);
/// Buffer of a sequential file reader or writer.
const IO_BUF: usize = 1 << 20;

/// The memory bound and where temporary files go.
#[derive(Clone, Debug)]
pub struct Bounds {
    /// Peak resident memory of the process, in bytes.
    pub limit: usize,
    /// Directory in which a temporary directory is created (and removed).
    pub tmp_parent: PathBuf,
    /// Caps every sort and spill buffer (0 = no cap), so that tests can
    /// exercise spilling with small inputs.
    #[doc(hidden)]
    pub sort_cap: usize,
    /// Caps the memory for the address filter and for compressing a global
    /// stream in one call (0 = no cap), so that tests can exercise the two
    /// fallbacks.
    #[doc(hidden)]
    pub fit_cap: usize,
}

impl Bounds {
    pub fn new(limit: usize, tmp_parent: PathBuf) -> Bounds {
        Bounds {
            limit,
            tmp_parent,
            sort_cap: 0,
            fit_cap: 0,
        }
    }

    fn cap(&self, v: usize) -> usize {
        if self.sort_cap > 0 {
            v.min(self.sort_cap)
        } else {
            v
        }
    }

    fn fit(&self, v: usize) -> usize {
        if self.fit_cap > 0 {
            v.min(self.fit_cap)
        } else {
            v
        }
    }

    /// What the phases may use: the limit minus `BASE_MEM` and a margin of
    /// 1/16 for allocator overhead.
    fn avail(&self) -> Result<usize> {
        (self.limit - self.limit / 16)
            .checked_sub(BASE_MEM)
            .filter(|&a| a >= MIN_DECODE_SORT * 2)
            .with_context(|| {
                format!(
                    "a memory bound of {} is too small: pzip itself needs about {}",
                    mib(self.limit),
                    mib(limit_for(2 * MIN_DECODE_SORT))
                )
            })
    }
}

fn mib(b: usize) -> String {
    let m = b as f64 / (1 << 20) as f64;
    if m < 10.0 {
        format!("{m:.1} MiB")
    } else {
        format!("{} MiB", b.div_ceil(1 << 20))
    }
}

/// The bound under which the phases get `avail` bytes (inverse of
/// `Bounds::avail`).
fn limit_for(avail: usize) -> usize {
    ((avail + BASE_MEM) * 16).div_ceil(15)
}

/// What a bounded compression did.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub packets: usize,
    pub flows: usize,
    /// Archive bytes written.
    pub size: u64,
    pub blocks: usize,
    /// Blocks compressed at once.
    pub jobs: usize,
    /// Whether the capture's address filter was written (false: too many
    /// addresses for the bound, or too large a filter for the archive).
    pub addr_filter: bool,
    /// How the archive differs from the one `compress` writes without a
    /// bound; empty when it is byte for byte the same.
    pub differs: Vec<String>,
    /// Packets the keying left without ports although they could have had
    /// them (all 0 with `Keying::ALL`).
    pub unkeyed: Unkeyed,
}

/// Memory of compressing one block: its records and per-packet state, its
/// uncompressed streams, the grouped header copy, the compressed output and
/// the coder.
/// The largest window a decoder of `codec` keeps (xz dictionaries are sized
/// to the stream, at most 64 MiB; zstd frames at pzip's levels, 8 MiB).
fn window_cap(codec: Codec) -> usize {
    match codec {
        Codec::Xz => 64 << 20,
        Codec::Zstd => 8 << 20,
    }
}

fn job_mem(opts: &Options, block_size: usize, avg_pkt: usize) -> usize {
    let pkts = block_size / avg_pkt.max(16) + 1;
    let coder = |c: Coder| compress_memory(c.codec, c.level, block_size);
    coder(opts.header).max(coder(opts.payload)) + 5 * block_size + pkts * 160
}

// ---------------------------------------------------------------------------
// Record encodings for the sorts.

/// Bytes of a flow key in a sort key: presence, v6, protocol, addresses and
/// ports.
const KEY_LEN: usize = 39;

/// Length of a flow's service key.
const SVC_LEN: usize = 21;

/// A flow's service key: bytes that sort as `archive::service_rank` orders
/// flows, before its tie-break on flow id. Undissected traffic last, then
/// protocol, service port (the lower port), IP version and the address of
/// the endpoint with that port.
fn service_key(key: &Option<FlowKey>) -> [u8; SVC_LEN] {
    let mut b = [0u8; SVC_LEN];
    match key {
        None => b[0] = 1,
        Some(k) => {
            let (port, host) = if k.pb < k.pa {
                (k.pb, k.b)
            } else {
                (k.pa, k.a)
            };
            b[1] = k.proto;
            b[2..4].copy_from_slice(&port.to_be_bytes());
            b[4] = k.v6 as u8;
            b[5..].copy_from_slice(&host);
        }
    }
    b
}

fn key_bytes(k: &Option<FlowKey>) -> [u8; KEY_LEN] {
    let mut b = [0u8; KEY_LEN];
    if let Some(k) = k {
        b[0] = 1;
        b[1] = k.v6 as u8;
        b[2] = k.proto;
        b[3..19].copy_from_slice(&k.a);
        b[19..21].copy_from_slice(&k.pa.to_be_bytes());
        b[21..37].copy_from_slice(&k.b);
        b[37..39].copy_from_slice(&k.pb.to_be_bytes());
    }
    b
}

fn key_from(b: &[u8]) -> Option<FlowKey> {
    (b[0] == 1).then(|| FlowKey {
        v6: b[1] == 1,
        proto: b[2],
        a: b[3..19].try_into().unwrap(),
        pa: u16::from_be_bytes([b[19], b[20]]),
        b: b[21..37].try_into().unwrap(),
        pb: u16::from_be_bytes([b[37], b[38]]),
    })
}

fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

fn be64(b: &[u8]) -> u64 {
    u64::from_be_bytes(b[..8].try_into().unwrap())
}

fn encode_flow(fe: &FlowEntry) -> [u8; KEY_LEN + 49] {
    let mut b = [0u8; KEY_LEN + 49];
    b[..KEY_LEN].copy_from_slice(&key_bytes(&fe.key));
    for (k, v) in [
        fe.pkts,
        fe.bytes,
        fe.first_ts,
        fe.last_ts,
        fe.min_ts,
        fe.max_ts,
    ]
    .iter()
    .enumerate()
    {
        b[KEY_LEN + 8 * k..KEY_LEN + 8 * k + 8].copy_from_slice(&v.to_le_bytes());
    }
    b[KEY_LEN + 48] = fe.init_dir;
    b
}

fn decode_flow(b: &[u8]) -> FlowEntry {
    let v = |k: usize| u64_at(b, KEY_LEN + 8 * k);
    FlowEntry {
        key: key_from(b),
        pkts: v(0),
        bytes: v(1),
        first_ts: v(2),
        last_ts: v(3),
        min_ts: v(4),
        max_ts: v(5),
        init_dir: b[KEY_LEN + 48],
    }
}

// ---------------------------------------------------------------------------
// Sequential pcap reading.

/// Reads a classic pcap record by record, keeping the bytes after the last
/// complete record as the trailer, as `PcapFile::parse` does.
struct PcapStream {
    r: BufReader<File>,
    format: Format,
    header: [u8; GLOBAL_HEADER_LEN],
    remaining: u64,
    trailer: Option<Vec<u8>>,
    max_trailer: usize,
}

impl PcapStream {
    fn open(path: &Path, max_trailer: usize) -> Result<PcapStream> {
        let f = File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let len = f.metadata()?.len();
        let mut r = BufReader::with_capacity(IO_BUF, f);
        let mut header = [0u8; GLOBAL_HEADER_LEN];
        let got = r.read(&mut header)?;
        let mut h = header[..got].to_vec();
        while h.len() < GLOBAL_HEADER_LEN {
            let mut b = [0u8; GLOBAL_HEADER_LEN];
            let n = r.read(&mut b[..GLOBAL_HEADER_LEN - h.len()])?;
            if n == 0 {
                break;
            }
            h.extend_from_slice(&b[..n]);
        }
        let format = Format::parse(&h).with_context(|| path.display().to_string())?;
        header.copy_from_slice(&h);
        Ok(PcapStream {
            r,
            format,
            header,
            remaining: len - GLOBAL_HEADER_LEN as u64,
            trailer: None,
            max_trailer,
        })
    }

    fn take_trailer(&mut self, mut t: Vec<u8>) -> Result<bool> {
        ensure!(
            self.remaining as usize + t.len() <= self.max_trailer,
            "the capture has {} bytes after its last complete record: too many to keep within the memory bound",
            self.remaining as usize + t.len()
        );
        let start = t.len();
        t.resize(start + self.remaining as usize, 0);
        self.r.read_exact(&mut t[start..])?;
        self.remaining = 0;
        self.trailer = Some(t);
        Ok(false)
    }

    /// Append the next record (header and data, as in the file) to `out`;
    /// false at the end of the records.
    fn next_record(&mut self, out: &mut Vec<u8>) -> Result<bool> {
        if self.trailer.is_some() {
            return Ok(false);
        }
        if self.remaining < RECORD_HEADER_LEN as u64 {
            return self.take_trailer(Vec::new());
        }
        let mut h = [0u8; RECORD_HEADER_LEN];
        self.r.read_exact(&mut h)?;
        self.remaining -= RECORD_HEADER_LEN as u64;
        let caplen = self.format.u32(&h[8..12]) as u64;
        if caplen > self.remaining {
            return self.take_trailer(h.to_vec());
        }
        let start = out.len();
        out.extend_from_slice(&h);
        out.resize(start + RECORD_HEADER_LEN + caplen as usize, 0);
        self.r.read_exact(&mut out[start + RECORD_HEADER_LEN..])?;
        self.remaining -= caplen;
        Ok(true)
    }
}

fn record(f: Format, b: &[u8]) -> PacketRef<'_> {
    f.read_record_ref(b).expect("record checked when read").0
}

fn ts_of(p: PacketRef, unit: u64) -> u64 {
    p.ts_sec as u64 * unit + p.ts_frac as u64
}

// ---------------------------------------------------------------------------
// The flow index, written and read one flow at a time.

/// `archive::encode_index`, one flow at a time, its sections in spill buffers.
struct IndexWriter<'t> {
    sec: Vec<SpillBuf<'t>>,
    prev_first: i64,
    next_exc: u64,
    id: u64,
    scratch: Vec<u8>,
}

impl<'t> IndexWriter<'t> {
    fn new(tmp: &'t TempDir, mem: usize) -> IndexWriter<'t> {
        IndexWriter {
            sec: (0..10).map(|_| SpillBuf::new(tmp, mem / 10)).collect(),
            prev_first: 0,
            next_exc: 0,
            id: 0,
            scratch: Vec::new(),
        }
    }

    fn put(&mut self, s: usize, f: impl FnOnce(&mut Vec<u8>)) -> Result<()> {
        self.scratch.clear();
        f(&mut self.scratch);
        self.sec[s].extend(&self.scratch)
    }

    fn push(&mut self, fe: &FlowEntry) -> Result<()> {
        let id = self.id;
        if (fe.min_ts, fe.max_ts) != (fe.first_ts, fe.last_ts) {
            let next_exc = self.next_exc;
            self.put(9, |o| {
                put_uvarint(o, id - next_exc);
                put_uvarint(o, fe.first_ts - fe.min_ts);
                put_uvarint(o, fe.max_ts - fe.last_ts);
            })?;
            self.next_exc = id + 1;
        }
        match &fe.key {
            None => self.sec[0].extend(&[0])?,
            Some(k) => {
                let swap = fe.init_dir == 1;
                self.sec[0].extend(&[
                    if k.v6 { 6 } else { 4 } | if swap { 0x80 } else { 0 },
                    k.proto,
                ])?;
                let w = if k.v6 { 16 } else { 4 };
                let ((ia, ip), (ra, rp)) = if swap {
                    ((k.b, k.pb), (k.a, k.pa))
                } else {
                    ((k.a, k.pa), (k.b, k.pb))
                };
                self.sec[1].extend(&ia[..w])?;
                self.sec[2].extend(&ra[..w])?;
                self.sec[3].extend(&ip.to_be_bytes())?;
                self.sec[4].extend(&rp.to_be_bytes())?;
            }
        }
        self.put(5, |o| put_uvarint(o, fe.pkts))?;
        self.put(6, |o| put_uvarint(o, fe.bytes))?;
        let prev = self.prev_first;
        self.put(7, |o| put_ivarint(o, fe.first_ts as i64 - prev))?;
        self.prev_first = fe.first_ts as i64;
        self.put(8, |o| {
            put_ivarint(o, fe.last_ts as i64 - fe.first_ts as i64)
        })?;
        self.id += 1;
        Ok(())
    }

    /// The index stream and its length.
    fn finish(self) -> Result<(Box<dyn Read + 't>, u64)> {
        let mut head = Vec::new();
        for s in &self.sec[..9] {
            put_uvarint(&mut head, s.len());
        }
        let len = head.len() as u64 + self.sec.iter().map(SpillBuf::len).sum::<u64>();
        let mut r: Box<dyn Read> = Box::new(std::io::Cursor::new(head));
        for s in self.sec {
            r = Box::new(r.chain(s.reader()?));
        }
        Ok((r, len))
    }
}

fn read_u8(r: &mut dyn Read) -> Result<u8> {
    let mut b = [0u8];
    r.read_exact(&mut b).context("corrupt flow index")?;
    Ok(b[0])
}

fn read_uvarint(r: &mut dyn Read) -> Result<u64> {
    let (mut v, mut shift) = (0u64, 0);
    loop {
        let b = read_u8(r)?;
        v |= ((b & 0x7f) as u64) << shift;
        if b < 0x80 {
            return Ok(v);
        }
        shift += 7;
        ensure!(shift < 64, "corrupt varint");
    }
}

fn read_ivarint(r: &mut dyn Read) -> Result<i64> {
    let v = read_uvarint(r)?;
    Ok((v >> 1) as i64 ^ -((v & 1) as i64))
}

/// Reads one byte at a time from a `Read` without a syscall per byte.
fn buffered<'r>(r: impl Read + 'r) -> Box<dyn Read + 'r> {
    Box::new(BufReader::with_capacity(64 << 10, r))
}

/// `archive::decode_index`, one flow at a time: the index is decompressed
/// into memory if it fits `mem`, else into a temporary file read by section.
struct IndexReader {
    sec: Vec<Box<dyn Read>>,
    prev_first: i64,
    /// The next exception: flow id and the earliest/latest time offsets.
    exc: Option<(u64, u64, u64)>,
    id: u64,
    nflows: u64,
}

impl IndexReader {
    fn open(ar: &Archive, tmp: &TempDir, mem: usize) -> Result<IndexReader> {
        let s = ar.globals[G_INDEX];
        let mut src = ar.stream_reader(&s, Side::Header)?;
        enum Store {
            Mem(Arc<[u8]>),
            File(PathBuf),
        }
        let store = if s.raw as usize <= mem {
            let mut v = Vec::with_capacity(s.raw as usize);
            src.read_to_end(&mut v)?;
            Store::Mem(v.into())
        } else {
            let p = tmp.file("index");
            let mut w = BufWriter::with_capacity(IO_BUF, File::create(&p)?);
            std::io::copy(&mut src, &mut w)?;
            w.flush()?;
            Store::File(p)
        };
        drop(src);
        let open_at = |off: u64, len: u64| -> Result<Box<dyn Read>> {
            Ok(match &store {
                Store::Mem(d) => {
                    let mut c = std::io::Cursor::new(d.clone());
                    c.set_position(off);
                    Box::new(c.take(len))
                }
                Store::File(p) => {
                    let mut f = File::open(p)?;
                    f.seek(SeekFrom::Start(off))?;
                    buffered(f.take(len))
                }
            })
        };
        let mut head = open_at(0, s.raw)?;
        let mut lens = Vec::with_capacity(9);
        let mut hl = 0u64;
        for _ in 0..9 {
            let v = read_uvarint(&mut head)?;
            let mut tmpb = Vec::new();
            put_uvarint(&mut tmpb, v);
            hl += tmpb.len() as u64;
            lens.push(v);
        }
        drop(head);
        let mut sec = Vec::with_capacity(10);
        let mut off = hl;
        for &l in &lens {
            sec.push(open_at(off, l)?);
            off += l;
        }
        ensure!(off <= s.raw, "corrupt flow index");
        sec.push(open_at(off, s.raw - off)?);
        let mut r = IndexReader {
            sec,
            prev_first: 0,
            exc: None,
            id: 0,
            nflows: ar.nflows as u64,
        };
        r.exc = r.read_exc(0)?;
        Ok(r)
    }

    fn read_exc(&mut self, next: u64) -> Result<Option<(u64, u64, u64)>> {
        let mut b = [0u8];
        let s = &mut self.sec[9];
        if s.read(&mut b)? == 0 {
            return Ok(None);
        }
        let mut chained = std::io::Cursor::new(b).chain(s);
        let gap = read_uvarint(&mut chained)?;
        let id = next
            .checked_add(gap)
            .filter(|&id| id < self.nflows)
            .context("corrupt flow index exceptions")?;
        Ok(Some((
            id,
            read_uvarint(&mut chained)?,
            read_uvarint(&mut chained)?,
        )))
    }

    fn next(&mut self) -> Result<FlowEntry> {
        ensure!(
            self.id < self.nflows,
            "corrupt flow index: more flows than the directory says"
        );
        let fam = read_u8(&mut self.sec[0])?;
        let init_dir = fam >> 7;
        let key = match fam & 0x7f {
            0 => None,
            4 | 6 => {
                let v6 = fam & 0x7f == 6;
                let proto = read_u8(&mut self.sec[0])?;
                let w = if v6 { 16 } else { 4 };
                let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
                self.sec[1]
                    .read_exact(&mut a[..w])
                    .context("corrupt flow index")?;
                self.sec[2]
                    .read_exact(&mut b[..w])
                    .context("corrupt flow index")?;
                let mut p = [0u8; 2];
                self.sec[3]
                    .read_exact(&mut p)
                    .context("corrupt flow index")?;
                let pa = u16::from_be_bytes(p);
                self.sec[4]
                    .read_exact(&mut p)
                    .context("corrupt flow index")?;
                let pb = u16::from_be_bytes(p);
                Some(if init_dir == 1 {
                    FlowKey {
                        v6,
                        proto,
                        a: b,
                        pa: pb,
                        b: a,
                        pb: pa,
                    }
                } else {
                    FlowKey {
                        v6,
                        proto,
                        a,
                        pa,
                        b,
                        pb,
                    }
                })
            }
            _ => bail!("corrupt flow index"),
        };
        let pkts = read_uvarint(&mut self.sec[5])?;
        let bytes = read_uvarint(&mut self.sec[6])?;
        self.prev_first += read_ivarint(&mut self.sec[7])?;
        let first_ts = self.prev_first as u64;
        let last_ts = (self.prev_first + read_ivarint(&mut self.sec[8])?) as u64;
        let mut fe = FlowEntry {
            key,
            pkts,
            bytes,
            first_ts,
            last_ts,
            min_ts: first_ts,
            max_ts: last_ts,
            init_dir,
        };
        if let Some((id, dmin, dmax)) = self.exc
            && id == self.id
        {
            fe.min_ts = fe
                .first_ts
                .checked_sub(dmin)
                .context("corrupt flow index exceptions")?;
            fe.max_ts = fe
                .last_ts
                .checked_add(dmax)
                .context("corrupt flow index exceptions")?;
            self.exc = self.read_exc(id + 1)?;
        }
        self.id += 1;
        Ok(fe)
    }
}

/// The flows in storage order, with their ids: the index itself in flow
/// order; in service order, the index entries sorted by service, each after
/// its flow id (u32 LE).
enum StorageFlows<'r> {
    Index(IndexReader, u32),
    Ranked(Box<dyn Read + 'r>),
}

impl StorageFlows<'_> {
    fn next(&mut self) -> Result<(u32, FlowEntry)> {
        match self {
            StorageFlows::Index(ix, id) => {
                let fe = ix.next()?;
                *id += 1;
                Ok((*id - 1, fe))
            }
            StorageFlows::Ranked(r) => {
                let mut b = [0u8; 4 + KEY_LEN + 49];
                r.read_exact(&mut b).context("corrupt flow index")?;
                Ok((
                    u32::from_le_bytes(b[..4].try_into().unwrap()),
                    decode_flow(&b[4..]),
                ))
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Compression.

/// A block spilled to the temporary block file: one zstd frame of its
/// packets (flow id, first timestamp of its flow, record).
struct SpilledBlock {
    first_pos: usize,
    npkts: usize,
    flows: Range<u32>,
    off: u64,
    clen: usize,
    raw: usize,
}

fn read_spilled(t: &File, b: &SpilledBlock) -> Result<Vec<u8>> {
    let mut c = vec![0u8; b.clen];
    read_at(t, &mut c, b.off)?;
    zstd::bulk::decompress(&c, b.raw).context("reading a temporary block")
}

#[cfg(unix)]
fn read_at(f: &File, buf: &mut [u8], off: u64) -> Result<()> {
    use std::os::unix::fs::FileExt;
    f.read_exact_at(buf, off)
        .context("reading a temporary file")
}

#[cfg(windows)]
fn read_at(f: &File, mut buf: &mut [u8], mut off: u64) -> Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = f.seek_read(buf, off).context("reading a temporary file")?;
        ensure!(n > 0, "unexpected end of a temporary file");
        buf = &mut buf[n..];
        off += n as u64;
    }
    Ok(())
}

/// The packets of a spilled block's bytes.
fn spilled_pkts(f: Format, raw: &[u8]) -> Vec<BlockPkt<'_>> {
    let mut v = Vec::new();
    let mut p = 0;
    while p < raw.len() {
        let fid = u32::from_le_bytes(raw[p..p + 4].try_into().unwrap());
        let first_ts = u64_at(raw, p + 4);
        let (rec, used) = f.read_record_ref(&raw[p + 12..]).expect("temporary block");
        v.push(BlockPkt {
            p: rec,
            fid,
            first_ts,
        });
        p += 12 + used;
    }
    v
}

/// Writes to `w` and counts the bytes.
struct Out<'w> {
    w: &'w mut dyn Write,
    n: u64,
}

impl Out<'_> {
    fn put(&mut self, b: &[u8]) -> Result<StreamRef> {
        let r = StreamRef {
            off: self.n,
            clen: b.len() as u64,
            raw: 0,
        };
        self.w.write_all(b)?;
        self.n += b.len() as u64;
        Ok(r)
    }
}

/// What stages 1 and 2 of compression leave for the later stages.
struct Flows<'t> {
    format: Format,
    header: [u8; GLOBAL_HEADER_LEN],
    trailer: Vec<u8>,
    n: u64,
    ts_split: bool,
    t_min: u64,
    t_max: u64,
    data_bytes: u64,
    nflows: usize,
    /// (index → service key, first index of the packet's flow).
    s2: Sorter<'t>,
    /// (first index → flow entry), one record per flow.
    s3: FlowRecords<'t>,
    /// The capture's addresses, for its address filter.
    s7: Sorter<'t>,
    unkeyed: Unkeyed,
}

/// The flow records of stage 2: sorted by first index, or written in that
/// order already (the flow table finds flows in it).
enum FlowRecords<'t> {
    Sorted(Sorter<'t>),
    InOrder(SpillBuf<'t>),
}

impl<'t> FlowRecords<'t> {
    fn finish(self, merge_mem: usize) -> Result<FlowIter<'t>> {
        Ok(match self {
            FlowRecords::Sorted(s) => FlowIter::Sorted(s.finish(merge_mem)?),
            FlowRecords::InOrder(b) => {
                FlowIter::InOrder(buffered(b.reader()?), [0; 8 + KEY_LEN + 49])
            }
        })
    }
}

/// Reads flow records (first index, flow entry) in order of first index.
enum FlowIter<'t> {
    Sorted(crate::extsort::Sorted<'t>),
    InOrder(Box<dyn Read + 't>, [u8; 8 + KEY_LEN + 49]),
}

impl FlowIter<'_> {
    fn next_record(&mut self) -> Result<Option<(&[u8], &[u8])>> {
        match self {
            FlowIter::Sorted(s) => s.next_record(),
            FlowIter::InOrder(r, b) => match r.read_exact(b) {
                Ok(()) => Ok(Some((&b[..8], &b[8..]))),
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
                Err(e) => Err(e.into()),
            },
        }
    }
}

/// Flows in order of first appearance, found by key through a hash table of
/// flow ids, as `archive::FlowTable` does, within a memory share. Entries
/// live in fixed-size chunks, so growing never copies them; only the hash
/// table's slots (a u32 and a control byte each) double.
struct FlowTable {
    ids: hashbrown::HashTable<u32>,
    hasher: std::hash::RandomState,
    /// Each flow's entry and the index of its first packet, `CHUNK` per chunk.
    chunks: Vec<Vec<(FlowEntry, u64)>>,
    len: usize,
    mem: usize,
}

impl FlowTable {
    const CHUNK: usize = 1 << 16;
    const ENTRY: usize = std::mem::size_of::<(FlowEntry, u64)>();

    fn new(mem: usize) -> FlowTable {
        FlowTable {
            ids: hashbrown::HashTable::new(),
            hasher: std::hash::RandomState::new(),
            chunks: Vec::new(),
            len: 0,
            mem,
        }
    }

    /// Memory of the hash table's slots when it holds up to `cap` ids: at
    /// most 7/8 full, a power of two, 5 bytes per slot.
    fn slots_mem(cap: usize) -> usize {
        if cap == 0 {
            0
        } else {
            (cap * 8 / 7).next_power_of_two() * 5
        }
    }

    fn entry(&self, f: u32) -> &(FlowEntry, u64) {
        let f = f as usize;
        &self.chunks[f / Self::CHUNK][f % Self::CHUNK]
    }

    /// The flow of packet `i`, counted in its statistics, and the flow's
    /// first index. `None` once the table would outgrow its share.
    fn push(
        &mut self,
        i: u64,
        key: Option<FlowKey>,
        dir: u8,
        ts: u64,
        len: usize,
    ) -> Option<(u32, u64)> {
        use std::hash::BuildHasher;
        let h = self.hasher.hash_one(key);
        let found = self.ids.find(h, |&f| self.entry(f).0.key == key).copied();
        let id = match found {
            Some(f) => f,
            None => {
                let entries = self.chunks.len() * Self::CHUNK * Self::ENTRY;
                if self.len % Self::CHUNK == 0 {
                    if entries + Self::CHUNK * Self::ENTRY + Self::slots_mem(self.ids.capacity())
                        > self.mem
                    {
                        return None;
                    }
                    self.chunks.push(Vec::with_capacity(Self::CHUNK));
                }
                if self.ids.len() == self.ids.capacity() {
                    // The old and the new slots are alive together while the
                    // table grows.
                    let cap = (self.ids.capacity() * 2).max(1 << 12);
                    if entries + Self::slots_mem(self.ids.capacity()) + Self::slots_mem(cap)
                        > self.mem
                    {
                        return None;
                    }
                    let (chunks, hasher) = (&self.chunks, &self.hasher);
                    self.ids.reserve(cap - self.ids.len(), |&f| {
                        hasher.hash_one(
                            chunks[f as usize / Self::CHUNK][f as usize % Self::CHUNK]
                                .0
                                .key,
                        )
                    });
                }
                self.chunks.last_mut().unwrap().push((
                    FlowEntry {
                        key,
                        first_ts: ts,
                        min_ts: ts,
                        max_ts: ts,
                        init_dir: dir,
                        ..Default::default()
                    },
                    i,
                ));
                let f = self.len as u32;
                self.len += 1;
                let (chunks, hasher) = (&self.chunks, &self.hasher);
                self.ids.insert_unique(h, f, |&g| {
                    hasher.hash_one(
                        chunks[g as usize / Self::CHUNK][g as usize % Self::CHUNK]
                            .0
                            .key,
                    )
                });
                f
            }
        };
        let f = id as usize;
        let (fe, first) = &mut self.chunks[f / Self::CHUNK][f % Self::CHUNK];
        fe.pkts += 1;
        fe.bytes += len as u64;
        fe.last_ts = ts;
        fe.min_ts = fe.min_ts.min(ts);
        fe.max_ts = fe.max_ts.max(ts);
        Some((id, *first))
    }
}

/// Stages 1 and 2 with a hash table: one pass over the capture, no sort, as
/// the in-memory path finds flows. `None` if the table would outgrow its
/// share of the bound; the caller then uses `flows_by_sort`.
#[allow(clippy::too_many_arguments)]
fn flows_by_table<'t>(
    input: &Path,
    bounds: &Bounds,
    avail: usize,
    threads: usize,
    tmp: &'t TempDir,
    plen: usize,
    keying: Keying,
) -> Result<Option<Flows<'t>>> {
    // Alive while the capture is read: the table, the packet→flow sort and a
    // batch. Then the table is copied into the flow and address sorts.
    let mut table = FlowTable::new(bounds.cap(avail * 2 / 5));
    let mut s2 = Sorter::new(tmp, "first", 8, bounds.cap(avail / 5));
    let mut rd = PcapStream::open(input, avail / 4)?;
    let (f, header) = (rd.format, rd.header);
    let (lt, unit) = (f.linktype, f.ts_unit());
    let (mut n, mut ts_split, mut t_min, mut t_max, mut data_bytes) =
        (0u64, false, u64::MAX, 0u64, 0u64);
    let mut unkeyed = Unkeyed::default();
    let mut batch = Vec::with_capacity(BATCH_BYTES + (64 << 10));
    let mut starts = Vec::new();
    let mut val = Vec::with_capacity(plen + 8);
    loop {
        batch.clear();
        starts.clear();
        let mut more = true;
        while batch.len() < BATCH_BYTES && starts.len() < 1 << 16 {
            let s = batch.len();
            if !rd.next_record(&mut batch)? {
                more = false;
                break;
            }
            starts.push(s);
        }
        let keys = par_map(&starts, threads, |&s| {
            let data = record(f, &batch[s..]).data;
            let d = dissect(lt, data, keying);
            let mut u = Unkeyed::default();
            u.count(&d, data, keying);
            let (key, dir) = frag::flow_key(&d, data, keying);
            (key, dir, u, keying.frag_flows && d.later_fragment())
        });
        for (&s, (key, dir, u, later)) in starts.iter().zip(keys) {
            // Matching fragments needs all of them first: `flows_by_sort`.
            if later {
                return Ok(None);
            }
            unkeyed.add(u);
            let p = record(f, &batch[s..]);
            let t = ts_of(p, unit);
            ts_split |= p.ts_frac as u64 >= unit;
            (t_min, t_max) = (t_min.min(t), t_max.max(t));
            data_bytes += p.data.len() as u64;
            let Some((_, first)) = table.push(n, key, dir, t, p.data.len()) else {
                return Ok(None);
            };
            val.clear();
            val.extend_from_slice(&service_key(&key)[..plen]);
            val.extend_from_slice(&first.to_be_bytes());
            s2.push(&n.to_be_bytes(), &val)?;
            n += 1;
        }
        if !more {
            break;
        }
    }
    ensure!(n <= u32::MAX as u64, "too many packets");
    let trailer = rd.trailer.take().unwrap_or_default();
    drop((rd, batch));
    // Flows in order of first appearance, which is the order of their first
    // index: no sort needed.
    let mut s3 = SpillBuf::new(tmp, bounds.cap(avail / 5));
    let mut s7 = Sorter::new(tmp, "addrs", 8, bounds.cap(avail / 20));
    // Addresses repeat across flows (one side of a telescope is a few dark
    // prefixes): a set keeps the sort to distinct ones, flushed into it
    // whenever it fills its share.
    let set_max = (bounds.cap(avail / 20) / 16).max(1);
    let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
    let nflows = table.len;
    drop(table.ids);
    for (fe, first) in table.chunks.into_iter().flatten() {
        s3.extend(&first.to_be_bytes())?;
        s3.extend(&encode_flow(&fe))?;
        if let Some(k) = &fe.key {
            for a in addrfilter::flow_keys(k) {
                if seen.insert(addrfilter::key_hash(&a)) && seen.len() >= set_max {
                    for h in seen.drain() {
                        s7.push(&h.to_be_bytes(), &[])?;
                    }
                }
            }
        }
    }
    for h in seen.drain() {
        s7.push(&h.to_be_bytes(), &[])?;
    }
    Ok(Some(Flows {
        format: f,
        header,
        trailer,
        n,
        ts_split,
        t_min,
        t_max,
        data_bytes,
        nflows,
        s2,
        s3: FlowRecords::InOrder(s3),
        s7,
        unkeyed,
    }))
}

/// Stages 1 and 2 with sorts: (flow key, index) records group each flow's
/// packets, and a walk over them gives each flow's statistics.
#[allow(clippy::too_many_arguments)]
fn flows_by_sort<'t>(
    input: &Path,
    bounds: &Bounds,
    avail: usize,
    threads: usize,
    tmp: &'t TempDir,
    plen: usize,
    keying: Keying,
    trace: &Trace,
) -> Result<Flows<'t>> {
    // 1. Dissect; sort (flow key, index). IP fragments also go into a sort
    // by (fragment key, time, index); later fragments join the first sort
    // once matched.
    let mut rd = PcapStream::open(input, avail / 4)?;
    let (f, header) = (rd.format, rd.header);
    let (lt, unit) = (f.linktype, f.ts_unit());
    let s1_mem = avail.saturating_sub(BATCH_MEM + RUN_WRITE_MEM);
    let sf_mem = if keying.frag_flows { s1_mem / 8 } else { 0 };
    let mut s1 = Sorter::new(tmp, "flows", KEY_LEN + 8, bounds.cap(s1_mem - sf_mem));
    let mut sf = Sorter::new(tmp, "frags", FRAG_KEY_LEN + 16, bounds.cap(sf_mem));
    let (mut n, mut ts_split, mut t_min, mut t_max, mut data_bytes) =
        (0u64, false, u64::MAX, 0u64, 0u64);
    let mut unkeyed = Unkeyed::default();
    let mut batch = Vec::with_capacity(BATCH_BYTES + (64 << 10));
    let mut starts = Vec::new();
    loop {
        batch.clear();
        starts.clear();
        let mut more = true;
        while batch.len() < BATCH_BYTES && starts.len() < 1 << 16 {
            let s = batch.len();
            if !rd.next_record(&mut batch)? {
                more = false;
                break;
            }
            starts.push(s);
        }
        let keys = par_map(&starts, threads, |&s| {
            let p = record(f, &batch[s..]);
            let d = dissect(lt, p.data, keying);
            let mut u = Unkeyed::default();
            u.count(&d, p.data, keying);
            let rec = frag_rec(&d, p.data, keying, 0, 0).map(|r| (r.key, r.ports));
            let (key, dir) = frag::flow_key(&d, p.data, keying);
            (key_bytes(&key), dir, u, rec)
        });
        for (&s, (k, dir, u, rec)) in starts.iter().zip(keys) {
            let p = record(f, &batch[s..]);
            let t = ts_of(p, unit);
            ts_split |= p.ts_frac as u64 >= unit;
            (t_min, t_max) = (t_min.min(t), t_max.max(t));
            data_bytes += p.data.len() as u64;
            unkeyed.add(u);
            let len = p.data.len() as u32;
            if let Some((fk, ports)) = rec {
                let mut key = [0u8; FRAG_KEY_LEN + 16];
                key[..FRAG_KEY_LEN].copy_from_slice(&fk);
                key[FRAG_KEY_LEN..FRAG_KEY_LEN + 8].copy_from_slice(&t.to_be_bytes());
                key[FRAG_KEY_LEN + 8..].copy_from_slice(&n.to_be_bytes());
                let mut v = [0u8; 9];
                if let Some((sp, dp)) = ports {
                    v[0] = 1;
                    v[1..3].copy_from_slice(&sp.to_be_bytes());
                    v[3..5].copy_from_slice(&dp.to_be_bytes());
                }
                v[5..].copy_from_slice(&len.to_le_bytes());
                sf.push(&key, &v)?;
                if ports.is_none() {
                    n += 1;
                    continue;
                }
            }
            let (key, v) = flow_record(&k, n, t, len, dir);
            s1.push(&key, &v)?;
            n += 1;
        }
        if !more {
            break;
        }
    }
    ensure!(n <= u32::MAX as u64, "too many packets");
    let trailer = rd.trailer.take().unwrap_or_default();
    drop(rd);
    drop(batch);
    trace.phase("bounded: dissect");
    if !sf.is_empty() {
        let mut it = sf.finish(bounds.cap(sf_mem))?;
        let mut r = Resolver::new(unit);
        let mut res = Ok(());
        let mut put = |x: Resolved| {
            if res.is_ok() {
                let (key, v) = flow_record(&key_bytes(&Some(x.key)), x.idx, x.ts, x.len, x.dir);
                res = s1.push(&key, &v);
            }
        };
        while let Some((k, v)) = it.next_record()? {
            let fk: FragKey = k[..FRAG_KEY_LEN].try_into().unwrap();
            let ports = (v[0] == 1).then(|| {
                (
                    u16::from_be_bytes([v[1], v[2]]),
                    u16::from_be_bytes([v[3], v[4]]),
                )
            });
            r.push(
                &fk,
                be64(&k[FRAG_KEY_LEN..]),
                be64(&k[FRAG_KEY_LEN + 8..]),
                u32::from_le_bytes(v[5..9].try_into().unwrap()),
                ports,
                &mut put,
            );
        }
        r.finish(&mut put);
        res?;
        trace.phase("bounded: fragments");
    } else {
        drop(sf);
    }

    // 2. Flows in key order: statistics, first packets, addresses.
    let mut it1 = s1.finish(bounds.cap(avail / 5))?;
    let io3 = 3 * RUN_WRITE_MEM;
    let rest = avail - avail / 5 - io3;
    let mut s2 = Sorter::new(tmp, "first", 8, bounds.cap(rest / 2));
    let mut s3 = Sorter::new(tmp, "index", 8, bounds.cap(rest * 3 / 10));
    let mut s7 = Sorter::new(tmp, "addrs", 8, bounds.cap(rest / 5));
    let mut nflows = 0usize;
    // The current flow: its key bytes, entry, first index and sort prefix
    // (service key, then first index).
    let mut cur: Option<(Vec<u8>, FlowEntry, u64, Vec<u8>)> = None;
    let flush = |cur: &mut Option<(Vec<u8>, FlowEntry, u64, Vec<u8>)>,
                 s3: &mut Sorter,
                 s7: &mut Sorter,
                 nflows: &mut usize|
     -> Result<()> {
        if let Some((_, fe, first, _)) = cur.take() {
            s3.push(&first.to_be_bytes(), &encode_flow(&fe))?;
            if let Some(k) = &fe.key {
                for a in addrfilter::flow_keys(k) {
                    s7.push(&addrfilter::key_hash(&a).to_be_bytes(), &[])?;
                }
            }
            *nflows += 1;
        }
        Ok(())
    };
    while let Some((k, v)) = it1.next_record()? {
        let i = be64(&k[KEY_LEN..]);
        let (t, len, dir) = (
            u64_at(v, 0),
            u32::from_le_bytes(v[8..12].try_into().unwrap()) as u64,
            v[12],
        );
        if cur.as_ref().is_none_or(|c| c.0 != k[..KEY_LEN]) {
            flush(&mut cur, &mut s3, &mut s7, &mut nflows)?;
            let fe = FlowEntry {
                key: key_from(&k[..KEY_LEN]),
                first_ts: t,
                min_ts: t,
                max_ts: t,
                init_dir: dir,
                ..Default::default()
            };
            let mut prefix = service_key(&fe.key)[..plen].to_vec();
            prefix.extend_from_slice(&i.to_be_bytes());
            cur = Some((k[..KEY_LEN].to_vec(), fe, i, prefix));
        }
        let (_, fe, _, prefix) = cur.as_mut().unwrap();
        fe.pkts += 1;
        fe.bytes += len;
        fe.last_ts = t;
        fe.min_ts = fe.min_ts.min(t);
        fe.max_ts = fe.max_ts.max(t);
        s2.push(&i.to_be_bytes(), prefix)?;
    }
    flush(&mut cur, &mut s3, &mut s7, &mut nflows)?;
    drop(it1);
    trace.phase("bounded: flows");
    Ok(Flows {
        format: f,
        header,
        trailer,
        n,
        ts_split,
        t_min,
        t_max,
        data_bytes,
        nflows,
        s2,
        s3: FlowRecords::Sorted(s3),
        s7,
        unkeyed,
    })
}

/// A record of the (flow key, index) sort: key bytes `k` and index `i`;
/// time, length and direction.
fn flow_record(
    k: &[u8; KEY_LEN],
    i: u64,
    t: u64,
    len: u32,
    dir: u8,
) -> ([u8; KEY_LEN + 8], [u8; 13]) {
    let mut key = [0u8; KEY_LEN + 8];
    key[..KEY_LEN].copy_from_slice(k);
    key[KEY_LEN..].copy_from_slice(&i.to_be_bytes());
    let mut v = [0u8; 13];
    v[..8].copy_from_slice(&t.to_le_bytes());
    v[8..12].copy_from_slice(&len.to_le_bytes());
    v[12] = dir;
    (key, v)
}

/// Compress the capture at `input` into an archive written to `w`, within
/// `bounds`: the same archive `compress` writes (see `Report::differs`).
pub fn compress_file(
    input: &Path,
    opts: &Options,
    bounds: &Bounds,
    w: &mut dyn Write,
) -> Result<Report> {
    let st = opts.strategy;
    // Service order sorts packets by their flow's service key, then as flow
    // order does: flow order is service order with an empty key.
    let services = st.order == PacketOrder::Services;
    let plen = if services { SVC_LEN } else { 0 };
    ensure!(
        st.block_size > 0,
        "compressing within a memory bound needs blocks (--block-size > 0)"
    );
    let avail = bounds.avail()?;
    // Also enough to decompress the result again, as verification does.
    let window_cap = window_cap(opts.header.codec).max(window_cap(opts.payload.codec));
    let decode_floor = 4 * st.block_size
        + (st.block_size / 64 + 1) * 128
        + 2 * STORE_BLOCK
        + window_cap
        + (1 << 20)
        + MIN_DECODE_SORT;
    let floor = (job_mem(opts, st.block_size, 64) + MIN_SORT).max(decode_floor);
    ensure!(
        avail >= floor,
        "a memory bound of {} is too small for {} blocks at this level: it needs at least {}; raise -M or lower --block-size",
        mib(bounds.limit),
        mib(st.block_size),
        mib(limit_for(floor))
    );
    let threads = opts.threads.max(1);
    let tmp = TempDir::new_in(&bounds.tmp_parent)?;
    let trace = Trace::new();

    // 1–2. Every flow with its statistics, and each packet's flow: with a
    // hash table if the flows fit, otherwise with sorts.
    let Flows {
        format: f,
        header,
        trailer,
        n,
        ts_split,
        t_min,
        t_max,
        data_bytes,
        nflows,
        s2,
        s3,
        s7,
        unkeyed,
    } = match flows_by_table(input, bounds, avail, threads, &tmp, plen, opts.keying)? {
        Some(fl) => {
            trace.phase("bounded: flow table");
            fl
        }
        None => {
            trace.phase("bounded: flow table does not fit");
            flows_by_sort(
                input,
                bounds,
                avail,
                threads,
                &tmp,
                plen,
                opts.keying,
                &trace,
            )?
        }
    };

    // 3. Every packet by (service key, first index of its flow, index).
    let mut it2 = s2.finish(bounds.cap(avail / 5))?;
    let mut s5 = Sorter::new(
        &tmp,
        "packets",
        plen + 16,
        bounds.cap((avail - avail / 5).saturating_sub(RUN_WRITE_MEM + IO_BUF)),
    );
    let mut rd = PcapStream::open(input, avail / 4)?;
    let mut rec = Vec::new();
    let mut key = Vec::with_capacity(plen + 16);
    for i in 0..n {
        rec.clear();
        ensure!(
            rd.next_record(&mut rec)?,
            "the capture changed while it was compressed"
        );
        let (k, v) = it2
            .next_record()?
            .context("internal error: missing packet")?;
        debug_assert_eq!(be64(k), i);
        key.clear();
        key.extend_from_slice(v);
        key.extend_from_slice(&i.to_be_bytes());
        s5.push(&key, &rec)?;
    }
    drop((rd, it2));
    trace.phase("bounded: storage order");

    // 4. Storage order: flow ids, the flow index, blocks to a temporary file.
    let mut it5 = s5.finish(bounds.cap(avail * 3 / 10))?;
    let mut it3 = s3.finish(bounds.cap(avail / 10))?;
    let mut index = IndexWriter::new(&tmp, bounds.cap(avail / 20));
    if services {
        // Flow ids follow first appearance, the storage order follows
        // services: number the flows and write the index in first-index
        // order, then sort them by (service key, first index), each with
        // its flow id.
        let mut sb = Sorter::new(
            &tmp,
            "services",
            SVC_LEN + 8,
            bounds.cap((avail * 3 / 10).saturating_sub(RUN_WRITE_MEM)),
        );
        let mut fid = 0u32;
        let mut val = Vec::new();
        while let Some((k, v)) = it3.next_record()? {
            let fe = decode_flow(v);
            index.push(&fe)?;
            let mut key = [0u8; SVC_LEN + 8];
            key[..SVC_LEN].copy_from_slice(&service_key(&fe.key));
            key[SVC_LEN..].copy_from_slice(k);
            val.clear();
            val.extend_from_slice(&fid.to_le_bytes());
            val.extend_from_slice(v);
            sb.push(&key, &val)?;
            fid += 1;
        }
        drop(it3);
        it3 = FlowIter::Sorted(sb.finish(bounds.cap(avail / 10))?);
        trace.phase("bounded: service order");
    }
    // The block being cut and its zstd frame come out of the flow-id sort's share.
    let mut s6 = Sorter::new(
        &tmp,
        "fids",
        8,
        bounds.cap((avail * 3 / 10).saturating_sub(2 * RUN_WRITE_MEM + st.block_size * 5 / 2)),
    );
    let tpath = tmp.file("blocks");
    let mut tw = BufWriter::with_capacity(IO_BUF, File::create(&tpath)?);
    let mut toff = 0u64;
    let mut spilled: Vec<SpilledBlock> = Vec::new();
    let mut blk = Vec::with_capacity(st.block_size + (st.block_size >> 2));
    let (mut start, mut acc, mut pos) = (0usize, 0usize, 0usize);
    // The current flow's id and its position in storage order (the same in
    // flow order; the service rank in service order).
    let (mut fid, mut rank): (u32, i64) = (0, -1);
    let mut cur_first = u64::MAX;
    let mut cur_flow = FlowEntry::default();
    let mut blk_flows: Option<Range<u32>> = None;
    let mut end_block = |blk: &mut Vec<u8>,
                         flows: Range<u32>,
                         start: usize,
                         pos: usize,
                         tw: &mut BufWriter<File>,
                         toff: &mut u64|
     -> Result<()> {
        let c = zstd::bulk::compress(blk, 1)?;
        tw.write_all(&c)?;
        spilled.push(SpilledBlock {
            first_pos: start,
            npkts: pos - start,
            flows,
            off: *toff,
            clen: c.len(),
            raw: blk.len(),
        });
        *toff += c.len() as u64;
        blk.clear();
        Ok(())
    };
    while let Some((k, v)) = it5.next_record()? {
        let (first_i, i) = (be64(&k[plen..plen + 8]), be64(&k[plen + 8..]));
        let boundary = first_i != cur_first;
        if boundary {
            let (fk, fv) = it3.next_record()?.context("internal error: missing flow")?;
            ensure!(be64(&fk[plen..]) == first_i, "internal error: flow order");
            rank += 1;
            if services {
                fid = u32::from_le_bytes(fv[..4].try_into().unwrap());
                cur_flow = decode_flow(&fv[4..]);
            } else {
                fid = rank as u32;
                cur_flow = decode_flow(fv);
                index.push(&cur_flow)?;
            }
            cur_first = first_i;
        }
        let pos_flow = rank as u32;
        let next_flow = (cur_flow.bytes + cur_flow.pkts * RECORD_HEADER_LEN as u64) as usize;
        let cut =
            (boundary && pos > start && acc + next_flow > st.block_size) || acc >= st.block_size;
        if cut {
            end_block(
                &mut blk,
                blk_flows.take().unwrap(),
                start,
                pos,
                &mut tw,
                &mut toff,
            )?;
            (start, acc) = (pos, 0);
        }
        blk_flows = Some(blk_flows.map_or(pos_flow..pos_flow + 1, |r| r.start..pos_flow + 1));
        blk.extend_from_slice(&fid.to_le_bytes());
        blk.extend_from_slice(&cur_flow.first_ts.to_le_bytes());
        blk.extend_from_slice(v);
        acc += v.len();
        s6.push(&i.to_be_bytes(), &fid.to_le_bytes())?;
        pos += 1;
    }
    if pos > start {
        end_block(
            &mut blk,
            blk_flows.take().unwrap(),
            start,
            pos,
            &mut tw,
            &mut toff,
        )?;
    }
    drop((it5, it3, blk));
    tw.flush()?;
    drop(tw);
    let tfile = File::open(&tpath)?;
    trace.phase("bounded: blocks spilled");
    let p = Prepared {
        tmp: &tmp,
        opts,
        bounds,
        st,
        format: f,
        header,
        n,
        nflows,
        trailer,
        t_min,
        t_max,
        ts_split,
        avg_pkt: ((data_bytes + n * RECORD_HEADER_LEN as u64) / n.max(1)) as usize,
        avail,
        threads,
        s6,
        s7,
        index,
        tfile,
        spilled,
    };
    let r = finish_archive(p, w, &trace).map(|r| Report { unkeyed, ..r });
    let _ = std::fs::remove_file(&tpath);
    r
}

// ---------------------------------------------------------------------------
// Stages 5 and 6: the unbounded path's archive, within the bound.

/// Everything compression has after stage 4.
struct Prepared<'t, 'o> {
    tmp: &'t TempDir,
    opts: &'o Options,
    bounds: &'o Bounds,
    st: crate::archive::Strategy,
    format: Format,
    header: [u8; GLOBAL_HEADER_LEN],
    n: u64,
    nflows: usize,
    trailer: Vec<u8>,
    t_min: u64,
    t_max: u64,
    ts_split: bool,
    avg_pkt: usize,
    avail: usize,
    threads: usize,
    s6: Sorter<'t>,
    s7: Sorter<'t>,
    index: IndexWriter<'t>,
    tfile: File,
    spilled: Vec<SpilledBlock>,
}

/// Exact dedup across all blocks (`dedup::plan`'s result) with every
/// structure that grows with the payload in external sorts.
struct ExactDedup<'t> {
    /// Shared chunks in store-id order, and their lengths (u32 LE).
    store: SpillBuf<'t>,
    lens: SpillBuf<'t>,
    /// The chunk-length global stream.
    g_chunks: SpillBuf<'t>,
    nchunks: usize,
    /// (block u32 BE, offset u64 BE) → (length u32 LE, store id u32 LE) of
    /// every removed chunk.
    removed: crate::extsort::Sorted<'t>,
}

/// `block_mem`: memory to hold one block's payload while it is chunked (its
/// spilled bytes, the payload stream and the chunk list).
fn exact_dedup<'t>(
    tmp: &'t TempDir,
    bounds: &Bounds,
    avail: usize,
    threads: usize,
    block_mem: usize,
    nblocks: usize,
    payload: &(dyn Fn(usize) -> Result<Vec<u8>> + Sync),
) -> Result<ExactDedup<'t>> {
    let gear = crate::dedup::gear_table();
    let share = bounds.cap(avail / 3);
    // Blocks chunked at once: as many as fit next to the chunk sort.
    let threads = ((avail - avail / 3) / block_mem.max(1)).clamp(1, threads);
    // 1. Every chunk: (hash, length, block, offset).
    let mut xs = Sorter::new(tmp, "chunks", 24, share);
    let ids: Vec<usize> = (0..nblocks).collect();
    for group in ids.chunks(threads) {
        let lists = par_map_chunked(group, threads, 1, |&b| -> Result<Vec<(u64, u32, u64)>> {
            let p = payload(b)?;
            Ok(crate::dedup::chunks(&p, &gear)
                .into_iter()
                .map(|(o, l)| (crate::dedup::chunk_hash(&p[o..o + l]), l as u32, o as u64))
                .collect())
        });
        for (&b, list) in group.iter().zip(lists) {
            for (h, l, o) in list? {
                let mut k = [0u8; 24];
                k[..8].copy_from_slice(&h.to_be_bytes());
                k[8..12].copy_from_slice(&l.to_be_bytes());
                k[12..16].copy_from_slice(&(b as u32).to_be_bytes());
                k[16..].copy_from_slice(&o.to_be_bytes());
                xs.push(&k, &[])?;
            }
        }
    }
    // 2. Candidates: (hash, length) keys found in two or more blocks.
    let mut it = xs.finish(bounds.cap(avail / 4))?;
    let mut cand = Sorter::new(tmp, "cand", 12, share);
    let (mut gkey, mut first_block, mut multi) = ([0u8; 12], u32::MAX, false);
    let mut held: Vec<[u8; 12]> = Vec::new();
    let emit = |cand: &mut Sorter, m: &[u8], key: &[u8]| cand.push(&m[12..24], key);
    while let Some((k, _)) = it.next_record()? {
        let b = u32::from_be_bytes(k[12..16].try_into().unwrap());
        if k[..12] != gkey {
            (gkey, first_block, multi) = (k[..12].try_into().unwrap(), b, false);
            held.clear();
        }
        let m: [u8; 24] = k.try_into().unwrap();
        if multi {
            emit(&mut cand, &m, &gkey)?;
        } else if b != first_block {
            multi = true;
            for h in held.drain(..) {
                let mut mm = m;
                mm[12..24].copy_from_slice(&h);
                emit(&mut cand, &mm, &gkey)?;
            }
            emit(&mut cand, &m, &gkey)?;
        } else {
            held.push(m[12..24].try_into().unwrap());
        }
    }
    drop((it, held));
    // 3. Candidate bytes, by (hash, length, block, offset).
    let mut ci = cand.finish(bounds.cap(avail / 8))?;
    let mut ys = Sorter::new(tmp, "candbytes", 24, share);
    let mut next = ci.next_record()?.map(|(k, v)| (k.to_vec(), v.to_vec()));
    for b in 0..nblocks {
        if next
            .as_ref()
            .is_none_or(|(k, _)| u32::from_be_bytes(k[..4].try_into().unwrap()) as usize != b)
        {
            continue;
        }
        let p = payload(b)?;
        while let Some((k, v)) = &next {
            if u32::from_be_bytes(k[..4].try_into().unwrap()) as usize != b {
                break;
            }
            let o = be64(&k[4..]) as usize;
            let l = u32::from_be_bytes(v[8..12].try_into().unwrap()) as usize;
            let mut key = [0u8; 24];
            key[..12].copy_from_slice(v);
            key[12..].copy_from_slice(k);
            ys.push(&key, &p[o..o + l])?;
            next = ci.next_record()?.map(|(k, v)| (k.to_vec(), v.to_vec()));
        }
    }
    drop(ci);
    // 4. Group identical bytes; a group in two or more blocks is shared.
    //    Its first member (smallest block, offset) is its first occurrence.
    let mut yi = ys.finish(bounds.cap(avail / 4))?;
    let mut fs = Sorter::new(tmp, "first", 12, share / 2);
    let mut rs = Sorter::new(tmp, "members", 24, share / 2);
    struct Variant {
        bytes: Vec<u8>,
        first: [u8; 12],
        shared: bool,
        held: Vec<[u8; 12]>,
    }
    let mut variants: Vec<Variant> = Vec::new();
    let mut gkey = [0u8; 12];
    while let Some((k, v)) = yi.next_record()? {
        if k[..12] != gkey {
            gkey = k[..12].try_into().unwrap();
            variants.clear();
        }
        let m: [u8; 12] = k[12..24].try_into().unwrap();
        let vi = match variants.iter().position(|x| x.bytes == v) {
            Some(i) => i,
            None => {
                variants.push(Variant {
                    bytes: v.to_vec(),
                    first: m,
                    shared: false,
                    held: Vec::new(),
                });
                variants.len() - 1
            }
        };
        let var = &mut variants[vi];
        let member = |rs: &mut Sorter, first: &[u8; 12], m: &[u8; 12], len: usize| -> Result<()> {
            let mut key = [0u8; 24];
            key[..12].copy_from_slice(first);
            key[12..].copy_from_slice(m);
            rs.push(&key, &(len as u32).to_le_bytes())
        };
        if var.shared {
            member(&mut rs, &var.first, &m, var.bytes.len())?;
        } else if m[..4] != var.first[..4] {
            var.shared = true;
            fs.push(&var.first, &var.bytes)?;
            for h in std::mem::take(&mut var.held) {
                member(&mut rs, &var.first, &h, var.bytes.len())?;
            }
            member(&mut rs, &var.first, &m, var.bytes.len())?;
        } else {
            var.held.push(m);
        }
    }
    drop((yi, variants));
    // 5. Store ids in order of first occurrence; every member gets its id.
    let mut fi = fs.finish(bounds.cap(avail / 8))?;
    let mut ri = rs.finish(bounds.cap(avail / 8))?;
    let mut ms = Sorter::new(tmp, "removed", 12, share / 2);
    let (mut store, mut lens, mut g_chunks) = (
        SpillBuf::new(tmp, bounds.cap(avail / 20)),
        SpillBuf::new(tmp, bounds.cap(avail / 40)),
        SpillBuf::new(tmp, bounds.cap(avail / 40)),
    );
    let mut nchunks = 0usize;
    let mut rnext = ri.next_record()?.map(|(k, v)| (k.to_vec(), v.to_vec()));
    let mut b = Vec::new();
    while let Some((first, bytes)) = fi.next_record()? {
        let id = nchunks as u32;
        store.extend(bytes)?;
        lens.extend(&(bytes.len() as u32).to_le_bytes())?;
        b.clear();
        put_uvarint(&mut b, bytes.len() as u64);
        g_chunks.extend(&b)?;
        nchunks += 1;
        while let Some((k, v)) = &rnext {
            if k[..12] != *first {
                break;
            }
            let mut val = [0u8; 8];
            val[..4].copy_from_slice(&v[..4]);
            val[4..].copy_from_slice(&id.to_le_bytes());
            ms.push(&k[12..24], &val)?;
            rnext = ri.next_record()?.map(|(k, v)| (k.to_vec(), v.to_vec()));
        }
    }
    drop((fi, ri));
    Ok(ExactDedup {
        store,
        lens,
        g_chunks,
        nchunks,
        removed: ms.finish(bounds.cap(avail / 8))?,
    })
}

fn finish_archive(p: Prepared, w: &mut dyn Write, trace: &Trace) -> Result<Report> {
    let Prepared {
        tmp,
        opts,
        bounds,
        st,
        format: f,
        header,
        n,
        nflows,
        trailer,
        t_min,
        t_max,
        ts_split,
        avg_pkt,
        avail,
        threads,
        s6,
        s7,
        index,
        tfile,
        spilled,
    } = p;
    let (lt, unit) = (f.linktype, f.ts_unit());

    // The capture's address filter, built with the widest fingerprints
    // (about 40 bytes per address to build) and narrowed to fit the archive
    // once it is written.
    let mut full_filter = None;
    let mut filter_need = None;
    {
        let mut it7 = s7.finish(bounds.cap(avail / 4))?;
        let max_keys = bounds.fit(avail - avail / 4) / 40;
        let (mut keys, mut count, mut last) = (Vec::new(), 0usize, None);
        while let Some((k, _)) = it7.next_record()? {
            let h = be64(k);
            if last != Some(h) {
                count += 1;
                if count <= max_keys {
                    keys.push(h);
                }
                last = Some(h);
            }
        }
        drop(it7);
        if count <= max_keys {
            full_filter = Some(AddrFilter::build(keys, addrfilter::MAX_BITS));
        } else {
            // Too many addresses to build the filter within the bound: the
            // archive goes without (the format allows it), the bound holds.
            filter_need = Some(limit_for(count * 40 + avail / 4));
        }
    }
    trace.phase("bounded: address filter");

    // The flow-id column.
    let mut g_fid = SpillBuf::new(tmp, bounds.cap(avail / 4));
    {
        let mut it6 = s6.finish(bounds.cap(avail / 2))?;
        let mut mtf = FlowIdCoder::default();
        let mut b = Vec::new();
        while let Some((_, v)) = it6.next_record()? {
            b.clear();
            put_uvarint(
                &mut b,
                mtf.encode(u32::from_le_bytes(v[..4].try_into().unwrap())),
            );
            g_fid.extend(&b)?;
        }
    }

    // Exact dedup over all blocks.
    let dedup_on = spilled.len() > 1;
    let mut dd = if dedup_on {
        let payload = |b: usize| -> Result<Vec<u8>> {
            let raw = read_spilled(&tfile, &spilled[b])?;
            Ok(payload_stream(
                lt,
                opts.keying,
                spilled_pkts(f, &raw).iter().map(|p| p.p),
            ))
        };
        let max_raw = spilled.iter().map(|b| b.raw).max().unwrap_or(0);
        Some(exact_dedup(
            tmp,
            bounds,
            avail,
            threads,
            3 * max_raw,
            spilled.len(),
            &payload,
        )?)
    } else {
        None
    };
    trace.phase("bounded: dedup");

    // Head and the global streams first, each compressed in one call as
    // `compress` does (streaming coders do not give the same bytes).
    let mut out = Out { w, n: 0 };
    let flags = archive_flags(opts, ts_split, dedup_on);
    out.put(&encode_head(flags, &header))?;
    let (idx_r, idx_len) = index.finish()?;
    let (chunks_r, chunks_len): (Box<dyn Read>, u64) = match dd.as_mut() {
        Some(d) => {
            let g = std::mem::replace(&mut d.g_chunks, SpillBuf::new(tmp, 0));
            let len = g.len();
            (Box::new(g.reader()?), len)
        }
        None => (Box::new(std::io::empty()), 0),
    };
    let fid_len = g_fid.len();
    let globals: [(&str, Box<dyn Read>, u64); NGLOBAL] = [
        ("flow-id column", Box::new(g_fid.reader()?), fid_len),
        ("flow index", idx_r, idx_len),
        ("dedup chunk lengths", chunks_r, chunks_len),
    ];
    let hc = opts.header;
    let mut grefs = Vec::with_capacity(globals.len());
    let mut streamed = Vec::new();
    for (name, mut r, len) in globals {
        let len = len as usize;
        let need = 2 * len + compress_memory(hc.codec, hc.level, len);
        if need <= bounds.fit(avail) {
            let mut raw = Vec::with_capacity(len);
            r.read_to_end(&mut raw)?;
            let c = if raw.is_empty() {
                Vec::new()
            } else {
                compress_stream(hc.codec, &raw, hc.level)
            };
            let mut sr = out.put(&c)?;
            sr.raw = raw.len() as u64;
            grefs.push(sr);
        } else {
            // Too large to compress in one call within the bound: stream it,
            // with the coder capped to the bound. Decodes the same; the bytes
            // differ from the unbounded archive's.
            let off = out.n;
            let clen = compress_reader(
                hc.codec,
                hc.level,
                &mut r,
                len as u64,
                &mut *out.w,
                avail / 2,
            )?;
            out.n += clen;
            grefs.push(StreamRef {
                off,
                clen,
                raw: len as u64,
            });
            streamed.push((name, limit_for(need)));
        }
    }
    trace.phase("bounded: global streams");

    // Blocks, in order, stripped by the exact dedup.
    let cfg = BlockCfg {
        format: f,
        unit,
        ts_split,
        header: opts.header,
        payload: opts.payload,
        header_nice_len: opts.header_nice_len,
        keying: opts.keying,
    };
    let job = job_mem(opts, st.block_size, avg_pkt);
    // Alive next to the coders: the dedup removal list (read with avail/8),
    // the store's spill buffers and the address filter.
    let held = if dedup_on {
        avail / 8 + avail / 20 + avail / 20
    } else {
        0
    } + full_filter.as_ref().map_or(0, AddrFilter::len_bytes);
    let jobs = (avail.saturating_sub(MIN_SORT + held) / job).clamp(1, threads);
    let outer = jobs.min(spilled.len()).max(1);
    let inner = (jobs / outer).max(1);
    let mut block_refs: Vec<Vec<StreamRef>> = Vec::with_capacity(spilled.len());
    let mut rnext = match dd.as_mut() {
        Some(d) => d
            .removed
            .next_record()?
            .map(|(k, v)| (k.to_vec(), v.to_vec())),
        None => None,
    };
    let ids: Vec<usize> = (0..spilled.len()).collect();
    for group in ids.chunks(outer) {
        let mut lists: Vec<Vec<(usize, u32, u32)>> = Vec::with_capacity(group.len());
        for &b in group {
            let mut l = Vec::new();
            while let Some((k, v)) = &rnext {
                if u32::from_be_bytes(k[..4].try_into().unwrap()) as usize != b {
                    break;
                }
                l.push((
                    be64(&k[4..]) as usize,
                    u32::from_le_bytes(v[..4].try_into().unwrap()),
                    u32::from_le_bytes(v[4..8].try_into().unwrap()),
                ));
                rnext = dd
                    .as_mut()
                    .unwrap()
                    .removed
                    .next_record()?
                    .map(|(k, v)| (k.to_vec(), v.to_vec()));
            }
            lists.push(l);
        }
        let built = par_map_chunked(
            &(0..group.len()).collect::<Vec<_>>(),
            outer,
            1,
            |&g| -> Result<_> {
                let raw = read_spilled(&tfile, &spilled[group[g]])?;
                let pkts = spilled_pkts(f, &raw);
                let streams = build_block(&cfg, &pkts);
                drop(pkts);
                drop(raw);
                let list = &lists[g];
                let strip = move |pay: &[u8]| crate::dedup::strip_with(list, 0, pay);
                Ok(pack_block(
                    &cfg,
                    streams,
                    dedup_on.then_some(&strip as Strip),
                    inner,
                ))
            },
        );
        for packed in built {
            let mut refs = Vec::new();
            for (raw, c) in packed? {
                let mut sr = out.put(&c)?;
                sr.raw = raw;
                refs.push(sr);
            }
            block_refs.push(refs);
        }
    }
    trace.phase("bounded: blocks");

    // The dedup store, in store blocks of about STORE_BLOCK bytes.
    let mut store_table: Vec<(Range<usize>, StreamRef)> = Vec::new();
    if let Some(d) = dd.take() {
        let ExactDedup {
            store,
            lens,
            nchunks,
            removed,
            ..
        } = d;
        drop(removed);
        let (mut sr, mut lr) = (store.reader()?, lens.reader()?);
        let (mut first, mut acc, mut buf) = (0usize, 0usize, Vec::new());
        let mut pending: Vec<(Range<usize>, Vec<u8>)> = Vec::new();
        let flush = |pending: &mut Vec<(Range<usize>, Vec<u8>)>,
                     out: &mut Out,
                     table: &mut Vec<(Range<usize>, StreamRef)>|
         -> Result<()> {
            let pc = opts.payload;
            let packed = par_map_chunked(pending, jobs, 1, |(_, b)| {
                compress_stream(pc.codec, b, pc.level)
            });
            for ((r, b), c) in pending.drain(..).zip(packed) {
                let mut s = out.put(&c)?;
                s.raw = b.len() as u64;
                table.push((r, s));
            }
            Ok(())
        };
        for i in 0..nchunks {
            let mut l4 = [0u8; 4];
            lr.read_exact(&mut l4)?;
            let l = u32::from_le_bytes(l4) as usize;
            let s0 = buf.len();
            buf.resize(s0 + l, 0);
            sr.read_exact(&mut buf[s0..])?;
            acc += l;
            if acc >= STORE_BLOCK || i + 1 == nchunks {
                pending.push((first..i + 1, std::mem::take(&mut buf)));
                (first, acc) = (i + 1, 0);
                if pending.len() >= jobs {
                    flush(&mut pending, &mut out, &mut store_table)?;
                }
            }
        }
        flush(&mut pending, &mut out, &mut store_table)?;
    }
    trace.phase("bounded: store");

    let g_filter = full_filter.map_or_else(Vec::new, |full| {
        addrfilter::fit_capture_filter(&full, out.n)
    });
    let addr_filter = !g_filter.is_empty();
    let dir_blocks = spilled.iter().zip(block_refs).map(|(b, refs)| DirBlock {
        first_pos: b.first_pos,
        npkts: b.npkts,
        flows: b.flows.clone(),
        refs,
    });
    let mut dir = encode_directory(
        &DirSummary {
            t_min: if n == 0 { 0 } else { t_min },
            t_max,
            filter: &g_filter,
            npackets: n as usize,
            nflows,
            trailer: &trailer,
        },
        &grefs,
        dir_blocks,
        dedup_on.then(|| store_table.into_iter()),
    );
    let dir_off = out.n;
    dir.extend_from_slice(&dir_off.to_le_bytes());
    dir.extend_from_slice(MAGIC);
    out.put(&dir)?;
    let mut differs = Vec::new();
    if let Some(need) = filter_need {
        differs.push(format!("written without the capture's address filter (too many addresses; -M {} would build it)", mib(need)));
    }
    for (name, need) in streamed {
        differs.push(format!(
            "the {name} was compressed in parts (-M {} compresses it in one piece)",
            mib(need)
        ));
    }
    Ok(Report {
        packets: n as usize,
        flows: nflows,
        size: out.n,
        blocks: spilled.len(),
        jobs,
        addr_filter,
        differs,
        unkeyed: Unkeyed::default(),
    })
}

// ---------------------------------------------------------------------------
// Decompression.

/// Pieces of a decompressed pcap, in order.
pub enum Part<'a> {
    Header(&'a [u8]),
    Record(&'a [u8]),
    Trailer(&'a [u8]),
}

/// Per-packet decoding context of a block, built from the streamed index.
struct VecCtx(Vec<(u32, Option<FlowKey>, u64)>);

impl BlockCtx for VecCtx {
    fn flow(&self, j: usize) -> Result<(u32, Option<FlowKey>, u64)> {
        self.0.get(j).copied().context("corrupt block")
    }
}

/// The dedup store blocks one block references.
struct LocalStore {
    nchunks: usize,
    /// Per loaded store block: its chunk ids, chunk offsets and bytes.
    blocks: Vec<(Range<usize>, Vec<usize>, Vec<u8>)>,
}

impl ChunkLookup for LocalStore {
    fn nchunks(&self) -> usize {
        self.nchunks
    }
    fn chunk(&self, id: u32) -> Result<&[u8]> {
        let id = id as usize;
        let k = self.blocks.partition_point(|b| b.0.end <= id);
        let (r, offs, data) = self
            .blocks
            .get(k)
            .filter(|b| b.0.contains(&id))
            .context("dedup store block not loaded")?;
        let j = id - r.start;
        let end = offs.get(j + 1).copied().unwrap_or(data.len());
        data.get(offs[j]..end).context("corrupt dedup store")
    }
}

/// Chunk lengths of the dedup store, by store block.
struct StoreIndex {
    nchunks: usize,
    /// Per store block: its chunk lengths.
    lens: Vec<Vec<u32>>,
}

impl StoreIndex {
    fn open(ar: &Archive) -> Result<StoreIndex> {
        let mut r = buffered(ar.stream_reader(&ar.globals[G_CHUNKS], Side::Header)?);
        let mut all = Vec::new();
        let mut remaining = ar.globals[G_CHUNKS].raw;
        while remaining > 0 {
            let v = read_uvarint(&mut r)?;
            let mut t = Vec::new();
            put_uvarint(&mut t, v);
            remaining = remaining
                .checked_sub(t.len() as u64)
                .context("corrupt dedup chunk lengths")?;
            all.push(u32::try_from(v)?);
        }
        let lens = ar
            .store
            .iter()
            .map(|(chunks, _)| {
                all.get(chunks.clone())
                    .map(<[u32]>::to_vec)
                    .context("corrupt dedup store table")
            })
            .collect::<Result<_>>()?;
        Ok(StoreIndex {
            nchunks: all.len(),
            lens,
        })
    }

    fn load(&self, ar: &Archive, b: &BlockRef) -> Result<LocalStore> {
        let refs = decode_refs(
            &ar.stream(b.streams.last().unwrap(), Side::Header)?,
            self.nchunks,
        )?;
        let mut need: Vec<usize> = refs
            .iter()
            .map(|r| ar.store.partition_point(|(c, _)| c.end <= r.id as usize))
            .collect();
        need.sort_unstable();
        need.dedup();
        let mut blocks = Vec::with_capacity(need.len());
        for k in need {
            let (chunks, sr) = ar.store.get(k).context("corrupt dedup reference")?;
            let data = ar.stream(sr, Side::Payload)?;
            let mut offs = Vec::with_capacity(chunks.len());
            let mut o = 0;
            for &l in &self.lens[k] {
                offs.push(o);
                o += l as usize;
            }
            ensure!(o == data.len(), "corrupt dedup store");
            blocks.push((chunks.clone(), offs, data));
        }
        Ok(LocalStore {
            nchunks: self.nchunks,
            blocks,
        })
    }
}

/// Memory to decode one block of `ar` (its streams, a grouped-header copy,
/// the dedup chunks it references, its records and per-packet context), and
/// to decode its largest global stream (one decoder with that stream's
/// window: xz dictionaries reach 64 MiB).
fn decode_needs(ar: &Archive) -> (usize, usize) {
    let max_raw = ar
        .blocks
        .iter()
        .map(|b| b.streams.iter().map(|s| s.raw as usize).sum::<usize>())
        .max()
        .unwrap_or(0);
    let max_pkts = ar.blocks.iter().map(|b| b.npkts).max().unwrap_or(0);
    let per_job = 4 * max_raw + max_pkts * 128 + 2 * STORE_BLOCK;
    let big = ar.globals.iter().map(|g| g.raw as usize).max().unwrap_or(0);
    (
        per_job,
        big.max(4096)
            .next_power_of_two()
            .min(window_cap(ar.codec(Side::Header)))
            + (1 << 20),
    )
}

/// Decompress the archive at `path` within `bounds`, passing the pcap (all
/// packets, or those matching `filter`) to `sink` in order.
pub fn decompress_file(
    path: &Path,
    bounds: &Bounds,
    filter: Option<&Expr>,
    threads: usize,
    sink: &mut dyn FnMut(Part) -> Result<()>,
) -> Result<ReadStats> {
    let ar = Archive::open_file(path)?;
    let avail = bounds.avail()?;
    let mut stats = ReadStats {
        blocks_total: ar.blocks.len(),
        ..Default::default()
    };
    if let Some(e) = filter
        && ar.summary.matches(e) == Match::None
    {
        sink(Part::Header(&ar.header))?;
        return Ok(stats);
    }
    let tmp = TempDir::new_in(&bounds.tmp_parent)?;
    let threads = threads.max(1);
    let (n, unit) = (ar.npackets, ar.format.ts_unit());
    let (per_job, stream_dec) = decode_needs(&ar);
    ensure!(
        avail >= per_job + MIN_DECODE_SORT + stream_dec,
        "a memory bound of {} is too small to decode this archive's {} blocks: it needs at least {}",
        mib(bounds.limit),
        mib(per_job / 4),
        mib(limit_for(per_job + MIN_DECODE_SORT + stream_dec))
    );
    let jobs = ((avail / 2) / per_job.max(1)).clamp(1, threads);
    let rest = avail - jobs * per_job - stream_dec;

    // In service order: the flows sorted by (service key, flow id), which is
    // their storage order, and each flow id's position in it (its rank).
    let services = ar.has(F_SERVICE_ORDER);
    let mut ranks = None;
    stats.compressed_read += ar.globals[G_INDEX].clen;
    let mut flows = if services {
        let mut ix = IndexReader::open(&ar, &tmp, bounds.cap(rest / 20))?;
        let mut sf = Sorter::new(&tmp, "services", SVC_LEN + 4, bounds.cap(rest / 2));
        let mut key = [0u8; SVC_LEN + 4];
        for fid in 0..ar.nflows as u32 {
            let fe = ix.next()?;
            key[..SVC_LEN].copy_from_slice(&service_key(&fe.key));
            key[SVC_LEN..].copy_from_slice(&fid.to_be_bytes());
            sf.push(&key, &encode_flow(&fe))?;
        }
        drop(ix);
        let mut it = sf.finish(bounds.cap(rest / 5))?;
        let mut ranked = SpillBuf::new(&tmp, bounds.cap(rest / 20));
        let mut sr = Sorter::new(&tmp, "ranks", 4, bounds.cap(rest / 2));
        let mut rank = 0u32;
        while let Some((k, v)) = it.next_record()? {
            ranked.extend(&u32::from_be_bytes(k[SVC_LEN..].try_into().unwrap()).to_le_bytes())?;
            ranked.extend(v)?;
            sr.push(&k[SVC_LEN..], &rank.to_be_bytes())?;
            rank += 1;
        }
        drop(it);
        ranks = Some(sr.finish(bounds.cap(rest / 10))?);
        StorageFlows::Ranked(buffered(ranked.reader()?))
    } else {
        StorageFlows::Index(IndexReader::open(&ar, &tmp, bounds.cap(rest / 20))?, 0)
    };

    // Original index of every storage position: sort (flow id, index), and
    // in service order re-sort that by (rank, index).
    let mut order_sort = Sorter::new(&tmp, "order", 12, bounds.cap(rest / 2));
    {
        let mut r = buffered(ar.stream_reader(&ar.globals[G_FIDS], Side::Header)?);
        let mut mtf = FlowIdCoder::default();
        for i in 0..n as u64 {
            let fid = mtf.decode(read_uvarint(&mut r)?)?;
            ensure!((fid as usize) < ar.nflows, "corrupt flow id");
            let mut k = [0u8; 12];
            k[..4].copy_from_slice(&fid.to_be_bytes());
            k[4..].copy_from_slice(&i.to_be_bytes());
            order_sort.push(&k, &[])?;
        }
    }
    stats.compressed_read += ar.globals[G_FIDS].clen;
    let mut order = order_sort.finish(bounds.cap(rest / 5))?;
    if let Some(mut ranks) = ranks {
        let mut by_rank = Sorter::new(&tmp, "order", 12, bounds.cap(rest / 2));
        let (mut fid_at, mut rank) = (None::<[u8; 4]>, [0u8; 4]);
        while let Some((k, _)) = order.next_record()? {
            while fid_at.as_ref() != Some(&k[..4].try_into().unwrap()) {
                let (f, r) = ranks.next_record()?.context("corrupt flow ids")?;
                (fid_at, rank) = (Some(f.try_into().unwrap()), r.try_into().unwrap());
            }
            let mut key = [0u8; 12];
            key[..4].copy_from_slice(&rank);
            key[4..].copy_from_slice(&k[4..]);
            by_rank.push(&key, &[])?;
        }
        drop((order, ranks));
        order = by_rank.finish(bounds.cap(rest / 5))?;
    }
    let store = if ar.has(F_DEDUP) {
        Some(StoreIndex::open(&ar)?)
    } else {
        None
    };
    let directional = filter.is_some_and(Expr::directional);
    let mut out = Sorter::new(&tmp, "out", 8, bounds.cap(rest * 2 / 5));

    // Flow of the current storage position: its position among the flows
    // in storage order, its id, entry and selection.
    let mut cur_pos: i64 = -1;
    let mut cur: Option<(u32, FlowEntry, Match, FlowInfo)> = None;
    let mut blocks: Vec<(usize, &BlockRef)> = ar.blocks.iter().enumerate().collect();
    blocks.sort_by_key(|b| b.1.first_pos);
    let mut expect = 0;
    for (_, b) in &blocks {
        ensure!(b.first_pos == expect, "corrupt block table");
        expect += b.npkts;
    }
    ensure!(expect == n, "archive is missing packets");
    for group in blocks.chunks(jobs) {
        // Sequential: per packet its original index, flow and selection.
        struct Prep {
            ctx: VecCtx,
            idx: Vec<u64>,
            sel: Vec<Option<Option<FlowInfo>>>,
            wanted: bool,
        }
        let mut preps = Vec::with_capacity(group.len());
        for &(_, b) in group {
            let mut p = Prep {
                ctx: VecCtx(Vec::with_capacity(b.npkts)),
                idx: Vec::with_capacity(b.npkts),
                sel: Vec::with_capacity(b.npkts),
                wanted: false,
            };
            for _ in 0..b.npkts {
                let (k, _) = order.next_record()?.context("corrupt flow ids")?;
                // The flow id in flow order, the service rank in service order.
                let pos = u32::from_be_bytes(k[..4].try_into().unwrap());
                p.idx.push(be64(&k[4..]));
                while cur_pos < pos as i64 {
                    let (fid, fe) = flows.next()?;
                    let info = fe.info(unit);
                    let m = filter.map_or(Match::All, |e| e.matches_flow(&info));
                    cur = Some((fid, fe, m, info));
                    cur_pos += 1;
                }
                let (fid, fe, m, info) = cur.as_ref().unwrap();
                p.ctx.0.push((*fid, fe.key, fe.first_ts));
                p.sel.push(match m {
                    Match::None => None,
                    Match::All => Some(None),
                    Match::Some => Some(Some(*info)),
                });
            }
            p.wanted = p.sel.iter().any(Option::is_some);
            preps.push(p);
        }
        let jobs_list: Vec<usize> = (0..group.len()).filter(|&g| preps[g].wanted).collect();
        let decoded = par_map_chunked(&jobs_list, jobs, 1, |&g| -> Result<_> {
            let b = group[g].1;
            let local = match &store {
                Some(s) => Some(s.load(&ar, b)?),
                None => None,
            };
            ar.decode_block(
                b,
                &preps[g].ctx,
                local.as_ref().map(|s| s as &dyn ChunkLookup),
            )
        });
        for (&g, d) in jobs_list.iter().zip(decoded) {
            let d = d?;
            let b = group[g].1;
            stats.blocks_read += 1;
            stats.compressed_read += b.streams.iter().map(|s| s.clen).sum::<u64>();
            let p = &preps[g];
            for j in 0..b.npkts {
                let Some(check) = &p.sel[j] else { continue };
                let end = d.at.get(j + 1).copied().unwrap_or(d.recs.len());
                let rec = &d.recs[d.at[j]..end];
                if let (Some(f), Some(e)) = (check, filter) {
                    let pk = ar.format.read_record_ref(rec).context("corrupt record")?.0;
                    // `src`/`dst` need the packet's direction.
                    let dir = if f.key.is_some() && directional {
                        dissect(ar.format.linktype, pk.data, ar.keying()).dir
                    } else {
                        0
                    };
                    if !e.matches_packet(
                        f,
                        dir,
                        ts_of(pk, unit).saturating_mul(1_000_000_000 / unit),
                    ) {
                        continue;
                    }
                }
                out.push(&p.idx[j].to_be_bytes(), rec)?;
                stats.packets_out += 1;
            }
        }
    }
    drop(order);
    drop(flows);
    let mut sorted = out.finish(bounds.cap(avail / 2))?;
    sink(Part::Header(&ar.header))?;
    while let Some((_, rec)) = sorted.next_record()? {
        sink(Part::Record(rec))?;
    }
    if filter.is_none() {
        sink(Part::Trailer(&ar.trailer))?;
    }
    Ok(stats)
}

/// Whether the archive at `path` decompresses to exactly the file at
/// `original`, compared as it is decoded, within `bounds`.
pub fn verify_file(path: &Path, original: &Path, bounds: &Bounds, threads: usize) -> Result<bool> {
    let mut r = BufReader::with_capacity(
        IO_BUF,
        File::open(original).with_context(|| format!("opening {}", original.display()))?,
    );
    let mut same = true;
    let mut buf = Vec::new();
    decompress_file(path, bounds, None, threads, &mut |part| {
        let b = match part {
            Part::Header(b) | Part::Record(b) | Part::Trailer(b) => b,
        };
        if same {
            buf.resize(b.len(), 0);
            same = r.read_exact(&mut buf).is_ok() && buf == b;
        }
        Ok(())
    })?;
    let mut extra = [0u8];
    Ok(same && r.read(&mut extra)? == 0)
}

// ---------------------------------------------------------------------------
// Merging.

/// Merge archives (packets in timestamp order, or with `append` one archive
/// after another) into one archive written to `w`, within `bounds`. As
/// `archive::merge`: inputs must share a link type and timestamp unit, their
/// trailers are dropped, and the result is TLS-stripped if any input is.
pub fn merge_files(
    inputs: &[PathBuf],
    append: bool,
    opts: &Options,
    bounds: &Bounds,
    w: &mut dyn Write,
) -> Result<Report> {
    ensure!(!inputs.is_empty(), "nothing to merge");
    let avail = bounds.avail()?;
    let mut tls = opts.tls_stripped;
    let mut first: Option<([u8; GLOBAL_HEADER_LEN], Format)> = None;
    // Decoding gets what the most demanding input needs (at least half);
    // the time sort gets the rest.
    let mut dec_need = avail / 2;
    for p in inputs {
        let ar = Archive::open_file(p)?;
        let (per_job, stream_dec) = decode_needs(&ar);
        dec_need = dec_need.max(per_job + stream_dec + 2 * MIN_DECODE_SORT);
        tls |= ar.has(F_TLS_STRIPPED);
        match &first {
            None => first = Some((ar.header, ar.format)),
            Some((_, f)) => ensure!(
                ar.format.linktype == f.linktype && ar.format.nanos == f.nanos,
                "cannot merge captures with different link types or timestamp units"
            ),
        }
    }
    let (header, out_f) = first.unwrap();
    ensure!(
        dec_need + MIN_SORT <= avail,
        "a memory bound of {} is too small to merge these archives: it needs at least {}",
        mib(bounds.limit),
        mib(limit_for(dec_need + MIN_SORT))
    );
    let tmp = TempDir::new_in(&bounds.tmp_parent)?;
    let merged = tmp.file("merged.pcap");
    {
        let mut pw = BufWriter::with_capacity(IO_BUF, File::create(&merged)?);
        pw.write_all(&header)?;
        let dec = Bounds {
            limit: limit_for(dec_need),
            tmp_parent: tmp.path().to_path_buf(),
            sort_cap: bounds.sort_cap,
            fit_cap: 0,
        };
        let mut by_time = (!append).then(|| {
            Sorter::new(
                &tmp,
                "merge",
                16,
                bounds.cap((avail - dec_need).saturating_sub(RUN_WRITE_MEM)),
            )
        });
        let mut rec = Vec::new();
        for (fi, p) in inputs.iter().enumerate() {
            let in_f = Archive::open_file(p)?.format;
            let mut seq = 0u64;
            decompress_file(p, &dec, None, opts.threads, &mut |part| {
                let Part::Record(b) = part else { return Ok(()) };
                let r = record(in_f, b);
                rec.clear();
                out_f.write_record_ref(&mut rec, r);
                match &mut by_time {
                    Some(s) => {
                        let mut k = [0u8; 16];
                        k[..4].copy_from_slice(&r.ts_sec.to_be_bytes());
                        k[4..8].copy_from_slice(&r.ts_frac.to_be_bytes());
                        k[8..12].copy_from_slice(&(fi as u32).to_be_bytes());
                        k[12..].copy_from_slice(&(seq as u32).to_be_bytes());
                        ensure!(seq <= u32::MAX as u64, "too many packets");
                        s.push(&k, &rec)?;
                    }
                    None => pw.write_all(&rec)?,
                }
                seq += 1;
                Ok(())
            })?;
        }
        if let Some(s) = by_time {
            let mut it = s.finish(bounds.cap(avail - dec_need))?;
            while let Some((_, r)) = it.next_record()? {
                pw.write_all(r)?;
            }
        }
        pw.flush()?;
    }
    let opts = Options {
        tls_stripped: tls,
        ..opts.clone()
    };
    let r = compress_file(&merged, &opts, bounds, w);
    drop(tmp);
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::archive::{encode_index, flow_table};
    use crate::synth::{Scenario, generate};

    #[test]
    fn index_writer_matches_encode_index() {
        let pcap = generate(Scenario::Mixed, 3, 10);
        let dis: Vec<_> = pcap
            .packets
            .iter()
            .map(|p| dissect(pcap.format.linktype, &p.data, Keying::ALL))
            .collect();
        let (_, mut flows) = flow_table(&pcap, &dis, Keying::ALL);
        flows[3].min_ts -= 5;
        flows[7].max_ts += 9;
        let tmp = TempDir::new_in(&std::env::temp_dir()).unwrap();
        for mem in [1 << 20, 0, 64] {
            let want = encode_index(&flows);
            let mut w = IndexWriter::new(&tmp, mem);
            for fe in &flows {
                w.push(fe).unwrap();
            }
            let (mut r, len) = w.finish().unwrap();
            let mut got = Vec::new();
            r.read_to_end(&mut got).unwrap();
            assert_eq!(got.len() as u64, len);
            assert_eq!(got, want);
        }
    }

    #[test]
    fn flow_records_round_trip() {
        let pcap = generate(Scenario::Mixed, 4, 5);
        let dis: Vec<_> = pcap
            .packets
            .iter()
            .map(|p| dissect(pcap.format.linktype, &p.data, Keying::ALL))
            .collect();
        let (_, flows) = flow_table(&pcap, &dis, Keying::ALL);
        for fe in &flows {
            let d = decode_flow(&encode_flow(fe));
            assert_eq!(
                (
                    d.key, d.pkts, d.bytes, d.first_ts, d.last_ts, d.min_ts, d.max_ts, d.init_dir
                ),
                (
                    fe.key,
                    fe.pkts,
                    fe.bytes,
                    fe.first_ts,
                    fe.last_ts,
                    fe.min_ts,
                    fe.max_ts,
                    fe.init_dir
                )
            );
        }
        assert_eq!(key_from(&key_bytes(&None)), None);
    }
}
