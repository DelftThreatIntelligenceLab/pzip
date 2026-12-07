//! The `.pz` container: writer, reader and (filtered) decompression.
//! The byte-level format is specified in `docs/FORMAT.md`.
//!
//! ```text
//! "PZIP" | version | flags | pcap global header (24 bytes)
//! compressed streams (xz, zstd or zlib, per the flags; possibly empty):
//!   6 global streams: flow ids, timestamps, caplens, origlen-caplen, flow index, dedup chunk lengths
//!   per block: [hdr lengths, headers, payloads, (local meta), (dedup refs)]  or  [pcap records]
//!   dedup store blocks
//! directory (varints: counts, trailer, stream references, block table, store table)
//! footer: directory offset (u64 LE) | "PZIP"
//! ```
//!
//! With `sort`, blocks hold packets ordered by (flow id, original index); a
//! flow larger than a block spans consecutive blocks. The original order is
//! restored from the flow-id column alone, so no permutation is stored.

use crate::codec::{
    Codec, Reader, Trace, compress as compress_stream, compress_headers, decompress as decompress_stream, par_map, par_map_chunked, par_map_largest_first,
    put_ivarint, put_uvarint,
};
use crate::addrfilter::{self, AddrFilter};
use crate::dedup::{Ref, decode_refs, plan as dedup_plan, splice};
use crate::delta::{DeltaCoding, DeltaCtx, addr_decode, addr_encode, checksum_decode, checksum_encode, port_decode, port_encode};
use crate::dissect::{Dissection, dissect};
use crate::filter::{Expr, FlowInfo, Match};
use crate::hdrcol;
use crate::flow::FlowKey;
use crate::pcap::{Capture, Format, GLOBAL_HEADER_LEN, Packet, PacketRef, PcapFile, RECORD_HEADER_LEN};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::ops::Range;

pub const MAGIC: &[u8; 4] = b"PZIP";
pub const VERSION: u8 = 6;
const FOOTER_LEN: usize = 12;

pub const F_TLS_STRIPPED: u16 = 1;
pub const F_SORTED: u16 = 2;
pub const F_COLUMNS: u16 = 4;
pub const F_DELTA: u16 = 8;
pub const F_TS_SPLIT: u16 = 16;
pub const F_HAS_FIDS: u16 = 32;
pub const F_HAS_INDEX: u16 = 64;
pub const F_LOCAL_META: u16 = 128;
pub const F_CHECKSUM: u16 = 256;
pub const F_DEDUP: u16 = 512;
pub const F_DEFLATE: u16 = 1024;
pub const F_ZSTD: u16 = 2048;
pub const F_FLOW_CTX: u16 = 4096;
pub const F_SERVICE_ORDER: u16 = 8192;
pub const F_HDR_GROUPED: u16 = 16384;
pub const F_NO_INDEX_ADDRS: u16 = 32768;
/// Raw bytes per dedup store block.
pub(crate) const STORE_BLOCK: usize = 1 << 20;
/// Global streams: flow ids, timestamps, caplens, origlens, flow index, dedup chunk lengths.
pub(crate) const NGLOBAL: usize = 7;
pub(crate) const HEAD_LEN: usize = 9 + GLOBAL_HEADER_LEN;

/// Storage order of the packets (FORMAT.md §5).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum PacketOrder {
    /// As captured.
    Arrival,
    /// Grouped by flow, flows in order of first appearance.
    #[default]
    Flows,
    /// Grouped by flow, flows grouped by service (see `service_rank`). The
    /// decoder recomputes this order from the flow index, so it needs one.
    Services,
}

/// What the flow index holds (FORMAT.md §4.2).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum FlowIndex {
    /// Every flow's key (addresses, ports, protocol) and statistics.
    #[default]
    Full,
    /// Without IP addresses (`NO_INDEX_ADDRS`): for captures with very many
    /// addresses, such as network telescopes. The index stays small,
    /// addresses stay in the packet headers, and `host` queries use
    /// per-block address filters instead.
    Ports,
    /// No flow index, and so no filtered reads.
    None,
}

/// Layout of a block's header stream (FORMAT.md §6.2 and §6.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum HeaderLayout {
    /// Each packet's header row, in storage order.
    Rows,
    /// Rows grouped by header length.
    Groups,
    /// Rows grouped by header length, each group stored as field columns.
    #[default]
    Columns,
}

/// Which compression techniques to apply. Every combination produces a valid,
/// lossless archive; the toggles exist so `pzip bench` can measure each one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct Strategy {
    /// Storage order of the packets.
    pub order: PacketOrder,
    /// Split headers, payloads and per-packet metadata into separate streams.
    pub columns: bool,
    /// Which header predictions to apply per flow direction (`delta.rs`),
    /// and whether the flow index stores endpoints by role.
    pub delta: DeltaCoding,
    /// What the flow index holds (an index is required for filtered reads).
    pub index: FlowIndex,
    /// Target uncompressed bytes per block; 0 = a single block.
    pub block_size: usize,
    /// Store timestamps and lengths inside each block (in storage order)
    /// instead of as global columns, so filtered reads skip them too.
    /// Requires `columns`.
    pub local_meta: bool,
    /// Replace IPv4/TCP/UDP checksums by their rank among predicted values
    /// (valid checksum, offload placeholder).
    pub checksum: bool,
    /// Move payload chunks that repeat across blocks into a shared store
    /// (see `dedup.rs`). Only has an effect with `columns` and >1 block.
    pub dedup: bool,
    /// Use the flow index as decoding context: IP addresses and ports are
    /// rebuilt from the flow key, and timestamps are coded per flow, starting
    /// from the flow's first timestamp. Has no effect without an index.
    pub flow_ctx: bool,
    /// Layout of each block's header stream (see `hdrcol.rs`). Anything but
    /// `Rows` requires `columns`.
    pub header_layout: HeaderLayout,
    /// Fingerprint bits (1–16) of the address filter of the whole capture,
    /// stored uncompressed at the start of the directory (`addrfilter.rs`):
    /// false positives at rate 2^-bits; 0 = none.
    pub filter_bits: u8,
    /// Fingerprint bits of the per-block address filters, written with
    /// `FlowIndex::Ports`; 0 = none. Fewer than `filter_bits`: the capture's
    /// filter already rules out absent addresses, so a false positive here
    /// only costs reading one more block.
    pub block_filter_bits: u8,
}

impl Default for Strategy {
    fn default() -> Self {
        Strategy { order: PacketOrder::Flows, columns: true, delta: DeltaCoding::ALL, index: FlowIndex::Full, block_size: 16 << 20, local_meta: true, checksum: true, dedup: true, flow_ctx: true, header_layout: HeaderLayout::Columns, filter_bits: crate::addrfilter::DEFAULT_FILTER_BITS, block_filter_bits: crate::addrfilter::DEFAULT_BLOCK_FILTER_BITS }
    }
}

impl Strategy {
    /// For network telescopes and other captures with very many addresses
    /// and ports: no addresses in the flow index (ports stay), per-block
    /// address filters for `host` queries. The block size stays at 16M:
    /// larger blocks saved at most 1% on telescope data but made one-host
    /// queries and compression 2–3× slower (bench/EXPERIMENTS.md).
    pub fn telescope() -> Strategy {
        Strategy { index: FlowIndex::Ports, ..Strategy::default() }
    }
}

#[derive(Clone, Debug)]
pub struct Options {
    pub strategy: Strategy,
    pub level: u32,
    pub threads: usize,
    pub tls_stripped: bool,
    pub codec: Codec,
    /// xz `nice_len` for header streams, in place of the preset's (16-64);
    /// used at levels 4-9 only. `None`: the preset's.
    pub header_nice_len: Option<u32>,
    /// Approximate memory budget for compression in bytes; 0 = none. Fewer
    /// blocks and streams are then compressed at once (at least one), which
    /// trades speed for memory: each one in flight holds the coder's match
    /// finder (about 70 MB for zstd 15 on a 16M block) and the block's
    /// uncompressed streams. The output does not change.
    pub memory_limit: usize,
}

/// zstd level of `Options::default()`: within about 1% of xz -9 on FIRST
/// captures at 15–20× the compression speed (bench/EXPERIMENTS.md).
pub const DEFAULT_ZSTD_LEVEL: u32 = 12;

impl Default for Options {
    fn default() -> Self {
        Options { strategy: Strategy::default(), level: DEFAULT_ZSTD_LEVEL, threads: 1, tls_stripped: false, codec: Codec::Zstd, header_nice_len: None, memory_limit: 0 }
    }
}

impl Options {
    /// `Strategy::telescope` with a somewhat higher zstd level (15).
    pub fn telescope() -> Options {
        Options { strategy: Strategy::telescope(), level: 15, ..Options::default() }
    }

    /// For archival with low throughput needs: xz -6, the smallest output.
    /// Header streams are searched for longer matches (`nice_len` 128): field
    /// columns hold long runs. About 7% smaller headers on FIRST captures, for
    /// up to 30% more compression time on header-heavy captures.
    pub fn archive() -> Options {
        Options { codec: Codec::Xz, level: 6, header_nice_len: Some(128), ..Options::default() }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StreamRef {
    pub off: u64,
    pub clen: u64,
    pub raw: u64,
}

#[derive(Clone, Debug)]
pub struct BlockRef {
    /// Position of the first packet in storage order.
    pub first_pos: usize,
    pub npkts: usize,
    pub flows: Range<u32>,
    pub streams: Vec<StreamRef>,
}

#[derive(Clone, Debug, Default)]
pub struct FlowEntry {
    /// `None` collects every packet that could not be dissected.
    pub key: Option<FlowKey>,
    pub pkts: u64,
    pub bytes: u64,
    /// Timestamps in file units (seconds * unit + fraction): of the first
    /// and last packet in capture order, and the earliest and latest packet
    /// time (the same unless timestamps go backwards within the flow).
    pub first_ts: u64,
    pub last_ts: u64,
    pub min_ts: u64,
    pub max_ts: u64,
    /// Direction of the flow's first packet (1: sent by endpoint `b`).
    pub init_dir: u8,
}

impl FlowEntry {
    /// The flow as the filter sees it, for a file with timestamp unit `unit`.
    pub fn info(&self, unit: u64) -> FlowInfo {
        FlowInfo { key: self.key, addrs_known: true, packets: self.pkts, bytes: self.bytes, start_ns: to_ns(self.min_ts, unit), end_ns: to_ns(self.max_ts, unit) }
    }
}

fn ts_of(p: &Packet, unit: u64) -> u64 {
    ts_ref(p.as_ref(), unit)
}

fn ts_ref(p: PacketRef, unit: u64) -> u64 {
    p.ts_sec as u64 * unit + p.ts_frac as u64
}

/// A timestamp in file units as nanoseconds since the epoch.
fn to_ns(ts: u64, unit: u64) -> u64 {
    ts.saturating_mul(1_000_000_000 / unit)
}

/// Flow ids (in order of first appearance) for every packet, and the flows.
pub fn flow_table<C: Capture + ?Sized>(pcap: &C, dis: &[Dissection]) -> (Vec<u32>, Vec<FlowEntry>) {
    let unit = pcap.format().ts_unit();
    let mut t = FlowTable::with_capacity(pcap.len());
    for (i, d) in dis.iter().enumerate().take(pcap.len()) {
        let p = pcap.packet(i);
        t.push(d.key, d.dir, ts_ref(p, unit), p.data.len());
    }
    t.finish()
}

/// `flow_table` without keeping the dissections: packets are dissected in
/// parallel batches of `FLOW_BATCH`, and only their flow ids are kept.
fn flow_ids_of<C: Capture + ?Sized>(pcap: &C, threads: usize) -> (Vec<u32>, Vec<FlowEntry>) {
    let (lt, unit, n) = (pcap.format().linktype, pcap.format().ts_unit(), pcap.len());
    let mut t = FlowTable::with_capacity(n);
    let mut idx: Vec<usize> = Vec::with_capacity(FLOW_BATCH.min(n));
    for start in (0..n).step_by(FLOW_BATCH) {
        idx.clear();
        idx.extend(start..(start + FLOW_BATCH).min(n));
        let keys = par_map(&idx, threads, |&i| {
            let d = dissect(lt, pcap.packet(i).data);
            (d.key, d.dir)
        });
        for (&i, (key, dir)) in idx.iter().zip(keys) {
            let p = pcap.packet(i);
            t.push(key, dir, ts_ref(p, unit), p.data.len());
        }
    }
    t.finish()
}

/// Assigns flow ids in order of first appearance. The hash table holds flow
/// ids only and finds keys through `flows`, so each key is stored once.
struct FlowTable {
    ids: hashbrown::HashTable<u32>,
    hasher: std::hash::RandomState,
    flows: Vec<FlowEntry>,
    fid: Vec<u32>,
}

impl FlowTable {
    fn with_capacity(n: usize) -> FlowTable {
        FlowTable { ids: hashbrown::HashTable::new(), hasher: std::hash::RandomState::new(), flows: Vec::new(), fid: Vec::with_capacity(n) }
    }

    fn push(&mut self, key: Option<FlowKey>, dir: u8, ts: u64, len: usize) {
        use std::hash::BuildHasher;
        let (ids, flows, hasher) = (&mut self.ids, &mut self.flows, &self.hasher);
        let h = hasher.hash_one(key);
        let id = match ids.find(h, |&i| flows[i as usize].key == key) {
            Some(&i) => i,
            None => {
                flows.push(FlowEntry { key, first_ts: ts, min_ts: ts, max_ts: ts, init_dir: dir, ..Default::default() });
                let i = flows.len() as u32 - 1;
                ids.insert_unique(h, i, |&j| hasher.hash_one(flows[j as usize].key));
                i
            }
        };
        let fe = &mut self.flows[id as usize];
        fe.pkts += 1;
        fe.bytes += len as u64;
        fe.last_ts = ts;
        fe.min_ts = fe.min_ts.min(ts);
        fe.max_ts = fe.max_ts.max(ts);
        self.fid.push(id);
    }

    fn finish(mut self) -> (Vec<u32>, Vec<FlowEntry>) {
        self.flows.shrink_to_fit();
        (self.fid, self.flows)
    }
}

/// An encoded address filter of the addresses of `keys` (`addrfilter.rs`).
pub(crate) fn build_addr_filter<'k>(keys: impl Iterator<Item = &'k FlowKey>, bits: u8) -> Vec<u8> {
    let hashes: Vec<u64> = keys.flat_map(addrfilter::flow_keys).map(|k| addrfilter::key_hash(&k)).collect();
    let mut out = Vec::new();
    AddrFilter::build(hashes, bits).encode(&mut out);
    out
}

/// Storage order for sorted archives: stable sort of packet indices by the
/// position of their flow, which is `rank[flow id]` with `SERVICE_ORDER`
/// and the flow id itself otherwise.
pub(crate) fn sort_order(fid: &[u32], nflows: usize, rank: Option<&[u32]>) -> Vec<u32> {
    let pos = |f: u32| rank.map_or(f, |r| r[f as usize]) as usize;
    let mut start = vec![0u32; nflows + 1];
    for &f in fid {
        start[pos(f) + 1] += 1;
    }
    for i in 1..start.len() {
        start[i] += start[i - 1];
    }
    let mut order = vec![0u32; fid.len()];
    for (i, &f) in fid.iter().enumerate() {
        order[start[pos(f)] as usize] = i as u32;
        start[pos(f)] += 1;
    }
    order
}

/// Position of every flow in service order (`SERVICE_ORDER`): flows sorted
/// by protocol, service port (the lower of the two ports), the address of
/// the endpoint with that port, then flow id, so flows of the same service
/// are stored next to each other. Undissected traffic comes last. Derived
/// from the flow index alone, so nothing extra is stored; `addrs` false
/// (`NO_INDEX_ADDRS`) treats every address as zero, as the index does.
pub(crate) fn service_rank(flows: &[FlowEntry], addrs: bool) -> Vec<u32> {
    let svc = |f: &FlowEntry| {
        f.key.map(|k| {
            let (port, host) = if k.pb < k.pa { (k.pb, k.b) } else { (k.pa, k.a) };
            (k.proto, port, k.v6, if addrs { host } else { [0; 16] })
        })
    };
    let mut ids: Vec<u32> = (0..flows.len() as u32).collect();
    ids.sort_by_cached_key(|&f| (flows[f as usize].key.is_none(), svc(&flows[f as usize]), f));
    let mut rank = vec![0u32; flows.len()];
    for (pos, f) in ids.into_iter().enumerate() {
        rank[f as usize] = pos as u32;
    }
    rank
}

/// Timestamp reference per flow for `FLOW_CTX`: the previous packet's
/// timestamp, or the flow's first timestamp (from the index) for its first
/// packet. Deltas are wrapping u64, so the rare backwards step costs a long
/// varint but the usual forward step needs no sign bit.
pub(crate) struct FlowTs {
    last: HashMap<u32, u64>,
    /// Each flow's packets come in one run (a flow-sorted block): only the
    /// current flow's time is kept.
    contiguous: bool,
}

impl FlowTs {
    pub(crate) fn new() -> Self {
        FlowTs { last: HashMap::new(), contiguous: false }
    }

    fn contiguous(mut self, on: bool) -> Self {
        self.contiguous = on;
        self
    }

    fn forget_others(&mut self, fid: u32) {
        if self.contiguous && !self.last.is_empty() && !self.last.contains_key(&fid) {
            self.last.clear();
        }
    }

    /// `first_ts`: the flow's first timestamp, from the flow index.
    pub(crate) fn encode(&mut self, fid: u32, t: u64, first_ts: u64) -> u64 {
        self.forget_others(fid);
        let r = self.last.insert(fid, t).unwrap_or(first_ts);
        t.wrapping_sub(r)
    }

    fn decode(&mut self, fid: u32, v: u64, first_ts: u64) -> u64 {
        self.forget_others(fid);
        let t = self.last.get(&fid).copied().unwrap_or(first_ts).wrapping_add(v);
        self.last.insert(fid, t);
        t
    }
}

/// Per-packet metadata columns: timestamps, caplens, origlen - caplen.
/// Timestamps are deltas from the previous packet in the given order or,
/// given the flow index (`FLOW_CTX`, `flow_ctx`), per flow (see `FlowTs`).
/// Each packet comes with its flow id and its flow's first timestamp.
/// `contiguous`: each flow's packets come in one run.
pub(crate) fn encode_meta<'p>(
    pkts: impl Iterator<Item = (PacketRef<'p>, u32, u64)>,
    ts_split: bool,
    unit: u64,
    flow_ctx: bool,
    contiguous: bool,
) -> [Vec<u8>; 3] {
    let (mut ts, mut cap, mut olen) = (Vec::new(), Vec::new(), Vec::new());
    let (mut prev_t, mut prev_sec) = (0i64, 0i64);
    let mut flow_ts = (flow_ctx && !ts_split).then(|| FlowTs::new().contiguous(contiguous));
    for (p, fid, first_ts) in pkts {
        if let Some(fts) = &mut flow_ts {
            put_uvarint(&mut ts, fts.encode(fid, ts_ref(p, unit), first_ts));
        } else if ts_split {
            put_ivarint(&mut ts, p.ts_sec as i64 - prev_sec);
            put_uvarint(&mut ts, p.ts_frac as u64);
            prev_sec = p.ts_sec as i64;
        } else {
            let t = ts_ref(p, unit) as i64;
            put_ivarint(&mut ts, t - prev_t);
            prev_t = t;
        }
        put_uvarint(&mut cap, p.data.len() as u64);
        put_ivarint(&mut olen, p.orig_len as i64 - p.data.len() as i64);
    }
    [ts, cap, olen]
}

/// `flow(j)` gives packet `j`'s flow id and its flow's first timestamp
/// (`FLOW_CTX`).
fn decode_meta(
    [ts, cap, olen]: [&[u8]; 3],
    n: usize,
    ts_split: bool,
    unit: u64,
    flow: Option<&dyn Fn(usize) -> Result<(u32, u64)>>,
    contiguous: bool,
) -> Result<Columns> {
    let (mut rt, mut rc, mut ro) = (Reader::new(ts), Reader::new(cap), Reader::new(olen));
    let mut flow_ts = flow.filter(|_| !ts_split).map(|f| (FlowTs::new().contiguous(contiguous), f));
    let unit = unit as i64;
    let mut c = Columns { ts: Vec::with_capacity(n), caplen: Vec::with_capacity(n), orig_len: Vec::with_capacity(n) };
    let (mut t, mut sec) = (0i64, 0i64);
    for j in 0..n {
        if let Some((fts, flow)) = &mut flow_ts {
            let (fid, first_ts) = flow(j)?;
            let t = fts.decode(fid, rt.uvarint()?, first_ts);
            ensure!(t / (unit as u64) <= u32::MAX as u64, "corrupt timestamp");
            c.ts.push(((t / unit as u64) as u32, (t % unit as u64) as u32));
        } else if ts_split {
            sec += rt.ivarint()?;
            c.ts.push((sec as u32, rt.uvarint()? as u32));
        } else {
            t += rt.ivarint()?;
            ensure!(t >= 0, "corrupt timestamp");
            c.ts.push(((t / unit) as u32, (t % unit) as u32));
        }
        let cap = rc.uvarint()?;
        c.caplen.push(cap as u32);
        c.orig_len.push((cap as i64 + ro.ivarint()?) as u32);
    }
    Ok(c)
}

/// Compress a capture into a `.pz` archive in memory. See [`compress_to`].
pub fn compress<C: Capture + ?Sized>(pcap: &C, opts: &Options) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    compress_to(pcap, opts, &mut out)?;
    Ok(out)
}

/// Packets dissected per batch in the flow pass: bounds the memory the
/// dissections take while flow ids are assigned.
const FLOW_BATCH: usize = 1 << 16;

/// Compress a capture into a `.pz` archive written to `w`; returns the
/// archive size.
///
/// Memory stays close to the size of the output plus a few bytes per
/// packet: packets are read through [`Capture`] (no copy with a
/// [`crate::pcap::PcapView`]), dissections are not kept but recomputed in the
/// block that needs them, each block is compressed as soon as it is built,
/// and dedup rebuilds payload streams instead of holding all of them.
pub fn compress_to<C: Capture + ?Sized, W: std::io::Write>(pcap: &C, opts: &Options, w: &mut W) -> Result<u64> {
    let st = normalize(opts.strategy)?;
    let has_index = st.index != FlowIndex::None;
    let sorted = st.order != PacketOrder::Arrival;
    let no_addrs = st.index == FlowIndex::Ports;
    let f = pcap.format();
    let lt = f.linktype;
    let unit = f.ts_unit();
    let n = pcap.len();
    ensure!(n <= u32::MAX as usize, "too many packets");
    let threads = opts.threads.max(1);

    let trace = Trace::new();
    let (fid, flows) = flow_ids_of(pcap, threads);
    trace.phase("dissect + flows");

    let rank = (st.order == PacketOrder::Services).then(|| service_rank(&flows, !no_addrs));
    let order: Vec<u32> = if sorted { sort_order(&fid, flows.len(), rank.as_deref()) } else { (0..n as u32).collect() };

    // Cut blocks. In sorted mode, cut before any flow that would overflow the
    // current block, so small flows are not buried in the block of a huge one;
    // a flow larger than a block spans consecutive blocks.
    let mut blocks: Vec<Range<usize>> = Vec::new();
    let (mut start, mut acc) = (0, 0usize);
    for pos in 0..n {
        let idx = order[pos] as usize;
        let cut = if sorted {
            let fe = &flows[fid[idx] as usize];
            let next_flow = (fe.bytes + fe.pkts * RECORD_HEADER_LEN as u64) as usize;
            let boundary = pos > start && fid[idx] != fid[order[pos - 1] as usize];
            // Also split a flow that alone exceeds the block size: otherwise one
            // huge flow becomes one LZMA stream and serialises compression.
            (boundary && acc + next_flow > st.block_size) || acc >= st.block_size
        } else {
            acc >= st.block_size
        };
        if st.block_size > 0 && cut {
            blocks.push(start..pos);
            (start, acc) = (pos, 0);
        }
        acc += pcap.packet(idx).data.len() + RECORD_HEADER_LEN;
    }
    if n > start {
        blocks.push(start..n);
    }

    let ts_split = (0..n).any(|i| pcap.packet(i).ts_frac as u64 >= unit);
    let dedup_on = st.dedup && st.columns && blocks.len() > 1;
    let jobs = compress_jobs(opts, threads, n, flows.len(), blocks.iter().map(|r| r.len()).max().unwrap_or(0), pcap);
    trace.phase("flows + order");

    // Long-range dedup: find cross-block repeats in the payload streams. The
    // transforms below only rewrite header bytes, so a block's payload stream
    // is the concatenated payloads of its packets, which can be rebuilt from
    // the capture whenever it is needed.
    let block_payload = |b: usize| payload_stream(lt, order[blocks[b].clone()].iter().map(|&i| pcap.packet(i as usize)));
    let plan = dedup_on.then(|| dedup_plan(blocks.len(), jobs, block_payload));
    trace.phase("dedup plan");

    // Build and compress each block. Blocks run in parallel; a block's
    // streams are compressed in parallel too when there are fewer blocks
    // than threads. A memory limit caps how many coders run at once.
    let outer = jobs.min(blocks.len()).max(1);
    let inner = (jobs / outer).max(1);
    let ids: Vec<usize> = (0..blocks.len()).collect();
    let cfg = BlockCfg { st, format: f, unit, ts_split, sorted, no_addrs, codec: opts.codec, level: opts.level, header_nice_len: opts.header_nice_len };
    let built: Vec<(PackedBlock, Vec<u8>)> = par_map_chunked(&ids, outer, 1, |&bi| {
        let pkts: Vec<BlockPkt> = order[blocks[bi].clone()]
            .iter()
            .map(|&i| BlockPkt { p: pcap.packet(i as usize), fid: fid[i as usize], first_ts: flows[fid[i as usize] as usize].first_ts })
            .collect();
        let (raw, filter) = build_block(&cfg, &pkts);
        drop(pkts);
        let strip = plan.as_ref().map(|p| move |pay: &[u8]| p.strip(bi, pay));
        (pack_block(&cfg, raw, strip.as_ref().map(|s| s as Strip), inner), filter)
    });
    let (block_streams, block_filters): (Vec<_>, Vec<_>) = built.into_iter().unzip();
    trace.phase("build + compress blocks");

    let flags = archive_flags(&st, opts, ts_split, dedup_on);

    // Global columns, in original order.
    let mut g_fid = Vec::new();
    if flags & F_HAS_FIDS != 0 {
        let mut mtf = FlowIdCoder::default();
        for &id in &fid {
            put_uvarint(&mut g_fid, mtf.encode(id));
        }
    }
    let [g_ts, g_cap, g_olen] = if st.columns && !st.local_meta {
        encode_meta((0..n).map(|i| (pcap.packet(i), fid[i], flows[fid[i] as usize].first_ts)), ts_split, unit, st.flow_ctx, false)
    } else {
        Default::default()
    };

    let g_index = if has_index { encode_index(&flows, !no_addrs, st.delta.has(DeltaCoding::ROLES)) } else { Vec::new() };
    // Address filters: every address in the capture, and with no addresses in
    // the index, every address per block.
    let g_filter = if st.filter_bits > 0 { build_addr_filter(flows.iter().filter_map(|f| f.key.as_ref()), st.filter_bits) } else { Vec::new() };
    let g_block_filters = block_filters.concat();

    // Dedup chunk lengths and store blocks.
    let mut g_chunks = Vec::new();
    let mut store_blocks: Vec<(Range<usize>, Range<usize>)> = Vec::new();
    if let Some(plan) = &plan {
        let (mut first, mut off, mut acc) = (0, 0, 0);
        for (i, &l) in plan.chunk_lens.iter().enumerate() {
            put_uvarint(&mut g_chunks, l as u64);
            acc += l as usize;
            if acc >= STORE_BLOCK || i + 1 == plan.chunk_lens.len() {
                store_blocks.push((first..i + 1, off..off + acc));
                (first, off, acc) = (i + 1, off + acc, 0);
            }
        }
    }

    let globals: Vec<Vec<u8>> = vec![g_fid, g_ts, g_cap, g_olen, g_index, g_chunks, g_block_filters];
    let nglobal = globals.len();
    let store_data = plan.as_ref().map_or(&[][..], |p| &p.store[..]);
    let mut rest: Vec<&[u8]> = globals.iter().map(Vec::as_slice).collect();
    rest.extend(store_blocks.iter().map(|(_, r)| &store_data[r.clone()]));
    let rest_packed = par_map_largest_first(&rest, jobs, |s| s.len(), |s| if s.is_empty() { Vec::new() } else { compress_stream(opts.codec, s, opts.level) });
    let rest_raw: Vec<u64> = rest.iter().map(|s| s.len() as u64).collect();
    drop(rest);
    drop(globals);
    trace.phase("globals + store");
    if trace.on() {
        let total: u64 = rest_raw.iter().sum::<u64>() + block_streams.iter().flatten().map(|(r, _)| r).sum::<u64>();
        eprintln!("trace: {} blocks, {} raw stream bytes", blocks.len(), total);
    }

    // Streams in file order: globals, block streams, store blocks.
    let per_block = streams_per_block(flags);
    let mut streams: Vec<(u64, &[u8])> = Vec::with_capacity(rest_packed.len() + blocks.len() * per_block);
    streams.extend(rest_raw[..nglobal].iter().copied().zip(rest_packed[..nglobal].iter().map(Vec::as_slice)));
    for b in &block_streams {
        debug_assert_eq!(b.len(), per_block);
        streams.extend(b.iter().map(|(r, c)| (*r, c.as_slice())));
    }
    let nstore_start = streams.len();
    streams.extend(rest_raw[nglobal..].iter().copied().zip(rest_packed[nglobal..].iter().map(Vec::as_slice)));

    let mut head = Vec::with_capacity(HEAD_LEN);
    head.extend_from_slice(MAGIC);
    head.push(VERSION);
    head.extend_from_slice(&flags.to_le_bytes());
    head.extend_from_slice(&st.delta.0.to_le_bytes());
    head.extend_from_slice(pcap.header());
    w.write_all(&head)?;
    let mut written = head.len() as u64;
    let mut refs = Vec::with_capacity(streams.len());
    for &(raw, c) in &streams {
        refs.push(StreamRef { off: written, clen: c.len() as u64, raw });
        w.write_all(c)?;
        written += c.len() as u64;
    }

    // The summary (time span, address filter) comes first, so it can be
    // read without parsing (or even reading) the rest of the archive.
    let (t_min, t_max) = (0..n).map(|i| ts_ref(pcap.packet(i), unit)).fold((u64::MAX, 0), |(lo, hi), t| (lo.min(t), hi.max(t)));
    // Flow positions in storage order: flow ids, or service ranks.
    let pos = |i: usize| rank.as_ref().map_or(fid[i], |r| r[fid[i] as usize]);
    let dir_blocks = blocks.iter().zip(refs[nglobal..nstore_start].chunks(per_block)).map(|(b, brefs)| DirBlock {
        first_pos: b.start,
        npkts: b.len(),
        flows: if sorted { pos(order[b.start] as usize)..pos(order[b.end - 1] as usize) + 1 } else { 0..flows.len() as u32 },
        refs: brefs.to_vec(),
    });
    let dir_store = store_blocks.iter().zip(&refs[nstore_start..]).map(|((chunks, _), r)| (chunks.clone(), *r));
    let mut dir = encode_directory(
        &DirSummary { t_min, t_max, filter: &g_filter, npackets: n, nflows: flows.len(), trailer: pcap.trailer() },
        &refs[..nglobal],
        dir_blocks,
        (flags & F_DEDUP != 0).then_some(dir_store),
    );
    let dir_off = written;
    dir.extend_from_slice(&dir_off.to_le_bytes());
    dir.extend_from_slice(MAGIC);
    w.write_all(&dir)?;
    written += dir.len() as u64;
    trace.phase("write");
    Ok(written)
}

/// The archive flags for a normalized strategy.
pub(crate) fn archive_flags(st: &Strategy, opts: &Options, ts_split: bool, dedup_on: bool) -> u16 {
    let sorted = st.order != PacketOrder::Arrival;
    let has_index = st.index != FlowIndex::None;
    let mut flags = 0;
    let mut set = |on: bool, bit: u16| flags |= if on { bit } else { 0 };
    set(opts.tls_stripped, F_TLS_STRIPPED);
    set(sorted, F_SORTED);
    set(st.columns, F_COLUMNS);
    set(st.delta.per_packet(), F_DELTA);
    set(has_index, F_HAS_INDEX);
    set(sorted || has_index, F_HAS_FIDS);
    set(ts_split && st.columns, F_TS_SPLIT);
    set(st.local_meta, F_LOCAL_META);
    set(st.checksum, F_CHECKSUM);
    // Bits 10 and 11 form the codec field; brotli sets both.
    set(matches!(opts.codec, Codec::Deflate | Codec::Brotli), F_DEFLATE);
    set(matches!(opts.codec, Codec::Zstd | Codec::Brotli), F_ZSTD);
    set(dedup_on, F_DEDUP);
    set(st.flow_ctx, F_FLOW_CTX);
    set(st.order == PacketOrder::Services, F_SERVICE_ORDER);
    set(st.header_layout != HeaderLayout::Rows, F_HDR_GROUPED);
    set(st.index == FlowIndex::Ports, F_NO_INDEX_ADDRS);
    flags
}

/// The strategy `compress` actually applies: options that need other
/// options are switched off without them.
pub(crate) fn normalize(mut st: Strategy) -> Result<Strategy> {
    st.local_meta &= st.columns;
    let has_index = st.index != FlowIndex::None;
    ensure!(st.order != PacketOrder::Services || has_index, "service order needs a flow index");
    st.flow_ctx &= has_index;
    if !st.columns {
        st.header_layout = HeaderLayout::Rows;
    }
    Ok(st)
}

/// The start of the directory: what `read_summary` reads.
pub(crate) struct DirSummary<'x> {
    pub t_min: u64,
    pub t_max: u64,
    pub filter: &'x [u8],
    pub npackets: usize,
    pub nflows: usize,
    pub trailer: &'x [u8],
}

/// A block's directory entry.
pub(crate) struct DirBlock {
    pub first_pos: usize,
    pub npkts: usize,
    pub flows: Range<u32>,
    pub refs: Vec<StreamRef>,
}

/// The directory (FORMAT.md §3), without the footer.
pub(crate) fn encode_directory(
    sum: &DirSummary,
    globals: &[StreamRef],
    blocks: impl ExactSizeIterator<Item = DirBlock>,
    store: Option<impl ExactSizeIterator<Item = (Range<usize>, StreamRef)>>,
) -> Vec<u8> {
    let mut dir = Vec::new();
    let t_min = sum.t_min.min(sum.t_max);
    put_uvarint(&mut dir, t_min);
    put_uvarint(&mut dir, sum.t_max - t_min);
    put_uvarint(&mut dir, sum.filter.len() as u64);
    dir.extend_from_slice(sum.filter);
    put_uvarint(&mut dir, sum.npackets as u64);
    put_uvarint(&mut dir, sum.nflows as u64);
    put_uvarint(&mut dir, sum.trailer.len() as u64);
    dir.extend_from_slice(sum.trailer);
    let put_ref = |dir: &mut Vec<u8>, r: &StreamRef| {
        put_uvarint(dir, r.off);
        put_uvarint(dir, r.clen);
        put_uvarint(dir, r.raw);
    };
    for r in globals {
        put_ref(&mut dir, r);
    }
    put_uvarint(&mut dir, blocks.len() as u64);
    for b in blocks {
        put_uvarint(&mut dir, b.first_pos as u64);
        put_uvarint(&mut dir, b.npkts as u64);
        put_uvarint(&mut dir, b.flows.start as u64);
        put_uvarint(&mut dir, b.flows.end as u64);
        for r in &b.refs {
            put_ref(&mut dir, r);
        }
    }
    if let Some(store) = store {
        put_uvarint(&mut dir, store.len() as u64);
        for (chunks, r) in store {
            put_uvarint(&mut dir, chunks.start as u64);
            put_uvarint(&mut dir, chunks.len() as u64);
            put_ref(&mut dir, &r);
        }
    }
    dir
}

/// How many streams may be compressed at once: `threads`, or fewer to stay
/// within `opts.memory_limit`. The budget first pays for what compression
/// keeps for the whole run: the capture itself (resident while it is read,
/// even when memory-mapped), packet offsets, flow ids, storage order, the
/// flow table and the archive (estimated at half the input). Each job then
/// takes its coder state plus about four times the stream it works on.
fn compress_jobs<C: Capture + ?Sized>(opts: &Options, threads: usize, n: usize, nflows: usize, max_block_pkts: usize, pcap: &C) -> usize {
    if opts.memory_limit == 0 {
        return threads;
    }
    let input: usize = (0..n).map(|i| pcap.packet(i).data.len() + RECORD_HEADER_LEN).sum();
    let fixed = input + n * 24 + nflows * std::mem::size_of::<FlowEntry>() + input / 2;
    let avg = input / n.max(1);
    let stream = (opts.strategy.block_size.max(1)).min(max_block_pkts * avg.max(1));
    let per_job = crate::codec::compress_memory(opts.codec, opts.level, stream) + 4 * stream;
    jobs_within(opts.memory_limit, fixed, per_job, threads)
}

/// Jobs of `per_job` bytes that fit in `limit` next to `fixed` bytes (with
/// 15% headroom for allocator overhead), between 1 and `threads`.
fn jobs_within(limit: usize, fixed: usize, per_job: usize, threads: usize) -> usize {
    (limit.saturating_sub(fixed + fixed / 7) / per_job.max(1)).clamp(1, threads.max(1))
}

/// What a block is built with: the normalized strategy and the archive-wide
/// facts every block of an archive shares.
#[derive(Clone, Copy)]
pub(crate) struct BlockCfg {
    pub st: Strategy,
    pub format: Format,
    pub unit: u64,
    pub ts_split: bool,
    pub sorted: bool,
    pub no_addrs: bool,
    pub codec: Codec,
    pub level: u32,
    pub header_nice_len: Option<u32>,
}

impl BlockCfg {
    /// Block address filters are written (`FlowIndex::Ports`).
    pub(crate) fn block_filters(&self) -> bool {
        self.st.block_filter_bits > 0 && self.no_addrs
    }
}

/// One packet of a block, in storage order: its record, its flow id and its
/// flow's first timestamp (for `FLOW_CTX` timestamps).
#[derive(Clone, Copy)]
pub(crate) struct BlockPkt<'a> {
    pub p: PacketRef<'a>,
    pub fid: u32,
    pub first_ts: u64,
}

/// A block's uncompressed streams (`[lens, headers, payloads, meta]`, without
/// local metadata `[lens, headers, payloads]`, without columns `[records]`)
/// and, with block filters, the encoded address filter of its packets.
pub(crate) fn build_block(cfg: &BlockCfg, pkts: &[BlockPkt]) -> (Vec<Vec<u8>>, Vec<u8>) {
    let (st, f, unit) = (&cfg.st, cfg.format, cfg.unit);
    let mut ctx = DeltaCtx::new(unit, st.delta).contiguous_flows(cfg.sorted);
    let (mut lens, mut hdrs, mut pays, mut recs) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut hlens = Vec::new();
    // Field widths of the first header of each length (`hdrcol`).
    let mut widths: HashMap<usize, Vec<u32>> = HashMap::new();
    let mut hashes = Vec::new();
    let mut last_key = None;
    let mut buf = Vec::new();
    for bp in pkts {
        let p = bp.p;
        let dis = dissect(f.linktype, p.data);
        if cfg.block_filters()
            && let Some(k) = dis.key
            && last_key != Some(k)
        {
            hashes.extend(addrfilter::flow_keys(&k).iter().map(|a| addrfilter::key_hash(a)));
            last_key = Some(k);
        }
        let mut data = p.data;
        if st.delta.per_packet() || st.checksum || st.flow_ctx {
            buf.clear();
            buf.extend_from_slice(data);
            if st.checksum {
                checksum_encode(&mut buf, &dis);
            }
            if st.delta.per_packet() {
                ctx.encode(&mut buf, &dis, ts_ref(p, unit));
            }
            if st.flow_ctx && cfg.no_addrs {
                port_encode(&mut buf, &dis);
            } else if st.flow_ctx {
                addr_encode(&mut buf, &dis);
            }
            data = &buf;
        }
        if st.columns {
            let h = dis.hdr_len.min(data.len());
            debug_assert_eq!(&data[h..], &p.data[h..], "transforms must not touch payload bytes");
            put_uvarint(&mut lens, h as u64);
            hlens.push(h);
            if st.header_layout == HeaderLayout::Columns {
                widths.entry(h).or_insert_with(|| hdrcol::field_widths(&dis, h));
            }
            hdrs.extend_from_slice(&data[..h]);
            pays.extend_from_slice(&data[h..]);
        } else {
            f.put_u32(&mut recs, p.ts_sec);
            f.put_u32(&mut recs, p.ts_frac);
            f.put_u32(&mut recs, data.len() as u32);
            f.put_u32(&mut recs, p.orig_len);
            recs.extend_from_slice(data);
        }
    }
    if st.header_layout != HeaderLayout::Rows {
        hdrs = header_layout(&hdrs, &hlens, st.header_layout, |h| widths[&h].clone());
    }
    drop(hlens);
    let filter = if cfg.block_filters() {
        let mut out = Vec::new();
        AddrFilter::build(hashes, st.block_filter_bits).encode(&mut out);
        out
    } else {
        Vec::new()
    };
    let raw = if st.local_meta {
        // One stream: section lengths, then timestamps, caplens, origlens.
        let it = pkts.iter().map(|b| (b.p, b.fid, b.first_ts));
        let [ts, cap, olen] = encode_meta(it, cfg.ts_split, unit, st.flow_ctx, cfg.sorted);
        let mut meta = Vec::with_capacity(ts.len() + cap.len() + olen.len() + 10);
        put_uvarint(&mut meta, ts.len() as u64);
        put_uvarint(&mut meta, cap.len() as u64);
        meta.extend([ts, cap, olen].concat());
        vec![lens, hdrs, pays, meta]
    } else if st.columns {
        vec![lens, hdrs, pays]
    } else {
        vec![recs]
    };
    (raw, filter)
}

/// The payload stream of a block: every packet's bytes after its header, in
/// storage order. Equals `build_block`'s payload stream: the transforms only
/// rewrite header bytes.
pub(crate) fn payload_stream<'p>(linktype: u32, pkts: impl Iterator<Item = PacketRef<'p>>) -> Vec<u8> {
    let mut v = Vec::new();
    for p in pkts {
        let h = dissect(linktype, p.data).hdr_len.min(p.data.len());
        v.extend_from_slice(&p.data[h..]);
    }
    v
}

/// A block's compressed streams: (raw length, compressed bytes), in file order.
pub(crate) type PackedBlock = Vec<(u64, Vec<u8>)>;

/// What moves a block's shared payload chunks out: payload stream →
/// (stripped stream, encoded references).
pub(crate) type Strip<'s> = &'s (dyn Fn(&[u8]) -> (Vec<u8>, Vec<u8>) + Sync);

/// Compress a block's streams (from `build_block`), first moving its shared
/// payload chunks out with `strip`. Returns (raw length, compressed bytes)
/// per stream, in file order.
pub(crate) fn pack_block(cfg: &BlockCfg, mut raw: Vec<Vec<u8>>, strip: Option<Strip>, threads: usize) -> PackedBlock {
    if let Some(strip) = strip {
        let (stripped, refs) = strip(&raw[2]);
        raw[2] = stripped;
        raw.push(refs);
    }
    let jobs: Vec<usize> = (0..raw.len()).collect();
    let packed = par_map_largest_first(&jobs, threads, |&i| raw[i].len(), |&i| {
        let s = &raw[i];
        let mut c = if s.is_empty() {
            Vec::new()
        } else if cfg.st.columns && i == 1 {
            compress_headers(cfg.codec, s, cfg.level, cfg.header_nice_len)
        } else {
            compress_stream(cfg.codec, s, cfg.level)
        };
        c.shrink_to_fit();
        c
    });
    raw.iter().map(|s| s.len() as u64).zip(packed).collect()
}

/// A block's header stream (`rows`, each packet's header in storage order)
/// grouped by header length, as rows or as field columns. `widths(h)` gives
/// the field widths of the first header of length `h`.
pub(crate) fn header_layout(rows: &[u8], lens: &[usize], layout: HeaderLayout, widths: impl Fn(usize) -> Vec<u32>) -> Vec<u8> {
    if layout != HeaderLayout::Columns || rows.is_empty() {
        return hdrcol::encode_stream(rows, lens, None);
    }
    let widths = |i: usize| widths(lens[i]);
    hdrcol::encode_stream(rows, lens, Some(&widths))
}

/// Codes the per-packet flow-id sequence. Ids are assigned in order of first
/// appearance, so a new flow is always `seen`: code 0. Recently used flows
/// are coded by their position in a short move-to-front list (1..=MTF_LEN),
/// anything older by its distance from the newest flow.
#[derive(Default)]
pub(crate) struct FlowIdCoder {
    recent: Vec<u32>,
    seen: u32,
}

const MTF_LEN: usize = 16;

impl FlowIdCoder {
    fn touch(&mut self, id: u32, pos: Option<usize>) {
        match pos {
            Some(p) => {
                self.recent[..=p].rotate_right(1);
            }
            None => {
                if self.recent.len() == MTF_LEN {
                    self.recent.pop();
                }
                self.recent.insert(0, id);
            }
        }
        if id == self.seen {
            self.seen += 1;
        }
    }

    pub(crate) fn encode(&mut self, id: u32) -> u64 {
        let pos = self.recent.iter().position(|&r| r == id);
        let code = match pos {
            _ if id == self.seen => 0,
            Some(p) => p as u64 + 1,
            None => MTF_LEN as u64 + (self.seen - id) as u64,
        };
        self.touch(id, pos);
        code
    }

    pub(crate) fn decode(&mut self, code: u64) -> Result<u32> {
        let (id, pos) = match code {
            0 => (self.seen, None),
            c if c as usize <= MTF_LEN => {
                let p = c as usize - 1;
                (*self.recent.get(p).context("corrupt flow id")?, Some(p))
            }
            c => {
                let d = c - MTF_LEN as u64;
                ensure!(d >= 1 && d <= self.seen as u64, "corrupt flow id");
                (self.seen - d as u32, None)
            }
        };
        let pos = pos.or_else(|| self.recent.iter().position(|&r| r == id));
        self.touch(id, pos);
        Ok(id)
    }
}

/// The flow index, stored column by column (one section per field) so that
/// similar values sit together. Flows are numbered in order of first
/// appearance, so first timestamps are delta-encoded.
pub(crate) fn encode_index(flows: &[FlowEntry], addrs: bool, roles: bool) -> Vec<u8> {
    let mut sec: [Vec<u8>; 10] = Default::default();
    let mut prev_first = 0i64;
    let mut next_exc = 0u64;
    for (id, fe) in flows.iter().enumerate() {
        // Flows whose timestamps go backwards: true earliest and latest time.
        if (fe.min_ts, fe.max_ts) != (fe.first_ts, fe.last_ts) {
            put_uvarint(&mut sec[9], id as u64 - next_exc);
            put_uvarint(&mut sec[9], fe.first_ts - fe.min_ts);
            put_uvarint(&mut sec[9], fe.max_ts - fe.last_ts);
            next_exc = id as u64 + 1;
        }
        match &fe.key {
            None => sec[0].push(0),
            Some(k) => {
                // Endpoints in the roles of the flow's first packet: the
                // initiator, then the responder, so each column holds one
                // role (clients and their ephemeral ports, servers and
                // their service ports). The top bit marks a swapped key.
                let swap = roles && fe.init_dir == 1;
                sec[0].push(if k.v6 { 6 } else { 4 } | if swap { 0x80 } else { 0 });
                sec[0].push(k.proto);
                let w = if k.v6 { 16 } else { 4 };
                let ((ia, ip), (ra, rp)) = if swap { ((k.b, k.pb), (k.a, k.pa)) } else { ((k.a, k.pa), (k.b, k.pb)) };
                if addrs {
                    sec[1].extend_from_slice(&ia[..w]);
                    sec[2].extend_from_slice(&ra[..w]);
                }
                sec[3].extend_from_slice(&ip.to_be_bytes());
                sec[4].extend_from_slice(&rp.to_be_bytes());
            }
        }
        put_uvarint(&mut sec[5], fe.pkts);
        put_uvarint(&mut sec[6], fe.bytes);
        put_ivarint(&mut sec[7], fe.first_ts as i64 - prev_first);
        prev_first = fe.first_ts as i64;
        put_ivarint(&mut sec[8], fe.last_ts as i64 - fe.first_ts as i64);
    }
    let mut out = Vec::new();
    for s in &sec[..9] {
        put_uvarint(&mut out, s.len() as u64);
    }
    out.extend(sec.concat());
    out
}

/// `addrs` false (`NO_INDEX_ADDRS`): sections 1 and 2 are empty and every
/// key's addresses are zero.
fn decode_index(raw: &[u8], nflows: usize, addrs: bool) -> Result<Vec<FlowEntry>> {
    let mut r = Reader::new(raw);
    let lens = (0..9).map(|_| r.usize()).collect::<Result<Vec<_>>>()?;
    let mut sec: Vec<Reader> = lens.iter().map(|&n| r.bytes(n).map(Reader::new)).collect::<Result<_>>()?;
    sec.push(Reader::new(r.rest()));
    let mut flows = Vec::with_capacity(nflows);
    let mut prev_first = 0i64;
    for _ in 0..nflows {
        let fam = sec[0].bytes(1)?[0];
        let init_dir = fam >> 7;
        let key = match fam & 0x7f {
            0 => None,
            4 | 6 => {
                let v6 = fam & 0x7f == 6;
                let proto = sec[0].bytes(1)?[0];
                let w = if v6 { 16 } else { 4 };
                let (mut a, mut b) = ([0u8; 16], [0u8; 16]);
                if addrs {
                    a[..w].copy_from_slice(sec[1].bytes(w)?);
                    b[..w].copy_from_slice(sec[2].bytes(w)?);
                }
                let pa = u16::from_be_bytes(sec[3].bytes(2)?.try_into()?);
                let pb = u16::from_be_bytes(sec[4].bytes(2)?.try_into()?);
                Some(if init_dir == 1 { FlowKey { v6, proto, a: b, pa: pb, b: a, pb: pa } } else { FlowKey { v6, proto, a, pa, b, pb } })
            }
            _ => bail!("corrupt flow index"),
        };
        let pkts = sec[5].uvarint()?;
        let bytes = sec[6].uvarint()?;
        prev_first += sec[7].ivarint()?;
        let first_ts = prev_first as u64;
        let last_ts = (prev_first + sec[8].ivarint()?) as u64;
        let (min_ts, max_ts) = (first_ts, last_ts);
        flows.push(FlowEntry { key, pkts, bytes, first_ts, last_ts, min_ts, max_ts, init_dir });
    }
    let mut next = 0u64;
    while !sec[9].is_empty() {
        let id = next.checked_add(sec[9].uvarint()?).filter(|&id| id < nflows as u64).context("corrupt flow index exceptions")?;
        let fe = &mut flows[id as usize];
        fe.min_ts = fe.first_ts.checked_sub(sec[9].uvarint()?).context("corrupt flow index exceptions")?;
        fe.max_ts = fe.last_ts.checked_add(sec[9].uvarint()?).context("corrupt flow index exceptions")?;
        next = id + 1;
    }
    Ok(flows)
}

/// Per block: [hdr lens, headers, payloads, (local meta), (dedup refs)] with
/// columns, or [records] without.
pub(crate) fn streams_per_block(flags: u16) -> usize {
    if flags & F_COLUMNS == 0 {
        return 1;
    }
    3 + (flags & F_LOCAL_META != 0) as usize + (flags & F_DEDUP != 0) as usize
}

/// The decompressed part of the dedup store needed by a read.
struct StoreView {
    lens: Vec<usize>,
    /// Per chunk: (store block, offset within it).
    loc: Vec<(u32, usize)>,
    loaded: HashMap<u32, Vec<u8>>,
}

impl StoreView {
    fn nchunks(&self) -> usize {
        self.lens.len()
    }

    fn chunk(&self, id: u32) -> Result<&[u8]> {
        let (blk, off) = self.loc[id as usize];
        let data = self.loaded.get(&blk).context("dedup store block not loaded")?;
        data.get(off..off + self.lens[id as usize]).context("corrupt dedup store")
    }
}

/// What `FLOW_CTX` archives decode against: the flow id of every packet
/// (original order) and the flow index.
#[derive(Clone, Copy)]
struct FlowCtx<'x> {
    fid: &'x [u32],
    flows: &'x [FlowEntry],
}

/// What decoding a block needs to know about its packet `j` (storage order
/// within the block).
pub(crate) trait BlockCtx: Sync {
    /// Original index (for global metadata columns).
    fn idx(&self, j: usize) -> Result<u32>;
    /// Flow id, flow key and the flow's first timestamp (`FLOW_CTX`).
    fn flow(&self, j: usize) -> Result<(u32, Option<FlowKey>, u64)>;
}

/// `BlockCtx` from the whole storage order and flow context in memory.
struct MemCtx<'x> {
    order: &'x [u32],
    fctx: Option<FlowCtx<'x>>,
}

impl BlockCtx for MemCtx<'_> {
    fn idx(&self, j: usize) -> Result<u32> {
        self.order.get(j).copied().context("corrupt block")
    }
    fn flow(&self, j: usize) -> Result<(u32, Option<FlowKey>, u64)> {
        let c = self.fctx.context("corrupt archive: flow context without flow ids")?;
        let fid = *c.fid.get(self.idx(j)? as usize).context("corrupt flow ids")?;
        let f = c.flows.get(fid as usize).context("corrupt flow ids")?;
        Ok((fid, f.key, f.first_ts))
    }
}

/// The dedup store chunks a block decode reads.
pub(crate) trait ChunkLookup: Sync {
    fn nchunks(&self) -> usize;
    fn chunk(&self, id: u32) -> Result<&[u8]>;
}

impl ChunkLookup for StoreView {
    fn nchunks(&self) -> usize {
        StoreView::nchunks(self)
    }
    fn chunk(&self, id: u32) -> Result<&[u8]> {
        StoreView::chunk(self, id)
    }
}

/// Decoded per-packet metadata, indexed by original packet index (global
/// columns) or by position within a block (local metadata).
pub(crate) struct Columns {
    ts: Vec<(u32, u32)>,
    caplen: Vec<u32>,
    orig_len: Vec<u32>,
}

/// A decoded block: its packets' pcap records in storage order.
pub(crate) struct DecodedBlock {
    pub(crate) first_pos: usize,
    pub(crate) recs: Vec<u8>,
    /// Start of each record in `recs`.
    pub(crate) at: Vec<usize>,
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct ReadStats {
    /// Compressed stream bytes that were actually decompressed.
    pub compressed_read: u64,
    pub blocks_read: usize,
    pub blocks_total: usize,
    pub packets_out: usize,
}

/// Where an archive's bytes come from: memory (or a mapping), or a file
/// read with positioned reads, so that only what is read is resident.
enum ArchiveSrc<'a> {
    Mem(&'a [u8]),
    File { f: std::fs::File, len: u64 },
}

impl ArchiveSrc<'_> {
    fn len(&self) -> u64 {
        match self {
            ArchiveSrc::Mem(d) => d.len() as u64,
            ArchiveSrc::File { len, .. } => *len,
        }
    }

    fn read(&self, off: u64, len: usize) -> Result<std::borrow::Cow<'_, [u8]>> {
        let end = off.checked_add(len as u64).filter(|&e| e <= self.len()).context("read past the end of the archive")?;
        match self {
            ArchiveSrc::Mem(d) => Ok(std::borrow::Cow::Borrowed(&d[off as usize..end as usize])),
            ArchiveSrc::File { f, .. } => {
                let mut v = vec![0u8; len];
                read_exact_at(f, &mut v, off)?;
                Ok(std::borrow::Cow::Owned(v))
            }
        }
    }
}

#[cfg(unix)]
fn read_exact_at(f: &std::fs::File, buf: &mut [u8], off: u64) -> Result<()> {
    use std::os::unix::fs::FileExt;
    f.read_exact_at(buf, off).context("reading archive")
}

#[cfg(windows)]
fn read_exact_at(f: &std::fs::File, mut buf: &mut [u8], mut off: u64) -> Result<()> {
    use std::os::windows::fs::FileExt;
    while !buf.is_empty() {
        let n = f.seek_read(buf, off).context("reading archive")?;
        ensure!(n > 0, "unexpected end of archive");
        buf = &mut buf[n..];
        off += n as u64;
    }
    Ok(())
}

/// Reads a range of an archive in pieces.
pub(crate) struct RangeReader<'s, 'a> {
    src: &'s ArchiveSrc<'a>,
    off: u64,
    end: u64,
}

impl std::io::Read for RangeReader<'_, '_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = (self.end - self.off).min(b.len() as u64) as usize;
        if n == 0 {
            return Ok(0);
        }
        let d = self.src.read(self.off, n).map_err(std::io::Error::other)?;
        b[..n].copy_from_slice(&d);
        self.off += n as u64;
        Ok(n)
    }
}

pub struct Archive<'a> {
    src: ArchiveSrc<'a>,
    pub flags: u16,
    /// The header predictions the archive was written with.
    pub delta: DeltaCoding,
    pub header: [u8; GLOBAL_HEADER_LEN],
    pub format: Format,
    pub npackets: usize,
    pub nflows: usize,
    pub trailer: Vec<u8>,
    /// flow ids, timestamps, caplens, origlen deltas, flow index
    pub globals: [StreamRef; NGLOBAL],
    pub blocks: Vec<BlockRef>,
    /// Dedup store blocks: chunk id range and stream.
    pub store: Vec<(Range<usize>, StreamRef)>,
    pub dir_len: usize,
    /// Time span and address filter, from the start of the directory.
    pub summary: Summary,
}

impl<'a> Archive<'a> {
    pub fn open(data: &'a [u8]) -> Result<Archive<'a>> {
        Self::from_src(ArchiveSrc::Mem(data))
    }

    /// Open an archive file without mapping it: streams are read with
    /// positioned reads when they are needed, so memory holds only what is
    /// being decoded.
    pub fn open_file(path: &std::path::Path) -> Result<Archive<'static>> {
        let f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
        let len = f.metadata()?.len();
        Archive::from_src(ArchiveSrc::File { f, len })
    }

    fn from_src(src: ArchiveSrc<'a>) -> Result<Archive<'a>> {
        let head = HEAD_LEN;
        let total = src.len() as usize;
        ensure!(total >= head + FOOTER_LEN, "not a pzip archive");
        let h = src.read(0, head)?;
        ensure!(&h[..4] == MAGIC, "not a pzip archive");
        ensure!(h[4] == VERSION, "unsupported pzip version {}", h[4]);
        let foot = total - FOOTER_LEN;
        let ft = src.read(foot as u64, FOOTER_LEN)?;
        ensure!(&ft[8..] == MAGIC, "truncated pzip archive (missing footer)");
        let flags = u16::from_le_bytes([h[5], h[6]]);
        let delta = DeltaCoding(u16::from_le_bytes([h[7], h[8]]));
        ensure!(delta.without(DeltaCoding::ALL) == DeltaCoding::NONE, "unknown delta coding bits");
        ensure!(delta.per_packet() == (flags & F_DELTA != 0), "corrupt archive: delta coding does not match the DELTA flag");
        let header: [u8; GLOBAL_HEADER_LEN] = h[9..head].try_into().unwrap();
        let format = Format::parse(&header)?;
        let dir_off = u64::from_le_bytes(ft[..8].try_into().unwrap()) as usize;
        ensure!(dir_off >= head && dir_off <= foot, "corrupt directory offset");
        drop((h, ft));
        let dir = src.read(dir_off as u64, foot - dir_off)?.into_owned();
        let mut r = Reader::new(&dir);
        let summary = read_dir_summary(&mut r, format.ts_unit())?;
        let npackets = r.usize()?;
        let nflows = r.usize()?;
        let tl = r.usize()?;
        let trailer = r.bytes(tl)?.to_vec();
        let read_ref = |r: &mut Reader| -> Result<StreamRef> {
            let s = StreamRef { off: r.uvarint()?, clen: r.uvarint()?, raw: r.uvarint()? };
            ensure!(s.off.checked_add(s.clen).is_some_and(|e| e <= dir_off as u64), "corrupt stream reference");
            Ok(s)
        };
        let mut globals = [StreamRef::default(); NGLOBAL];
        for g in &mut globals {
            *g = read_ref(&mut r)?;
        }
        let nblocks = r.usize()?;
        let per_block = streams_per_block(flags);
        let mut blocks = Vec::new();
        for _ in 0..nblocks {
            let first_pos = r.usize()?;
            let npkts = r.usize()?;
            let flows = r.uvarint()? as u32..r.uvarint()? as u32;
            ensure!(first_pos.checked_add(npkts).is_some_and(|e| e <= npackets), "corrupt block table");
            let streams = (0..per_block).map(|_| read_ref(&mut r)).collect::<Result<_>>()?;
            blocks.push(BlockRef { first_pos, npkts, flows, streams });
        }
        let mut store = Vec::new();
        if flags & F_DEDUP != 0 {
            for _ in 0..r.usize()? {
                let first = r.usize()?;
                let n = r.usize()?;
                store.push((first..first + n, read_ref(&mut r)?));
            }
        }
        Ok(Archive {
            src,
            flags,
            delta,
            header,
            format,
            npackets,
            nflows,
            trailer,
            globals,
            blocks,
            store,
            dir_len: foot - dir_off,
            summary,
        })
    }

    /// A reader of the decompressed bytes of stream `s`, for streams too
    /// large to decompress into memory at once.
    pub(crate) fn stream_reader(&self, s: &StreamRef) -> Result<Box<dyn std::io::Read + '_>> {
        if s.clen == 0 {
            ensure!(s.raw == 0, "corrupt empty stream");
            return Ok(Box::new(std::io::empty()));
        }
        let r = RangeReader { src: &self.src, off: s.off, end: s.off + s.clen };
        Ok(Box::new(std::io::Read::take(crate::codec::decompress_reader(self.codec(), r)?, s.raw)))
    }

    pub(crate) fn stream(&self, s: &StreamRef) -> Result<Vec<u8>> {
        if s.clen == 0 {
            ensure!(s.raw == 0, "corrupt empty stream");
            return Ok(Vec::new());
        }
        let c = self.src.read(s.off, s.clen as usize)?;
        let out = decompress_stream(self.codec(), &c, s.raw as usize)?;
        ensure!(out.len() as u64 == s.raw, "stream length mismatch");
        Ok(out)
    }

    /// The codec of every stream, from the codec field (bits 10 and 11).
    pub fn codec(&self) -> Codec {
        match (self.has(F_DEFLATE), self.has(F_ZSTD)) {
            (false, false) => Codec::Xz,
            (true, false) => Codec::Deflate,
            (false, true) => Codec::Zstd,
            (true, true) => Codec::Brotli,
        }
    }

    pub fn has(&self, flag: u16) -> bool {
        self.flags & flag != 0
    }

    /// Per-block address filters (only written with `NO_INDEX_ADDRS`).
    pub(crate) fn block_filters(&self) -> Result<Vec<AddrFilter>> {
        let raw = self.stream(&self.globals[6])?;
        let mut r = Reader::new(&raw);
        let b = (0..self.blocks.len()).map(|_| AddrFilter::decode(&mut r)).collect::<Result<Vec<_>>>()?;
        ensure!(r.is_empty(), "corrupt block address filters");
        Ok(b)
    }

    /// Whether `ip` occurs in the capture: `Some(false)` is certain;
    /// `Some(true)` is certain only if `exact` and the index holds addresses,
    /// otherwise it may be a filter false positive. `None` if the archive has
    /// neither a address filter nor (with `exact`) index addresses.
    pub fn contains_ip(&self, ip: IpAddr, exact: bool) -> Result<Option<bool>> {
        if let Some(b) = &self.summary.addr_filter
            && !b.may_contain_ip(ip)
        {
            return Ok(Some(false));
        }
        if exact && self.has(F_HAS_INDEX) && !self.has(F_NO_INDEX_ADDRS) {
            let hit = self.flows()?.iter().filter_map(|f| f.key).any(|k| k.ip_a() == ip || k.ip_b() == ip);
            return Ok(Some(hit));
        }
        Ok(self.summary.addr_filter.is_some().then_some(true))
    }

    pub fn flows(&self) -> Result<Vec<FlowEntry>> {
        ensure!(self.has(F_HAS_INDEX), "archive was written without a flow index");
        decode_index(&self.stream(&self.globals[4])?, self.nflows, !self.has(F_NO_INDEX_ADDRS))
    }

    fn flow_ids(&self) -> Result<Vec<u32>> {
        let raw = self.stream(&self.globals[0])?;
        let mut r = Reader::new(&raw);
        let mut mtf = FlowIdCoder::default();
        (0..self.npackets)
            .map(|_| {
                let f = mtf.decode(r.uvarint()?)?;
                ensure!((f as usize) < self.nflows, "corrupt flow id");
                Ok(f)
            })
            .collect()
    }

    fn columns(&self, fctx: Option<FlowCtx>) -> Result<Columns> {
        let [ts, cap, olen] = [1, 2, 3].map(|i| self.stream(&self.globals[i]));
        let flow = fctx.map(|c| {
            move |j: usize| -> Result<(u32, u64)> {
                let fid = *c.fid.get(j).context("corrupt flow ids")?;
                Ok((fid, c.flows.get(fid as usize).context("corrupt flow ids")?.first_ts))
            }
        });
        let flow = flow.as_ref().map(|f| f as &dyn Fn(usize) -> Result<(u32, u64)>);
        decode_meta([&ts?, &cap?, &olen?], self.npackets, self.has(F_TS_SPLIT), self.format.ts_unit(), flow, false)
    }

    /// A block's local metadata (`LOCAL_META`).
    fn local_columns(&self, raw: &[u8], n: usize, ctx: &dyn BlockCtx) -> Result<Columns> {
        let mut r = Reader::new(raw);
        let (tl, cl) = (r.usize()?, r.usize()?);
        let (ts, cap) = (r.bytes(tl)?, r.bytes(cl)?);
        let flow = |j: usize| -> Result<(u32, u64)> {
            let f = ctx.flow(j)?;
            Ok((f.0, f.2))
        };
        let flow = self.has(F_FLOW_CTX).then_some(&flow as &dyn Fn(usize) -> Result<(u32, u64)>);
        decode_meta([ts, cap, r.rest()], n, self.has(F_TS_SPLIT), self.format.ts_unit(), flow, self.has(F_SORTED))
    }

    /// Decode block `b` into its pcap records (in storage order, as they
    /// appear in a pcap file) and the start of each record in that buffer.
    pub(crate) fn decode_block(&self, b: &BlockRef, pctx: &dyn BlockCtx, cols: Option<&Columns>, store: Option<&dyn ChunkLookup>) -> Result<DecodedBlock> {
        let mut streams = b.streams.iter().map(|s| self.stream(s)).collect::<Result<Vec<_>>>()?;
        if let Some(store) = store {
            let refs = decode_refs(streams.last().unwrap(), store.nchunks())?;
            streams[2] = splice(&streams[2], &refs, |id| store.chunk(id))?;
        }
        if self.has(F_HDR_GROUPED) {
            let mut r = Reader::new(&streams[0]);
            let lens = (0..b.npkts).map(|_| r.usize()).collect::<Result<Vec<_>>>()?;
            streams[1] = hdrcol::decode(&streams[1], &lens)?;
        }
        let unit = self.format.ts_unit();
        let f = self.format;
        let mut ctx = DeltaCtx::new(unit, self.delta).contiguous_flows(self.has(F_SORTED));
        let raw: usize = streams.iter().take(3).map(Vec::len).sum();
        let mut recs = Vec::with_capacity(raw + b.npkts * RECORD_HEADER_LEN);
        let mut at = Vec::with_capacity(b.npkts);
        let mut lens = Reader::new(&streams[0]);
        let (mut hdrs, mut pays) = (Reader::new(&[]), Reader::new(&[]));
        if let Some([_, h, p]) = streams.get(..3) {
            (hdrs, pays) = (Reader::new(h), Reader::new(p));
        }
        let mut rec_stream = &streams[0][..];
        let local = match self.has(F_LOCAL_META) {
            true => Some(self.local_columns(&streams[3], b.npkts, pctx)?),
            false => None,
        };
        for j in 0..b.npkts {
            let (cols, i) = match (&local, cols) {
                (Some(l), _) => (Some(l), j),
                (None, Some(c)) => (Some(c), pctx.idx(j)? as usize),
                (None, None) => (None, 0),
            };
            let start = recs.len();
            at.push(start);
            let (ts_sec, ts_frac) = match cols {
                Some(c) => {
                    let cap = c.caplen[i] as usize;
                    let h = lens.usize()?;
                    ensure!(h <= cap, "corrupt header length");
                    let (ts_sec, ts_frac) = c.ts[i];
                    f.put_u32(&mut recs, ts_sec);
                    f.put_u32(&mut recs, ts_frac);
                    f.put_u32(&mut recs, cap as u32);
                    f.put_u32(&mut recs, c.orig_len[i]);
                    recs.extend_from_slice(hdrs.bytes(h)?);
                    recs.extend_from_slice(pays.bytes(cap - h)?);
                    (ts_sec, ts_frac)
                }
                None => {
                    let (p, used) = f.read_record_ref(rec_stream).context("corrupt record stream")?;
                    recs.extend_from_slice(&rec_stream[..used]);
                    rec_stream = &rec_stream[used..];
                    (p.ts_sec, p.ts_frac)
                }
            };
            if self.has(F_DELTA | F_CHECKSUM | F_FLOW_CTX) {
                let data = &mut recs[start + RECORD_HEADER_LEN..];
                let mut dis = dissect(self.format.linktype, data);
                if self.has(F_FLOW_CTX) {
                    let key = pctx.flow(j)?.1;
                    if self.has(F_NO_INDEX_ADDRS) {
                        port_decode(data, &mut dis, key)?;
                    } else {
                        addr_decode(data, &mut dis, key)?;
                    }
                }
                if self.has(F_DELTA) {
                    let t = ts_sec as u64 * unit + ts_frac as u64;
                    ctx.decode(data, &dis, t);
                }
                if self.has(F_CHECKSUM) {
                    checksum_decode(data, &dis);
                }
            }
        }
        Ok(DecodedBlock { first_pos: b.first_pos, recs, at })
    }

    /// Decompress the dedup store blocks referenced by `blocks`; returns the
    /// view and the compressed bytes read.
    fn load_store(&self, blocks: &[&BlockRef], threads: usize) -> Result<(StoreView, u64)> {
        let raw = self.stream(&self.globals[5])?;
        let mut r = Reader::new(&raw);
        let mut lens = Vec::new();
        while !r.is_empty() {
            lens.push(r.usize()?);
        }
        let mut loc = vec![(0u32, 0usize); lens.len()];
        for (i, (chunks, _)) in self.store.iter().enumerate() {
            ensure!(chunks.end <= lens.len(), "corrupt dedup store table");
            let mut off = 0;
            for c in chunks.clone() {
                loc[c] = (i as u32, off);
                off += lens[c];
            }
        }
        let mut needed = vec![false; self.store.len()];
        for b in blocks {
            let refs: Vec<Ref> = decode_refs(&self.stream(b.streams.last().unwrap())?, lens.len())?;
            for r in refs {
                needed[loc[r.id as usize].0 as usize] = true;
            }
        }
        let ids: Vec<usize> = (0..self.store.len()).filter(|&i| needed[i]).collect();
        let mut read = self.globals[5].clen;
        read += ids.iter().map(|&i| self.store[i].1.clen).sum::<u64>();
        let data = par_map(&ids, threads, |&i| self.stream(&self.store[i].1));
        let mut loaded = HashMap::new();
        for (i, d) in ids.into_iter().zip(data) {
            loaded.insert(i as u32, d?);
        }
        Ok((StoreView { lens, loc, loaded }, read))
    }

    /// Whether any packet matches `e`, reading no more than needed: the
    /// summary, then the flow index (a flow whose packets all match settles
    /// it), and only then the blocks of flows that may match.
    pub fn any_match(&self, e: &Expr, threads: usize) -> Result<bool> {
        if self.npackets == 0 || self.summary.matches(e) == Match::None {
            return Ok(false);
        }
        let (unit, addrs) = (self.format.ts_unit(), !self.has(F_NO_INDEX_ADDRS));
        let mut maybe = false;
        for f in self.flows()? {
            match e.matches_flow(&FlowInfo { addrs_known: addrs, ..f.info(unit) }) {
                Match::All => return Ok(true),
                Match::Some => maybe = true,
                Match::None => {}
            }
        }
        Ok(maybe && self.decompress(Some(e), threads)?.1.packets_out > 0)
    }

    /// Reconstruct the pcap, optionally keeping only flows matching `filter`.
    /// Without a filter the output is byte-identical to the original input.
    pub fn decompress(&self, filter: Option<&Expr>, threads: usize) -> Result<(Vec<u8>, ReadStats)> {
        let size = GLOBAL_HEADER_LEN + self.blocks.iter().map(|b| b.streams.iter().map(|s| s.raw as usize).sum::<usize>()).sum::<usize>();
        let mut out = Vec::with_capacity(if filter.is_some() { 0 } else { size });
        let stats = self.reconstruct(filter, threads, &mut |b| out.extend_from_slice(b))?;
        Ok((out, stats))
    }

    /// As `decompress`, writing the pcap to `w` as it is produced instead of
    /// building it in memory.
    pub fn decompress_to<W: std::io::Write>(&self, filter: Option<&Expr>, threads: usize, w: &mut W) -> Result<ReadStats> {
        let mut err = None;
        let stats = self.reconstruct(filter, threads, &mut |b| {
            if err.is_none() {
                err = w.write_all(b).err();
            }
        })?;
        match err {
            Some(e) => Err(e.into()),
            None => Ok(stats),
        }
    }

    /// How many blocks to decode at once to stay within `memory_limit` bytes
    /// (0 = no limit: `threads`). `extra` is memory the caller holds besides
    /// the archive, such as the mapped original that `verify` reads. Decoding
    /// keeps every packet's record until all are written (the original order
    /// draws on every block), plus per block in flight about three times its
    /// uncompressed streams.
    pub fn decode_jobs(&self, threads: usize, memory_limit: usize, extra: usize) -> usize {
        if memory_limit == 0 {
            return threads;
        }
        let raw = |b: &BlockRef| b.streams.iter().map(|s| s.raw as usize).sum::<usize>();
        let records: usize = self.blocks.iter().map(raw).sum::<usize>() + self.npackets * RECORD_HEADER_LEN;
        let fixed = extra + self.src.len() as usize + records + self.npackets * 20 + self.nflows * std::mem::size_of::<FlowEntry>();
        let per_job = 3 * self.blocks.iter().map(raw).max().unwrap_or(0);
        jobs_within(memory_limit, fixed, per_job, threads)
    }

    /// Whether the archive decompresses to exactly `original`, compared as
    /// it is decoded, without building the decompressed copy.
    pub fn verify(&self, original: &[u8], threads: usize) -> Result<bool> {
        let (mut pos, mut same) = (0usize, true);
        self.reconstruct(None, threads, &mut |b| {
            same &= original.get(pos..pos + b.len()) == Some(b);
            pos += b.len();
        })?;
        Ok(same && pos == original.len())
    }

    /// Decode the archive, passing the output pcap to `sink` in order.
    fn reconstruct(&self, filter: Option<&Expr>, threads: usize, sink: &mut dyn FnMut(&[u8])) -> Result<ReadStats> {
        let trace = Trace::new();
        let mut stats = ReadStats { blocks_total: self.blocks.len(), ..Default::default() };
        // A queried host that the address filter rules out: nothing to read.
        // Ruled out by the summary (a host certainly absent, a time window
        // outside the capture): nothing to read.
        if let Some(e) = filter
            && self.summary.matches(e) == Match::None
        {
            sink(&self.header);
            return Ok(stats);
        }
        let n = self.npackets;
        let fid = if self.has(F_HAS_FIDS) { Some(self.flow_ids()?) } else { None };
        trace.phase("flow ids");
        stats.compressed_read += self.globals[0].clen;
        let flows = if filter.is_some() || self.has(F_FLOW_CTX | F_SERVICE_ORDER) {
            stats.compressed_read += self.globals[4].clen;
            Some(self.flows()?)
        } else {
            None
        };
        // Per flow: whether all, none or some of its packets match (§ filter).
        let unit = self.format.ts_unit();
        let addrs = !self.has(F_NO_INDEX_ADDRS);
        let infos: Vec<FlowInfo> = match filter {
            Some(_) => flows.iter().flatten().map(|f| FlowInfo { addrs_known: addrs, ..f.info(unit) }).collect(),
            None => Vec::new(),
        };
        let sel: Option<Vec<Match>> = filter.map(|e| infos.iter().map(|f| e.matches_flow(f)).collect());
        let rank = match &flows {
            Some(flows) if self.has(F_SERVICE_ORDER) => Some(service_rank(flows, addrs)),
            _ => None,
        };
        let fctx = match (&fid, &flows) {
            (Some(fid), Some(flows)) if self.has(F_FLOW_CTX) => Some(FlowCtx { fid, flows }),
            _ if self.has(F_FLOW_CTX) => bail!("corrupt archive: flow context without flow ids"),
            _ => None,
        };
        let order = match &fid {
            Some(fid) if self.has(F_SORTED) => sort_order(fid, self.nflows, rank.as_deref()),
            _ => (0..n as u32).collect(),
        };
        let cols = if self.has(F_COLUMNS) && !self.has(F_LOCAL_META) {
            stats.compressed_read += self.globals[1..4].iter().map(|s| s.clen).sum::<u64>();
            Some(self.columns(fctx)?)
        } else {
            None
        };

        // Block flow ranges are positions in storage order.
        let sel_pos = sel.as_ref().map(|s| {
            let mut p = vec![false; s.len()];
            for (f, &m) in s.iter().enumerate() {
                p[rank.as_ref().map_or(f, |r| r[f] as usize)] = m != Match::None;
            }
            p
        });
        // Without addresses in the index, per-block address filters rule out
        // blocks for `host` queries.
        let block_filters = match filter {
            Some(_) if self.globals[6].raw > 0 => {
                stats.compressed_read += self.globals[6].clen;
                Some(self.block_filters()?)
            }
            _ => None,
        };
        let wanted: Vec<&BlockRef> = self
            .blocks
            .iter()
            .enumerate()
            .filter(|(bi, b)| {
                let by_flow = match &sel_pos {
                    Some(s) if self.has(F_SORTED) => s[b.flows.start as usize..b.flows.end as usize].iter().any(|&x| x),
                    _ => true,
                };
                let by_filter = match (filter, &block_filters) {
                    (Some(e), Some(bl)) => e.matches_summary(&|ip| bl[*bi].may_contain_ip(ip), None) != Match::None,
                    _ => true,
                };
                by_flow && by_filter
            })
            .map(|(_, b)| b)
            .collect();
        stats.blocks_read = wanted.len();
        stats.compressed_read += wanted.iter().flat_map(|b| &b.streams).map(|s| s.clen).sum::<u64>();

        trace.phase("index + columns");
        let store = if self.has(F_DEDUP) {
            let (view, read) = self.load_store(&wanted, threads)?;
            stats.compressed_read += read;
            Some(view)
        } else {
            None
        };

        trace.phase("dedup store");
        let decoded = par_map_largest_first(
            &wanted,
            threads,
            |b| b.streams.iter().map(|s| s.raw as usize).sum(),
            |b| {
                let pctx = MemCtx { order: &order[b.first_pos..b.first_pos + b.npkts], fctx };
                self.decode_block(b, &pctx, cols.as_ref(), store.as_ref().map(|s| s as &dyn ChunkLookup))
            },
        );
        trace.phase("decode blocks");
        // Storage position of every packet (by original index), plus one;
        // 0 for packets of blocks that were not read.
        let mut decoded = decoded.into_iter().collect::<Result<Vec<_>>>()?;
        decoded.sort_by_key(|d| d.first_pos);
        let mut slot = vec![0u32; n];
        for d in &decoded {
            for pos in d.first_pos..d.first_pos + d.at.len() {
                slot[order[pos] as usize] = pos as u32 + 1;
            }
        }
        drop(order);
        let record = |pos: usize| {
            let k = decoded.partition_point(|d| d.first_pos <= pos) - 1;
            let d = &decoded[k];
            let j = pos - d.first_pos;
            let end = d.at.get(j + 1).copied().unwrap_or(d.recs.len());
            &d.recs[d.at[j]..end]
        };

        trace.phase("scatter packets");
        sink(&self.header);
        let directional = filter.is_some_and(Expr::directional);
        for i in 0..n {
            let mut check = None;
            if let (Some(s), Some(fid)) = (&sel, &fid) {
                let f = fid[i] as usize;
                match s[f] {
                    Match::None => continue,
                    Match::Some => check = Some(&infos[f]),
                    Match::All => {}
                }
            }
            if slot[i] == 0 {
                // Only packets of blocks a address filter ruled out can be missing.
                ensure!(block_filters.is_some(), "archive is missing packets");
                continue;
            }
            let rec = record(slot[i] as usize - 1);
            if let (Some(f), Some(e)) = (check, filter) {
                let p = self.format.read_record_ref(rec).context("corrupt record")?.0;
                // Without index addresses, `host`/`net` need the packet's own
                // key; `src`/`dst` need its direction.
                let dis = (f.key.is_some() && (!addrs || directional)).then(|| dissect(self.format.linktype, p.data));
                let own;
                let f = match &dis {
                    Some(d) if !addrs => {
                        own = FlowInfo { key: d.key, addrs_known: true, ..*f };
                        &own
                    }
                    _ => f,
                };
                if !e.matches_packet(f, dis.map_or(0, |d| d.dir), to_ns(ts_ref(p, unit), unit)) {
                    continue;
                }
            }
            sink(rec);
            stats.packets_out += 1;
        }
        if sel.is_none() {
            sink(&self.trailer);
        }
        trace.phase("write records");
        Ok(stats)
    }
}

/// The packets of `pcap` that match `e`, as a pcap file, computed directly
/// from the capture: the reference that a filtered
/// [`Archive::decompress`] must reproduce.
pub fn filter_reference(pcap: &PcapFile, e: &Expr) -> Vec<u8> {
    let dis: Vec<Dissection> = pcap.packets.iter().map(|p| dissect(pcap.format.linktype, &p.data)).collect();
    let (fid, flows) = flow_table(pcap, &dis);
    let unit = pcap.format.ts_unit();
    let infos: Vec<FlowInfo> = flows.iter().map(|f| f.info(unit)).collect();
    let mut out = pcap.header.to_vec();
    for ((p, &f), d) in pcap.packets.iter().zip(&fid).zip(&dis) {
        if e.matches_packet(&infos[f as usize], d.dir, to_ns(ts_of(p, unit), unit)) {
            pcap.format.write_record(&mut out, p);
        }
    }
    out
}

/// Merge archives into one: their packets in timestamp order, or with
/// `append` one archive after another, compressed with `opts`. Returns the
/// archive and its packet count. The inputs must share a link type and
/// timestamp unit; their trailers (bytes after a truncated last record) are
/// dropped. If any input was TLS-stripped, so is the result.
pub fn merge(inputs: &[Archive], append: bool, opts: &Options) -> Result<(Vec<u8>, usize)> {
    let pcaps = inputs.iter().map(|a| Ok(a.decompress(None, opts.threads)?.0)).collect::<Result<Vec<_>>>()?;
    // Decompressed pcaps end with their trailer; parsing keeps it separate.
    let parts: Vec<&[u8]> = pcaps.iter().map(Vec::as_slice).collect();
    let merged = if append { crate::pcap::concat(&parts)? } else { crate::pcap::merge_by_time(&parts)? };
    drop(pcaps);
    let pcap = crate::pcap::PcapView::parse(&merged)?;
    let opts = Options { tls_stripped: opts.tls_stripped || inputs.iter().any(|a| a.has(F_TLS_STRIPPED)), ..opts.clone() };
    Ok((compress(&pcap, &opts)?, pcap.len()))
}

/// Map an archive file into memory for `Archive::open`, so that only the
/// parts a read touches (directory, flow index, the blocks a filter selects)
/// are read from disk. The file must not be modified while mapped:
/// archives are never changed in place, but a concurrent overwrite would
/// make reads fail or return garbage.
pub fn map_file(path: &std::path::Path) -> Result<memmap2::Mmap> {
    let f = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    // SAFETY: see above; the mapping is read-only.
    unsafe { memmap2::Mmap::map(&f) }.with_context(|| format!("mapping {}", path.display()))
}

/// What the start of the directory says about the whole capture: enough to
/// rule an archive out of a search without reading anything else.
#[derive(Clone, Debug, Default)]
pub struct Summary {
    /// Earliest and latest packet time, ns since the epoch (0, 0 if empty).
    pub start_ns: u64,
    pub end_ns: u64,
    /// Every IP address in the capture, if the archive has a filter.
    pub addr_filter: Option<AddrFilter>,
}

impl Summary {
    /// Whether all, none or some packets of the capture can match `e`, by
    /// time span and address filter alone.
    pub fn matches(&self, e: &Expr) -> Match {
        let may = |ip| self.addr_filter.as_ref().is_none_or(|f| f.may_contain_ip(ip));
        e.matches_summary(&may, Some((self.start_ns, self.end_ns)))
    }
}

/// Earliest timestamp, span (both in file units) and address filter (its
/// encoded length, 0 = none, then the filter) at the start of the directory.
fn read_dir_summary(r: &mut Reader, unit: u64) -> Result<Summary> {
    let start = r.uvarint()?;
    let end = start.checked_add(r.uvarint()?).context("corrupt time span")?;
    let n = r.usize()?;
    let addr_filter = if n == 0 {
        None
    } else {
        let mut b = Reader::new(r.bytes(n)?);
        let f = AddrFilter::decode(&mut b)?;
        ensure!(b.is_empty(), "corrupt address filter");
        Some(f)
    };
    Ok(Summary { start_ns: to_ns(start, unit), end_ns: to_ns(end, unit), addr_filter })
}

/// Read only the summary of an archive file: the head, the footer and the
/// start of the directory, without reading the rest. This is what
/// `pzip search` uses to check many archives quickly.
pub fn read_summary(f: &mut (impl std::io::Read + std::io::Seek)) -> Result<Summary> {
    use std::io::SeekFrom;
    let mut head = [0u8; HEAD_LEN];
    f.seek(SeekFrom::Start(0))?;
    f.read_exact(&mut head).context("not a pzip archive")?;
    ensure!(&head[..4] == MAGIC, "not a pzip archive");
    ensure!(head[4] == VERSION, "unsupported pzip version {}", head[4]);
    let format = Format::parse(&head[9..])?;
    let len = f.seek(SeekFrom::End(0))?;
    ensure!(len >= (HEAD_LEN + FOOTER_LEN) as u64, "truncated pzip archive");
    let mut foot = [0u8; FOOTER_LEN];
    f.seek(SeekFrom::End(-(FOOTER_LEN as i64)))?;
    f.read_exact(&mut foot)?;
    ensure!(&foot[8..] == MAGIC, "truncated pzip archive (missing footer)");
    let dir_off = u64::from_le_bytes(foot[..8].try_into().unwrap());
    let dir_end = len - FOOTER_LEN as u64;
    ensure!(dir_off >= HEAD_LEN as u64 && dir_off <= dir_end, "corrupt directory offset");
    // Three varints (at most 30 bytes), then exactly the filter.
    f.seek(SeekFrom::Start(dir_off))?;
    let mut buf = vec![0u8; (dir_end - dir_off).min(30) as usize];
    f.read_exact(&mut buf)?;
    let mut r = Reader::new(&buf);
    let (_, _, n) = (r.uvarint()?, r.uvarint()?, r.usize()?);
    let used = buf.len() - r.rest().len();
    ensure!(dir_off + (used + n) as u64 <= dir_end, "corrupt address filter");
    let mut dir = vec![0u8; used + n];
    f.seek(SeekFrom::Start(dir_off))?;
    f.read_exact(&mut dir)?;
    read_dir_summary(&mut Reader::new(&dir), format.ts_unit())
}

pub fn ts_string(ts: u64, unit: u64) -> String {
    let digits = if unit == 1_000_000_000 { 9 } else { 6 };
    format!("{}.{:0digits$}", ts / unit, ts % unit)
}
