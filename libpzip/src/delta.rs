//! Reversible, in-place, fixed-width header transforms.
//!
//! Within each flow, every direction keeps the last values of a few header
//! fields, and each field is replaced by its difference from a prediction:
//! - IP total length / IPv6 payload length and UDP length: swapped with 0
//!   when they equal what the captured bytes imply.
//! - TCP seq: previous seq + bytes consumed; for the first segment of a
//!   direction, the last ack the peer sent.
//! - TCP ack: its rank among the ends of the peer's latest segments (as a
//!   difference from the previous ack), so acks that lag the data by a few
//!   segments, as in captures near the sender, cost as little as acks of
//!   the latest one. Any other value is still a small difference.
//! - TCP window: the previous window.
//! - TCP timestamps option: TSval from the previous TSval, advanced by the
//!   elapsed capture time at the rate the direction's clock has ticked so
//!   far; TSecr from the peer's last TSval (which it echoes).
//! - SACK blocks: the left edge from the ack, the right edge from the left.
//! - IPv4 id: the previous id.
//! - MAC addresses: XOR with the previous frame's, or the peer's swapped.
//!
//! Each prediction can be turned off (`DeltaCoding`); the archive records
//! which were applied.
//!
//! Most of the resulting fields are small constants, which the codecs
//! compress very well. The transform only touches bytes that `dissect`
//! ignores (or, for the length fields, reads the same way before and after),
//! so the decoder can dissect the transformed packet and obtain the same
//! offsets.
//!
//! `addr_encode` additionally drops IP addresses and ports, which the flow
//! index already holds, keeping only the packet's direction.

use crate::dissect::Dissection;
use crate::flow::FlowKey;
use anyhow::{Result, bail, ensure};
use std::collections::HashMap;
use std::fmt;

/// Which predictions the delta transform applies, as a set of named
/// features. Written as `+`-separated names (`seq+ack+win`), `all` or `none`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DeltaCoding(pub u16);

impl DeltaCoding {
    pub const MAC: DeltaCoding = DeltaCoding(1 << 0);
    pub const IPID: DeltaCoding = DeltaCoding(1 << 1);
    pub const SEQ: DeltaCoding = DeltaCoding(1 << 2);
    pub const ACK: DeltaCoding = DeltaCoding(1 << 3);
    pub const ACK_RANK: DeltaCoding = DeltaCoding(1 << 4);
    pub const WIN: DeltaCoding = DeltaCoding(1 << 5);
    pub const TS: DeltaCoding = DeltaCoding(1 << 6);
    pub const TS_CLOCK: DeltaCoding = DeltaCoding(1 << 7);
    pub const SACK: DeltaCoding = DeltaCoding(1 << 8);
    pub const LEN: DeltaCoding = DeltaCoding(1 << 9);
    pub const ROLES: DeltaCoding = DeltaCoding(1 << 10);
    pub const NONE: DeltaCoding = DeltaCoding(0);
    pub const ALL: DeltaCoding = DeltaCoding((1 << 11) - 1);
    /// What format v5 applied.
    pub const V5: DeltaCoding = DeltaCoding(Self::MAC.0 | Self::IPID.0 | Self::SEQ.0 | Self::ACK.0 | Self::TS.0);

    /// Name and meaning of every feature, in bit order.
    pub const FEATURES: [(&'static str, DeltaCoding, &'static str); 11] = [
        ("mac", Self::MAC, "MAC addresses: XOR with the previous frame's, or the peer's swapped"),
        ("ipid", Self::IPID, "IPv4 id: difference from the previous id"),
        ("seq", Self::SEQ, "TCP seq: difference from the previous seq plus the bytes sent"),
        ("ack", Self::ACK, "TCP ack: difference from the previous ack"),
        ("ack-rank", Self::ACK_RANK, "TCP ack: rank among the peer's latest segment ends (replaces ack)"),
        ("win", Self::WIN, "TCP window: difference from the previous window"),
        ("ts", Self::TS, "TCP timestamps: TSval from the previous TSval, TSecr from the peer's TSval"),
        ("ts-clock", Self::TS_CLOCK, "TSval: advanced by the elapsed time at the sender's clock rate"),
        ("sack", Self::SACK, "SACK blocks: left edge from the ack, right edge from the left"),
        ("len", Self::LEN, "IP and UDP lengths: swapped with 0 when they equal the captured length"),
        ("roles", Self::ROLES, "flow index: endpoints in the roles of the flow's first packet"),
    ];

    pub fn has(self, f: DeltaCoding) -> bool {
        self.0 & f.0 == f.0
    }

    pub fn with(self, f: DeltaCoding) -> DeltaCoding {
        DeltaCoding(self.0 | f.0)
    }

    pub fn without(self, f: DeltaCoding) -> DeltaCoding {
        DeltaCoding(self.0 & !f.0)
    }

    /// Whether any per-packet prediction is on (everything but `roles`).
    pub fn per_packet(self) -> bool {
        self.without(Self::ROLES) != Self::NONE
    }

    pub fn parse(s: &str) -> Result<DeltaCoding> {
        match s {
            "all" => return Ok(Self::ALL),
            "none" => return Ok(Self::NONE),
            _ => {}
        }
        s.split('+').try_fold(Self::NONE, |acc, name| match Self::FEATURES.iter().find(|f| f.0 == name) {
            Some(&(_, f, _)) => Ok(acc.with(f)),
            None => {
                let names: Vec<&str> = Self::FEATURES.iter().map(|f| f.0).collect();
                bail!("unknown delta coding '{name}' (use all, none, or names joined by '+': {})", names.join(", "))
            }
        })
    }
}

impl serde::Serialize for DeltaCoding {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl fmt::Display for DeltaCoding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ALL => f.write_str("all"),
            Self::NONE => f.write_str("none"),
            c => {
                let names: Vec<&str> = Self::FEATURES.iter().filter(|x| c.has(x.1)).map(|x| x.0).collect();
                f.write_str(&names.join("+"))
            }
        }
    }
}

/// Segment ends a direction remembers as candidates for the peer's ack.
const ENDS: usize = 4;

#[derive(Default)]
struct DirState {
    /// A TCP segment was seen in this direction.
    tcp: bool,
    next_seq: u32,
    ack: u32,
    /// `next_seq` after each of the latest segments that moved it, most
    /// recent first; the first `nends` are valid.
    ends: [u32; ENDS],
    nends: usize,
    win: u16,
    ipid: u16,
    tsval: Option<u32>,
    tsecr: Option<u32>,
    /// Capture time of the last TSval, and the direction's first TSval with
    /// its capture time: the baseline of its clock rate.
    ts_time: u64,
    ts_base: Option<(u32, u64)>,
    /// Destination and source MAC of the previous frame.
    mac: Option<[u8; 12]>,
}

pub struct DeltaCtx {
    state: HashMap<FlowKey, [DirState; 2]>,
    coding: DeltaCoding,
    /// Each flow's packets arrive back to back (flow-sorted blocks): only
    /// the current flow's state is kept.
    contiguous: bool,
    /// Time units in 20 ms: the shortest baseline a TSval clock rate is
    /// estimated from.
    min_base: u64,
}

fn rd32(d: &[u8], o: usize) -> u32 {
    u32::from_be_bytes(d[o..o + 4].try_into().unwrap())
}

fn rd16(d: &[u8], o: usize) -> u16 {
    u16::from_be_bytes(d[o..o + 2].try_into().unwrap())
}

/// Replace the u32 at `o` by its difference from `pred` (or undo that);
/// returns the original value.
fn code32(d: &mut [u8], o: usize, pred: u32, decode: bool) -> u32 {
    let v = rd32(d, o);
    let (out, actual) = if decode {
        let a = v.wrapping_add(pred);
        (a, a)
    } else {
        (v.wrapping_sub(pred), v)
    };
    d[o..o + 4].copy_from_slice(&out.to_be_bytes());
    actual
}

/// Swap the u16 length field at `o` with 0 if it equals `len`, the length
/// the captured bytes imply. The lax parsers read 0 as "the captured length",
/// so the swap does not change the dissection; it is its own inverse.
fn swap_len(d: &mut [u8], o: usize, len: usize) {
    if o + 2 > d.len() || len > 0xffff {
        return;
    }
    let v = rd16(d, o) as usize;
    let x = if v == len { 0 } else if v == 0 { len } else { v };
    d[o..o + 2].copy_from_slice(&(x as u16).to_be_bytes());
}

impl DeltaCtx {
    /// `unit`: time units per second of the capture times given to
    /// `encode` and `decode`; `coding`: the predictions to apply.
    pub fn new(unit: u64, coding: DeltaCoding) -> DeltaCtx {
        DeltaCtx { state: HashMap::new(), coding, contiguous: false, min_base: unit / 50 }
    }

    /// Promise that all packets of a flow come in one run, as in a
    /// flow-sorted block. State is then dropped when the flow changes, which
    /// gives the same output with memory for one flow instead of all of them.
    pub fn contiguous_flows(mut self, on: bool) -> DeltaCtx {
        self.contiguous = on;
        self
    }

    /// `t`: the packet's capture time.
    pub fn encode(&mut self, d: &mut [u8], dis: &Dissection, t: u64) {
        self.apply(d, dis, t, false);
    }

    pub fn decode(&mut self, d: &mut [u8], dis: &Dissection, t: u64) {
        self.apply(d, dis, t, true);
    }

    fn apply(&mut self, d: &mut [u8], dis: &Dissection, t: u64, decode: bool) {
        let Some(key) = dis.key else { return };
        let c = self.coding;
        if c.has(DeltaCoding::LEN) {
            if let Some(ip) = &dis.ip4_hdr {
                swap_len(d, ip.start + 2, d.len() - ip.start);
            } else if let Some(a) = dis.addr_off.filter(|_| key.v6) {
                // The payload length is 4 bytes into the header, the source address 8.
                swap_len(d, a - 4, d.len().saturating_sub(a + 32));
            }
            if dis.tcp.is_none()
                && key.proto == 17
                && let Some(u) = dis.port_off
                && dis.payload.end >= u + 8
            {
                swap_len(d, u + 4, dis.payload.end - u);
            }
        }
        // State follows the real values whether or not a field is coded, so
        // the predictions of the other fields stay the same.
        if self.contiguous && !self.state.is_empty() && !self.state.contains_key(&key) {
            self.state.clear();
        }
        let [s0, s1] = self.state.entry(key).or_default();
        let (st, peer) = if dis.dir == 0 { (s0, s1) } else { (s1, s0) };
        if c.has(DeltaCoding::MAC)
            && let Some(o) = dis.mac_off.filter(|&o| o + 12 <= d.len())
        {
            let mac = &mut d[o..o + 12];
            // The peer's frames carry the same two addresses, swapped.
            let swap = |m: [u8; 12]| {
                let mut s = [0u8; 12];
                s[..6].copy_from_slice(&m[6..]);
                s[6..].copy_from_slice(&m[..6]);
                s
            };
            let pred = st.mac.or(peer.mac.map(swap)).unwrap_or_default();
            let orig: [u8; 12] = mac.try_into().unwrap();
            mac.iter_mut().zip(pred).for_each(|(b, p)| *b ^= p);
            st.mac = Some(if decode { mac.try_into().unwrap() } else { orig });
        }
        if c.has(DeltaCoding::IPID)
            && let Some(o) = dis.ipid_off.filter(|&o| o + 2 <= d.len())
        {
            let v = rd16(d, o);
            let (out, actual) = if decode {
                let a = v.wrapping_add(st.ipid);
                (a, a)
            } else {
                (v.wrapping_sub(st.ipid), v)
            };
            st.ipid = actual;
            d[o..o + 2].copy_from_slice(&out.to_be_bytes());
        }
        let Some(tcp) = dis.tcp else { return };
        let o = tcp.seq_off;
        if o + 8 > d.len() {
            return;
        }
        let pred = match (st.tcp, peer.tcp) {
            (true, _) => st.next_seq,
            (false, true) => peer.ack,
            _ => 0,
        };
        let seq = if c.has(DeltaCoding::SEQ) { code32(d, o, pred, decode) } else { rd32(d, o) };
        let syn_fin = (tcp.flags & 0x02 != 0) as u32 + (tcp.flags & 0x01 != 0) as u32;
        st.next_seq = seq.wrapping_add(dis.payload_len).wrapping_add(syn_fin);
        if st.nends == 0 || st.ends[0] != st.next_seq {
            st.ends.copy_within(0..ENDS - 1, 1);
            st.ends[0] = st.next_seq;
            st.nends = (st.nends + 1).min(ENDS);
        }
        st.ack = if c.has(DeltaCoding::ACK_RANK) {
            let mut cands = [0u32; ENDS];
            for (c, e) in cands.iter_mut().zip(&peer.ends[..peer.nends]) {
                *c = e.wrapping_sub(st.ack);
            }
            let cands = &cands[..peer.nends];
            let v = rd32(d, o + 4);
            let ack = if decode { rank_decode(v, cands).wrapping_add(st.ack) } else { v };
            let out = if decode { ack } else { rank_encode(ack.wrapping_sub(st.ack), cands) };
            d[o + 4..o + 8].copy_from_slice(&out.to_be_bytes());
            ack
        } else if c.has(DeltaCoding::ACK) {
            code32(d, o + 4, st.ack, decode)
        } else {
            rd32(d, o + 4)
        };
        st.tcp = true;
        if c.has(DeltaCoding::WIN) && o + 12 <= d.len() {
            let v = rd16(d, o + 10);
            let win = if decode { v.wrapping_add(st.win) } else { v };
            let out = if decode { win } else { win.wrapping_sub(st.win) };
            d[o + 10..o + 12].copy_from_slice(&out.to_be_bytes());
            st.win = win;
        }

        if let Some(to) = tcp.ts_off.filter(|&to| to + 8 <= d.len()) {
            // The peer echoes our TSval, so its last TSecr is a good first guess.
            let pred = match (st.tsval, st.ts_base) {
                (Some(last), Some((bv, bt))) if c.has(DeltaCoding::TS_CLOCK) => {
                    // Advance by the elapsed capture time at the rate the
                    // direction's clock has ticked since its first TSval.
                    let (dv, dt) = (last.wrapping_sub(bv) as i32 as i128, st.ts_time.saturating_sub(bt) as i128);
                    if dt >= self.min_base.max(1) as i128 && dv >= 0 {
                        let el = t as i128 - st.ts_time as i128;
                        last.wrapping_add((2 * el * dv + dt).div_euclid(2 * dt) as i64 as u32)
                    } else {
                        last
                    }
                }
                (last, _) => last.or(peer.tsecr).unwrap_or(0),
            };
            let v = if c.has(DeltaCoding::TS) || c.has(DeltaCoding::TS_CLOCK) { code32(d, to, pred, decode) } else { rd32(d, to) };
            st.ts_base = st.ts_base.or(Some((v, t)));
            (st.tsval, st.ts_time) = (Some(v), t);
            let pred = peer.tsval.or(st.tsecr).unwrap_or(0);
            st.tsecr = Some(if c.has(DeltaCoding::TS) { code32(d, to + 4, pred, decode) } else { rd32(d, to + 4) });
        }
        if c.has(DeltaCoding::SACK)
            && let Some((so, n)) = tcp.sack
        {
            let len = d.len();
            for l in (0..n as usize).map(|i| so + 8 * i).take_while(|&l| l + 8 <= len) {
                let left = code32(d, l, st.ack, decode);
                code32(d, l + 4, left, decode);
            }
        }
    }
}

/// Replace the IP addresses and TCP/UDP ports, which the flow index holds,
/// by zeros, except the first address byte, which becomes the direction.
/// Apply after `DeltaCtx::encode`; the decoder needs the flow key (see
/// `addr_decode`).
pub fn addr_encode(d: &mut [u8], dis: &Dissection) {
    let (Some(key), Some(o)) = (dis.key, dis.addr_off) else { return };
    let w = if key.v6 { 16 } else { 4 };
    if o + 2 * w > d.len() {
        return;
    }
    d[o..o + 2 * w].fill(0);
    d[o] = dis.dir;
    if let Some(p) = dis.port_off.filter(|&p| p + 4 <= d.len()) {
        d[p..p + 4].fill(0);
    }
}

/// Undo `addr_encode` for a packet of the flow with key `key`, and complete
/// the dissection of the transformed packet with the real key and direction.
pub fn addr_decode(d: &mut [u8], dis: &mut Dissection, key: Option<FlowKey>) -> Result<()> {
    let (Some(k), Some(o)) = (dis.key, dis.addr_off) else { return Ok(()) };
    let Some(key) = key.filter(|key| key.v6 == k.v6 && key.proto == k.proto) else {
        anyhow::bail!("corrupt packet: flow does not match its flow id");
    };
    let w = if key.v6 { 16 } else { 4 };
    if o + 2 * w > d.len() {
        return Ok(());
    }
    let dir = d[o];
    ensure!(dir <= 1, "corrupt packet direction");
    let ((src, sp), (dst, dp)) = if dir == 0 { ((key.a, key.pa), (key.b, key.pb)) } else { ((key.b, key.pb), (key.a, key.pa)) };
    d[o..o + w].copy_from_slice(&src[..w]);
    d[o + w..o + 2 * w].copy_from_slice(&dst[..w]);
    if let Some(p) = dis.port_off.filter(|&p| p + 4 <= d.len()) {
        d[p..p + 2].copy_from_slice(&sp.to_be_bytes());
        d[p + 2..p + 4].copy_from_slice(&dp.to_be_bytes());
    }
    (dis.key, dis.dir) = (Some(key), dir);
    Ok(())
}

/// The packet's source and destination address, as in `FlowKey`.
fn packet_addrs(d: &[u8], o: usize, w: usize) -> ([u8; 16], [u8; 16]) {
    let (mut src, mut dst) = ([0u8; 16], [0u8; 16]);
    src[..w].copy_from_slice(&d[o..o + w]);
    dst[..w].copy_from_slice(&d[o + w..o + 2 * w]);
    (src, dst)
}

/// Like `addr_encode`, for an index without addresses (`NO_INDEX_ADDRS`):
/// only the TCP/UDP ports, which the index still holds, are zeroed. The
/// addresses stay, and their order gives the packet's direction. Packets
/// whose two addresses are equal keep their ports.
pub fn port_encode(d: &mut [u8], dis: &Dissection) {
    let (Some(key), Some(o), Some(p)) = (dis.key, dis.addr_off, dis.port_off) else { return };
    let w = if key.v6 { 16 } else { 4 };
    if o + 2 * w > d.len() || p + 4 > d.len() || d[o..o + w] == d[o + w..o + 2 * w] {
        return;
    }
    d[p..p + 4].fill(0);
}

/// Undo `port_encode` with the flow's key from the index (addresses zero),
/// and complete the dissection with the real key and direction.
pub fn port_decode(d: &mut [u8], dis: &mut Dissection, key: Option<FlowKey>) -> Result<()> {
    let (Some(k), Some(o), Some(p)) = (dis.key, dis.addr_off, dis.port_off) else { return Ok(()) };
    let Some(key) = key.filter(|key| key.v6 == k.v6 && key.proto == k.proto) else {
        anyhow::bail!("corrupt packet: flow does not match its flow id");
    };
    let w = if key.v6 { 16 } else { 4 };
    if o + 2 * w > d.len() || p + 4 > d.len() || d[o..o + w] == d[o + w..o + 2 * w] {
        return Ok(());
    }
    let (src, dst) = packet_addrs(d, o, w);
    // The key's endpoint `a` is the smaller one; with distinct addresses the
    // addresses alone decide which one that is.
    let (sp, dp) = if src < dst { (key.pa, key.pb) } else { (key.pb, key.pa) };
    d[p..p + 2].copy_from_slice(&sp.to_be_bytes());
    d[p + 2..p + 4].copy_from_slice(&dp.to_be_bytes());
    let (real, dir) = FlowKey::new(key.v6, key.proto, src, sp, dst, dp);
    ensure!((real.pa, real.pb) == (key.pa, key.pb), "corrupt packet: ports do not match the flow index");
    (dis.key, dis.dir) = (Some(real), dir);
    Ok(())
}

fn ones_sum(mut sum: u64, data: &[u8]) -> u64 {
    let (words, rest) = data.as_chunks::<2>();
    for w in words {
        sum += u16::from_be_bytes(*w) as u64;
    }
    if let [b] = rest {
        sum += (*b as u64) << 8;
    }
    sum
}

fn fold(mut sum: u64) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Checksum of `d[start..end]` as if the 2-byte field at `field` were zero.
/// `field - start` must be even.
fn sum_without(init: u64, d: &[u8], start: usize, field: usize, end: usize) -> u64 {
    ones_sum(ones_sum(init, &d[start..field]), &d[field + 2..end])
}

/// Bijection on u32 that maps the given candidate values to 0, 1, ... and
/// every other value to the remaining codes in order. Valid checksums (and
/// offload placeholders) and predicted acks thus become small constants that
/// the codecs compress away, while any other value is still stored exactly.
/// On u16 values with u16 candidates it is a bijection on u16. At most 8
/// candidates.
fn rank_encode(v: u32, cands: &[u32]) -> u32 {
    let (uniq, n) = distinct(cands);
    let uniq = &uniq[..n];
    match uniq.iter().position(|&c| c == v) {
        Some(j) => j as u32,
        None => v - uniq.iter().filter(|&&c| c < v).count() as u32 + n as u32,
    }
}

fn rank_decode(x: u32, cands: &[u32]) -> u32 {
    let (mut uniq, n) = distinct(cands);
    if (x as usize) < n {
        return uniq[x as usize];
    }
    let uniq = &mut uniq[..n];
    uniq.sort_unstable();
    let mut v = x - n as u32;
    for &c in uniq.iter() {
        if c <= v {
            v += 1;
        }
    }
    v
}

/// The distinct values of `cands`, in order of first appearance.
fn distinct(cands: &[u32]) -> ([u32; 8], usize) {
    let (mut uniq, mut n) = ([0u32; 8], 0);
    for &c in cands {
        if !uniq[..n].contains(&c) {
            uniq[n] = c;
            n += 1;
        }
    }
    (uniq, n)
}

/// A checksum field's offset and its predicted values, most likely first.
type Candidates<const N: usize> = Option<(usize, [u32; N])>;

/// Candidate values for the IPv4 header checksum and the L4 checksum, computed
/// from everything except the checksum fields themselves.
fn checksum_candidates(d: &[u8], dis: &Dissection) -> (Candidates<1>, Candidates<2>) {
    let ip = dis.ip4_hdr.clone().map(|ip| (ip.start + 10, [fold(sum_without(0, d, ip.start, ip.start + 10, ip.end)) as u32]));
    let l4 = match (dis.l4_csum, dis.key) {
        (Some(l4), Some(key)) => {
            let w = if key.v6 { 16 } else { 4 };
            let (src, dst) = if dis.dir == 0 { (&key.a, &key.b) } else { (&key.b, &key.a) };
            let len = (l4.end - l4.start) as u64;
            let mut pseudo = ones_sum(ones_sum(0, &src[..w]), &dst[..w]);
            pseudo += key.proto as u64 + (len >> 16) + (len & 0xffff);
            let full = fold(sum_without(pseudo, d, l4.start, l4.csum_off, l4.end));
            // CHECKSUM_PARTIAL (offload): the field holds the folded pseudo-header sum.
            let partial = !fold(pseudo);
            Some((l4.csum_off, [full as u32, partial as u32]))
        }
        _ => None,
    };
    (ip, l4)
}

/// Replace the IPv4 header and TCP/UDP checksums by their rank among the
/// predicted values (see `rank_encode`): 0 for a valid checksum, 1 for an
/// offload placeholder. Apply before `DeltaCtx::encode`; the inverse
/// `checksum_decode` after `DeltaCtx::decode`.
pub fn checksum_encode(d: &mut [u8], dis: &Dissection) {
    let (ip, l4) = checksum_candidates(d, dis);
    if let Some((o, c)) = ip {
        let v = rank_encode(rd16(d, o) as u32, &c) as u16;
        d[o..o + 2].copy_from_slice(&v.to_be_bytes());
    }
    if let Some((o, c)) = l4 {
        let v = rank_encode(rd16(d, o) as u32, &c) as u16;
        d[o..o + 2].copy_from_slice(&v.to_be_bytes());
    }
}

pub fn checksum_decode(d: &mut [u8], dis: &Dissection) {
    let (ip, l4) = checksum_candidates(d, dis);
    if let Some((o, c)) = ip {
        let v = rank_decode(rd16(d, o) as u32, &c) as u16;
        d[o..o + 2].copy_from_slice(&v.to_be_bytes());
    }
    if let Some((o, c)) = l4 {
        let v = rank_decode(rd16(d, o) as u32, &c) as u16;
        d[o..o + 2].copy_from_slice(&v.to_be_bytes());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rank_code_is_a_bijection_on_u16() {
        for cands in [vec![0u32, 1], vec![5, 5], vec![65535, 0], vec![1000, 7], vec![42]] {
            let mut seen = vec![false; 65536];
            for v in 0..=u16::MAX as u32 {
                let x = rank_encode(v, &cands);
                assert!(x <= u16::MAX as u32 && !seen[x as usize], "collision or overflow for {cands:?}");
                seen[x as usize] = true;
                assert_eq!(rank_decode(x, &cands), v);
            }
            assert_eq!(rank_encode(cands[0], &cands), 0);
        }
    }

    #[test]
    fn rank_code_round_trips_on_u32() {
        for cands in [vec![], vec![1460u32, 2920, 0, u32::MAX], vec![u32::MAX, u32::MAX - 1, 3], vec![7, 7, 7]] {
            // Values around every candidate, zero and the top of the range.
            let near = |c: u32| (0..8u32).flat_map(move |k| [c.wrapping_add(k), c.wrapping_sub(k)]);
            let vals: Vec<u32> = cands.iter().copied().chain([0, u32::MAX, 1 << 31]).flat_map(near).collect();
            let mut codes = std::collections::HashMap::new();
            for &v in &vals {
                let x = rank_encode(v, &cands);
                assert_eq!(rank_decode(x, &cands), v, "{cands:?}");
                assert!(*codes.entry(x).or_insert(v) == v, "collision for {cands:?}");
            }
            if let Some(&c) = cands.first() {
                assert_eq!(rank_encode(c, &cands), 0);
            }
        }
    }

    #[test]
    fn delta_coding_names() {
        assert_eq!(DeltaCoding::parse("all").unwrap(), DeltaCoding::ALL);
        assert_eq!(DeltaCoding::parse("none").unwrap(), DeltaCoding::NONE);
        let c = DeltaCoding::parse("seq+ack+win").unwrap();
        assert_eq!(c, DeltaCoding::SEQ.with(DeltaCoding::ACK).with(DeltaCoding::WIN));
        assert_eq!(c.to_string(), "seq+ack+win");
        assert_eq!(DeltaCoding::V5.to_string(), "mac+ipid+seq+ack+ts");
        for &(name, f, _) in &DeltaCoding::FEATURES {
            assert_eq!(DeltaCoding::parse(name).unwrap(), f);
            assert_eq!(DeltaCoding::parse(&DeltaCoding::ALL.without(f).to_string()).unwrap(), DeltaCoding::ALL.without(f));
        }
        assert!(DeltaCoding::ROLES.has(DeltaCoding::ROLES) && !DeltaCoding::ROLES.per_packet());
        for bad in ["", "seq+", "seq+foo", "ALL", "seq,ack"] {
            assert!(DeltaCoding::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn length_swap_is_an_involution() {
        for (v, len) in [(60u16, 60usize), (0, 60), (46, 60), (0, 0), (5, 70_000)] {
            let mut d = v.to_be_bytes().to_vec();
            swap_len(&mut d, 0, len);
            if v as usize == len && len > 0 {
                assert_eq!(d, [0, 0]);
            }
            swap_len(&mut d, 0, len);
            assert_eq!(d, v.to_be_bytes());
        }
    }
}
