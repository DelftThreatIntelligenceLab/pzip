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
//! - TCP timestamps option: TSval from the previous TSval; TSecr from the
//!   peer's last TSval (which it echoes).
//! - TCP SACK blocks: the left edge from the ack, the right edge from the
//!   left.
//! - IPv4 id: the previous id.
//! - MAC addresses: XOR with the previous frame's, or the peer's swapped.
//!
//! Format v7 always applies all of them (FORMAT.md §7.2).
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
use anyhow::{Result, ensure};
use std::collections::HashMap;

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
    /// Destination and source MAC of the previous frame.
    mac: Option<[u8; 12]>,
}

/// Per-direction header predictions within flows. Every block is sorted by
/// flow, so each flow's packets arrive back to back and only the current
/// flow's state is kept.
#[derive(Default)]
pub struct DeltaCtx {
    state: HashMap<FlowKey, [DirState; 2]>,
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
    let x = if v == len {
        0
    } else if v == 0 {
        len
    } else {
        v
    };
    d[o..o + 2].copy_from_slice(&(x as u16).to_be_bytes());
}

impl DeltaCtx {
    pub fn new() -> DeltaCtx {
        DeltaCtx::default()
    }

    pub fn encode(&mut self, d: &mut [u8], dis: &Dissection) {
        self.apply(d, dis, false);
    }

    pub fn decode(&mut self, d: &mut [u8], dis: &Dissection) {
        self.apply(d, dis, true);
    }

    fn apply(&mut self, d: &mut [u8], dis: &Dissection, decode: bool) {
        let Some(key) = dis.key else { return };
        // Length fields.
        {
            if let Some(ip) = &dis.ip4_hdr {
                swap_len(d, ip.start + 2, d.len() - ip.start);
            } else if let Some(a) = dis.addr_off.filter(|_| key.v6) {
                // The payload length is 4 bytes into the header, the source address 8.
                swap_len(d, a - 4, d.len().saturating_sub(a + 32));
            }
            // Not for a truncated header (`partial_l4`).
            if dis.tcp.is_none()
                && !dis.partial_l4
                && key.proto == 17
                && let Some(u) = dis.port_off
                && dis.payload.end >= u + 8
            {
                swap_len(d, u + 4, dis.payload.end - u);
            }
        }
        // A new flow: the previous one's packets are done.
        if !self.state.is_empty() && !self.state.contains_key(&key) {
            self.state.clear();
        }
        let [s0, s1] = self.state.entry(key).or_default();
        let (st, peer) = if dis.dir == 0 { (s0, s1) } else { (s1, s0) };
        if let Some(o) = dis.mac_off.filter(|&o| o + 12 <= d.len()) {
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
            st.mac = Some(if decode {
                mac.try_into().unwrap()
            } else {
                orig
            });
        }
        if let Some(o) = dis.ipid_off.filter(|&o| o + 2 <= d.len()) {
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
        let seq = code32(d, o, pred, decode);
        let syn_fin = (tcp.flags & 0x02 != 0) as u32 + (tcp.flags & 0x01 != 0) as u32;
        st.next_seq = seq.wrapping_add(dis.payload_len).wrapping_add(syn_fin);
        if st.nends == 0 || st.ends[0] != st.next_seq {
            st.ends.copy_within(0..ENDS - 1, 1);
            st.ends[0] = st.next_seq;
            st.nends = (st.nends + 1).min(ENDS);
        }
        st.ack = {
            let mut cands = [0u32; ENDS];
            for (c, e) in cands.iter_mut().zip(&peer.ends[..peer.nends]) {
                *c = e.wrapping_sub(st.ack);
            }
            let cands = &cands[..peer.nends];
            let v = rd32(d, o + 4);
            let ack = if decode {
                rank_decode(v, cands).wrapping_add(st.ack)
            } else {
                v
            };
            let out = if decode {
                ack
            } else {
                rank_encode(ack.wrapping_sub(st.ack), cands)
            };
            d[o + 4..o + 8].copy_from_slice(&out.to_be_bytes());
            ack
        };
        st.tcp = true;
        if o + 12 <= d.len() {
            let v = rd16(d, o + 10);
            let win = if decode { v.wrapping_add(st.win) } else { v };
            let out = if decode {
                win
            } else {
                win.wrapping_sub(st.win)
            };
            d[o + 10..o + 12].copy_from_slice(&out.to_be_bytes());
            st.win = win;
        }

        if let Some(to) = tcp.ts_off.filter(|&to| to + 8 <= d.len()) {
            // The previous TSval; for a direction's first, the peer's last
            // TSecr, which echoes it.
            let pred = st.tsval.or(peer.tsecr).unwrap_or(0);
            st.tsval = Some(code32(d, to, pred, decode));
            let pred = peer.tsval.or(st.tsecr).unwrap_or(0);
            st.tsecr = Some(code32(d, to + 4, pred, decode));
        }
        if let Some((so, n)) = tcp.sack {
            let len = d.len();
            for l in (0..n as usize)
                .map(|i| so + 8 * i)
                .take_while(|&l| l + 8 <= len)
            {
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
    let (Some(key), Some(o)) = (dis.key, dis.addr_off) else {
        return;
    };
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
    let (Some(k), Some(o)) = (dis.key, dis.addr_off) else {
        return Ok(());
    };
    let Some(key) = key.filter(|key| key.v6 == k.v6 && key.proto == k.proto) else {
        anyhow::bail!("corrupt packet: flow does not match its flow id");
    };
    let w = if key.v6 { 16 } else { 4 };
    if o + 2 * w > d.len() {
        return Ok(());
    }
    let dir = d[o];
    ensure!(dir <= 1, "corrupt packet direction");
    let ((src, sp), (dst, dp)) = if dir == 0 {
        ((key.a, key.pa), (key.b, key.pb))
    } else {
        ((key.b, key.pb), (key.a, key.pa))
    };
    d[o..o + w].copy_from_slice(&src[..w]);
    d[o + w..o + 2 * w].copy_from_slice(&dst[..w]);
    if let Some(p) = dis.port_off.filter(|&p| p + 4 <= d.len()) {
        d[p..p + 2].copy_from_slice(&sp.to_be_bytes());
        d[p + 2..p + 4].copy_from_slice(&dp.to_be_bytes());
    }
    // A packet without ports (a later IP fragment) may be indexed with the
    // ports of its first fragment (`FRAG_FLOWS`); the encoder keyed it
    // without them, so its per-flow state does too.
    let key = if dis.port_off.is_none() && key.has_ports() {
        FlowKey {
            pa: 0,
            pb: 0,
            ..key
        }
    } else {
        key
    };
    (dis.key, dis.dir) = (Some(key), dir);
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
    let ip = dis.ip4_hdr.clone().map(|ip| {
        (
            ip.start + 10,
            [fold(sum_without(0, d, ip.start, ip.start + 10, ip.end)) as u32],
        )
    });
    let l4 = match (dis.l4_csum, dis.key) {
        (Some(l4), Some(key)) => {
            let w = if key.v6 { 16 } else { 4 };
            let (src, dst) = if dis.dir == 0 {
                (&key.a, &key.b)
            } else {
                (&key.b, &key.a)
            };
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
        for cands in [
            vec![0u32, 1],
            vec![5, 5],
            vec![65535, 0],
            vec![1000, 7],
            vec![42],
        ] {
            let mut seen = vec![false; 65536];
            for v in 0..=u16::MAX as u32 {
                let x = rank_encode(v, &cands);
                assert!(
                    x <= u16::MAX as u32 && !seen[x as usize],
                    "collision or overflow for {cands:?}"
                );
                seen[x as usize] = true;
                assert_eq!(rank_decode(x, &cands), v);
            }
            assert_eq!(rank_encode(cands[0], &cands), 0);
        }
    }

    #[test]
    fn rank_code_round_trips_on_u32() {
        for cands in [
            vec![],
            vec![1460u32, 2920, 0, u32::MAX],
            vec![u32::MAX, u32::MAX - 1, 3],
            vec![7, 7, 7],
        ] {
            // Values around every candidate, zero and the top of the range.
            let near = |c: u32| (0..8u32).flat_map(move |k| [c.wrapping_add(k), c.wrapping_sub(k)]);
            let vals: Vec<u32> = cands
                .iter()
                .copied()
                .chain([0, u32::MAX, 1 << 31])
                .flat_map(near)
                .collect();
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
