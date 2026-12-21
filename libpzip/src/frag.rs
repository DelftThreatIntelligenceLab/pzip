//! Keying IP fragments of TCP and UDP datagrams with the datagram's ports
//! (`Keying::frag_flows`, archive flag `FRAG_FLOWS`).
//!
//! `dissect` keys every fragment by addresses and protocol, with ports 0.
//! Only the first fragment (offset 0) carries the transport header; the
//! flow pass keys it with the ports in its first 4 bytes, if captured. A
//! later fragment gets the ports of the first fragment with the same IP
//! version, source, destination, protocol and fragment id that is nearest
//! in time, within [`WINDOW_SECS`] (Linux's reassembly timeout); on a tie
//! the earlier one. Without one it keeps its own key.
//!
//! This only decides which flow a fragment is indexed under: the packet is
//! coded with its own key (ports 0), and the decoder, which takes the key
//! from the flow index, sets the ports of a packet without `port_off` back
//! to 0 for its per-flow state (see `delta::addr_decode`). Matching needs
//! the IPv4 identification, which the delta transform rewrites, so only the
//! encoder matches. Both compression paths sort
//! the fragment records by (fragment key, time, index) and run the same
//! [`Resolver`] over them, so they assign the same keys.

use crate::dissect::{Dissection, Keying};
use crate::flow::FlowKey;
use std::collections::VecDeque;

/// How far apart, in seconds, a later fragment and its first fragment may be.
pub const WINDOW_SECS: u64 = 30;

/// Bytes of a fragment key: IP version, protocol, source and destination
/// address (16 bytes each) and fragment id (big-endian).
pub const FRAG_KEY_LEN: usize = 38;

pub type FragKey = [u8; FRAG_KEY_LEN];

/// The fragment key of packet `data` with dissection `dis`, and its ports
/// (source, destination) if it is a first fragment with them captured;
/// `None` for packets that are neither such a first fragment nor a later
/// fragment.
pub fn frag_key(dis: &Dissection, data: &[u8]) -> Option<(FragKey, Option<(u16, u16)>)> {
    let (f, k) = (dis.frag?, dis.key?);
    let ports = dis.first_fragment_ports(data);
    if f.first && ports.is_none() {
        return None;
    }
    // Keyed by `dissect` with ports 0, so the direction follows the addresses.
    let (src, dst) = if dis.dir == 0 { (k.a, k.b) } else { (k.b, k.a) };
    let mut b = [0u8; FRAG_KEY_LEN];
    b[0] = k.v6 as u8;
    b[1] = k.proto;
    b[2..18].copy_from_slice(&src);
    b[18..34].copy_from_slice(&dst);
    b[34..].copy_from_slice(&f.id.to_be_bytes());
    Some((b, ports))
}

/// The flow key and direction the flow pass gives packet `data` before
/// later fragments are matched: a first fragment's with its ports (with
/// `frag_flows`), otherwise the dissection's.
pub fn flow_key(dis: &Dissection, data: &[u8], keying: Keying) -> (Option<FlowKey>, u8) {
    if keying.frag_flows
        && let Some((k, Some(ports))) = frag_key(dis, data)
    {
        let (key, dir) = rekey(&k, ports);
        return (Some(key), dir);
    }
    (dis.key, dis.dir)
}

/// The flow key and direction of a packet with fragment key `k` and ports
/// `(sp, dp)`.
pub fn rekey(k: &[u8], (sp, dp): (u16, u16)) -> (FlowKey, u8) {
    FlowKey::new(
        k[0] == 1,
        k[1],
        k[2..18].try_into().unwrap(),
        sp,
        k[18..34].try_into().unwrap(),
        dp,
    )
}

/// Matches later fragments with first fragments, from records in
/// (fragment key, time, index) order. Memory: the later fragments since the
/// previous first fragment of the same key, at most `WINDOW_SECS` back.
pub struct Resolver {
    window: u64,
    group: Option<FragKey>,
    /// The latest first fragment of the group: time and ports.
    prev: Option<(u64, (u16, u16))>,
    /// Later fragments after `prev`, in time order: time, index, length.
    pending: VecDeque<(u64, u64, u32)>,
}

/// A later fragment with its flow key and direction: its first fragment's
/// if `matched`, else its own (ports 0).
#[derive(Clone, Copy, Debug)]
pub struct Resolved {
    pub idx: u64,
    pub ts: u64,
    /// What the caller passed to [`Resolver::push`].
    pub len: u32,
    pub key: FlowKey,
    pub dir: u8,
    pub matched: bool,
}

/// Receives every later fragment.
pub type Out<'o> = &'o mut dyn FnMut(Resolved);

impl Resolver {
    /// A resolver for timestamps with `unit` ticks per second.
    pub fn new(unit: u64) -> Resolver {
        Resolver {
            window: WINDOW_SECS.saturating_mul(unit),
            group: None,
            prev: None,
            pending: VecDeque::new(),
        }
    }

    /// The next record: a first fragment if `ports` is `Some`, else a later
    /// fragment, which is passed to `out` (with `len`) once resolved.
    pub fn push(
        &mut self,
        key: &FragKey,
        ts: u64,
        idx: u64,
        len: u32,
        ports: Option<(u16, u16)>,
        out: Out,
    ) {
        if self.group.as_ref() != Some(key) {
            self.flush(out);
            self.group = Some(*key);
        }
        // No later first fragment can be within the window of these.
        while let Some(&(t, i, l)) = self.pending.front() {
            if ts - t <= self.window {
                break;
            }
            self.pending.pop_front();
            let p = self.prev_within(t);
            self.emit((t, i, l), p, out);
        }
        match ports {
            None => self.pending.push_back((ts, idx, len)),
            Some(ports) => {
                while let Some((t, i, l)) = self.pending.pop_front() {
                    // Nearest of the previous and this first fragment; the
                    // earlier on a tie.
                    let p = match self.prev_within(t) {
                        Some(p) if t - self.prev.unwrap().0 <= ts - t => Some(p),
                        _ => Some(ports),
                    };
                    self.emit((t, i, l), p, out);
                }
                self.prev = Some((ts, ports));
            }
        }
    }

    /// Resolve what is left; call after the last record.
    pub fn finish(&mut self, out: Out) {
        self.flush(out);
        self.group = None;
    }

    fn flush(&mut self, out: Out) {
        while let Some((t, i, l)) = self.pending.pop_front() {
            let p = self.prev_within(t);
            self.emit((t, i, l), p, out);
        }
        self.prev = None;
    }

    /// The previous first fragment's ports, if within the window of `t`.
    fn prev_within(&self, t: u64) -> Option<(u16, u16)> {
        self.prev
            .filter(|&(pt, _)| t - pt <= self.window)
            .map(|(_, p)| p)
    }

    fn emit(&self, (ts, idx, len): (u64, u64, u32), ports: Option<(u16, u16)>, out: Out) {
        let (key, dir) = rekey(self.group.as_ref().unwrap(), ports.unwrap_or((0, 0)));
        out(Resolved {
            idx,
            ts,
            len,
            key,
            dir,
            matched: ports.is_some(),
        });
    }
}

/// A fragment record for the in-memory paths.
#[derive(Clone, Copy, Debug)]
pub struct FragRec {
    pub key: FragKey,
    pub ts: u64,
    pub idx: u64,
    pub ports: Option<(u16, u16)>,
}

/// The new flow key and direction of every matched later fragment, by
/// index (ascending), from the fragment records of a capture.
pub fn resolve(mut recs: Vec<FragRec>, unit: u64) -> Vec<(u64, FlowKey, u8)> {
    if !recs.iter().any(|r| r.ports.is_some()) {
        return Vec::new();
    }
    recs.sort_unstable_by_key(|r| (r.key, r.ts, r.idx));
    let mut out = Vec::new();
    let mut r = Resolver::new(unit);
    let mut put = |x: Resolved| {
        if x.matched {
            out.push((x.idx, x.key, x.dir));
        }
    };
    for x in &recs {
        r.push(&x.key, x.ts, x.idx, 0, x.ports, &mut put);
    }
    r.finish(&mut put);
    out.sort_unstable_by_key(|o| o.0);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(recs: &[(u64, Option<u16>)]) -> Vec<(u64, Option<u16>)> {
        let key = [7u8; FRAG_KEY_LEN];
        let mut got = Vec::new();
        let mut r = Resolver::new(1);
        let mut out = |x: Resolved| got.push((x.idx, x.matched.then_some(x.key.pa)));
        for (i, &(ts, p)) in recs.iter().enumerate() {
            r.push(&key, ts, i as u64, 0, p.map(|p| (p, p)), &mut out);
        }
        r.finish(&mut out);
        got.sort();
        got
    }

    #[test]
    fn nearest_first_fragment_within_window() {
        // Later fragments before and between two first fragments.
        let got = run(&[
            (0, None),       // 0: only the next, 10 s → 100
            (10, Some(100)), // 1
            (12, None),      // 2: 2 s after 100, 8 s before 200 → 100
            (16, None),      // 3: 6 s / 4 s → 200
            (20, Some(200)), // 4
        ]);
        assert_eq!(got, vec![(0, Some(100)), (2, Some(100)), (3, Some(200))]);
        let got = run(&[
            (10, Some(100)),
            (15, None), // tie: 5 s each → the earlier, 100
            (16, None), // 4 s to 200 → 200
            (20, Some(200)),
            (50, None), // 30 s after 200: within
            (51, None), // 31 s: none
        ]);
        assert_eq!(
            got,
            vec![(1, Some(100)), (2, Some(200)), (4, Some(200)), (5, None)]
        );
        // Before the first first fragment, out of the window.
        assert_eq!(run(&[(0, None), (31, Some(1))]), vec![(0, None)]);
    }
}
