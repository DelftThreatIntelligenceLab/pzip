//! Lossy removal of TLS application data, keeping handshake/alert/CCS records.
//!
//! Each TCP direction is reassembled by sequence number (handling reordering
//! and retransmissions), the TLS record layer is walked, and the bodies of
//! application_data (type 23) records are zeroed in every segment that carries
//! them. Packets that end in application data are then truncated (caplen
//! shrinks, origlen is kept), which is how pcap represents a snapped packet.

use crate::dissect::{Keying, dissect};
use crate::flow::FlowKey;
use crate::pcap::PcapFile;
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, Default, serde::Serialize)]
pub struct TlsStats {
    pub tls_flows: usize,
    pub packets_truncated: usize,
    pub bytes_removed: u64,
}

struct Seg {
    idx: usize,
    rel: u64,
    start: usize,
    len: usize,
}

/// A flow direction: (flow, 0 = from endpoint a / 1 = from endpoint b).
type DirKey = (FlowKey, u8);
/// Reassembly input per direction: (packet index, payload seq, payload offset, payload length).
type RawSegs = Vec<(usize, u32, usize, usize)>;
/// Per direction: segments sorted by stream offset, app-data ranges, stream starts with a handshake.
type DirInfo = (Vec<Seg>, Vec<(u64, u64)>, bool);

const MAX_RECORD: usize = (1 << 14) + 2048;

fn is_record_header(b: &[u8]) -> bool {
    b.len() >= 5
        && (20..=24).contains(&b[0])
        && b[1] == 3
        && (b[3] as usize) << 8 | b[4] as usize <= MAX_RECORD
}

/// Reassemble the in-order prefix of a direction (stops at the first gap).
fn reassemble(pcap: &PcapFile, segs: &[Seg]) -> Vec<u8> {
    let mut stream = Vec::new();
    for s in segs {
        let end = s.rel + s.len as u64;
        let cur = stream.len() as u64;
        if s.rel > cur {
            break;
        }
        if end > cur {
            let d = &pcap.packets[s.idx].data[s.start..s.start + s.len];
            stream.extend_from_slice(&d[(cur - s.rel) as usize..]);
        }
    }
    stream
}

/// Stream ranges holding application_data record bodies.
fn app_data_ranges(stream: &[u8]) -> Vec<(u64, u64)> {
    let mut out = Vec::new();
    let mut pos = 0;
    while is_record_header(&stream[pos..]) {
        let len = (stream[pos + 3] as usize) << 8 | stream[pos + 4] as usize;
        if stream[pos] == 23 && len > 0 {
            out.push(((pos + 5) as u64, (pos + 5 + len) as u64));
        }
        pos += 5 + len;
        if pos >= stream.len() {
            break;
        }
    }
    out
}

pub fn strip_tls(pcap: &mut PcapFile) -> TlsStats {
    let lt = pcap.format.linktype;
    let mut dirs: HashMap<DirKey, RawSegs> = HashMap::new();
    let mut syn_seq: HashMap<DirKey, u32> = HashMap::new();
    for (idx, p) in pcap.packets.iter().enumerate() {
        let d = dissect(lt, &p.data, Keying::ALL);
        let (Some(key), Some(tcp)) = (d.key, d.tcp) else {
            continue;
        };
        let seq = u32::from_be_bytes(p.data[tcp.seq_off..tcp.seq_off + 4].try_into().unwrap());
        let syn = tcp.flags & 0x02 != 0;
        if syn {
            syn_seq.entry((key, d.dir)).or_insert(seq);
        }
        if !d.payload.is_empty() {
            let pseq = seq.wrapping_add(syn as u32);
            dirs.entry((key, d.dir)).or_default().push((
                idx,
                pseq,
                d.payload.start,
                d.payload.len(),
            ));
        }
    }

    // Reassemble each direction and find application data ranges.
    let mut per_dir: HashMap<DirKey, DirInfo> = HashMap::new();
    for (k, raw) in dirs {
        let base = syn_seq.get(&k).map_or(raw[0].1, |s| s.wrapping_add(1));
        let mut segs: Vec<Seg> = raw
            .into_iter()
            .filter_map(|(idx, seq, start, len)| {
                let rel = seq.wrapping_sub(base);
                // Data before the stream start (wrapped "negative" offsets) is ignored.
                (rel < 1 << 31).then_some(Seg {
                    idx,
                    rel: rel as u64,
                    start,
                    len,
                })
            })
            .collect();
        segs.sort_by_key(|s| s.rel);
        let stream = reassemble(pcap, &segs);
        let starts_hs = stream.len() >= 3 && stream[0] == 0x16 && stream[1] == 3 && stream[2] <= 4;
        per_dir.insert(k, (segs, app_data_ranges(&stream), starts_hs));
    }

    let mut stats = TlsStats::default();
    let tls_flows: Vec<FlowKey> = {
        let mut v: Vec<FlowKey> = per_dir
            .iter()
            .filter(|(_, (_, _, hs))| *hs)
            .map(|((k, _), _)| *k)
            .collect();
        v.sort();
        v.dedup();
        v
    };
    stats.tls_flows = tls_flows.len();

    for key in tls_flows {
        for dir in 0..2 {
            let Some((segs, ranges, _)) = per_dir.get(&(key, dir)) else {
                continue;
            };
            for s in segs {
                let (lo, hi) = (s.rel, s.rel + s.len as u64);
                let first = ranges.partition_point(|&(_, e)| e <= lo);
                let mut trailing = None;
                let data = &mut pcap.packets[s.idx].data;
                for &(a, b) in ranges[first..].iter().take_while(|&&(a, _)| a < hi) {
                    let (za, zb) = (a.max(lo), b.min(hi));
                    let (pa, pb) = (s.start + (za - lo) as usize, s.start + (zb - lo) as usize);
                    data[pa..pb].fill(0);
                    if zb == hi {
                        trailing = Some(pa);
                    }
                }
                if let Some(cut) = trailing {
                    stats.bytes_removed += (data.len() - cut) as u64;
                    data.truncate(cut);
                    stats.packets_truncated += 1;
                }
            }
        }
    }
    stats
}
