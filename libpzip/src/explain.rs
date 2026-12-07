//! `pzip explain`: the streams pzip would hand to the codec, before
//! compression, with every stream byte mapped back to the pcap byte it
//! encodes. `tools/pcapviz.py` uses this to charge coded bits to pcap fields.
//!
//! The layout matches `archive::compress` with one block and no dedup (dedup
//! only acts across blocks): global flow ids and flow index, then the block's
//! header lengths, headers, payloads and local metadata.
//!
//! Output: "PZEX" | nstreams (u32) | per stream: name length (u8), name,
//! length n (u64), n data bytes, n origins (i64). All integers little endian.
//! An origin >= 0 is a file offset; -1 - i is side information about packet
//! i (flow id, header length); `GLOBAL` is file-level data (the flow index).

use crate::archive::{FlowIdCoder, build_addr_filter, flow_table, FlowIndex, FlowTs, HeaderLayout, PacketOrder, Strategy, encode_index, service_rank, sort_order};
use crate::codec::{put_ivarint, put_uvarint};
use crate::delta::{DeltaCoding, DeltaCtx, addr_encode, checksum_encode, port_encode};
use crate::dissect::{Dissection, dissect};
use crate::hdrcol;
use crate::pcap::{GLOBAL_HEADER_LEN, PcapFile, RECORD_HEADER_LEN};

pub const GLOBAL: i64 = i64::MIN;

pub struct Stream {
    pub name: &'static str,
    pub data: Vec<u8>,
    pub origin: Vec<i64>,
}

impl Stream {
    fn new(name: &'static str) -> Stream {
        Stream { name, data: Vec::new(), origin: Vec::new() }
    }

    /// Append what `put` writes, mapping the new bytes onto the `width` bytes
    /// of the field at `field` (one-to-one while both last, then the field's
    /// last byte).
    fn put(&mut self, field: i64, width: usize, put: impl FnOnce(&mut Vec<u8>)) {
        let start = self.data.len();
        put(&mut self.data);
        for k in 0..self.data.len() - start {
            self.origin.push(if field < 0 { field } else { field + k.min(width - 1) as i64 });
        }
    }
}

pub fn explain(pcap: &PcapFile, mut st: Strategy) -> Vec<Stream> {
    st.flow_ctx &= st.index != FlowIndex::None;
    let no_addrs = st.index == FlowIndex::Ports;
    let f = pcap.format;
    let pkts = &pcap.packets;
    let dis: Vec<Dissection> = pkts.iter().map(|p| dissect(f.linktype, &p.data)).collect();
    let mut rec_off = Vec::with_capacity(pkts.len());
    let mut off = GLOBAL_HEADER_LEN as i64;
    for p in pkts {
        rec_off.push(off);
        off += (RECORD_HEADER_LEN + p.data.len()) as i64;
    }

    let (fid, flows) = flow_table(pcap, &dis);
    let unit = f.ts_unit();
    let rank = (st.order == PacketOrder::Services).then(|| service_rank(&flows, !no_addrs));
    let order: Vec<u32> = if st.order != PacketOrder::Arrival { sort_order(&fid, flows.len(), rank.as_deref()) } else { (0..pkts.len() as u32).collect() };

    let mut g_fid = Stream::new("flow-ids");
    let mut mtf = FlowIdCoder::default();
    for (i, &id) in fid.iter().enumerate() {
        g_fid.put(-1 - i as i64, 1, |o| put_uvarint(o, mtf.encode(id)));
    }
    let mut g_index = Stream::new("flow-index");
    g_index.put(GLOBAL, 1, |o| o.extend(encode_index(&flows, !no_addrs, st.delta.has(DeltaCoding::ROLES))));
    // Address filters: of the capture and, without index addresses, of the
    // block (explain models a single block).
    let mut g_filter = Stream::new("addr-filter");
    let keys = || flows.iter().filter_map(|f| f.key.as_ref());
    if st.filter_bits > 0 {
        g_filter.put(GLOBAL, 1, |o| o.extend(build_addr_filter(keys(), st.filter_bits)));
    }
    if no_addrs && st.block_filter_bits > 0 {
        g_filter.put(GLOBAL, 1, |o| o.extend(build_addr_filter(keys(), st.block_filter_bits)));
    }

    let (mut lens, mut hdrs, mut pays) = (Stream::new("hdr-lengths"), Stream::new("headers"), Stream::new("payloads"));
    let (mut ts, mut cap, mut olen) = (Stream::new("ts"), Stream::new("caplen"), Stream::new("origlen"));
    let ts_split = pkts.iter().any(|p| p.ts_frac as u64 >= unit);
    let (mut prev_t, mut prev_sec) = (0i64, 0i64);
    let mut ctx = DeltaCtx::new(unit, st.delta);
    let mut hlens = Vec::with_capacity(pkts.len());
    let mut flow_ts = (st.flow_ctx && !ts_split).then(FlowTs::new);
    for &idx in &order {
        let (i, p, d) = (idx as usize, &pkts[idx as usize], &dis[idx as usize]);
        let mut buf = p.data.clone();
        if st.checksum {
            checksum_encode(&mut buf, d);
        }
        if st.delta.per_packet() {
            ctx.encode(&mut buf, d, p.ts_sec as u64 * unit + p.ts_frac as u64);
        }
        if st.flow_ctx && no_addrs {
            port_encode(&mut buf, d);
        } else if st.flow_ctx {
            addr_encode(&mut buf, d);
        }
        let h = d.hdr_len.min(buf.len());
        hlens.push(h);
        let data_off = rec_off[i] + RECORD_HEADER_LEN as i64;
        lens.put(-1 - i as i64, 1, |o| put_uvarint(o, h as u64));
        hdrs.data.extend_from_slice(&buf[..h]);
        hdrs.origin.extend((0..h as i64).map(|k| data_off + k));
        pays.data.extend_from_slice(&buf[h..]);
        pays.origin.extend((h as i64..buf.len() as i64).map(|k| data_off + k));

        if let Some(fts) = &mut flow_ts {
            let t = p.ts_sec as u64 * unit + p.ts_frac as u64;
            ts.put(rec_off[i], 8, |o| put_uvarint(o, fts.encode(fid[i], t, flows[fid[i] as usize].first_ts)));
        } else if ts_split {
            ts.put(rec_off[i], 4, |o| put_ivarint(o, p.ts_sec as i64 - prev_sec));
            ts.put(rec_off[i] + 4, 4, |o| put_uvarint(o, p.ts_frac as u64));
            prev_sec = p.ts_sec as i64;
        } else {
            let t = (p.ts_sec as u64 * unit + p.ts_frac as u64) as i64;
            ts.put(rec_off[i], 8, |o| put_ivarint(o, t - prev_t));
            prev_t = t;
        }
        cap.put(rec_off[i] + 8, 4, |o| put_uvarint(o, p.data.len() as u64));
        olen.put(rec_off[i] + 12, 4, |o| put_ivarint(o, p.orig_len as i64 - p.data.len() as i64));
    }
    if st.header_layout != HeaderLayout::Rows {
        // Same layout as `archive::header_layout`; the prefix (mode byte,
        // field table) is file-level data.
        let dis_at = |i: usize| &dis[order[i] as usize];
        let cols = st.header_layout == HeaderLayout::Columns && !hdrs.data.is_empty();
        let widths = |i: usize| hdrcol::field_widths(dis_at(i), hlens[i]);
        let (data, prefix, src) = hdrcol::encode(&hdrs.data, &hlens, if cols { Some(&widths) } else { None });
        let mut origin = vec![GLOBAL; prefix];
        origin.extend(src.iter().map(|&j| hdrs.origin[j]));
        hdrs = Stream { name: "headers", data, origin };
    }
    // Local metadata: section lengths, then timestamps, caplens, origlens.
    let mut meta = Stream::new("meta");
    let (nts, ncap) = (ts.data.len(), cap.data.len());
    meta.put(GLOBAL, 1, |o| {
        put_uvarint(o, nts as u64);
        put_uvarint(o, ncap as u64);
    });
    for s in [ts, cap, olen] {
        meta.data.extend(s.data);
        meta.origin.extend(s.origin);
    }
    vec![g_fid, g_index, g_filter, lens, hdrs, pays, meta]
}

pub fn to_bytes(streams: &[Stream]) -> Vec<u8> {
    let mut out = b"PZEX".to_vec();
    out.extend((streams.len() as u32).to_le_bytes());
    for s in streams {
        out.push(s.name.len() as u8);
        out.extend(s.name.as_bytes());
        out.extend((s.data.len() as u64).to_le_bytes());
        out.extend(&s.data);
        for o in &s.origin {
            out.extend(o.to_le_bytes());
        }
    }
    out
}
