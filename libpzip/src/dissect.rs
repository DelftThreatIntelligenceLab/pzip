//! Header dissection with `etherparse`'s per-layer parsers: link layer -> IP
//! -> TCP/UDP, reduced to the offsets and flow key pzip needs.
//!
//! Only the parsers pzip needs run: Ethernet II with up to three VLAN tags
//! (802.1Q, 802.1ad, QinQ), Linux SLL/SLL2 and BSD loopback by fixed offset,
//! lax IPv4/IPv6 (with extension headers), TCP and UDP. ARP, MACsec, ICMP
//! and IGMP are never parsed; such packets are stored as unparsed frames or
//! IP-only flows.
//!
//! Dissection must give identical results for a packet before and after the
//! delta, checksum and address transforms (see `delta.rs`): the decoder
//! dissects the transformed packet to undo them. etherparse slices by lengths,
//! flags and protocol numbers only; it never looks at MAC or IP addresses,
//! ports, TCP seq/ack/window, the IPv4 identification field or checksums,
//! which are the bytes pzip rewrites. The IP and UDP length fields, which
//! pzip swaps with 0 when they equal the captured length, are read, but lax
//! parsing reads 0 as the captured length, so the result does not change.
//! The TCP option walk reads option kinds and lengths only, never the
//! timestamp values or SACK edges pzip rewrites. The flow key is the one
//! exception: it is built from addresses and ports, so after the address
//! transform the decoder takes it from the flow index instead.
//!
//! [`Keying`] selects how TCP and UDP packets without a complete transport
//! header are keyed; an archive records it in its flags. With `partial_l4`,
//! the ports of a truncated header of an unfragmented packet (at least 4
//! bytes captured) are read too, so every dissection of the archive's
//! packets, encoding and decoding, must use it; the rule looks at lengths,
//! the data offset and the fragment fields only, none of which the
//! transforms rewrite. IP fragments are never given ports here: the flow
//! pass keys them (`Keying::frag_flows`, see `frag.rs`).

use crate::flow::FlowKey;
use etherparse::{
    EtherType, Ethernet2Slice, Ipv6ExtensionSlice, LaxIpSlice, SingleVlanSlice, TcpSlice, UdpSlice,
    ip_number,
};
use std::ops::Range;

pub const LINKTYPE_NULL: u32 = 0;
pub const LINKTYPE_ETHERNET: u32 = 1;
pub const LINKTYPE_RAW: u32 = 101;
pub const LINKTYPE_LOOP: u32 = 108;
pub const LINKTYPE_LINUX_SLL: u32 = 113;
pub const LINKTYPE_IPV4: u32 = 228;
pub const LINKTYPE_IPV6: u32 = 229;
pub const LINKTYPE_LINUX_SLL2: u32 = 276;

/// How TCP and UDP packets without a complete transport header are keyed
/// (archive flags `PARTIAL_L4` and `FRAG_FLOWS`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Keying {
    /// Read the ports of a truncated TCP/UDP header of an unfragmented
    /// packet (at least 4 bytes captured).
    pub partial_l4: bool,
    /// Key IP fragments of TCP/UDP datagrams with the datagram's ports: a
    /// first fragment (offset 0) with its own, a later one with its first
    /// fragment's. Applied by the flow pass (`frag.rs`), not by `dissect`,
    /// so decoding does not depend on it.
    pub frag_flows: bool,
}

impl Keying {
    /// Everything on: the default for new archives.
    pub const ALL: Keying = Keying {
        partial_l4: true,
        frag_flows: true,
    };
    /// Ports from complete headers only, as archives before `PARTIAL_L4`.
    pub const NONE: Keying = Keying {
        partial_l4: false,
        frag_flows: false,
    };
}

impl Default for Keying {
    fn default() -> Keying {
        Keying::ALL
    }
}

/// A TCP or UDP packet that is an IP fragment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frag {
    /// IPv4 identification or IPv6 fragment identification. The delta
    /// transform rewrites the IPv4 field, so this is only meaningful for
    /// original packets.
    pub id: u32,
    /// Fragment offset 0: the fragment that carries the transport header.
    pub first: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tcp {
    /// Offset of the 4-byte sequence number; the ack follows at +4.
    pub seq_off: usize,
    pub flags: u8,
    /// Offset of TSval in the timestamps option (kind 8); TSecr follows at +4.
    pub ts_off: Option<usize>,
    /// Offset of the first SACK block (option kind 5) and the number of blocks.
    pub sack: Option<(usize, u8)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct L4Csum {
    /// Start of the L4 header.
    pub start: usize,
    /// End of the L4 segment as declared by the IP header.
    pub end: usize,
    /// Offset of the 2-byte checksum field.
    pub csum_off: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Dissection {
    pub key: Option<FlowKey>,
    /// 0 = sent by the key's endpoint `a`, 1 = by endpoint `b`.
    pub dir: u8,
    /// Bytes considered "header" (everything before the L4 payload).
    pub hdr_len: usize,
    /// Destination and source MAC (12 bytes at this offset), Ethernet only.
    pub mac_off: Option<usize>,
    /// Source IP address; the destination follows (4 or 16 bytes, per `key.v6`).
    pub addr_off: Option<usize>,
    /// TCP/UDP source port; the destination port follows at +2.
    pub port_off: Option<usize>,
    pub ipid_off: Option<usize>,
    pub tcp: Option<Tcp>,
    /// Captured L4 payload, excluding link-layer padding.
    pub payload: Range<usize>,
    /// L4 payload length declared by the IP header (may exceed what was captured).
    pub payload_len: u32,
    /// IPv4 header (for its checksum at offset +10).
    pub ip4_hdr: Option<Range<usize>>,
    /// Fully captured TCP/UDP segment whose checksum can be recomputed.
    pub l4_csum: Option<L4Csum>,
    /// The ports come from a truncated transport header of an unfragmented
    /// packet (`Keying::partial_l4`): only the key and `port_off` are set,
    /// no TCP fields or checksum.
    pub partial_l4: bool,
    /// Set for TCP/UDP packets that are IP fragments.
    pub frag: Option<Frag>,
}

impl Dissection {
    /// A later IP fragment (offset > 0) of a TCP or UDP datagram.
    pub fn later_fragment(&self) -> bool {
        self.frag.is_some_and(|f| !f.first)
    }

    /// An unfragmented TCP or UDP packet keyed without ports although at
    /// least their 4 bytes were captured: what `Keying::partial_l4` would
    /// key with ports.
    pub fn ports_unread(&self) -> bool {
        self.port_off.is_none()
            && self.frag.is_none()
            && self.key.is_some_and(|k| k.has_ports())
            && self.payload.len() >= 4
    }

    /// The ports (source, destination) of a first IP fragment of a TCP or
    /// UDP datagram, from the first 4 bytes of its IP payload in `data` (the
    /// packet), if they were captured.
    pub fn first_fragment_ports(&self, data: &[u8]) -> Option<(u16, u16)> {
        if !self.frag?.first {
            return None;
        }
        let p = data.get(self.payload.start..self.payload.start + 4)?;
        Some((
            u16::from_be_bytes([p[0], p[1]]),
            u16::from_be_bytes([p[2], p[3]]),
        ))
    }
}

/// Offset of `inner` within `outer` (both from the same packet buffer).
fn off(outer: &[u8], inner: &[u8]) -> usize {
    inner.as_ptr() as usize - outer.as_ptr() as usize
}

/// Offset of TSval in the first well-formed timestamps option (kind 8,
/// length 10) of the TCP options `opts`, which start at `start`, and of the
/// first well-formed SACK option (kind 5, length 2 + 8n) with its block count.
fn tcp_options(opts: &[u8], start: usize) -> (Option<usize>, Option<(usize, u8)>) {
    let (mut ts, mut sack) = (None, None);
    let mut i = 0;
    while i < opts.len() {
        match opts[i] {
            0 => break,
            1 => i += 1,
            kind => {
                let Some(&len) = opts.get(i + 1) else { break };
                let len = len as usize;
                if len < 2 || i + len > opts.len() {
                    break;
                }
                if kind == 8 && len == 10 && ts.is_none() {
                    ts = Some(start + i + 2);
                }
                if kind == 5 && len >= 10 && (len - 2).is_multiple_of(8) && sack.is_none() {
                    sack = Some((start + i + 2, ((len - 2) / 8) as u8));
                }
                i += len;
            }
        }
    }
    (ts, sack)
}

/// The bytes from the IP header on, for link types and ether types pzip handles.
fn ip_bytes(linktype: u32, d: &[u8]) -> Option<&[u8]> {
    let is_ip = |et: EtherType| matches!(et, EtherType::IPV4 | EtherType::IPV6);
    let sll = |et_at: usize, hdr: usize| {
        let et = EtherType(u16::from_be_bytes(
            d.get(et_at..et_at + 2)?.try_into().ok()?,
        ));
        if is_ip(et) { d.get(hdr..) } else { None }
    };
    match linktype {
        LINKTYPE_ETHERNET => {
            let eth = Ethernet2Slice::from_slice_without_fcs(d).ok()?;
            let (mut et, mut rest) = (eth.ether_type(), eth.payload_slice());
            // Up to three tags, like etherparse's own packet slicers.
            for _ in 0..3 {
                if !matches!(
                    et,
                    EtherType::VLAN_TAGGED_FRAME
                        | EtherType::PROVIDER_BRIDGING
                        | EtherType::VLAN_DOUBLE_TAGGED_FRAME
                ) {
                    break;
                }
                let vlan = SingleVlanSlice::from_slice(rest).ok()?;
                (et, rest) = (vlan.ether_type(), vlan.payload_slice());
            }
            if is_ip(et) { Some(rest) } else { None }
        }
        LINKTYPE_RAW | LINKTYPE_IPV4 | LINKTYPE_IPV6 => Some(d),
        // The 4-byte address family is in host byte order; the IP version nibble decides.
        LINKTYPE_NULL | LINKTYPE_LOOP => d.get(4..),
        LINKTYPE_LINUX_SLL => sll(14, 16),
        LINKTYPE_LINUX_SLL2 => sll(0, 20),
        _ => None,
    }
}

pub fn dissect(linktype: u32, d: &[u8], keying: Keying) -> Dissection {
    let unparsed = Dissection {
        hdr_len: d.len(),
        payload: d.len()..d.len(),
        ..Default::default()
    };
    // Lax IP: falls back to the captured length when a length field is 0 (TSO)
    // or inconsistent, and picks IPv4/IPv6 by the version nibble.
    let Some((ip, _)) = ip_bytes(linktype, d).and_then(|s| LaxIpSlice::from_slice(s).ok()) else {
        return unparsed;
    };

    // Network layer: addresses, IP payload and its declared length.
    let (v6, src, dst, ipp, declared, ipid_off, ip4_hdr, addr_off, frag) = match &ip {
        LaxIpSlice::Ipv4(ip) => {
            let h = ip.header();
            let frag_off = h.fragments_offset().value();
            let frag = (h.more_fragments() || frag_off != 0).then(|| Frag {
                id: h.identification() as u32,
                first: frag_off == 0,
            });
            let (start, hlen) = (off(d, h.slice()), h.slice().len());
            let (mut src, mut dst) = ([0u8; 16], [0u8; 16]);
            src[..4].copy_from_slice(&h.source());
            dst[..4].copy_from_slice(&h.destination());
            let p = ip.payload();
            let l4 = off(d, p.payload);
            let total = h.total_len() as usize;
            // total == 0 happens with TSO captures; fall back to what was captured.
            let declared = if total >= hlen {
                total.saturating_sub(l4 - start)
            } else {
                p.payload.len()
            };
            (
                false,
                src,
                dst,
                p,
                declared,
                Some(start + 4),
                Some(start..start + hlen),
                start + 12,
                frag,
            )
        }
        LaxIpSlice::Ipv6(ip) => {
            let h = ip.header();
            let frag = ip.extensions().clone().into_iter().find_map(|e| match e {
                Ipv6ExtensionSlice::Fragment(f) if f.is_fragmenting_payload() => Some(Frag {
                    id: f.identification(),
                    first: f.fragment_offset().value() == 0,
                }),
                _ => None,
            });
            let start = off(d, h.slice());
            let p = ip.payload();
            let l4 = off(d, p.payload);
            let plen = h.payload_length() as usize;
            let declared = if plen > 0 {
                plen.saturating_sub(l4 - start - 40)
            } else {
                p.payload.len()
            };
            (
                true,
                h.source(),
                h.destination(),
                p,
                declared,
                None,
                None,
                start + 8,
                frag,
            )
        }
    };
    let frag = frag.filter(|_| matches!(ipp.ip_number, ip_number::TCP | ip_number::UDP));
    let l4_off = off(d, ipp.payload);
    let end = l4_off + ipp.payload.len();
    let proto = ipp.ip_number.0;
    let seg_end = l4_off + declared;
    let csum = |csum_off: usize| {
        (seg_end <= d.len()).then_some(L4Csum {
            start: l4_off,
            end: seg_end,
            csum_off,
        })
    };
    let base = |key_ports: (u16, u16), hdr_len: usize| {
        let (key, dir) = FlowKey::new(v6, proto, src, key_ports.0, dst, key_ports.1);
        Dissection {
            key: Some(key),
            dir,
            hdr_len,
            mac_off: (linktype == LINKTYPE_ETHERNET).then_some(0),
            addr_off: Some(addr_off),
            ipid_off,
            payload: hdr_len..end.max(hdr_len),
            ip4_hdr: ip4_hdr.clone(),
            ..Default::default()
        }
    };

    // Transport layer: TCP and UDP of unfragmented packets only; complete
    // headers, then (with `partial_l4`) the ports of truncated ones.
    // Everything else is grouped by address pair and protocol, like any
    // other IP payload.
    let dis = match ipp.ip_number {
        ip_number::TCP
            if !ipp.fragmented
                && let Ok(t) = TcpSlice::from_slice(ipp.payload) =>
        {
            let (start, hl) = (off(d, t.slice()), t.header_slice().len());
            let (ts_off, sack) = tcp_options(t.options(), start + 20);
            Dissection {
                port_off: Some(start),
                tcp: Some(Tcp {
                    seq_off: start + 4,
                    flags: d[start + 13],
                    ts_off,
                    sack,
                }),
                payload_len: declared.saturating_sub(hl) as u32,
                l4_csum: csum(start + 16),
                ..base((t.source_port(), t.destination_port()), start + hl)
            }
        }
        ip_number::UDP
            if !ipp.fragmented
                && let Ok(u) = UdpSlice::from_slice_lax(ipp.payload) =>
        {
            let start = off(d, u.slice());
            Dissection {
                port_off: Some(start),
                payload_len: declared.saturating_sub(8) as u32,
                l4_csum: csum(start + 6),
                ..base((u.source_port(), u.destination_port()), start + 8)
            }
        }
        ip_number::TCP | ip_number::UDP
            if keying.partial_l4 && frag.is_none() && ipp.payload.len() >= 4 =>
        {
            let p = ipp.payload;
            // The header's declared length, as far as it was captured: 8 for
            // UDP, the data offset for TCP if its byte was captured. At least
            // the ports, which the address transform rewrites.
            let hl = if ipp.ip_number == ip_number::UDP {
                8
            } else {
                p.get(12).map_or(p.len(), |&b| (b >> 4) as usize * 4)
            };
            let hl = hl.max(4).min(p.len());
            Dissection {
                port_off: Some(l4_off),
                payload_len: declared.saturating_sub(hl) as u32,
                partial_l4: true,
                ..base(
                    (
                        u16::from_be_bytes([p[0], p[1]]),
                        u16::from_be_bytes([p[2], p[3]]),
                    ),
                    l4_off + hl,
                )
            }
        }
        _ => Dissection {
            payload_len: declared as u32,
            ..base((0, 0), l4_off)
        },
    };
    Dissection { frag, ..dis }
}
