//! Keying of TCP/UDP packets without a complete transport header: headers
//! cut by a small snaplen and IP fragments (archive flags `PARTIAL_L4` and
//! `FRAG_FLOWS`). The first two captures are the ones from the issue that
//! reported port filters missing such packets.

use libpzip::archive::{
    Archive, F_FRAG_FLOWS, F_PARTIAL_L4, Options, PacketOrder, compress, compress_to_report,
    filter_reference_with,
};
use libpzip::bounded::{Bounds, Part, compress_file, decompress_file};
use libpzip::dissect::{Keying, dissect};
use libpzip::filter::Expr;
use libpzip::pcap::{Packet, PcapFile, make_header};
use libpzip::synth::{Scenario, generate};

const PARTIAL_ONLY: Keying = Keying {
    partial_l4: true,
    frag_flows: false,
};
const FRAGS_ONLY: Keying = Keying {
    partial_l4: false,
    frag_flows: true,
};
const KEYINGS: [Keying; 4] = [Keying::ALL, PARTIAL_ONLY, FRAGS_ONLY, Keying::NONE];

const C: [u8; 4] = [10, 0, 0, 2];
const S: [u8; 4] = [192, 0, 2, 10];
const R: [u8; 4] = [198, 51, 100, 53];

fn csum(data: &[u8]) -> u16 {
    let mut s: u32 = data
        .chunks(2)
        .map(|c| u16::from_be_bytes([c[0], *c.get(1).unwrap_or(&0)]) as u32)
        .sum();
    while s > 0xffff {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn eth(ethertype: u16) -> Vec<u8> {
    let mut f = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1];
    f.extend_from_slice(&ethertype.to_be_bytes());
    f
}

/// An IPv4 packet in an Ethernet frame; `frag`: (more fragments, offset in
/// 8-byte units).
fn ip4(src: [u8; 4], dst: [u8; 4], proto: u8, id: u16, frag: (bool, u16), l4: &[u8]) -> Vec<u8> {
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&(20 + l4.len() as u16).to_be_bytes());
    ip.extend_from_slice(&id.to_be_bytes());
    ip.extend_from_slice(&((frag.0 as u16) << 13 | frag.1).to_be_bytes());
    ip.extend_from_slice(&[64, proto, 0, 0]);
    ip.extend_from_slice(&src);
    ip.extend_from_slice(&dst);
    let c = csum(&ip);
    ip[10..12].copy_from_slice(&c.to_be_bytes());
    let mut f = eth(0x0800);
    f.extend(ip);
    f.extend_from_slice(l4);
    f
}

/// An IPv6 packet with a fragment header in an Ethernet frame.
fn ip6_frag(src: u8, dst: u8, proto: u8, id: u32, frag: (bool, u16), l4: &[u8]) -> Vec<u8> {
    let addr = |x: u8| {
        let mut a = [0u8; 16];
        a[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        a[15] = x;
        a
    };
    let mut f = eth(0x86dd);
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&(8 + l4.len() as u16).to_be_bytes());
    f.extend_from_slice(&[44, 64]);
    f.extend_from_slice(&addr(src));
    f.extend_from_slice(&addr(dst));
    f.extend_from_slice(&[proto, 0]);
    f.extend_from_slice(&(frag.1 << 3 | frag.0 as u16).to_be_bytes());
    f.extend_from_slice(&id.to_be_bytes());
    f.extend_from_slice(l4);
    f
}

fn udp(sp: u16, dp: u16, len: usize, payload: &[u8]) -> Vec<u8> {
    let mut u = sp.to_be_bytes().to_vec();
    u.extend_from_slice(&dp.to_be_bytes());
    u.extend_from_slice(&(len as u16).to_be_bytes());
    u.extend_from_slice(&[0x12, 0x34]);
    u.extend_from_slice(payload);
    u
}

fn tcp(sp: u16, dp: u16, flags: u8, opts: &[u8], payload: &[u8]) -> Vec<u8> {
    assert_eq!(opts.len() % 4, 0);
    let mut t = sp.to_be_bytes().to_vec();
    t.extend_from_slice(&dp.to_be_bytes());
    t.extend_from_slice(&[0; 8]);
    t.extend_from_slice(&[
        (((20 + opts.len()) / 4) << 4) as u8,
        flags,
        0x20,
        0,
        0xab,
        0xcd,
        0,
        0,
    ]);
    t.extend_from_slice(opts);
    t.extend_from_slice(payload);
    t
}

/// Packets with times in µs, captured up to `snaplen` bytes.
fn pcap(pkts: Vec<(u64, Vec<u8>)>, snaplen: usize) -> PcapFile {
    PcapFile {
        header: make_header(false, false, 1),
        format: libpzip::pcap::Format {
            big_endian: false,
            nanos: false,
            linktype: 1,
        },
        packets: pkts
            .into_iter()
            .map(|(t, d)| Packet {
                ts_sec: 1_765_000_000 + (t / 1_000_000) as u32,
                ts_frac: (t % 1_000_000) as u32,
                orig_len: d.len() as u32,
                data: d[..d.len().min(snaplen)].to_vec(),
            })
            .collect(),
        trailer: Vec::new(),
    }
}

/// A capture from `testdata/` (made by `testdata/gen_keying.py`).
fn testdata(name: &str) -> PcapFile {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata/").to_string() + name;
    PcapFile::parse(&std::fs::read(path).unwrap()).unwrap()
}

/// The issue's first capture: a DNS query and a TXT response in three IP
/// fragments.
fn frag_pcap() -> PcapFile {
    testdata("frag.pcap")
}

/// The issue's second capture: a TCP connection captured with snaplen 68,
/// which cuts the options of the SYN and the SYN-ACK.
fn syn68_pcap() -> PcapFile {
    testdata("syn68.pcap")
}

/// Every corner: the issue's packets, IPv6 and TCP fragments, a later
/// fragment before its first one, fragments without a first one or beyond
/// the window, a first fragment too short for the ports, equal addresses,
/// fragmented ICMP, all among ordinary traffic.
fn corner_pcap() -> PcapFile {
    let mut pkts: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut add = |p: &PcapFile, t0: u64| {
        for x in &p.packets {
            let t = t0 + (x.ts_sec as u64 - 1_765_000_000) * 1_000_000 + x.ts_frac as u64;
            pkts.push((t, x.data.clone()));
        }
    };
    add(&frag_pcap(), 0);
    add(&generate(Scenario::Mixed, 9, 3).packets_as_pcap(), 0);
    let t = 5_000_000;
    let body = udp(5353, 5353, 2008, &[3; 2000]);
    // IPv6 UDP: later fragment first, then the first, then the last.
    pkts.push((
        t,
        ip6_frag(1, 2, 17, 0xdead, (true, 1000 / 8), &body[1000..1600]),
    ));
    pkts.push((t + 10, ip6_frag(1, 2, 17, 0xdead, (true, 0), &body[..1000])));
    pkts.push((
        t + 20,
        ip6_frag(1, 2, 17, 0xdead, (false, 1600 / 8), &body[1600..]),
    ));
    // TCP fragments, same id reused 40 s later (beyond the window of the
    // first group's first fragment, matched by the second's).
    let seg = tcp(40000, 8080, 0x18, &[], &[9; 1500]);
    for (dt, id) in [(0u64, 99u16), (40_000_000, 99)] {
        pkts.push((t + dt, ip4(C, S, 6, id, (true, 0), &seg[..800])));
        pkts.push((t + dt + 5, ip4(C, S, 6, id, (false, 100), &seg[800..])));
    }
    // A later fragment 31 s after its first: unmatched.
    pkts.push((
        t + 100,
        ip4(S, C, 17, 5, (true, 0), &udp(1111, 2222, 1608, &[1; 800])),
    ));
    pkts.push((
        t + 100 + 31_000_000,
        ip4(S, C, 17, 5, (false, 101), &[2; 800]),
    ));
    // Later fragments without a first one.
    pkts.push((t + 200, ip4(R, S, 17, 6, (false, 50), &[4; 300])));
    // A first fragment with 2 bytes of UDP header captured: no ports.
    let mut short = ip4(R, S, 17, 8, (true, 0), &udp(7777, 53, 1000, &[5; 600]));
    short.truncate(14 + 20 + 2);
    pkts.push((t + 300, short));
    pkts.push((t + 301, ip4(R, S, 17, 8, (false, 76), &[6; 400])));
    // Equal source and destination.
    pkts.push((
        t + 400,
        ip4(C, C, 17, 11, (true, 0), &udp(9, 9, 1008, &[7; 600])),
    ));
    pkts.push((t + 401, ip4(C, C, 17, 11, (false, 76), &[8; 400])));
    // Fragmented ICMP: no ports either way.
    pkts.push((
        t + 500,
        ip4(C, R, 1, 12, (true, 0), &[8, 0, 0, 0, 0, 1, 0, 1, 0, 0]),
    ));
    pkts.push((t + 501, ip4(C, R, 1, 12, (false, 1), &[0; 100])));
    pkts.sort_by_key(|p| p.0);
    let mut p = pcap(pkts, 65535);
    // The snaplen-68 connection, kept truncated.
    for x in syn68_pcap().packets {
        p.packets.push(Packet {
            ts_sec: x.ts_sec + 50,
            ..x
        });
    }
    p
}

trait AsPcap {
    fn packets_as_pcap(&self) -> PcapFile;
}

impl AsPcap for PcapFile {
    /// Times relative to the first packet, as `pcap` takes them.
    fn packets_as_pcap(&self) -> PcapFile {
        let us = |x: &Packet| x.ts_sec as u64 * 1_000_000 + x.ts_frac as u64;
        let t0 = self.packets.iter().map(us).min().unwrap();
        pcap(
            self.packets
                .iter()
                .map(|x| (us(x) - t0, x.data.clone()))
                .collect(),
            65535,
        )
    }
}

fn opts(keying: Keying) -> Options {
    Options {
        keying,
        threads: 2,
        ..Options::default()
    }
}

fn filtered(ar: &Archive, f: &str) -> PcapFile {
    PcapFile::parse(&ar.decompress(Some(&Expr::parse(f).unwrap()), 2).unwrap().0).unwrap()
}

fn flow_names(ar: &Archive) -> Vec<(String, u64)> {
    ar.flows()
        .unwrap()
        .iter()
        .map(|f| (f.key.map_or("-".into(), |k| k.to_string()), f.pkts))
        .collect()
}

#[test]
fn issue_captures_with_and_without_options() {
    // Per capture: port filters with their packet counts and the flows,
    // with the option that concerns the capture on, then off.
    type Flows = &'static [(&'static str, u64)];
    // Filter, packets with the option, packets without.
    type Filters = &'static [(&'static str, usize, usize)];
    let cases: [(PcapFile, Keying, Filters, Flows, Flows); 2] = [
        (
            frag_pcap(),
            FRAGS_ONLY,
            &[
                ("port 53", 4, 1),
                ("port 53000", 4, 1),
                ("src port 53", 3, 0),
            ],
            &[("udp 10.0.0.2:53000 <-> 198.51.100.53:53", 4)],
            &[
                ("udp 10.0.0.2:53000 <-> 198.51.100.53:53", 1),
                ("udp 10.0.0.2:0 <-> 198.51.100.53:0", 3),
            ],
        ),
        (
            syn68_pcap(),
            PARTIAL_ONLY,
            &[("port 443", 4, 2), ("dst port 443", 3, 2)],
            &[("tcp 10.0.0.2:42000 <-> 192.0.2.10:443", 4)],
            &[
                ("tcp 10.0.0.2:0 <-> 192.0.2.10:0", 2),
                ("tcp 10.0.0.2:42000 <-> 192.0.2.10:443", 2),
            ],
        ),
    ];
    for (p, needed, filters, flows_on, flows_off) in cases {
        for keying in KEYINGS {
            let on = (needed.partial_l4 && keying.partial_l4)
                || (needed.frag_flows && keying.frag_flows);
            let z = compress(&p, &opts(keying)).unwrap();
            let ar = Archive::open(&z).unwrap();
            assert_eq!(
                (ar.has(F_PARTIAL_L4), ar.has(F_FRAG_FLOWS)),
                (keying.partial_l4, keying.frag_flows)
            );
            assert_eq!(
                ar.decompress(None, 2).unwrap().0,
                p.to_bytes(),
                "{keying:?}"
            );
            let want: Vec<(String, u64)> = if on { flows_on } else { flows_off }
                .iter()
                .map(|&(k, n)| (k.to_string(), n))
                .collect();
            assert_eq!(flow_names(&ar), want, "{keying:?}");
            for &(f, n_on, n_off) in filters {
                let got = filtered(&ar, f);
                assert_eq!(
                    got.packets.len(),
                    if on { n_on } else { n_off },
                    "{keying:?} {f}"
                );
                let e = Expr::parse(f).unwrap();
                assert!(
                    got.to_bytes() == filter_reference_with(&p, &e, keying),
                    "{keying:?} {f}"
                );
            }
        }
    }
}

#[test]
fn truncated_syn_dissects_to_its_ports_only() {
    let p = syn68_pcap();
    assert_eq!(p.packets[0].data.len(), 68);
    // The truncated SYN: ports and the header's captured part, no TCP fields.
    let d = dissect(1, &p.packets[0].data, Keying::ALL);
    assert!(d.partial_l4 && d.tcp.is_none() && d.l4_csum.is_none());
    assert_eq!((d.key.unwrap().pa, d.key.unwrap().pb), (42000, 443));
    assert_eq!(d.hdr_len, 68);
    let d = dissect(1, &p.packets[0].data, Keying::NONE);
    assert!(d.ports_unread());
}

#[test]
fn compression_counts_what_an_option_left_out() {
    let count = |p: &PcapFile, k: Keying| {
        let mut out = Vec::new();
        compress_to_report(p, &opts(k), &mut out).unwrap().1
    };
    let (f, s) = (frag_pcap(), syn68_pcap());
    for p in [&f, &s] {
        assert_eq!(count(p, Keying::ALL), Default::default());
    }
    let pf = |p: &PcapFile, k: Keying| {
        let u = count(p, k);
        (u.partial, u.frags)
    };
    // The first fragment and the two later ones.
    assert_eq!(pf(&f, PARTIAL_ONLY), (0, 3));
    assert_eq!(pf(&f, Keying::NONE), (0, 3));
    assert_eq!(pf(&f, FRAGS_ONLY), (0, 0));
    // The SYN and the SYN-ACK.
    assert_eq!(pf(&s, FRAGS_ONLY), (2, 0));
    assert_eq!(count(&s, Keying::NONE).partial, 2);
}

#[test]
fn corner_cases_round_trip_and_filter_like_the_reference() {
    let p = corner_pcap();
    let filters = [
        "port 53",
        "src port 53",
        "dst port 53000",
        "port 5353",
        "port 8080 or port 2222",
        "not port 443",
        "port 0",
        "proto udp and host 198.51.100.53",
        "proto icmp",
    ];
    for keying in KEYINGS {
        for order in [PacketOrder::Flows, PacketOrder::Services] {
            let mut o = opts(keying);
            o.strategy.order = order;
            o.strategy.block_size = 4096;
            let z = compress(&p, &o).unwrap();
            let ar = Archive::open(&z).unwrap();
            assert_eq!(ar.keying(), keying);
            assert_eq!(
                ar.decompress(None, 2).unwrap().0,
                p.to_bytes(),
                "{keying:?}"
            );
            for f in filters {
                let e = Expr::parse(f).unwrap();
                assert!(
                    ar.decompress(Some(&e), 2).unwrap().0 == filter_reference_with(&p, &e, keying),
                    "{keying:?} {order:?} {f}"
                );
            }
        }
    }
    let ar_flows = |k| flow_names(&Archive::open(&compress(&p, &opts(k)).unwrap()).unwrap());
    let all = ar_flows(Keying::ALL);
    let has = |s: &str, n: u64| all.iter().any(|(k, c)| k == s && *c == n);
    // Matched across the window boundary and out of order.
    assert!(
        has("udp [2001:db8::1]:5353 <-> [2001:db8::2]:5353", 3),
        "{all:?}"
    );
    assert!(has("tcp 10.0.0.2:40000 <-> 192.0.2.10:8080", 4), "{all:?}");
    assert!(has("udp 10.0.0.2:9 <-> 10.0.0.2:9", 2), "{all:?}");
    // Unmatched: beyond the window, no first fragment, a too-short first one.
    assert!(has("udp 10.0.0.2:2222 <-> 192.0.2.10:1111", 1), "{all:?}");
    assert!(has("udp 10.0.0.2:0 <-> 192.0.2.10:0", 1), "{all:?}");
    assert!(has("udp 192.0.2.10:0 <-> 198.51.100.53:0", 3), "{all:?}");
    assert!(has("icmp 10.0.0.2 <-> 198.51.100.53", 2), "{all:?}");
}

/// Thousands of fragmented datagrams with reused ids, later fragments
/// often before their first one: enough fragment records to spill.
fn many_frags_pcap() -> PcapFile {
    let mut pkts = Vec::new();
    let mut x: u64 = 1;
    for k in 0..3000u64 {
        x = x
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let (id, host) = ((x >> 40) as u16 % 50, (x >> 20) as u8 % 4);
        let src = [10, 1, 0, host];
        let t = k * 20_000;
        let body = udp(1000 + host as u16, 53, 1208, &[k as u8; 1200]);
        let first = ip4(src, R, 17, id, (true, 0), &body[..600]);
        let later = ip4(src, R, 17, id, (false, 75), &body[600..]);
        let swap = x >> 63 == 1;
        pkts.push((t, if swap { later.clone() } else { first.clone() }));
        pkts.push((t + 7, if swap { first } else { later }));
    }
    pcap(pkts, 65535)
}

#[test]
fn bounded_compression_matches_in_memory() {
    for p in [corner_pcap(), many_frags_pcap()] {
        bounded_matches(&p);
    }
}

fn bounded_matches(p: &PcapFile) {
    let dir = std::env::temp_dir().join(format!("pzip-keying-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("in-{}.pcap", p.packets.len()));
    std::fs::write(&path, p.to_bytes()).unwrap();
    for keying in KEYINGS {
        for order in [PacketOrder::Flows, PacketOrder::Services] {
            let mut o = opts(keying);
            o.strategy.order = order;
            o.strategy.block_size = 4096;
            let want = compress(p, &o).unwrap();
            // Uncapped: the flow table, unless fragments need the sorts;
            // capped: every sort spills.
            for cap in [0, 1 << 10] {
                let b = Bounds {
                    sort_cap: cap,
                    ..Bounds::new(512 << 20, dir.clone())
                };
                let mut got = Vec::new();
                let r = compress_file(&path, &o, &b, &mut got).unwrap();
                assert!(got == want, "{keying:?} {order:?} cap {cap}");
                let mut sink = Vec::new();
                let want_unkeyed = compress_to_report(p, &o, &mut sink).unwrap().1;
                assert_eq!(r.unkeyed, want_unkeyed, "{keying:?}");
                assert_eq!(
                    r.unkeyed == Default::default(),
                    keying == Keying::ALL || p.packets.len() == 6000 && keying.frag_flows,
                    "{keying:?}"
                );
                let apath = dir.join("a.pz");
                std::fs::write(&apath, &got).unwrap();
                let e = Expr::parse("port 53 or port 5353").unwrap();
                let mut out = Vec::new();
                decompress_file(&apath, &b, Some(&e), 2, &mut |part| {
                    match part {
                        Part::Header(x) | Part::Record(x) | Part::Trailer(x) => {
                            out.extend_from_slice(x)
                        }
                    }
                    Ok(())
                })
                .unwrap();
                assert!(
                    out == filter_reference_with(p, &e, keying),
                    "{keying:?} {order:?}"
                );
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn transformed_partial_packets_dissect_the_same() {
    // The decoder dissects the packet after the transforms: offsets must not
    // change, and the address transform must restore the ports.
    let p = corner_pcap();
    for x in &p.packets {
        let dis = dissect(1, &x.data, Keying::ALL);
        let (Some(key), Some(_)) = (dis.key, dis.addr_off) else {
            continue;
        };
        let mut d = x.data.clone();
        libpzip::delta::addr_encode(&mut d, &dis);
        let mut tdis = dissect(1, &d, Keying::ALL);
        assert_eq!(
            (tdis.hdr_len, tdis.port_off, tdis.partial_l4),
            (dis.hdr_len, dis.port_off, dis.partial_l4)
        );
        libpzip::delta::addr_decode(&mut d, &mut tdis, Some(key)).unwrap();
        assert_eq!(d, x.data);
    }
}
