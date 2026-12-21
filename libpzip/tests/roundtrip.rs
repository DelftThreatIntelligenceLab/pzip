use libpzip::archive::{
    Archive, Coder, Options, PacketOrder, Side, Strategy, compress, compress_to, filter_reference,
    flow_table,
};
use libpzip::codec::Codec;
use libpzip::dissect::{Keying, LINKTYPE_RAW, dissect};
use libpzip::filter::Expr;
use libpzip::pcap::{Capture, Format, Packet, PcapFile, PcapView, make_header};
use libpzip::synth::{Rng, Scenario, generate};

fn roundtrip(pcap: &PcapFile, opts: &Options) -> Vec<u8> {
    let c = compress(pcap, opts).unwrap();
    let (d, stats) = Archive::open(&c).unwrap().decompress(None, 4).unwrap();
    assert_eq!(
        d,
        pcap.to_bytes(),
        "round trip mismatch for {:?} {:?}/{:?}",
        opts.strategy,
        opts.header,
        opts.payload
    );
    assert_eq!(stats.packets_out, pcap.packets.len());
    c
}

/// Fast options with `st`: zstd 1 on both sides.
fn fast(st: Strategy) -> Options {
    Options {
        strategy: st,
        threads: 4,
        ..Default::default()
    }
    .with_coder(Coder::zstd(1))
}

/// Every order and a single block or many, each with zstd on both sides, xz
/// headers with zstd payloads, and zstd headers with xz payloads.
fn all_options() -> Vec<Options> {
    let mut v = Vec::new();
    for order in [PacketOrder::Flows, PacketOrder::Services] {
        for block_size in [0, 64 << 10] {
            for (header, payload) in [
                (Coder::zstd(1), Coder::zstd(1)),
                (Coder::xz(1), Coder::zstd(1)),
                (Coder::zstd(1), Coder::xz(1)),
            ] {
                v.push(Options {
                    strategy: Strategy { order, block_size },
                    header,
                    payload,
                    threads: 4,
                    ..Default::default()
                });
            }
        }
    }
    v
}

fn with_format(mut p: PcapFile, big_endian: bool, nanos: bool, linktype: u32) -> PcapFile {
    p.header = make_header(big_endian, nanos, linktype);
    p.format = Format::parse(&p.header).unwrap();
    p
}

#[test]
fn every_strategy_is_lossless() {
    let pcap = generate(Scenario::Mixed, 1, 40);
    assert!(pcap.packets.len() > 1000);
    for opts in all_options() {
        roundtrip(&pcap, &opts);
    }
}

#[test]
fn file_format_variants_are_lossless() {
    let base = generate(Scenario::Web, 2, 10);
    // Big-endian, nanosecond timestamps.
    let mut p = with_format(base.clone(), true, true, 1);
    for (i, pkt) in p.packets.iter_mut().enumerate() {
        pkt.ts_frac = pkt.ts_frac * 1000 + i as u32 % 1000;
    }
    roundtrip(&p, &fast(Strategy::default()));

    // Out-of-range fractions, non-monotonic time, snapped packets and a trailer.
    let mut p = base.clone();
    p.packets[3].ts_frac = 2_000_000;
    p.packets[5].ts_sec -= 100;
    p.packets[7].orig_len += 1000;
    p.packets[8].data.truncate(20);
    p.trailer = vec![1, 2, 3, 4, 5];
    let bytes = p.to_bytes();
    let p = PcapFile::parse(&bytes).unwrap();
    assert_eq!(p.trailer.len(), 5);
    for opts in all_options() {
        roundtrip(&p, &opts);
    }

    // Raw IP link type plus garbage frames that cannot be dissected.
    let mut p = with_format(base, false, false, LINKTYPE_RAW);
    let mut rng = Rng::new(9);
    for pkt in &mut p.packets {
        pkt.data.drain(..14);
        pkt.orig_len -= 14;
    }
    for i in 0..50 {
        let n = rng.range(1, 100) as usize;
        p.packets.insert(
            i * 7,
            Packet {
                ts_sec: 1,
                ts_frac: 2,
                orig_len: n as u32,
                data: rng.bytes(n),
            },
        );
    }
    assert!(
        dissect(LINKTYPE_RAW, &p.packets[1].data, Keying::ALL)
            .key
            .is_some()
    );
    for opts in all_options() {
        roundtrip(&p, &opts);
    }

    // Empty capture.
    let mut p = generate(Scenario::Dns, 3, 1);
    p.packets.clear();
    roundtrip(&p, &fast(Strategy::default()));
}

#[test]
fn filtered_decompression_matches_naive_filter() {
    let pcap = generate(Scenario::Mixed, 4, 60);
    let lt = pcap.format.linktype;
    let flows: Vec<_> = pcap
        .packets
        .iter()
        .filter_map(|p| dissect(lt, &p.data, Keying::ALL).key)
        .collect();
    let k = flows[flows.len() / 2];
    // Times from the capture itself: the first packet and a third of the way in.
    let secs = |i: usize| pcap.packets[i].ts_sec as f64 + pcap.packets[i].ts_frac as f64 / 1e6;
    let (t0, t1, t2) = (
        secs(0),
        secs(pcap.packets.len() / 3),
        secs(pcap.packets.len() / 2),
    );
    let filters = [
        format!("host {}", k.ip_a()),
        format!("host {} and port {}", k.ip_b(), k.pb),
        "proto udp".to_string(),
        "not port 443".to_string(),
        "net 10.0.0.0/8 and (port 80 or port 53)".to_string(),
        "net 2001:db8::/32".to_string(),
        "packets > 20".to_string(),
        "bytes >= 20K and proto tcp".to_string(),
        "dur > 2s or pkts <= 2".to_string(),
        format!("start >= {t1:.6}"),
        format!("time {t1:.6} .. {t2:.6}"),
        format!("time < {t0:.6}"),
        format!("not time < {t1:.6} and port 53"),
        format!("time >= {t2:.6} or host {}", k.ip_a()),
        format!("src host {}", k.ip_a()),
        format!("dst host {} and dst port {}", k.ip_b(), k.pb),
        "src port 53".to_string(),
        "dst net 10.0.0.0/8 and not src port 80".to_string(),
        "src or dst port 53 and src and dst net 0.0.0.0/0".to_string(),
        format!("not src host {} and time >= {t1:.6}", k.ip_b()),
    ];
    use PacketOrder::{Flows, Services};
    for (block_size, order) in [
        (0, Flows),
        (16 << 10, Flows),
        (1 << 20, Flows),
        (16 << 10, Services),
        (0, Services),
    ] {
        let c = compress(&pcap, &fast(Strategy { block_size, order })).unwrap();
        let ar = Archive::open(&c).unwrap();
        for f in &filters {
            let e = Expr::parse(f).unwrap();
            let expect = filter_reference(&pcap, &e);
            let (got, stats) = ar.decompress(Some(&e), 2).unwrap();
            assert!(
                got == expect,
                "filter '{f}' block_size {block_size} order {order:?}"
            );
            if block_size == 16 << 10 && f.contains("and port") {
                assert!(
                    stats.blocks_read < stats.blocks_total,
                    "single-flow filter should skip blocks"
                );
            }
        }
    }
}

#[test]
fn corrupt_archives_are_rejected() {
    let pcap = generate(Scenario::Web, 6, 5);
    let c = compress(&pcap, &fast(Strategy::default())).unwrap();
    assert!(Archive::open(&c[..c.len() - 1]).is_err());
    // Another version, or a flag this version does not know.
    for (at, x) in [(4, 1u8), (6, 0x80)] {
        let mut bad = c.clone();
        bad[at] ^= x;
        assert!(Archive::open(&bad).is_err(), "byte {at}");
    }
    assert!(Archive::open(b"PZIP").is_err());
    let mut bad = c.clone();
    bad[40] ^= 0xff;
    let r = Archive::open(&bad).and_then(|a| a.decompress(None, 1));
    assert!(r.is_err() || r.unwrap().0 != pcap.to_bytes());
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    hay.windows(needle.len()).any(|w| w == needle)
}

#[test]
fn strip_tls_keeps_handshakes_and_drops_app_data() {
    let orig = generate(Scenario::Tls, 7, 20);
    let mut pcap = orig.clone();
    let stats = libpzip::tls::strip_tls(&mut pcap);
    assert_eq!(stats.tls_flows, 20);
    assert!(stats.packets_truncated > 0);

    let before: usize = orig.packets.iter().map(|p| p.data.len()).sum();
    let after: usize = pcap.packets.iter().map(|p| p.data.len()).sum();
    assert!(
        after * 3 < before,
        "app data should dominate: {before} -> {after}"
    );

    let stripped = pcap.to_bytes();
    // SNI in the ClientHello survives.
    assert!(contains(&stripped, b"www.example.com") || contains(&stripped, b"api.example.com"));
    // Every original handshake record header still appears where it was.
    for (o, s) in orig.packets.iter().zip(&pcap.packets) {
        assert_eq!(o.orig_len, s.orig_len);
        assert!(s.data.len() <= o.data.len());
        let d = dissect(1, &o.data, Keying::ALL);
        let pl = &o.data[d.payload.clone()];
        if pl.first() == Some(&22) && pl.get(1) == Some(&3) {
            assert_eq!(&s.data[d.payload.start..d.payload.start + 5], &pl[..5]);
        }
        // Headers are never touched.
        assert_eq!(
            &s.data[..d.hdr_len.min(s.data.len())],
            &o.data[..d.hdr_len.min(s.data.len())]
        );
    }
    // Stripped output still round-trips losslessly.
    roundtrip(&pcap, &fast(Strategy::default()));
    // Non-TLS traffic is untouched.
    let mut web = generate(Scenario::Web, 8, 10);
    let w0 = web.to_bytes();
    assert_eq!(libpzip::tls::strip_tls(&mut web).tls_flows, 0);
    assert_eq!(web.to_bytes(), w0);
}

#[test]
fn sorting_and_columns_beat_plain_xz_on_synthetic_traffic() {
    let pcap = generate(Scenario::Mixed, 10, 60);
    let raw = pcap.to_bytes();
    let xz = libpzip::codec::xz_compress(&raw, 6).len();
    let c = compress(&pcap, &Options::default().with_coder(Coder::xz(6))).unwrap();
    assert!(c.len() < xz, "pzip {} vs xz {}", c.len(), xz);
}

#[test]
fn checksum_transform_zeroes_valid_checksums() {
    // Synthetic packets carry correct IPv4, TCP and UDP checksums (v4 and v6).
    let pcap = generate(Scenario::Mixed, 11, 40);
    let (mut v6_seen, mut udp_seen) = (false, false);
    for p in &pcap.packets {
        let dis = dissect(1, &p.data, Keying::ALL);
        let mut d = p.data.clone();
        libpzip::delta::checksum_encode(&mut d, &dis);
        if let Some(ip) = &dis.ip4_hdr {
            assert_eq!(&d[ip.start + 10..ip.start + 12], &[0, 0]);
        }
        let l4 = dis.l4_csum.expect("synthetic segments are fully captured");
        assert_eq!(&d[l4.csum_off..l4.csum_off + 2], &[0, 0], "{:?}", dis.key);
        v6_seen |= dis.key.unwrap().v6;
        udp_seen |= dis.key.unwrap().proto == 17;
        libpzip::delta::checksum_decode(&mut d, &dis);
        assert_eq!(d, p.data, "decode must invert encode");
    }
    assert!(v6_seen && udp_seen);
}

/// A TCP conversation whose segments carry the timestamps option (after two
/// NOPs, as Linux sends it), alternating direction.
fn tcp_timestamps_pcap() -> PcapFile {
    use etherparse::{
        PacketBuilder,
        TcpOptionElement::{Noop, Timestamp},
    };
    let (a, b) = (
        ([10, 0, 0, 1], 40000u16, [2u8, 0, 0, 0, 0, 1]),
        ([10, 0, 0, 2], 443u16, [2u8, 0, 0, 0, 0, 2]),
    );
    let (mut seq, mut tsv) = ([1000u32, 900_000], [77u32, 5_000_000]);
    let mut packets = Vec::new();
    for i in 0..400u32 {
        let d = (i % 2) as usize;
        let ((sip, sp, smac), (dip, dp, dmac)) = if d == 0 { (a, b) } else { (b, a) };
        let payload = vec![b'x'; (i % 5 * 100) as usize];
        tsv[d] += 1 + i % 3;
        let mut data = Vec::new();
        PacketBuilder::ethernet2(smac, dmac)
            .ipv4(sip, dip, 64)
            .tcp(sp, dp, seq[d], 501)
            .ack(seq[1 - d])
            .options(&[Noop, Noop, Timestamp(tsv[d], tsv[1 - d])])
            .unwrap()
            .write(&mut data, &payload)
            .unwrap();
        seq[d] += payload.len() as u32;
        packets.push(Packet {
            ts_sec: 1_700_000_000 + i / 10,
            ts_frac: i * 997 % 1_000_000,
            orig_len: data.len() as u32,
            data,
        });
    }
    let header = make_header(false, false, 1);
    PcapFile {
        header,
        format: Format::parse(&header).unwrap(),
        packets,
        trailer: Vec::new(),
    }
}

#[test]
fn tcp_timestamps_are_predicted() {
    let pcap = tcp_timestamps_pcap();
    for opts in all_options() {
        roundtrip(&pcap, &opts);
    }
    // After the first packet of each direction, TSecr echoes the peer's last
    // TSval exactly and the MACs repeat: both code to zeros.
    let mut ctx = libpzip::delta::DeltaCtx::new();
    for (i, p) in pcap.packets.iter().enumerate() {
        let dis = dissect(1, &p.data, Keying::ALL);
        let t = dis.tcp.unwrap().ts_off.expect("timestamps option found");
        let mut d = p.data.clone();
        ctx.encode(&mut d, &dis);
        if i >= 2 {
            assert_eq!(&d[t + 4..t + 8], &[0; 4], "TSecr of packet {i}");
            assert_eq!(&d[..12], &[0; 12], "MACs of packet {i}");
        }
        if i == 1 {
            assert_eq!(
                &d[..12],
                &[0; 12],
                "the reply's MACs are the request's, swapped"
            );
        }
    }
}

/// A bulk transfer from `a` to `b`, one packet per millisecond, with what the
/// delta transform predicts: both TSval clocks tick at 1 kHz, `b` acks every
/// second segment and lags one segment behind, segment 100 is lost and
/// followed by SACKed duplicate acks until its retransmission, and the
/// windows stay put except for one change. Returns the pcap and, per packet,
/// whether it is a pure ack from `b`.
fn tcp_transfer_pcap() -> (PcapFile, Vec<bool>) {
    use etherparse::{
        PacketBuilder,
        TcpOptionElement::{Noop, SelectiveAcknowledgement, Timestamp},
    };
    let (a, b) = (
        ([10, 0, 0, 1], 40000u16, [2u8, 0, 0, 0, 0, 1]),
        ([10, 0, 0, 2], 443u16, [2u8, 0, 0, 0, 0, 2]),
    );
    let (mss, isn_a, isn_b) = (1000u32, 7_000u32, 900_000u32);
    let mut packets = Vec::new();
    let mut is_ack = Vec::new();
    let mut add = |ms: u32,
                   from_a: bool,
                   seq: u32,
                   ack: u32,
                   win: u16,
                   sack: Option<(u32, u32)>,
                   len: usize| {
        let ((sip, sp, smac), (dip, dp, dmac)) = if from_a { (a, b) } else { (b, a) };
        // TSval: 1 kHz clocks with different offsets; TSecr: the peer's.
        let (tsv, tse) = if from_a {
            (5_000 + ms, 77 + ms)
        } else {
            (77 + ms, 5_000 + ms)
        };
        let mut opts = vec![Noop, Noop, Timestamp(tsv, tse)];
        if let Some(block) = sack {
            opts.extend([Noop, Noop, SelectiveAcknowledgement(block, [None; 3])]);
        }
        let mut data = Vec::new();
        PacketBuilder::ethernet2(smac, dmac)
            .ipv4(sip, dip, 64)
            .tcp(sp, dp, seq, win)
            .ack(ack)
            .options(&opts)
            .unwrap()
            .write(&mut data, &vec![b'x'; len])
            .unwrap();
        packets.push(Packet {
            ts_sec: 1_700_000_000 + ms / 1000,
            ts_frac: ms % 1000 * 1000,
            orig_len: data.len() as u32,
            data,
        });
        is_ack.push(!from_a);
    };
    let end = |k: u32| isn_a + (k + 1) * mss;
    // Segment `k` goes out at `k` ms; `b` answers in the same millisecond.
    for k in 0..200u32 {
        let retransmit = k == 110;
        let seg = if retransmit {
            100
        } else if k > 110 {
            k - 1
        } else {
            k
        };
        if seg != 100 || retransmit {
            add(k, true, isn_a + seg * mss, isn_b, 502, None, mss as usize);
        }
        if (101..110).contains(&k) {
            // Duplicate acks for the hole at segment 100, SACKing what arrived since.
            add(k, false, isn_b, end(99), 1000, Some((end(100), end(k))), 0);
        } else if k % 2 == 1 || retransmit {
            add(
                k,
                false,
                isn_b,
                if retransmit { end(109) } else { end(seg - 1) },
                if k < 150 { 1000 } else { 2000 },
                None,
                0,
            );
        }
    }
    let header = make_header(false, false, 1);
    (
        PcapFile {
            header,
            format: Format::parse(&header).unwrap(),
            packets,
            trailer: Vec::new(),
        },
        is_ack,
    )
}

#[test]
fn tcp_transfer_fields_are_predicted() {
    let (pcap, is_ack) = tcp_transfer_pcap();
    for opts in all_options() {
        roundtrip(&pcap, &opts);
    }
    let mut ctx = libpzip::delta::DeltaCtx::new();
    let mut ranked = 0;
    let mut seen = [false; 2];
    for (i, p) in pcap.packets.iter().enumerate() {
        let dis = dissect(1, &p.data, Keying::ALL);
        let tcp = dis.tcp.unwrap();
        let mut d = p.data.clone();
        ctx.encode(&mut d, &dis);
        let u32_at = |o: usize| u32::from_be_bytes(d[o..o + 4].try_into().unwrap());
        assert_eq!(
            &d[16..18],
            &[0, 0],
            "IP total length of packet {i} equals the captured length"
        );
        if i >= 2 {
            // 0, except `b`'s first packet (1000 from nothing) and its one change (+1000).
            let win = u16::from_be_bytes(d[tcp.seq_off + 10..tcp.seq_off + 12].try_into().unwrap());
            assert!(win == 0 || win == 1000, "window of packet {i}: {win}");
        }
        // After a direction's first packet, TSval codes to the ticks since
        // its previous one (1 kHz clocks, 1 or 2 ms apart).
        let ts = tcp.ts_off.unwrap();
        if seen[dis.dir as usize] {
            assert!(
                (1..=2).contains(&u32_at(ts)),
                "TSval of packet {i}: {}",
                u32_at(ts)
            );
        }
        seen[dis.dir as usize] = true;
        // An ack that lags the data by one segment is the second candidate.
        if is_ack[i] && i > 10 && u32_at(tcp.seq_off + 4) == 1 {
            ranked += 1;
        }
    }
    assert!(ranked >= 90, "acks coded as rank 1: {ranked}");
}

#[test]
fn addresses_and_ports_reduce_to_the_direction() {
    let pcap = generate(Scenario::Mixed, 5, 10);
    for p in &pcap.packets {
        let mut dis = dissect(1, &p.data, Keying::ALL);
        let (Some(key), Some(o)) = (dis.key, dis.addr_off) else {
            continue;
        };
        let w = if key.v6 { 16 } else { 4 };
        let mut d = p.data.clone();
        libpzip::delta::addr_encode(&mut d, &dis);
        assert_eq!(d[o], dis.dir);
        assert!(d[o + 1..o + 2 * w].iter().all(|&b| b == 0));
        let dir = dis.dir;
        let mut tdis = dissect(1, &d, Keying::ALL);
        assert_eq!(
            (tdis.hdr_len, tdis.payload.clone()),
            (dis.hdr_len, dis.payload.clone())
        );
        libpzip::delta::addr_decode(&mut d, &mut tdis, Some(key)).unwrap();
        assert_eq!(d, p.data);
        dis.dir = dir;
        assert_eq!(tdis, dis);
    }
}

#[test]
fn telescope_round_trips_and_filters() {
    // Many sources and many ports, one packet per flow.
    let pcap = generate(Scenario::Telescope, 3, 20_000);
    let lt = pcap.format.linktype;
    for opts in all_options().into_iter().step_by(5) {
        roundtrip(&pcap, &opts);
    }
    let flows = Archive::open(&roundtrip(
        &pcap,
        &fast(Strategy {
            block_size: 256 << 10,
            ..Default::default()
        }),
    ))
    .unwrap()
    .flows()
    .unwrap()
    .len();
    let services = roundtrip(
        &pcap,
        &fast(Strategy {
            block_size: 256 << 10,
            order: PacketOrder::Services,
        }),
    );
    let ar = Archive::open(&services).unwrap();
    assert_eq!(ar.flows().unwrap().len(), flows);
    let keys: Vec<_> = pcap
        .packets
        .iter()
        .filter_map(|p| dissect(lt, &p.data, Keying::ALL).key)
        .collect();
    let k = keys[keys.len() / 3];
    for f in [
        format!("host {}", k.ip_a()),
        format!("port {} and proto tcp", k.pb),
        "net 198.18.7.0/24".to_string(),
        format!("host {} or port 23", k.ip_a()),
    ] {
        let e = Expr::parse(&f).unwrap();
        assert!(
            ar.decompress(Some(&e), 2).unwrap().0 == filter_reference(&pcap, &e),
            "filter '{f}'"
        );
    }
}

/// Three TCP connections from three hosts to one server, each sending
/// filler and then the same 400 KB random object: few addresses, much
/// payload, and repeats across blocks.
fn few_hosts_repeated_object() -> PcapFile {
    use libpzip::synth::{Conn, Endpoint, Link, Timeline};
    let mut rng = Rng::new(12);
    let object = rng.bytes(400_000);
    let ep = |rng: &mut Rng, last: u8, port: u16| {
        let mut ip = [0u8; 16];
        ip[..4].copy_from_slice(&[10, 0, 0, last]);
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&rng.bytes(6));
        Endpoint { ip, port, mac }
    };
    let mut tl: Timeline = Vec::new();
    for i in 0..3u8 {
        let (c, s) = (ep(&mut rng, 10 + i, 40_000 + i as u16), ep(&mut rng, 1, 80));
        let mut conn = Conn::new(
            &mut rng,
            Link {
                v6: false,
                vlan: None,
            },
            c,
            s,
            1_000_000 * i as u64,
        );
        conn.handshake(&mut tl, &mut rng);
        let filler = rng.bytes(100_000 + 1000 * i as usize);
        conn.send(&mut tl, &mut rng, false, &filler);
        conn.send(&mut tl, &mut rng, false, &object);
        conn.close(&mut tl, &mut rng);
    }
    tl.sort_by_key(|(t, _)| *t);
    let mut pcap = generate(Scenario::Dns, 1, 1);
    pcap.packets = tl
        .into_iter()
        .map(|(t, data)| Packet {
            ts_sec: (t / 1_000_000) as u32,
            ts_frac: (t % 1_000_000) as u32,
            orig_len: data.len() as u32,
            data,
        })
        .collect();
    pcap
}

#[test]
fn address_filter_is_sized_to_the_archive() {
    let absent: Vec<std::net::IpAddr> = (0..2000u32)
        .map(|i| std::net::IpAddr::from((0xc6_33_00_00 + i).to_be_bytes()))
        .collect();
    // Many addresses for the archive's size (a telescope): no room for a
    // filter (0.1% of the archive), so only the index answers, exactly.
    let pcap = generate(Scenario::Telescope, 6, 5_000);
    let lt = pcap.format.linktype;
    let ips: std::collections::HashSet<std::net::IpAddr> = pcap
        .packets
        .iter()
        .filter_map(|p| dissect(lt, &p.data, Keying::ALL).key)
        .flat_map(|k| [k.ip_a(), k.ip_b()])
        .collect();
    let ar_bytes = roundtrip(
        &pcap,
        &fast(Strategy {
            block_size: 32 << 10,
            ..Default::default()
        }),
    );
    let ar = Archive::open(&ar_bytes).unwrap();
    assert!(
        ar.summary.addr_filter.is_none(),
        "{} addresses in {} bytes",
        ips.len(),
        ar_bytes.len()
    );
    assert!(
        ips.iter()
            .all(|&ip| ar.contains_ip(ip, false).unwrap().is_none())
    );
    assert!(
        ips.iter()
            .all(|&ip| ar.contains_ip(ip, true).unwrap() == Some(true))
    );
    assert!(
        absent
            .iter()
            .all(|&ip| ar.contains_ip(ip, true).unwrap() == Some(false)),
        "exact check via the index"
    );

    // Few addresses and much payload: a 16-bit filter fits.
    let pcap = few_hosts_repeated_object();
    let ar_bytes = roundtrip(&pcap, &fast(Strategy::default()));
    let ar = Archive::open(&ar_bytes).unwrap();
    assert!(ar.summary.addr_filter.is_some());
    for ip in ["10.0.0.1", "10.0.0.10", "10.0.0.12"] {
        assert_eq!(
            ar.contains_ip(ip.parse().unwrap(), false).unwrap(),
            Some(true),
            "{ip}"
        );
    }
    let fp = absent
        .iter()
        .filter(|&&ip| ar.contains_ip(ip, false).unwrap() == Some(true))
        .count();
    assert!(
        fp <= 2,
        "{fp} false positives of {} at 16 bits",
        absent.len()
    );
    // A host the address filter rules out reads nothing but the directory.
    let (out, stats) = ar
        .decompress(
            Some(&Expr::parse(&format!("host {}", absent[0])).unwrap()),
            2,
        )
        .unwrap();
    assert_eq!(out, pcap.header);
    assert_eq!(stats.blocks_read, 0);
}

#[test]
fn time_filters_handle_backwards_timestamps() {
    // Timestamps that go backwards inside flows: the index's first/last
    // packet times are then not the flows' earliest/latest, and time filters
    // must still match exactly.
    let mut pcap = generate(Scenario::Mixed, 9, 20);
    let n = pcap.packets.len();
    for (i, p) in pcap.packets.iter_mut().enumerate() {
        if i % 11 == 5 {
            p.ts_sec -= 40;
        }
        if i % 17 == 3 {
            p.ts_sec += 25;
        }
    }
    let lt = pcap.format.linktype;
    let dis: Vec<_> = pcap
        .packets
        .iter()
        .map(|p| dissect(lt, &p.data, Keying::ALL))
        .collect();
    let (_, flows) = flow_table(&pcap, &dis, Keying::ALL);
    assert!(
        flows.iter().any(|f| f.min_ts != f.first_ts),
        "test needs backwards steps"
    );
    let mid = pcap.packets[n / 2].ts_sec;
    for st in [
        Strategy::default(),
        Strategy {
            block_size: 16 << 10,
            ..Default::default()
        },
    ] {
        let c = roundtrip(&pcap, &fast(st));
        let ar = Archive::open(&c).unwrap();
        let got: Vec<_> = ar
            .flows()
            .unwrap()
            .iter()
            .map(|f| (f.min_ts, f.max_ts, f.first_ts, f.last_ts))
            .collect();
        let want: Vec<_> = flows
            .iter()
            .map(|f| (f.min_ts, f.max_ts, f.first_ts, f.last_ts))
            .collect();
        assert_eq!(got, want, "index keeps earliest and latest times");
        for f in [
            format!("time < {}", mid - 30),
            format!("time {} .. {}", mid - 5, mid + 5),
            format!("end > {}", mid + 20),
            "dur >= 60s".to_string(),
        ] {
            let e = Expr::parse(&f).unwrap();
            assert!(
                ar.decompress(Some(&e), 2).unwrap().0 == filter_reference(&pcap, &e),
                "filter '{f}'"
            );
        }
    }
}

#[test]
fn dedup_shares_repeats_across_blocks() {
    let pcap = few_hosts_repeated_object();
    let one = roundtrip(
        &pcap,
        &fast(Strategy {
            block_size: 0,
            ..Default::default()
        }),
    );
    let c = roundtrip(
        &pcap,
        &fast(Strategy {
            block_size: 256 << 10,
            ..Default::default()
        }),
    );
    let ar = Archive::open(&c).unwrap();
    assert!(ar.blocks.len() >= 3);
    assert!(!ar.store.is_empty());
    // A single-flow query only loads the store blocks it references.
    let e = Expr::parse("host 10.0.0.11").unwrap();
    assert!(ar.decompress(Some(&e), 2).unwrap().0 == filter_reference(&pcap, &e));
    // The object is random: without dedup each block would hold a ~400 KB
    // copy; with it the blocks cost about as much as one block holding all.
    assert!(
        c.len() < one.len() + 100_000,
        "blocks {} vs one block {}",
        c.len(),
        one.len()
    );
}

#[test]
fn every_codec_is_lossless() {
    let pcap = generate(Scenario::Mixed, 13, 30);
    for st in [
        Strategy::default(),
        Strategy {
            block_size: 64 << 10,
            ..Default::default()
        },
    ] {
        for (header, payload) in [
            (Coder::xz(6), Coder::xz(6)),
            (Coder::zstd(19), Coder::zstd(19)),
            (Coder::xz(6), Coder::zstd(12)),
            (Coder::zstd(3), Coder::xz(1)),
        ] {
            let opts = Options {
                strategy: st,
                header,
                payload,
                threads: 4,
                header_nice_len: Some(128),
                ..Default::default()
            };
            let c = compress(&pcap, &opts).unwrap();
            let ar = Archive::open(&c).unwrap();
            assert_eq!(
                (ar.codec(Side::Header), ar.codec(Side::Payload)),
                (header.codec, payload.codec)
            );
            assert_eq!(ar.decompress(None, 4).unwrap().0, pcap.to_bytes());
            let e = Expr::parse("proto udp").unwrap();
            assert!(ar.decompress(Some(&e), 4).unwrap().0 == filter_reference(&pcap, &e));
        }
    }
}

#[test]
fn profiles_round_trip() {
    let pcap = generate(Scenario::Mixed, 14, 20);
    for opts in [
        Options::default(),
        Options::high_throughput(),
        Options::archive(),
    ] {
        let c = roundtrip(
            &pcap,
            &Options {
                strategy: Strategy {
                    block_size: 64 << 10,
                    ..opts.strategy
                },
                threads: 2,
                ..opts.clone()
            },
        );
        let ar = Archive::open(&c).unwrap();
        assert_eq!(
            (ar.codec(Side::Header), ar.codec(Side::Payload)),
            (opts.header.codec, opts.payload.codec)
        );
    }
    assert_eq!(Options::archive().header.codec, Codec::Xz);
}

#[test]
fn malformed_packets_roundtrip() {
    // Dissection must not depend on the bytes pzip's transforms rewrite (MACs,
    // addresses, ports, seq, ack, IP id, TCP timestamps, checksums), also for malformed packets: corrupt header bytes
    // and truncate at random, then require exact round trips.
    let base = generate(Scenario::Mixed, 21, 30);
    let mut rng = Rng::new(7);
    let mut pcap = base.clone();
    pcap.packets.clear();
    for p in &base.packets {
        for _ in 0..4 {
            let mut q = p.clone();
            for _ in 0..rng.range(1, 4) {
                let i = rng.below(q.data.len().min(80) as u64) as usize;
                q.data[i] = rng.next_u64() as u8;
            }
            if rng.chance(0.3) {
                let n = rng.below(q.data.len() as u64 + 1) as usize;
                q.data.truncate(n);
                q.orig_len = q.orig_len.max(n as u32);
            }
            pcap.packets.push(q);
        }
    }
    assert!(pcap.packets.len() > 10_000);
    for st in [
        Strategy::default(),
        Strategy {
            block_size: 64 << 10,
            ..Default::default()
        },
        Strategy {
            order: PacketOrder::Services,
            block_size: 64 << 10,
        },
    ] {
        roundtrip(&pcap, &fast(st));
    }
}

#[test]
fn view_compresses_like_owned_capture() {
    // A PcapView borrows the file; it must produce the same archive as the
    // owned PcapFile, for every strategy, and compress_to the same bytes.
    let mut pcap = generate(Scenario::Mixed, 5, 20);
    pcap.trailer = vec![1, 2, 3];
    let bytes = pcap.to_bytes();
    let view = PcapView::parse(&bytes).unwrap();
    assert_eq!(view.len(), pcap.packets.len());
    assert_eq!(view.trailer(), &[1, 2, 3]);
    for opts in all_options().into_iter().step_by(2) {
        let owned = compress(&pcap, &opts).unwrap();
        assert_eq!(
            compress(&view, &opts).unwrap(),
            owned,
            "{:?}",
            opts.strategy
        );
        let mut streamed = Vec::new();
        assert_eq!(
            compress_to(&view, &opts, &mut streamed).unwrap(),
            owned.len() as u64
        );
        assert_eq!(streamed, owned);
    }
}

#[test]
fn verify_compares_with_the_original() {
    let pcap = generate(Scenario::Mixed, 6, 20);
    let bytes = pcap.to_bytes();
    for st in [
        Strategy::default(),
        Strategy {
            block_size: 64 << 10,
            ..Default::default()
        },
        Strategy {
            order: PacketOrder::Services,
            block_size: 0,
        },
    ] {
        let c = compress(&pcap, &fast(st)).unwrap();
        let ar = Archive::open(&c).unwrap();
        assert!(ar.verify(&bytes, 2).unwrap());
        let mut changed = bytes.clone();
        let i = changed.len() / 2;
        changed[i] ^= 1;
        assert!(!ar.verify(&changed, 2).unwrap(), "a flipped byte");
        assert!(
            !ar.verify(&bytes[..bytes.len() - 1], 2).unwrap(),
            "a shorter original"
        );
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(!ar.verify(&longer, 2).unwrap(), "a longer original");
    }
}

#[test]
fn memory_limit_does_not_change_the_archive() {
    let pcap = generate(Scenario::Mixed, 8, 20);
    let st = Strategy {
        block_size: 32 << 10,
        ..Default::default()
    };
    let base = Options {
        strategy: st,
        threads: 4,
        ..Default::default()
    }
    .with_coder(Coder::zstd(3));
    let free = compress(&pcap, &base).unwrap();
    for limit in [1, 64 << 20, 1 << 40] {
        let opts = Options {
            memory_limit: limit,
            ..base.clone()
        };
        assert_eq!(compress(&pcap, &opts).unwrap(), free, "limit {limit}");
    }
    // The zstd estimate grows with the level and is in the expected range.
    use libpzip::codec::compress_memory;
    let (z3, z15) = (
        compress_memory(Codec::Zstd, 3, 16 << 20),
        compress_memory(Codec::Zstd, 15, 16 << 20),
    );
    assert!(z3 < z15 && z15 > 30 << 20 && z15 < 200 << 20, "{z3} {z15}");
}

#[test]
fn decompress_to_streams_the_same_bytes() {
    let pcap = generate(Scenario::Mixed, 10, 20);
    let c = compress(
        &pcap,
        &fast(Strategy {
            block_size: 64 << 10,
            ..Default::default()
        }),
    )
    .unwrap();
    let ar = Archive::open(&c).unwrap();
    for f in [None, Some(Expr::parse("port 53").unwrap())] {
        let (want, ws) = ar.decompress(f.as_ref(), 2).unwrap();
        let mut got = Vec::new();
        let gs = ar.decompress_to(f.as_ref(), 2, &mut got).unwrap();
        assert_eq!(got, want);
        assert_eq!(gs.packets_out, ws.packets_out);
    }
}
