use libpzip::archive::{Archive, Coder, Options, compress, filter_reference, merge};
use libpzip::dissect::{Keying, dissect};
use libpzip::filter::Expr;
use libpzip::pcap::{PcapFile, concat, merge_by_time};
use libpzip::search::{Depth, find_archives, search};
use libpzip::synth::{Scenario, generate};
use std::path::PathBuf;

/// Four captures an hour apart, compressed into a directory tree, plus a
/// file that is not an archive.
fn archive_tree() -> (PathBuf, Vec<PcapFile>) {
    let dir = std::env::temp_dir().join(format!("pzip-search-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    let mut pcaps = Vec::new();
    for i in 0..4u32 {
        let mut p = generate(
            if i % 2 == 0 {
                Scenario::Mixed
            } else {
                Scenario::Web
            },
            100 + i as u64,
            8,
        );
        for pk in &mut p.packets {
            pk.ts_sec += i * 3600;
        }
        let path = if i < 2 {
            dir.join(format!("cap{i}.pz"))
        } else {
            dir.join("sub").join(format!("cap{i}.pz"))
        };
        std::fs::write(
            &path,
            compress(&p, &Options::default().with_coder(Coder::zstd(3))).unwrap(),
        )
        .unwrap();
        pcaps.push(p);
    }
    std::fs::write(dir.join("sub").join("broken.pz"), b"not an archive").unwrap();
    (dir, pcaps)
}

#[test]
fn search_matches_filtering_each_capture() {
    let (dir, pcaps) = archive_tree();
    let archives = find_archives(std::slice::from_ref(&dir)).unwrap();
    assert_eq!(archives.len(), 5, "{archives:?}");

    let lt = pcaps[2].format.linktype;
    let k = pcaps[2]
        .packets
        .iter()
        .filter_map(|p| dissect(lt, &p.data, Keying::ALL).key)
        .nth(40)
        .unwrap();
    let t1 = pcaps[1].packets[pcaps[1].packets.len() / 2].ts_sec;
    let cases = [
        // (filter, archives the summary must rule out at least)
        (format!("host {} and host {}", k.ip_a(), k.ip_b()), 0),
        (format!("time {} .. {}", t1 - 5, t1 + 5), 3),
        ("host 203.0.113.250".to_string(), 3),
        ("proto udp or port 80".to_string(), 0),
        // Covers every capture: decided by the summaries without opening any.
        ("time 1000000000 .. 4000000000".to_string(), 0),
    ];
    for (f, min_ruled_out) in cases {
        let e = Expr::parse(&f).unwrap();
        let mut hits = Vec::new();
        let stats = search(&archives, &e, Depth::Packets, 2, |h| {
            hits.push(h);
            Ok(())
        })
        .unwrap();
        // Without the packets, the same archives are found.
        let paths = |d| {
            let mut v = Vec::new();
            search(&archives, &e, d, 2, |h| {
                v.push(h.path);
                Ok(())
            })
            .unwrap();
            v
        };
        let found: Vec<_> = hits.iter().map(|h| h.path.clone()).collect();
        assert_eq!(paths(Depth::Exact), found, "'{f}': exact paths");
        assert_eq!(stats.archives, 5);
        assert_eq!(
            stats.errors.len(),
            1,
            "the broken file is reported, not fatal"
        );
        assert!(
            stats.ruled_out >= min_ruled_out,
            "'{f}': ruled out {}",
            stats.ruled_out
        );
        // The merged hits equal filtering every capture directly, merged.
        let expect: Vec<Vec<u8>> = pcaps.iter().map(|p| filter_reference(p, &e)).collect();
        let want: Vec<&[u8]> = expect
            .iter()
            .map(Vec::as_slice)
            .filter(|b| !PcapFile::parse(b).unwrap().packets.is_empty())
            .collect();
        let got: Vec<&[u8]> = hits
            .iter()
            .map(|h| h.packets.as_ref().unwrap().1.as_slice())
            .collect();
        assert_eq!(got.len(), want.len(), "'{f}': archives with matches");
        if !want.is_empty() {
            assert!(
                merge_by_time(&got).unwrap() == merge_by_time(&want).unwrap(),
                "'{f}': merged output"
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn merge_orders_by_time_and_checks_link_types() {
    let a = generate(Scenario::Dns, 1, 20);
    let mut b = generate(Scenario::Dns, 2, 20);
    for p in &mut b.packets {
        p.ts_sec += 1;
    }
    let (ab, bb) = (a.to_bytes(), b.to_bytes());
    let m = PcapFile::parse(&merge_by_time(&[&ab, &bb]).unwrap()).unwrap();
    assert_eq!(m.packets.len(), a.packets.len() + b.packets.len());
    assert!(
        m.packets
            .windows(2)
            .all(|w| (w[0].ts_sec, w[0].ts_frac) <= (w[1].ts_sec, w[1].ts_frac))
    );
    let mut raw = b.clone();
    raw.header = libpzip::pcap::make_header(false, false, 101);
    raw.format = libpzip::pcap::Format::parse(&raw.header).unwrap();
    assert!(
        merge_by_time(&[&ab, &raw.to_bytes()]).is_err(),
        "different link types"
    );
}

#[test]
fn merge_archives_in_time_order_or_appended() {
    // Two captures whose packets interleave in time, different profiles.
    let a = generate(Scenario::Mixed, 7, 10);
    let mut b = generate(Scenario::Dns, 8, 10);
    for p in &mut b.packets {
        p.ts_frac = (p.ts_frac + 333) % 1_000_000;
    }
    let za = compress(&a, &Options::default()).unwrap();
    let zb = compress(&b, &Options::archive()).unwrap();
    let inputs = [Archive::open(&za).unwrap(), Archive::open(&zb).unwrap()];
    let (ab, bb) = (a.to_bytes(), b.to_bytes());
    for (append, want) in [
        (false, merge_by_time(&[&ab, &bb]).unwrap()),
        (true, concat(&[&ab, &bb]).unwrap()),
    ] {
        let (out, n) = merge(
            &inputs,
            append,
            &Options {
                threads: 2,
                ..Options::high_throughput()
            },
        )
        .unwrap();
        assert_eq!(n, a.packets.len() + b.packets.len());
        let ar = Archive::open(&out).unwrap();
        assert!(ar.decompress(None, 2).unwrap().0 == want, "append {append}");
        // The merged archive is searchable like any other.
        let e = Expr::parse("proto udp").unwrap();
        assert!(
            ar.decompress(Some(&e), 2).unwrap().0
                == filter_reference(&PcapFile::parse(&want).unwrap(), &e)
        );
    }
}
