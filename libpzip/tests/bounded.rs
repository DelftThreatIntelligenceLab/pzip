//! The bounded-memory paths (`libpzip::bounded`) against the in-memory ones,
//! with buffers capped so that every sort spills runs, merges in several
//! passes, and dedup runs over several windows.

use libpzip::archive::{Archive, Coder, Options, PacketOrder, Strategy, compress, merge};
use libpzip::bounded::{Bounds, Part, compress_file, decompress_file, merge_files, verify_file};
use libpzip::filter::Expr;
use libpzip::pcap::{Format, PcapFile, make_header};
use libpzip::synth::{Rng, Scenario, generate};
use std::path::{Path, PathBuf};

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let p = std::env::temp_dir().join(format!("pzip-bounded-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A bound that allows everything, with every buffer capped at `cap` bytes
/// (0: uncapped).
fn bounds(dir: &Dir, cap: usize) -> Bounds {
    Bounds {
        sort_cap: cap,
        ..Bounds::new(512 << 20, dir.0.clone())
    }
}

fn bounded_archive(pcap_path: &Path, opts: &Options, b: &Bounds) -> Vec<u8> {
    let mut out = Vec::new();
    let r = compress_file(pcap_path, opts, b, &mut out).unwrap();
    assert_eq!(r.size, out.len() as u64);
    assert!(b.fit_cap > 0 || r.differs.is_empty(), "{:?}", r.differs);
    out
}

fn bounded_decompress(path: &Path, b: &Bounds, filter: Option<&Expr>) -> Vec<u8> {
    let mut out = Vec::new();
    decompress_file(path, b, filter, 3, &mut |p| {
        match p {
            Part::Header(x) | Part::Record(x) | Part::Trailer(x) => out.extend_from_slice(x),
        }
        Ok(())
    })
    .unwrap();
    out
}

fn no_temp_left(dir: &Dir) {
    let left: Vec<_> = std::fs::read_dir(&dir.0)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_string_lossy().starts_with(".pzip-tmp"))
        .collect();
    assert!(
        left.is_empty(),
        "temporary directories left behind: {left:?}"
    );
}

fn strategies() -> Vec<(String, Options)> {
    let small = Strategy {
        block_size: 32 << 10,
        ..Strategy::default()
    };
    let services = Strategy {
        order: PacketOrder::Services,
        ..small
    };
    let o = |st: Strategy, header: Coder, payload: Coder, threads: usize| Options {
        strategy: st,
        header,
        payload,
        threads,
        ..Default::default()
    };
    vec![
        (
            "default".into(),
            o(small, Coder::zstd(3), Coder::zstd(3), 3),
        ),
        (
            "services".into(),
            o(services, Coder::zstd(3), Coder::zstd(3), 2),
        ),
        (
            "one-thread".into(),
            o(small, Coder::zstd(3), Coder::zstd(3), 1),
        ),
        (
            "xz".into(),
            o(
                Strategy {
                    block_size: 256 << 10,
                    ..small
                },
                Coder::xz(1),
                Coder::xz(1),
                2,
            ),
        ),
        (
            "archive-like".into(),
            Options {
                header_nice_len: Some(128),
                ..o(services, Coder::xz(6), Coder::zstd(12), 2)
            },
        ),
    ]
}

#[test]
fn bounded_compression_is_lossless_and_spills() {
    let dir = Dir::new("compress");
    let mut pcap = generate(Scenario::Mixed, 11, 20);
    pcap.trailer = vec![7; 9];
    let bytes = pcap.to_bytes();
    let path = dir.file("in.pcap");
    std::fs::write(&path, &bytes).unwrap();
    for cap in [0, 64 << 10] {
        for (name, opts) in strategies() {
            let b = bounds(&dir, cap);
            let pz = bounded_archive(&path, &opts, &b);
            let (back, _) = Archive::open(&pz).unwrap().decompress(None, 2).unwrap();
            assert!(
                back == bytes,
                "{name}, cap {cap}: in-memory decompression differs"
            );
            let apath = dir.file("out.pz");
            std::fs::write(&apath, &pz).unwrap();
            assert!(
                bounded_decompress(&apath, &b, None) == bytes,
                "{name}, cap {cap}: bounded decompression differs"
            );
            assert!(verify_file(&apath, &path, &b, 2).unwrap(), "{name}: verify");
            assert!(
                pz == compress(&pcap, &opts).unwrap(),
                "{name}, cap {cap}: not the unbounded archive"
            );
        }
    }
    no_temp_left(&dir);
}

#[test]
fn bounded_decompression_matches_in_memory() {
    let dir = Dir::new("decompress");
    let pcap = generate(Scenario::Mixed, 12, 20);
    let path = dir.file("a.pz");
    for (name, opts) in strategies() {
        let pz = compress(&pcap, &opts).unwrap();
        std::fs::write(&path, &pz).unwrap();
        let ar = Archive::open(&pz).unwrap();
        for cap in [0, 64 << 10] {
            let b = bounds(&dir, cap);
            assert!(
                bounded_decompress(&path, &b, None) == pcap.to_bytes(),
                "{name}, cap {cap}"
            );
            for f in [
                "port 53",
                "host 10.0.0.1",
                "proto udp or bytes > 10K",
                "src port 443",
                "time < 0",
            ] {
                let e = Expr::parse(f).unwrap();
                let (want, _) = ar.decompress(Some(&e), 2).unwrap();
                assert!(
                    bounded_decompress(&path, &b, Some(&e)) == want,
                    "{name}, cap {cap}, filter '{f}'"
                );
            }
        }
    }
    no_temp_left(&dir);
}

#[test]
fn bounded_verify_detects_differences() {
    let dir = Dir::new("verify");
    let pcap = generate(Scenario::Web, 13, 10);
    let (orig, changed) = (dir.file("orig.pcap"), dir.file("changed.pcap"));
    let mut bytes = pcap.to_bytes();
    std::fs::write(&orig, &bytes).unwrap();
    let apath = dir.file("a.pz");
    let b = bounds(&dir, 64 << 10);
    std::fs::write(
        &apath,
        bounded_archive(&orig, &Options::default().with_coder(Coder::zstd(3)), &b),
    )
    .unwrap();
    assert!(verify_file(&apath, &orig, &b, 2).unwrap());
    let i = bytes.len() / 3;
    bytes[i] ^= 0x40;
    std::fs::write(&changed, &bytes).unwrap();
    assert!(!verify_file(&apath, &changed, &b, 2).unwrap());
    bytes.pop();
    std::fs::write(&changed, &bytes).unwrap();
    assert!(!verify_file(&apath, &changed, &b, 2).unwrap());
}

#[test]
fn bounded_merge_matches_in_memory_merge() {
    let dir = Dir::new("merge");
    let mut paths = Vec::new();
    let mut archives = Vec::new();
    for (k, sc) in [Scenario::Web, Scenario::Dns, Scenario::Tls]
        .into_iter()
        .enumerate()
    {
        let mut p = generate(sc, 20 + k as u64, 8);
        // Overlapping and unsorted times, so the merge has to interleave.
        let mut rng = Rng::new(k as u64);
        for pk in &mut p.packets {
            pk.ts_sec = pk.ts_sec.wrapping_add(rng.below(5) as u32);
        }
        let pz = compress(
            &p,
            &Options {
                strategy: Strategy {
                    block_size: 32 << 10,
                    ..Default::default()
                },
                ..Default::default()
            }
            .with_coder(Coder::zstd(3)),
        )
        .unwrap();
        let path = dir.file(&format!("{k}.pz"));
        std::fs::write(&path, &pz).unwrap();
        paths.push(path);
        archives.push(pz);
    }
    let opened: Vec<Archive> = archives.iter().map(|a| Archive::open(a).unwrap()).collect();
    for append in [false, true] {
        let opts = Options {
            strategy: Strategy {
                block_size: 32 << 10,
                ..Default::default()
            },
            ..Default::default()
        }
        .with_coder(Coder::zstd(3));
        let (want, _) = merge(&opened, append, &opts).unwrap();
        let want = Archive::open(&want).unwrap().decompress(None, 2).unwrap().0;
        for cap in [0, 64 << 10] {
            let mut got = Vec::new();
            let r = merge_files(&paths, append, &opts, &bounds(&dir, cap), &mut got).unwrap();
            assert_eq!(r.packets, PcapFile::parse(&want).unwrap().packets.len());
            let got = Archive::open(&got).unwrap().decompress(None, 2).unwrap().0;
            assert!(got == want, "append {append}, cap {cap}");
        }
    }
    no_temp_left(&dir);
}

#[test]
fn bounded_handles_formats_and_malformed_packets() {
    let dir = Dir::new("formats");
    let base = generate(Scenario::Mixed, 14, 10);
    let mut rng = Rng::new(5);
    let mut pcap = base.clone();
    for p in &mut pcap.packets {
        if rng.chance(0.2) {
            let i = rng.below(p.data.len().min(60) as u64) as usize;
            p.data[i] ^= 0xff;
        }
        if rng.chance(0.1) {
            let n = rng.below(p.data.len() as u64 + 1) as usize;
            p.data.truncate(n);
        }
    }
    for (be, nanos, lt) in [(true, false, 1), (false, true, 1), (false, false, 101)] {
        let mut p = pcap.clone();
        p.header = make_header(be, nanos, lt);
        p.format = Format::parse(&p.header).unwrap();
        let bytes = p.to_bytes();
        let path = dir.file("in.pcap");
        std::fs::write(&path, &bytes).unwrap();
        let b = bounds(&dir, 64 << 10);
        let pz = bounded_archive(
            &path,
            &Options {
                threads: 2,
                strategy: Strategy {
                    block_size: 32 << 10,
                    ..Default::default()
                },
                ..Default::default()
            }
            .with_coder(Coder::zstd(3)),
            &b,
        );
        assert!(
            Archive::open(&pz).unwrap().decompress(None, 2).unwrap().0 == bytes,
            "be {be} nanos {nanos} lt {lt}"
        );
    }
    // An empty capture and a header-only file.
    for bytes in [
        make_header(false, false, 1).to_vec(),
        [&make_header(false, false, 1)[..], &[1, 2, 3]].concat(),
    ] {
        let path = dir.file("tiny.pcap");
        std::fs::write(&path, &bytes).unwrap();
        let pz = bounded_archive(&path, &Options::default(), &bounds(&dir, 0));
        assert_eq!(
            Archive::open(&pz).unwrap().decompress(None, 1).unwrap().0,
            bytes
        );
    }
}

#[test]
fn bounded_refuses_bounds_below_the_floor() {
    let dir = Dir::new("floor");
    let path = dir.file("in.pcap");
    std::fs::write(&path, generate(Scenario::Dns, 1, 2).to_bytes()).unwrap();
    let err = compress_file(
        &path,
        &Options::default(),
        &Bounds::new(40 << 20, dir.0.clone()),
        &mut Vec::new(),
    )
    .unwrap_err();
    assert!(err.to_string().contains("too small"), "{err}");
}

#[test]
fn bounded_compression_writes_the_unbounded_archive() {
    let dir = Dir::new("identical");
    let mut pcap = generate(Scenario::Mixed, 15, 20);
    pcap.trailer = vec![3; 5];
    let path = dir.file("in.pcap");
    std::fs::write(&path, pcap.to_bytes()).unwrap();
    for cap in [0, 64 << 10] {
        for (name, opts) in strategies() {
            let want = compress(&pcap, &opts).unwrap();
            let got = bounded_archive(&path, &opts, &bounds(&dir, cap));
            assert!(
                got == want,
                "{name}, cap {cap}: {} vs {} bytes",
                got.len(),
                want.len()
            );
        }
    }
    // A telescope capture, which has many flows and addresses.
    let tel = generate(Scenario::Telescope, 16, 30_000);
    std::fs::write(&path, tel.to_bytes()).unwrap();
    for (name, order) in [
        ("telescope", PacketOrder::Flows),
        ("telescope, service order", PacketOrder::Services),
    ] {
        let opts = Options {
            strategy: Strategy {
                block_size: 64 << 10,
                order,
            },
            threads: 3,
            ..Default::default()
        }
        .with_coder(Coder::zstd(3));
        let pz = bounded_archive(&path, &opts, &bounds(&dir, 64 << 10));
        assert!(pz == compress(&tel, &opts).unwrap(), "{name}");
        let apath = dir.file("tel.pz");
        std::fs::write(&apath, &pz).unwrap();
        assert!(
            bounded_decompress(&apath, &bounds(&dir, 64 << 10), None) == tel.to_bytes(),
            "{name}: decompression"
        );
    }
    no_temp_left(&dir);
}

#[test]
fn bounded_compression_falls_back_without_breaking_the_bound() {
    // Too many addresses for the filter and global streams too large to
    // compress in one call: the archive goes without the filter and streams
    // those in parts, decompresses the same, and says so.
    let dir = Dir::new("fallback");
    let tel = generate(Scenario::Telescope, 17, 20_000);
    let path = dir.file("in.pcap");
    std::fs::write(&path, tel.to_bytes()).unwrap();
    let opts = Options {
        strategy: Strategy {
            block_size: 64 << 10,
            ..Default::default()
        },
        threads: 2,
        ..Default::default()
    }
    .with_coder(Coder::zstd(3));
    let b = Bounds {
        fit_cap: 16 << 10,
        ..bounds(&dir, 64 << 10)
    };
    let mut pz = Vec::new();
    let r = compress_file(&path, &opts, &b, &mut pz).unwrap();
    assert!(!r.addr_filter);
    assert!(
        r.differs.iter().any(|d| d.contains("address filter")),
        "{:?}",
        r.differs
    );
    assert!(
        r.differs.iter().any(|d| d.contains("in parts")),
        "{:?}",
        r.differs
    );
    let ar = Archive::open(&pz).unwrap();
    assert!(ar.decompress(None, 2).unwrap().0 == tel.to_bytes());
    let e = Expr::parse("host 10.0.0.1 or port 80").unwrap();
    assert!(
        ar.decompress(Some(&e), 2).unwrap().0
            == Archive::open(&compress(&tel, &opts).unwrap())
                .unwrap()
                .decompress(Some(&e), 2)
                .unwrap()
                .0
    );
    no_temp_left(&dir);
}
