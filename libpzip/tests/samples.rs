//! Round-trip every capture in `testdata/` (small files committed to the repo).

use libpzip::archive::{Archive, Coder, Options, compress, filter_reference};
use libpzip::filter::Expr;
use libpzip::pcap::PcapFile;

#[test]
fn testdata_samples_roundtrip_and_filter() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../testdata");
    let mut n = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if !path.extension().is_some_and(|e| e == "pcap") {
            continue;
        }
        let raw = std::fs::read(&path).unwrap();
        let pcap = PcapFile::parse(&raw).unwrap();
        let c = compress(
            &pcap,
            &Options {
                threads: 2,
                ..Default::default()
            }
            .with_coder(Coder::zstd(6)),
        )
        .unwrap();
        assert!(c.len() < raw.len(), "{}: no compression", path.display());
        let ar = Archive::open(&c).unwrap();
        assert_eq!(ar.decompress(None, 2).unwrap().0, raw, "{}", path.display());

        let e = Expr::parse("port 443 or proto udp").unwrap();
        assert!(
            ar.decompress(Some(&e), 2).unwrap().0 == filter_reference(&pcap, &e),
            "{}: filter",
            path.display()
        );
        n += 1;
    }
    assert!(n >= 5, "expected the synthetic samples in testdata/");
}
