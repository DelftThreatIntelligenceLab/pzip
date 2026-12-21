//! Research tool: what an uncompressed capture is made of.
//! `cargo run --release --example composition -- FILE... > composition.csv`
//!
//! Splits every byte of each pcap into the categories pzip compresses
//! separately: pcap record headers (timestamps and lengths), protocol headers
//! (link + IP + TCP/UDP, plus frames pzip cannot dissect, which it stores as
//! headers) and payload. Payload is further split by service, guessed from
//! the server port (lower of the two ports).

use libpzip::dissect::{Keying, dissect};
use libpzip::pcap::{GLOBAL_HEADER_LEN, PcapFile, RECORD_HEADER_LEN};

fn main() {
    println!(
        "name,bytes,packets,record_headers,protocol_headers,unparsed,payload,\
         pay_tls443,pay_http,pay_tcp_other,pay_udp,pay_other"
    );
    for path in std::env::args().skip(1) {
        let raw = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let pcap = PcapFile::parse(&raw).unwrap_or_else(|e| panic!("{path}: {e}"));
        let lt = pcap.format.linktype;
        let mut c = [0u64; 8]; // proto hdr, unparsed, payload, tls, http, tcp other, udp, other
        for p in &pcap.packets {
            let d = dissect(lt, &p.data, Keying::ALL);
            let Some(k) = d.key else {
                c[1] += p.data.len() as u64;
                continue;
            };
            let h = d.hdr_len.min(p.data.len());
            let pay = (p.data.len() - h) as u64;
            c[0] += h as u64;
            c[2] += pay;
            let port = if k.has_ports() { k.pa.min(k.pb) } else { 0 };
            let slot = match (k.proto, port) {
                (6, 443) => 3,
                (6, 80 | 8080) => 4,
                (6, _) => 5,
                (17, _) => 6,
                _ => 7,
            };
            c[slot] += pay;
        }
        let rec = (GLOBAL_HEADER_LEN + RECORD_HEADER_LEN * pcap.packets.len() + pcap.trailer.len())
            as u64;
        let name = std::path::Path::new(&path)
            .file_name()
            .unwrap()
            .to_string_lossy();
        println!(
            "{name},{},{},{rec},{},{},{},{},{},{},{},{}",
            raw.len(),
            pcap.packets.len(),
            c[0],
            c[1],
            c[2],
            c[3],
            c[4],
            c[5],
            c[6],
            c[7]
        );
        assert_eq!(
            rec + c[0] + c[1] + c[2],
            raw.len() as u64,
            "{path}: categories must add up"
        );
    }
}
