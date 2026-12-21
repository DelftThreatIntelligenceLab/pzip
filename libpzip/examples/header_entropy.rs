//! Research tool: per-byte-offset entropy of transformed headers, to find
//! which header fields still cost bits after pzip's transforms.
//! `cargo run --release --example header_entropy -- file.pcap [hdr_len]`

use libpzip::delta::{DeltaCtx, checksum_encode};
use libpzip::dissect::{Keying, dissect};
use libpzip::pcap::PcapFile;
use std::collections::HashMap;

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .expect("usage: header_entropy file.pcap [hdr_len]");
    let want: Option<usize> = args.next().map(|s| s.parse().unwrap());
    let pcap = PcapFile::parse(&std::fs::read(path).unwrap()).unwrap();
    let lt = pcap.format.linktype;

    // Process in flow order, like the archive does.
    let mut order: Vec<usize> = (0..pcap.packets.len()).collect();
    let keys: Vec<_> = pcap
        .packets
        .iter()
        .map(|p| dissect(lt, &p.data, Keying::ALL).key)
        .collect();
    let mut first: HashMap<_, usize> = HashMap::new();
    for (i, k) in keys.iter().enumerate() {
        first.entry(*k).or_insert(i);
    }
    order.sort_by_key(|&i| (first[&keys[i]], i));

    let mut lens: HashMap<usize, usize> = HashMap::new();
    let mut counts: HashMap<(usize, u8), usize> = HashMap::new();
    let mut ctx = DeltaCtx::new();
    for &i in &order {
        let p = &pcap.packets[i];
        let dis = dissect(lt, &p.data, Keying::ALL);
        let mut d = p.data.clone();
        checksum_encode(&mut d, &dis);
        ctx.encode(&mut d, &dis);
        *lens.entry(dis.hdr_len).or_default() += 1;
        let target = want.unwrap_or(54);
        if dis.hdr_len == target {
            for (o, &b) in d[..dis.hdr_len].iter().enumerate() {
                *counts.entry((o, b)).or_default() += 1;
            }
        }
    }
    let mut lv: Vec<_> = lens.into_iter().collect();
    lv.sort_by_key(|&(_, n)| std::cmp::Reverse(n));
    println!(
        "header lengths (len, packets): {:?}",
        &lv[..lv.len().min(8)]
    );
    let target = want.unwrap_or(54);
    let n = lv.iter().find(|(l, _)| *l == target).map_or(0, |x| x.1) as f64;
    println!("offset  entropy(bits)  distinct   (headers of length {target}, {n} packets)");
    let mut total = 0.0;
    for o in 0..target {
        let mut h = 0.0;
        let mut distinct = 0;
        for b in 0..=255u8 {
            if let Some(&c) = counts.get(&(o, b)) {
                let p = c as f64 / n;
                h -= p * p.log2();
                distinct += 1;
            }
        }
        total += h;
        if h > 0.05 {
            println!("{o:>6}  {h:>12.2}  {distinct:>8}");
        }
    }
    println!(
        "sum of order-0 entropies: {total:.1} bits/header (an upper bound for an order-0 coder)"
    );
}
