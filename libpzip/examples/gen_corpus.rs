//! Write reproducible synthetic captures for benchmarking:
//! `cargo run --release -p libpzip --example gen_corpus -- [out_dir] [scale]`

use libpzip::synth::{Scenario, generate};

fn main() -> std::io::Result<()> {
    let mut args = std::env::args().skip(1);
    let dir = args.next().unwrap_or_else(|| "bench/corpus".into());
    let scale: usize = args
        .next()
        .map_or(400, |s| s.parse().expect("scale must be a number"));
    std::fs::create_dir_all(&dir)?;
    for sc in Scenario::ALL {
        // Bulk flows are large; keep that file comparable in size to the others.
        let n = match sc {
            Scenario::Bulk => scale / 20,
            Scenario::Dns => scale * 25,
            // One packet per flow; scale 400 gives 1M packets, about 75 MB.
            Scenario::Telescope => scale * 2500,
            _ => scale,
        };
        let pcap = generate(sc, 0x5eed, n.max(1));
        let path = format!("{dir}/synth-{}.pcap", sc.name());
        let bytes = pcap.to_bytes();
        std::fs::write(&path, &bytes)?;
        println!(
            "{path}: {} packets, {} bytes",
            pcap.packets.len(),
            bytes.len()
        );
    }
    Ok(())
}
