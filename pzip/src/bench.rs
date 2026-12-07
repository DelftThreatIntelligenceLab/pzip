//! `pzip bench`: measure each technique on real inputs, per codec.
//!
//! Every variant is a `Strategy` run through the same container code, so size
//! differences come only from the technique being toggled. Each variant runs
//! with every requested codec (`-c xz:6 -c zstd:12`), next to that codec on
//! the raw pcap ("plain"), so a row shows what pzip's layout adds to a given
//! coder. Each output is verified (byte-identical round trip, and filtered
//! output equal to naive filtering) before its numbers are reported.

use libpzip::archive::{self, Archive, FlowIndex, HeaderLayout, Options, PacketOrder, Strategy};
use libpzip::codec::{self, Codec};
use libpzip::delta::DeltaCoding;
use libpzip::dissect::dissect;
use libpzip::filter::Expr;
use libpzip::pcap::PcapFile;
use anyhow::{Context, Result, ensure};
use serde::Serialize;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

pub struct BenchArgs {
    pub inputs: Vec<PathBuf>,
    pub runs: usize,
    /// Codecs and levels; every variant runs with each.
    pub codecs: Vec<(Codec, u32)>,
    pub threads: usize,
    pub block_sizes: Vec<usize>,
    /// Name prefixes of the variants to run; empty = all.
    pub variants: Vec<String>,
    pub filters: Vec<String>,
    pub out_dir: Option<PathBuf>,
}

/// "xz:6", "zstd:12".
pub fn codec_name(c: Codec, level: u32) -> String {
    format!("{}:{level}", c.name())
}

#[derive(Serialize)]
struct FilterResult {
    filter: String,
    packets_out: usize,
    compressed_read: u64,
    read_fraction: f64,
    blocks_read: usize,
    blocks_total: usize,
    ms_median: f64,
}

#[derive(Serialize)]
struct VariantResult {
    name: String,
    /// Codec and level, e.g. "zstd:12".
    codec: String,
    strategy: Option<Strategy>,
    size: u64,
    ratio: f64,
    /// Size against the same codec on the raw pcap.
    vs_plain_pct: f64,
    bytes_per_packet: f64,
    index_bytes: u64,
    blocks: usize,
    compress_mbps_median: f64,
    compress_mbps_best: f64,
    decompress_mbps_median: f64,
    decompress_mbps_best: f64,
    filters: Vec<FilterResult>,
}

#[derive(Serialize)]
struct Report {
    input: String,
    input_bytes: u64,
    packets: usize,
    flows: usize,
    codecs: Vec<String>,
    threads: usize,
    runs: usize,
    pzip_version: &'static str,
    unix_time: u64,
    variants: Vec<VariantResult>,
}

fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    let n = v.len();
    if n % 2 == 1 { v[n / 2] } else { (v[n / 2 - 1] + v[n / 2]) / 2.0 }
}

/// Run `f` `runs` times; returns (last result, durations in seconds).
fn timed<R>(runs: usize, mut f: impl FnMut() -> Result<R>) -> Result<(R, Vec<f64>)> {
    let mut times = Vec::with_capacity(runs);
    let mut last = None;
    for _ in 0..runs.max(1) {
        let t = Instant::now();
        last = Some(f()?);
        times.push(t.elapsed().as_secs_f64());
    }
    Ok((last.unwrap(), times))
}

/// All variants, or those whose name starts with one of `only`. "plain" is
/// the codec alone on the raw pcap.
fn variants(block_sizes: &[usize], only: &[String]) -> Vec<(String, Option<Strategy>)> {
    // Non-indexed variants add one technique at a time; "indexed" is the
    // full default strategy (everything on) at each block size.
    let off = Strategy {
        order: PacketOrder::Arrival,
        columns: false,
        delta: DeltaCoding::NONE,
        index: FlowIndex::None,
        block_size: 0,
        local_meta: false,
        checksum: false,
        dedup: false,
        flow_ctx: false,
        header_layout: HeaderLayout::Rows,
        filter_bits: 0,
        block_filter_bits: 0,
    };
    let sort = Strategy { order: PacketOrder::Flows, ..off };
    let cols = Strategy { columns: true, ..sort };
    let delta = Strategy { delta: DeltaCoding::ALL, ..cols };
    let csum = Strategy { checksum: true, ..delta };
    let local = Strategy { local_meta: true, ..csum };
    let mut v = vec![
        ("plain".to_string(), None),
        ("sort".to_string(), Some(sort)),
        ("sort+columns".to_string(), Some(cols)),
        ("sort+columns+delta".to_string(), Some(delta)),
        ("sort+columns+delta+csum".to_string(), Some(csum)),
        ("sort+columns+delta+csum+local".to_string(), Some(local)),
        ("no-sort+columns+delta+csum".to_string(), Some(Strategy { order: PacketOrder::Arrival, ..csum })),
        ("indexed@single".to_string(), Some(Strategy { block_size: 0, ..Strategy::default() })),
        ("indexed@single/no-flow-ctx".to_string(), Some(Strategy { block_size: 0, flow_ctx: false, ..Strategy::default() })),
        ("indexed@single/header-rows".to_string(), Some(Strategy { block_size: 0, header_layout: HeaderLayout::Rows, ..Strategy::default() })),
        ("indexed@single/groups".to_string(), Some(Strategy { block_size: 0, header_layout: HeaderLayout::Groups, ..Strategy::default() })),
        ("indexed@single/delta-v5".to_string(), Some(Strategy { block_size: 0, delta: DeltaCoding::V5, ..Strategy::default() })),
    ];
    // Each prediction added in format v6, left out on its own.
    for (name, f, _) in DeltaCoding::FEATURES.iter().filter(|(_, f, _)| !DeltaCoding::V5.has(*f)) {
        v.push((format!("indexed@single/delta-no-{name}"), Some(Strategy { block_size: 0, delta: DeltaCoding::ALL.without(*f), ..Strategy::default() })));
    }
    // Each block size with and without cross-block dedup. (Global vs. local
    // metadata was settled in Run 3/4: local costs ~1% and halves query reads.)
    for &b in block_sizes {
        let st = Strategy { block_size: b, ..Strategy::default() };
        v.push((format!("indexed@{}", fmt_size(b as u64)), Some(st)));
        v.push((format!("indexed@{}/no-dedup", fmt_size(b as u64)), Some(Strategy { dedup: false, ..st })));
        v.push((format!("indexed@{}/order-services", fmt_size(b as u64)), Some(Strategy { order: PacketOrder::Services, ..st })));
        v.push((format!("indexed@{}/index-ports", fmt_size(b as u64)), Some(Strategy { index: FlowIndex::Ports, ..st })));
        v.push((format!("telescope@{}", fmt_size(b as u64)), Some(Strategy { block_size: b, ..Strategy::telescope() })));
    }
    if !only.is_empty() {
        v.retain(|(name, _)| only.iter().any(|p| name.starts_with(p.as_str())));
    }
    v
}

pub fn fmt_size(b: u64) -> String {
    match b {
        b if b >= 1 << 30 && b % (1 << 30) == 0 => format!("{}G", b >> 30),
        b if b >= 1 << 20 && b % (1 << 20) == 0 => format!("{}M", b >> 20),
        b if b >= 1 << 10 && b % (1 << 10) == 0 => format!("{}K", b >> 10),
        b => b.to_string(),
    }
}

/// Default queries: the busiest host, and one specific mid-sized flow.
fn default_filters(pcap: &PcapFile) -> Vec<String> {
    let mut per_flow: HashMap<libpzip::flow::FlowKey, u64> = HashMap::new();
    for p in &pcap.packets {
        if let Some(k) = dissect(pcap.format.linktype, &p.data).key {
            *per_flow.entry(k).or_default() += p.data.len() as u64;
        }
    }
    let mut per_host: HashMap<std::net::IpAddr, u64> = HashMap::new();
    for (k, b) in &per_flow {
        *per_host.entry(k.ip_a()).or_default() += b;
        *per_host.entry(k.ip_b()).or_default() += b;
    }
    let mut out = Vec::new();
    if let Some((ip, _)) = per_host.iter().max_by_key(|(ip, b)| (**b, **ip)) {
        out.push(format!("host {ip}"));
    }
    let mut flows: Vec<_> = per_flow.iter().filter(|(k, _)| k.has_ports()).collect();
    flows.sort_by_key(|(k, b)| (**b, **k));
    if let Some((k, _)) = flows.get(flows.len() / 2) {
        out.push(format!("host {} and host {} and port {} and port {}", k.ip_a(), k.ip_b(), k.pa, k.pb));
    }
    out
}

/// Expected output of a filtered decompression, computed directly from the input.
fn naive_filter(pcap: &PcapFile, e: &Expr) -> Vec<u8> {
    archive::filter_reference(pcap, e)
}

fn bench_one(input: &Path, a: &BenchArgs) -> Result<Report> {
    let raw = std::fs::read(input).with_context(|| format!("reading {}", input.display()))?;
    let pcap = PcapFile::parse(&raw)?;
    let mb = raw.len() as f64 / 1e6;
    let filter_strs: Vec<String> = if a.filters.is_empty() { default_filters(&pcap) } else { a.filters.clone() };
    let filters: Vec<(String, Expr, Vec<u8>)> = filter_strs
        .iter()
        .map(|s| {
            let e = Expr::parse(s)?;
            let expect = naive_filter(&pcap, &e);
            Ok((s.clone(), e, expect))
        })
        .collect::<Result<_>>()?;
    let variants = variants(&a.block_sizes, &a.variants);
    ensure!(!variants.is_empty(), "no variant matches {:?}", a.variants);

    eprintln!("== {} ({:.1} MB, {} packets)", input.display(), mb, pcap.packets.len());
    let mut results = Vec::new();
    let mut nflows = 0;
    for &(codec, level) in &a.codecs {
        let cname = codec_name(codec, level);
        // The codec on the raw pcap: the baseline for this codec's rows.
        let plain = codec::compress(codec, &raw, level).len() as u64;
        for (name, strategy) in &variants {
            eprint!("   {cname:<10} {name:<32}");
            let (size, ctimes, dtimes, index_bytes, blocks, fres) = match strategy {
                None => {
                    let (c, ct) = timed(a.runs, || Ok(codec::compress(codec, &raw, level)))?;
                    let (d, dt) = timed(a.runs, || codec::decompress(codec, &c, raw.len()))?;
                    ensure!(d == raw, "{cname} round trip mismatch");
                    (c.len() as u64, ct, dt, 0, 1, Vec::new())
                }
                Some(st) => {
                    let opts = Options { strategy: *st, level, threads: a.threads, codec, ..Default::default() };
                    let (c, ct) = timed(a.runs, || archive::compress(&PcapFile::parse(&raw)?, &opts))?;
                    let (d, dt) = timed(a.runs, || Ok(Archive::open(&c)?.decompress(None, a.threads)?.0))?;
                    ensure!(d == raw, "{cname} {name}: round trip mismatch");
                    let ar = Archive::open(&c)?;
                    nflows = ar.nflows;
                    let index_bytes = ar.globals[4].clen + ar.dir_len as u64;
                    let mut fres = Vec::new();
                    if st.index != FlowIndex::None {
                        for (fs, e, expect) in &filters {
                            let ((out, stats), mut ft) = timed(a.runs, || Archive::open(&c)?.decompress(Some(e), a.threads))?;
                            ensure!(&out == expect, "{cname} {name}: filtered output for '{fs}' differs from naive filtering");
                            fres.push(FilterResult {
                                filter: fs.clone(),
                                packets_out: stats.packets_out,
                                compressed_read: stats.compressed_read,
                                read_fraction: stats.compressed_read as f64 / c.len() as f64,
                                blocks_read: stats.blocks_read,
                                blocks_total: stats.blocks_total,
                                ms_median: median(&mut ft) * 1e3,
                            });
                        }
                    }
                    (c.len() as u64, ct, dt, index_bytes, ar.blocks.len(), fres)
                }
            };
            let speeds = |t: &[f64]| -> (f64, f64) {
                let mut s: Vec<f64> = t.iter().map(|t| mb / t).collect();
                let best = s.iter().cloned().fold(0.0, f64::max);
                (median(&mut s), best)
            };
            let (cm, cb) = speeds(&ctimes);
            let (dm, db) = speeds(&dtimes);
            eprintln!("{size:>12} B  {cm:>8.2} MB/s");
            results.push(VariantResult {
                name: name.clone(),
                codec: cname.clone(),
                strategy: *strategy,
                size,
                ratio: raw.len() as f64 / size as f64,
                vs_plain_pct: (size as f64 / plain as f64 - 1.0) * 100.0,
                bytes_per_packet: size as f64 / pcap.packets.len().max(1) as f64,
                index_bytes,
                blocks,
                compress_mbps_median: cm,
                compress_mbps_best: cb,
                decompress_mbps_median: dm,
                decompress_mbps_best: db,
                filters: fres,
            });
        }
    }
    Ok(Report {
        input: input.display().to_string(),
        input_bytes: raw.len() as u64,
        packets: pcap.packets.len(),
        flows: nflows,
        codecs: a.codecs.iter().map(|&(c, l)| codec_name(c, l)).collect(),
        threads: a.threads,
        runs: a.runs,
        pzip_version: env!("CARGO_PKG_VERSION"),
        unix_time: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
        variants: results,
    })
}

fn markdown(r: &Report) -> String {
    let mut s = format!(
        "### {}\n\n{} bytes, {} packets, {} flows — codecs {}, {} thread(s), {} run(s)\n\n",
        r.input,
        r.input_bytes,
        r.packets,
        r.flows,
        r.codecs.join(", "),
        r.threads,
        r.runs
    );
    // Per codec: each variant against that codec on the raw pcap.
    s += "| codec | variant | size (B) | ratio | vs plain | B/pkt | index (B) | blocks | comp MB/s | decomp MB/s |\n";
    s += "|---|---|---:|---:|---:|---:|---:|---:|---:|---:|\n";
    for v in &r.variants {
        s += &format!(
            "| {} | {} | {} | {:.2} | {:+.1}% | {:.1} | {} | {} | {:.2} | {:.1} |\n",
            v.codec, v.name, v.size, v.ratio, v.vs_plain_pct, v.bytes_per_packet, v.index_bytes, v.blocks,
            v.compress_mbps_median, v.decompress_mbps_median
        );
    }
    // Across codecs: one row per variant, size and compression speed per codec.
    if r.codecs.len() > 1 {
        let names: Vec<&str> = r.variants.iter().filter(|v| v.codec == r.codecs[0]).map(|v| v.name.as_str()).collect();
        s += &format!("\n| variant | {} |\n|---|{}\n", r.codecs.join(" | "), "---:|".repeat(r.codecs.len()));
        for n in names {
            s += &format!("| {n} |");
            for c in &r.codecs {
                match r.variants.iter().find(|v| v.name == n && &v.codec == c) {
                    Some(v) => s += &format!(" {} B, {:.1} MB/s |", v.size, v.compress_mbps_median),
                    None => s += " – |",
                }
            }
            s += "\n";
        }
    }
    let filtered: Vec<_> = r.variants.iter().filter(|v| !v.filters.is_empty()).collect();
    if !filtered.is_empty() {
        s += "\n| codec | variant | filter | packets | read (B) | read % | blocks read | ms |\n|---|---|---|---:|---:|---:|---:|---:|\n";
        for v in filtered {
            for f in &v.filters {
                s += &format!(
                    "| {} | {} | `{}` | {} | {} | {:.1}% | {}/{} | {:.1} |\n",
                    v.codec, v.name, f.filter, f.packets_out, f.compressed_read, f.read_fraction * 100.0,
                    f.blocks_read, f.blocks_total, f.ms_median
                );
            }
        }
    }
    // The headline question: what does making the archive searchable cost?
    for c in &r.codecs {
        let by = |n: &str| r.variants.iter().find(|v| v.name == n && &v.codec == c);
        let indexed: Vec<_> = r.variants.iter().filter(|v| &v.codec == c && v.name.starts_with("indexed@")).collect();
        if let Some(base) = by("sort+columns+delta+csum+local")
            && !indexed.is_empty()
        {
            s += &format!("\nIndexed vs. the same techniques without index and blocks ({c}, sort+columns+delta+csum+local):\n\n");
            for v in indexed {
                s += &format!(
                    "- {}: {:+} B ({:+.2}%)\n",
                    v.name,
                    v.size as i64 - base.size as i64,
                    (v.size as f64 / base.size as f64 - 1.0) * 100.0
                );
            }
        }
    }
    s
}

pub fn run(a: &BenchArgs) -> Result<()> {
    let mut all = String::new();
    for input in &a.inputs {
        let report = bench_one(input, a)?;
        let md = markdown(&report);
        println!("{md}");
        all += &md;
        if let Some(dir) = &a.out_dir {
            std::fs::create_dir_all(dir)?;
            let stem = input.file_stem().map_or("input".into(), |s| s.to_string_lossy().into_owned());
            let path = dir.join(format!("{}-{stem}.json", utc_stamp(report.unix_time)));
            std::fs::write(&path, serde_json::to_string_pretty(&report)?)?;
            eprintln!("   wrote {}", path.display());
        }
    }
    if let Some(dir) = &a.out_dir {
        let path = dir.join(format!("{}-summary.md", utc_stamp(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()))));
        std::fs::write(&path, all)?;
        eprintln!("wrote {}", path.display());
    }
    Ok(())
}

/// `YYYYmmdd-HHMMSS` in UTC, without pulling in a date crate.
fn utc_stamp(unix: u64) -> String {
    let (days, secs) = ((unix / 86_400) as i64, unix % 86_400);
    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    format!("{y:04}{m:02}{d:02}-{:02}{:02}{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

#[cfg(test)]
mod tests {
    #[test]
    fn utc_stamp() {
        assert_eq!(super::utc_stamp(0), "19700101-000000");
        assert_eq!(super::utc_stamp(1_793_190_896), "20261028-123456");
    }
}
