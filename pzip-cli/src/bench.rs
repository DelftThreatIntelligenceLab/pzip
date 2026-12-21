//! `pzip bench --self`: measure pzip's packet orders and block sizes on real
//! inputs, per codec. (Plain `pzip bench` compares pzip with other tools; see
//! `compare.rs`.)
//!
//! Every variant is a `Strategy` run through the same container code. The
//! techniques themselves are fixed by format v7; to compare them, use the
//! `pre-v7` tag, whose bench toggles each one. Each variant runs
//! with every requested codec (`-c xz:6 -c zstd:12`), next to that codec on
//! the raw pcap ("plain"), so a row shows what pzip's layout adds to a given
//! coder. Each output is verified (byte-identical round trip, and filtered
//! output equal to naive filtering) before its numbers are reported.

use anyhow::{Context, Result, ensure};
use libpzip::archive::{self, Archive, Coder, G_INDEX, Options, PacketOrder, Strategy};
use libpzip::codec::{self, Codec};
use libpzip::dissect::{Keying, dissect};
use libpzip::filter::Expr;
use libpzip::pcap::PcapFile;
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

pub(crate) fn median(v: &mut [f64]) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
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
/// the codec alone on the raw pcap; "flows@SIZE" and "services@SIZE" are
/// pzip in each packet order at each block size ("single": one block).
fn variants(block_sizes: &[usize], only: &[String]) -> Vec<(String, Option<Strategy>)> {
    let mut v = vec![("plain".to_string(), None)];
    for &b in std::iter::once(&0).chain(block_sizes) {
        let size = if b == 0 {
            "single".to_string()
        } else {
            fmt_size(b as u64)
        };
        v.push((
            format!("flows@{size}"),
            Some(Strategy {
                order: PacketOrder::Flows,
                block_size: b,
            }),
        ));
        v.push((
            format!("services@{size}"),
            Some(Strategy {
                order: PacketOrder::Services,
                block_size: b,
            }),
        ));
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
        if let Some(k) = dissect(pcap.format.linktype, &p.data, Keying::ALL).key {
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
        out.push(format!(
            "host {} and host {} and port {} and port {}",
            k.ip_a(),
            k.ip_b(),
            k.pa,
            k.pb
        ));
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
    let filter_strs: Vec<String> = if a.filters.is_empty() {
        default_filters(&pcap)
    } else {
        a.filters.clone()
    };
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

    eprintln!(
        "== {} ({:.1} MB, {} packets)",
        input.display(),
        mb,
        pcap.packets.len()
    );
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
                    let opts = Options {
                        strategy: *st,
                        threads: a.threads,
                        ..Default::default()
                    }
                    .with_coder(Coder { codec, level });
                    let (c, ct) =
                        timed(a.runs, || archive::compress(&PcapFile::parse(&raw)?, &opts))?;
                    let (d, dt) = timed(a.runs, || {
                        Ok(Archive::open(&c)?.decompress(None, a.threads)?.0)
                    })?;
                    ensure!(d == raw, "{cname} {name}: round trip mismatch");
                    let ar = Archive::open(&c)?;
                    nflows = ar.nflows;
                    let index_bytes = ar.globals[G_INDEX].clen + ar.dir_len as u64;
                    let mut fres = Vec::new();
                    {
                        for (fs, e, expect) in &filters {
                            let ((out, stats), mut ft) = timed(a.runs, || {
                                Archive::open(&c)?.decompress(Some(e), a.threads)
                            })?;
                            ensure!(
                                &out == expect,
                                "{cname} {name}: filtered output for '{fs}' differs from naive filtering"
                            );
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
        pzip_version: env!("PZIP_VERSION"),
        unix_time: now_unix(),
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
            v.codec,
            v.name,
            v.size,
            v.ratio,
            v.vs_plain_pct,
            v.bytes_per_packet,
            v.index_bytes,
            v.blocks,
            v.compress_mbps_median,
            v.decompress_mbps_median
        );
    }
    // Across codecs: one row per variant, size and compression speed per codec.
    if r.codecs.len() > 1 {
        let names: Vec<&str> = r
            .variants
            .iter()
            .filter(|v| v.codec == r.codecs[0])
            .map(|v| v.name.as_str())
            .collect();
        s += &format!(
            "\n| variant | {} |\n|---|{}\n",
            r.codecs.join(" | "),
            "---:|".repeat(r.codecs.len())
        );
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
    let filtered: Vec<_> = r
        .variants
        .iter()
        .filter(|v| !v.filters.is_empty())
        .collect();
    if !filtered.is_empty() {
        s += "\n| codec | variant | filter | packets | read (B) | read % | blocks read | ms |\n|---|---|---|---:|---:|---:|---:|---:|\n";
        for v in filtered {
            for f in &v.filters {
                s += &format!(
                    "| {} | {} | `{}` | {} | {} | {:.1}% | {}/{} | {:.1} |\n",
                    v.codec,
                    v.name,
                    f.filter,
                    f.packets_out,
                    f.compressed_read,
                    f.read_fraction * 100.0,
                    f.blocks_read,
                    f.blocks_total,
                    f.ms_median
                );
            }
        }
    }
    s
}

pub fn run(a: &BenchArgs) -> Result<()> {
    let mut out = Reports::new(a.out_dir.clone(), "md");
    for input in &a.inputs {
        let report = bench_one(input, a)?;
        let md = markdown(&report);
        println!("{md}");
        out.add(input, &serde_json::to_string_pretty(&report)?, &md)?;
    }
    out.finish()
}

pub(crate) fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// With an output directory: writes each input's JSON report right away as
/// `<stamp>-<input stem>.json` (so a long run keeps what it finished), and
/// all inputs' summaries together at the end as `<stamp>-summary.<ext>`.
pub(crate) struct Reports {
    dir: Option<PathBuf>,
    stamp: String,
    ext: &'static str,
    summary: String,
}

impl Reports {
    pub(crate) fn new(dir: Option<PathBuf>, ext: &'static str) -> Self {
        Reports {
            dir,
            stamp: utc_stamp(now_unix()),
            ext,
            summary: String::new(),
        }
    }

    pub(crate) fn add(&mut self, input: &Path, json: &str, summary: &str) -> Result<()> {
        self.summary += summary;
        if let Some(dir) = &self.dir {
            std::fs::create_dir_all(dir)?;
            let stem = input
                .file_stem()
                .map_or("input".into(), |s| s.to_string_lossy().into_owned());
            let path = dir.join(format!("{}-{stem}.json", self.stamp));
            std::fs::write(&path, json)?;
            eprintln!("   wrote {}", path.display());
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<()> {
        if let Some(dir) = &self.dir {
            let path = dir.join(format!("{}-summary.{}", self.stamp, self.ext));
            std::fs::write(&path, &self.summary)?;
            eprintln!("wrote {}", path.display());
        }
        Ok(())
    }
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
    format!(
        "{y:04}{m:02}{d:02}-{:02}{:02}{:02}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn utc_stamp() {
        assert_eq!(super::utc_stamp(0), "19700101-000000");
        assert_eq!(super::utc_stamp(1_793_190_896), "20261028-123456");
    }
}
