//! pzip: command-line front end for libpzip.

mod bench;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use libpzip::archive::{self, Archive, F_COLUMNS, F_DELTA, F_CHECKSUM, F_DEDUP, F_FLOW_CTX, F_SERVICE_ORDER, F_HDR_GROUPED, F_NO_INDEX_ADDRS, F_HAS_INDEX, F_LOCAL_META, F_SORTED, F_TLS_STRIPPED, FlowIndex, HeaderLayout, Options, PacketOrder, Strategy};
use crate::bench::{BenchArgs, fmt_size};
use libpzip::codec::{Codec, Trace, default_threads};
use libpzip::delta::DeltaCoding;
use libpzip::filter::{Expr, Match, format_time};
use libpzip::bounded::{self, Bounds, Part};
use libpzip::pcap::{Capture, PcapFile, PcapView};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(name = "pzip", version, about = "Flow-aware pcap compression on top of xz")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    #[command(visible_alias = "c")]
    /// Compress a pcap file into a .pz archive, or every pcap in a directory tree.
    Compress {
        /// A pcap file, or a directory: every pcap below it (recognised by content, not name) is
        /// compressed to <name>.pz.
        input: PathBuf,
        /// Output file; for a directory, the directory to recreate the tree in (created if needed).
        /// Default: <input>.pz, or next to each pcap.
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Keep the originals. By default, as with xz, each original is deleted once its archive
        /// has been written and verified to decompress to an identical copy (with --strip-tls,
        /// which is lossy, originals are always kept).
        #[arg(short, long)]
        keep: bool,
        /// For a directory: overwrite existing archives instead of skipping them.
        #[arg(short, long)]
        force: bool,
        #[command(flatten)]
        args: CompressArgs,
    },
    /// Merge archives into one: packets in timestamp order (or, with --append, one archive after
    /// another), compressed again with the options given (the same as for compress).
    Merge {
        /// Archives to merge (two or more).
        #[arg(required = true, num_args = 2.., value_name = "ARCHIVE")]
        inputs: Vec<PathBuf>,
        #[arg(short, long)]
        output: PathBuf,
        /// Concatenate in the order given instead of ordering packets by timestamp.
        #[arg(long)]
        append: bool,
        #[command(flatten)]
        args: CompressArgs,
    },
    /// Restore the pcap, optionally only the flows matching a filter.
    #[command(visible_alias = "d")]
    Decompress {
        input: PathBuf,
        /// Output path (default: <input> without .pz, or <input>.pcap).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Filter, e.g. "host 10.0.0.1 and (port 443 or proto udp)", "bytes > 10M",
        /// "time 2015-04-01T17:30 .. 2015-04-01T17:35" (see README, Filter language).
        #[arg(short, long)]
        filter: Option<String>,
        #[arg(short = 'j', long)]
        threads: Option<usize>,
        /// Memory bound (e.g. 512M): peak resident memory stays below it, sorting on disk when
        /// the output does not fit.
        #[arg(short = 'M', long, value_parser = parse_size)]
        memory: Option<usize>,
        /// Where -M puts its temporary files (removed when done). Default: next to the output.
        #[arg(long, value_name = "DIR")]
        tmp_dir: Option<PathBuf>,
    },
    /// Show archive layout and, optionally, the flow table.
    Info {
        input: PathBuf,
        /// List flows.
        #[arg(long)]
        flows: bool,
        /// Only list flows matching this filter (implies --flows).
        #[arg(short, long)]
        filter: Option<String>,
    },
    /// Find the archives with packets matching a filter, among files and directories (searched
    /// recursively for *.pz). Prints their paths; -o also writes the matching packets.
    /// Archives whose summary (time span, address filter) rules the filter out are not opened.
    /// Exits with 1 if nothing matches.
    Search {
        /// Filter, as for decompress, e.g. "host 198.51.100.7 and time 2015-04-01 .. 2015-04-02".
        #[arg(short, long)]
        filter: String,
        /// Write all matching packets, merged in timestamp order, to this pcap.
        #[arg(short, long)]
        output: Option<PathBuf>,
        #[arg(short = 'j', long)]
        threads: Option<usize>,
        /// Archives and directories.
        #[arg(required = true)]
        paths: Vec<PathBuf>,
    },
    /// Benchmark every compression technique, per codec, against each codec alone on the given pcaps.
    Bench {
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Timed repetitions per measurement (median and best are reported).
        #[arg(short, long, default_value_t = 5)]
        runs: usize,
        /// Codecs to compare, as NAME[:LEVEL] (xz, zstd, brotli, deflate; level default: the codec's own).
        /// Repeatable or comma-separated. Every variant runs with each.
        #[arg(short, long, value_delimiter = ',', default_value = "xz:6,zstd:12", value_parser = parse_codec_spec)]
        codec: Vec<(Codec, u32)>,
        /// Only run variants whose name starts with one of these (e.g. plain,indexed@16M,telescope).
        #[arg(long, value_delimiter = ',')]
        variants: Vec<String>,
        /// Threads for pzip variants. Default 1 for a fair comparison with the single-threaded plain codecs.
        #[arg(short = 'j', long, default_value_t = 1)]
        threads: usize,
        /// Block sizes for the indexed variants.
        #[arg(long, value_delimiter = ',', default_value = "1M,4M,16M,64M", value_parser = parse_size)]
        block_sizes: Vec<usize>,
        /// Filter queries to time (default: busiest host and one mid-sized flow). Repeatable.
        #[arg(short, long)]
        filter: Vec<String>,
        /// Directory for JSON reports and a Markdown summary.
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Dump the pre-codec streams with per-byte pcap offsets (for tools/pcapviz.py).
    #[command(hide = true)]
    Explain {
        input: PathBuf,
        output: PathBuf,
        #[arg(long, value_enum, default_value_t = OrderArg::Flows)]
        order: OrderArg,
        #[arg(long, value_parser = parse_delta_coding, default_value = "all")]
        delta_coding: DeltaCoding,
        #[arg(long)]
        no_checksum: bool,
        #[arg(long)]
        no_flow_ctx: bool,
        #[arg(long, value_enum, default_value_t = HeaderLayoutArg::Columns)]
        header_layout: HeaderLayoutArg,
        #[arg(long, value_enum, default_value_t = IndexArg::Full)]
        index: IndexArg,
    },
}

/// Compression options shared by `compress` and `merge`.
#[derive(clap::Args)]
struct CompressArgs {
    /// Compression level: xz 0-9, deflate 0-9, zstd 1-22, brotli 0-11. Default: the profile's
    /// level, or the codec's own (xz 6, deflate 6, zstd 19, brotli 11) when -c picks another codec.
    /// xz 7-9 give the same output as 6: pzip sizes the dictionary to each stream.
    #[arg(short, long, value_parser = clap::value_parser!(u32).range(0..=22))]
    level: Option<u32>,
    /// LOSSY: zero and truncate TLS application data, keeping handshakes.
    #[arg(long)]
    strip_tls: bool,
    /// Preset; the options below override it. default: zstd 12. telescope: no IP addresses in
    /// the flow index (ports stay), per-block address filters, zstd 15. archive: xz -6, longer match search for headers.
    #[arg(short, long, value_enum, default_value_t = Profile::Default)]
    profile: Profile,
    /// Uncompressed bytes per independently decompressible block (e.g. 4M, 16M; 0 = one block).
    /// Default: 16M.
    #[arg(short, long, value_parser = parse_size)]
    block_size: Option<usize>,
    /// Worker threads (default: all cores).
    #[arg(short = 'j', long)]
    threads: Option<usize>,
    /// Memory bound (e.g. 512M, 2G): peak resident memory stays below it. The capture is read
    /// as a file and sorted on disk (in --tmp-dir) when it does not fit; the archive is the same
    /// as without -M. Default: no bound (faster for captures that fit in memory).
    #[arg(short = 'M', long, value_parser = parse_size)]
    memory: Option<usize>,
    /// Where -M puts its temporary files (removed when done). Default: next to the output.
    #[arg(long, value_name = "DIR")]
    tmp_dir: Option<PathBuf>,
    /// Coder for all streams (default: the profile's, zstd): zstd (fast, tunable), xz (smallest),
    /// brotli or deflate.
    #[arg(short, long, value_enum)]
    codec: Option<CodecArg>,
    /// Disable column splitting (benchmarking).
    #[arg(long, hide = true)]
    no_columns: bool,
    /// Header predictions, as names joined by '+' (e.g. seq+ack+win), all or none: mac, ipid,
    /// seq, ack, ack-rank, win, ts, ts-clock, sack, len, roles. See README, How it works.
    #[arg(long, value_parser = parse_delta_coding, default_value = "all")]
    delta_coding: DeltaCoding,
    /// Keep timestamps/lengths as global columns instead of per block (benchmarking).
    #[arg(long, hide = true)]
    global_meta: bool,
    /// Keep checksums verbatim instead of rank-coding them (benchmarking).
    #[arg(long, hide = true)]
    no_checksum: bool,
    /// Do not move payload chunks that repeat across blocks into a shared store.
    #[arg(long)]
    no_dedup: bool,
    /// Store addresses, ports and timestamps without the flow index as context (benchmarking).
    #[arg(long, hide = true)]
    no_flow_ctx: bool,
    /// Storage order of the packets: flows (grouped by flow, flows in order of first appearance),
    /// services (flows grouped by service: protocol, service port, server) or arrival (as
    /// captured). Default: flows.
    #[arg(long, value_enum)]
    order: Option<OrderArg>,
    /// What the flow index holds: full (addresses and ports), ports (no IP addresses, for
    /// captures with very many addresses such as network telescopes; `host` queries then use
    /// per-block address filters) or none (no filtered reads). Default: the profile's.
    #[arg(long, value_enum)]
    index: Option<IndexArg>,
    /// Fingerprint bits of the capture's address filter (in the directory, for `pzip search`):
    /// false positives 2^-bits, about 1.125 × bits per address. Default 8 (0.39%); 0 = none.
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=16))]
    filter_bits: Option<u8>,
    /// Fingerprint bits of the per-block address filters, written with --index ports.
    /// Default 4 (6.25% false positives, each costing one extra block read); 0 = none.
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=16))]
    block_filter_bits: Option<u8>,
    /// Layout of each block's header stream: columns (grouped by header length, then field by
    /// field), groups (grouped by header length, packet by packet) or rows (packet by
    /// packet, in storage order).
    #[arg(long, value_enum, default_value_t = HeaderLayoutArg::Columns)]
    header_layout: HeaderLayoutArg,
}

impl CompressArgs {
    /// Library options: the profile, overridden by the explicit options.
    fn options(&self) -> Result<Options> {
        let base = match self.profile {
            Profile::Default => Options::default(),
            Profile::Telescope => Options::telescope(),
            Profile::Archive => Options::archive(),
        };
        let codec = self.codec.map_or(base.codec, Codec::from);
        let level = self.level.unwrap_or(if codec == base.codec { base.level } else { codec.default_level() });
        if level > codec.max_level() || (codec == Codec::Zstd && level == 0) {
            bail!("level {level} is out of range for {codec:?}");
        }
        if codec == Codec::Xz && self.level.is_some_and(|l| l > 6) {
            eprintln!("note: xz -{level} gives the same output as -6: pzip sizes the dictionary to each stream");
        }
        let header_nice_len = base.header_nice_len;
        let base = base.strategy;
        let order = self.order.map_or(base.order, PacketOrder::from);
        let index = self.index.map_or(base.index, FlowIndex::from);
        if order == PacketOrder::Services && index == FlowIndex::None {
            bail!("--order services needs a flow index: the order is recomputed from it");
        }
        if self.block_filter_bits.is_some() && index != FlowIndex::Ports {
            bail!("--block-filter-bits only applies with --index ports");
        }
        Ok(Options {
            strategy: Strategy {
                order,
                columns: !self.no_columns,
                delta: self.delta_coding,
                index,
                block_size: self.block_size.unwrap_or(base.block_size),
                local_meta: !self.global_meta,
                checksum: !self.no_checksum,
                dedup: !self.no_dedup,
                flow_ctx: !self.no_flow_ctx,
                header_layout: self.header_layout.into(),
                filter_bits: self.filter_bits.unwrap_or(base.filter_bits),
                block_filter_bits: self.block_filter_bits.unwrap_or(base.block_filter_bits),
            },
            level,
            threads: self.threads.unwrap_or_else(default_threads),
            tls_stripped: self.strip_tls,
            codec,
            header_nice_len,
            memory_limit: self.memory.unwrap_or(0),
        })
    }
}

/// Presets for `compress --profile`.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum Profile {
    /// zstd 12, flow index with addresses, 16M blocks.
    Default,
    /// Many addresses and ports (network telescopes): no addresses in the
    /// flow index, per-block address filters, zstd 15.
    Telescope,
    /// Smallest archives for low-throughput archival: xz -6, with a longer match search for
    /// header streams.
    Archive,
}

/// `--order`; maps onto `libpzip::archive::PacketOrder`.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum OrderArg {
    Flows,
    Services,
    Arrival,
}

impl From<OrderArg> for PacketOrder {
    fn from(o: OrderArg) -> PacketOrder {
        match o {
            OrderArg::Flows => PacketOrder::Flows,
            OrderArg::Services => PacketOrder::Services,
            OrderArg::Arrival => PacketOrder::Arrival,
        }
    }
}

/// `--index`; maps onto `libpzip::archive::FlowIndex`.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum IndexArg {
    Full,
    Ports,
    None,
}

impl From<IndexArg> for FlowIndex {
    fn from(i: IndexArg) -> FlowIndex {
        match i {
            IndexArg::Full => FlowIndex::Full,
            IndexArg::Ports => FlowIndex::Ports,
            IndexArg::None => FlowIndex::None,
        }
    }
}

/// `--header-layout`; maps onto `libpzip::archive::HeaderLayout`.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum HeaderLayoutArg {
    Columns,
    Groups,
    Rows,
}

fn parse_delta_coding(s: &str) -> Result<DeltaCoding, String> {
    DeltaCoding::parse(s).map_err(|e| e.to_string())
}

impl From<HeaderLayoutArg> for HeaderLayout {
    fn from(l: HeaderLayoutArg) -> HeaderLayout {
        match l {
            HeaderLayoutArg::Columns => HeaderLayout::Columns,
            HeaderLayoutArg::Groups => HeaderLayout::Groups,
            HeaderLayoutArg::Rows => HeaderLayout::Rows,
        }
    }
}

/// Coder for all streams (`-c`); maps onto `libpzip::codec::Codec`.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum CodecArg {
    /// xz / LZMA2: best ratio.
    Xz,
    /// zlib / deflate: much faster, weaker model and only a 32 KiB window.
    #[value(alias = "gzip")]
    Deflate,
    /// Zstandard: tunable from deflate-like speed to near-xz ratios.
    Zstd,
    /// Brotli: literals coded with context from the previous two bytes.
    Brotli,
}

impl From<CodecArg> for Codec {
    fn from(c: CodecArg) -> Codec {
        match c {
            CodecArg::Xz => Codec::Xz,
            CodecArg::Deflate => Codec::Deflate,
            CodecArg::Zstd => Codec::Zstd,
            CodecArg::Brotli => Codec::Brotli,
        }
    }
}

/// "zstd:12", "xz", "gzip:6" for `pzip bench --codec`.
fn parse_codec_spec(s: &str) -> Result<(Codec, u32), String> {
    let (name, level) = s.split_once(':').map_or((s, None), |(n, l)| (n, Some(l)));
    let codec = Codec::from(CodecArg::from_str(name, true)?);
    let level = match level {
        None => codec.default_level(),
        Some(l) => l.parse().map_err(|_| format!("bad level '{l}'"))?,
    };
    if level > codec.max_level() || (codec == Codec::Zstd && level == 0) {
        return Err(format!("level {level} is out of range for {name}"));
    }
    Ok((codec, level))
}

fn parse_size(s: &str) -> Result<usize, String> {
    let s = s.trim();
    let (num, mult) = match s.chars().last().map(|c| c.to_ascii_uppercase()) {
        Some('K') => (&s[..s.len() - 1], 1 << 10),
        Some('M') => (&s[..s.len() - 1], 1 << 20),
        Some('G') => (&s[..s.len() - 1], 1 << 30),
        _ => (s, 1),
    };
    num.parse::<usize>().map(|n| n * mult).map_err(|e| format!("invalid size '{s}': {e}"))
}

/// `<path>.pz`
fn with_pz(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".pz");
    p.into()
}

/// Whether the file starts with a pcap magic number (either byte order, µs or ns).
fn is_pcap(path: &Path) -> bool {
    let mut magic = [0u8; 4];
    std::fs::File::open(path).and_then(|mut f| std::io::Read::read_exact(&mut f, &mut magic)).is_ok()
        && matches!(magic, [0xa1, 0xb2, 0xc3, 0xd4] | [0xd4, 0xc3, 0xb2, 0xa1] | [0xa1, 0xb2, 0x3c, 0x4d] | [0x4d, 0x3c, 0xb2, 0xa1])
}

struct Compressed {
    raw: usize,
    out: usize,
    packets: usize,
}

/// Compress one pcap to `out`, written to a temporary file first and renamed,
/// so an interrupted run never leaves a truncated archive. With `rm`, the
/// archive is decompressed and compared with the original before the
/// original is deleted.
fn compress_file(input: &Path, out: &Path, opts: &Options, args: &CompressArgs, rm: bool) -> Result<Compressed> {
    if let Some(limit) = args.memory {
        return compress_file_bounded(input, out, opts, args, rm, limit);
    }
    let trace = Trace::new();
    // The capture is mapped, not read: packets are compressed straight from
    // the page cache. --strip-tls rewrites packets, so it works on a copy.
    let raw = archive::map_file(input)?;
    let raw_len = raw.len();
    trace.phase("map file");
    let mut tmp = out.as_os_str().to_owned();
    tmp.push(".partial");
    let tmp = PathBuf::from(tmp);
    let file = std::fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
    let mut w = std::io::BufWriter::with_capacity(1 << 20, file);
    let (size, packets) = if args.strip_tls {
        let mut pcap = PcapFile::parse(&raw).with_context(|| input.display().to_string())?;
        let s = libpzip::tls::strip_tls(&mut pcap);
        eprintln!(
            "strip-tls: {}: {} TLS flows, {} packets truncated, {} bytes removed",
            input.display(),
            s.tls_flows,
            s.packets_truncated,
            s.bytes_removed
        );
        (archive::compress_to(&pcap, opts, &mut w)?, pcap.packets.len())
    } else {
        let pcap = PcapView::parse(&raw).with_context(|| input.display().to_string())?;
        trace.phase("index pcap");
        (archive::compress_to(&pcap, opts, &mut w)?, pcap.len())
    };
    w.into_inner().map_err(|e| e.into_error()).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, out).with_context(|| format!("renaming {} to {}", tmp.display(), out.display()))?;
    trace.phase("write file");
    if rm {
        let data = archive::map_file(out)?;
        let ar = Archive::open(&data)?;
        let same = ar.verify(&raw, ar.decode_jobs(opts.threads, opts.memory_limit, raw.len()))?;
        ensure!(same, "{}: archive does not decompress to the original; original kept", input.display());
        drop(raw);
        std::fs::remove_file(input).with_context(|| format!("removing {}", input.display()))?;
        trace.phase("verify");
    }
    Ok(Compressed { raw: raw_len, out: size as usize, packets })
}

/// The directory for temporary files: `--tmp-dir`, or the one `out` is in.
fn tmp_parent(tmp_dir: &Option<PathBuf>, out: &Path) -> PathBuf {
    tmp_dir.clone().unwrap_or_else(|| match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    })
}

/// `compress_file` within a memory bound (`-M`).
fn compress_file_bounded(input: &Path, out: &Path, opts: &Options, args: &CompressArgs, rm: bool, limit: usize) -> Result<Compressed> {
    ensure!(!args.strip_tls, "--strip-tls cannot be combined with -M: it rewrites the capture in memory");
    let bounds = Bounds::new(limit, tmp_parent(&args.tmp_dir, out));
    let raw_len = std::fs::metadata(input).with_context(|| format!("reading {}", input.display()))?.len() as usize;
    let mut tmp = out.as_os_str().to_owned();
    tmp.push(".partial");
    let tmp = PathBuf::from(tmp);
    let file = std::fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
    let mut w = std::io::BufWriter::with_capacity(1 << 20, file);
    let report = match bounded::compress_file(input, opts, &bounds, &mut w) {
        Ok(r) => r,
        Err(e) => {
            drop(w);
            let _ = std::fs::remove_file(&tmp);
            return Err(e.context(input.display().to_string()));
        }
    };
    w.into_inner().map_err(|e| e.into_error()).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, out).with_context(|| format!("renaming {} to {}", tmp.display(), out.display()))?;
    for d in &report.differs {
        eprintln!("note: {}: {d}", input.display());
    }
    if rm {
        let same = bounded::verify_file(out, input, &bounds, opts.threads)?;
        ensure!(same, "{}: archive does not decompress to the original; original kept", input.display());
        std::fs::remove_file(input).with_context(|| format!("removing {}", input.display()))?;
    }
    Ok(Compressed { raw: raw_len, out: report.size as usize, packets: report.packets })
}

/// Compress every pcap below `root`: next to the original, or with `out_dir`
/// at the same relative path below it. Existing archives are skipped unless
/// `force`. Failures are reported and the walk goes on; the result is an
/// error if any file failed.
fn compress_tree(root: &Path, out_dir: Option<&Path>, opts: &Options, args: &CompressArgs, rm: bool, force: bool) -> Result<()> {
    // Collect first, so archives written during the walk are never visited.
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
        let mut entries = std::fs::read_dir(dir)
            .with_context(|| format!("reading directory {}", dir.display()))?
            .map(|e| e.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        entries.sort();
        for p in entries {
            // Symbolic links are not followed.
            let meta = std::fs::symlink_metadata(&p)?;
            if meta.is_dir() {
                walk(&p, out)?;
            } else if meta.is_file() {
                out.push(p);
            }
        }
        Ok(())
    }
    if let Some(o) = out_dir {
        ensure!(!o.is_file(), "{} is a file; with a directory as input, -o must be a directory", o.display());
    }
    let mut files = Vec::new();
    walk(root, &mut files)?;
    let (mut done, mut skipped, mut other, mut failed) = (0usize, 0usize, 0usize, 0usize);
    let mut archives = 0usize;
    let (mut raw_total, mut out_total) = (0usize, 0usize);
    for input in files {
        if input.extension().is_some_and(|e| e == "pz" || e == "partial") {
            archives += 1;
            continue;
        }
        if !is_pcap(&input) {
            other += 1;
            continue;
        }
        let rel = input.strip_prefix(root).expect("walked below root");
        let out = with_pz(&out_dir.map_or_else(|| input.clone(), |o| o.join(rel)));
        if out.exists() && !force {
            eprintln!("skipped {}: {} exists (--force overwrites)", input.display(), out.display());
            skipped += 1;
            continue;
        }
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
        }
        match compress_file(&input, &out, opts, args, rm) {
            Ok(r) => {
                println!("{}\t{} -> {} bytes\t{:.2}x", out.display(), r.raw, r.out, r.raw as f64 / r.out as f64);
                done += 1;
                raw_total += r.raw;
                out_total += r.out;
            }
            Err(e) => {
                // The error names the file already.
                eprintln!("error: {e:#}");
                failed += 1;
            }
        }
    }
    let sizes = if done > 0 {
        format!(" ({} -> {}, {:.2}x)", fmt_size(raw_total as u64), fmt_size(out_total as u64), raw_total as f64 / out_total as f64)
    } else {
        String::new()
    };
    eprintln!(
        "{done} pcaps compressed{sizes}{}, {skipped} skipped (archive exists), {failed} failed; {archives} archives and {other} other files left alone",
        if rm { ", originals removed" } else { "" }
    );
    ensure!(failed == 0, "{failed} of {} pcaps failed", done + failed);
    Ok(())
}

fn read(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).with_context(|| format!("reading {}", path.display()))
}

fn write(path: &Path, data: &[u8]) -> Result<()> {
    std::fs::write(path, data).with_context(|| format!("writing {}", path.display()))
}

fn main() -> Result<()> {
    // Die quietly on a closed pipe (`pzip search ... | head`), like other
    // command-line tools, instead of panicking in println!.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    // A memory bound counts resident memory, so freed buffers must go back
    // to the system. glibc raises its mmap threshold after a large buffer is
    // freed and then serves later large buffers from the heap, which it
    // keeps; a fixed threshold returns them (the bounded paths free and
    // reallocate block-sized buffers all the time).
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    if std::env::args().any(|a| a == "-M" || a.starts_with("--memory") || (a.starts_with("-M") && a.len() > 2)) {
        unsafe {
            libc::mallopt(libc::M_MMAP_THRESHOLD, 128 << 10);
            libc::mallopt(libc::M_TRIM_THRESHOLD, 128 << 10);
        }
    }
    match Cli::parse().cmd {
        Cmd::Compress { input, output, keep, force, args } => {
            if args.strip_tls && !keep {
                eprintln!("note: keeping the originals: --strip-tls is lossy");
            }
            let rm = !keep && !args.strip_tls;
            let opts = args.options()?;
            if input.is_dir() {
                compress_tree(&input, output.as_deref(), &opts, &args, rm, force)?;
            } else {
                let out = output.unwrap_or_else(|| with_pz(&input));
                let r = compress_file(&input, &out, &opts, &args, rm)?;
                eprintln!(
                    "{} -> {}: {} -> {} bytes ({:.2}x, {} packets){}",
                    input.display(),
                    out.display(),
                    r.raw,
                    r.out,
                    r.raw as f64 / r.out as f64,
                    r.packets,
                    if rm { ", original removed" } else { "" }
                );
            }
        }
        Cmd::Merge { inputs, output, append, args } if args.memory.is_some() => {
            let bounds = Bounds::new(args.memory.unwrap(), tmp_parent(&args.tmp_dir, &output));
            let total: u64 = inputs.iter().map(|p| std::fs::metadata(p).map(|m| m.len())).sum::<std::io::Result<u64>>()?;
            let mut tmp = output.as_os_str().to_owned();
            tmp.push(".partial");
            let tmp = PathBuf::from(tmp);
            let mut w = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?);
            let r = bounded::merge_files(&inputs, append, &args.options()?, &bounds, &mut w);
            let r = r.and_then(|r| Ok(w.into_inner().map(|_| r).map_err(|e| e.into_error())?));
            if r.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            let r = r?;
            for d in &r.differs {
                eprintln!("note: {}: {d}", output.display());
            }
            std::fs::rename(&tmp, &output).with_context(|| format!("renaming {} to {}", tmp.display(), output.display()))?;
            eprintln!(
                "{} archives ({} bytes) -> {}: {} bytes, {} packets{}",
                inputs.len(),
                total,
                output.display(),
                r.size,
                r.packets,
                if append { ", appended" } else { ", in timestamp order" }
            );
        }
        Cmd::Merge { inputs, output, append, args } => {
            let data = inputs.iter().map(|p| read(p)).collect::<Result<Vec<_>>>()?;
            let archives = data.iter().zip(&inputs).map(|(d, p)| Archive::open(d).with_context(|| p.display().to_string())).collect::<Result<Vec<_>>>()?;
            let (out, packets) = archive::merge(&archives, append, &args.options()?)?;
            write(&output, &out)?;
            let total: usize = data.iter().map(Vec::len).sum();
            eprintln!(
                "{} archives ({} bytes) -> {}: {} bytes, {packets} packets{}",
                inputs.len(),
                total,
                output.display(),
                out.len(),
                if append { ", appended" } else { ", in timestamp order" }
            );
        }
        Cmd::Decompress { input, output, filter, threads, memory: Some(limit), tmp_dir } => {
            let expr = filter.as_deref().map(Expr::parse).transpose()?;
            let path = output.unwrap_or_else(|| match input.extension() {
                Some(e) if e == "pz" => input.with_extension(""),
                _ => input.with_extension("pcap"),
            });
            if path == input {
                bail!("refusing to overwrite the input; pass -o");
            }
            let bounds = Bounds::new(limit, tmp_parent(&tmp_dir, &path));
            let file = std::fs::File::create(&path).with_context(|| format!("creating {}", path.display()))?;
            let mut w = std::io::BufWriter::with_capacity(1 << 20, file);
            let res = bounded::decompress_file(&input, &bounds, expr.as_ref(), threads.unwrap_or_else(default_threads), &mut |p| {
                let b = match p {
                    Part::Header(b) | Part::Record(b) | Part::Trailer(b) => b,
                };
                Ok(std::io::Write::write_all(&mut w, b)?)
            })
            .and_then(|stats| Ok(w.into_inner().map(|_| stats).map_err(|e| e.into_error())?))
            .with_context(|| format!("writing {}", path.display()));
            if res.is_err() {
                let _ = std::fs::remove_file(&path);
            }
            let stats = res?;
            eprintln!(
                "{} -> {}: {} packets, read {}/{} blocks ({} compressed bytes)",
                input.display(),
                path.display(),
                stats.packets_out,
                stats.blocks_read,
                stats.blocks_total,
                stats.compressed_read
            );
        }
        Cmd::Decompress { input, output, filter, threads, memory: None, .. } => {
            let trace = Trace::new();
            // Mapped: a filtered read only touches the blocks it needs.
            let data = archive::map_file(&input)?;
            trace.phase("map file");
            let ar = Archive::open(&data)?;
            let expr = filter.as_deref().map(Expr::parse).transpose()?;
            let path = output.unwrap_or_else(|| match input.extension() {
                Some(e) if e == "pz" => input.with_extension(""),
                _ => input.with_extension("pcap"),
            });
            if path == input {
                bail!("refusing to overwrite the input; pass -o");
            }
            let file = std::fs::File::create(&path).with_context(|| format!("creating {}", path.display()))?;
            let mut w = std::io::BufWriter::with_capacity(1 << 20, file);
            let res = ar
                .decompress_to(expr.as_ref(), threads.unwrap_or_else(default_threads), &mut w)
                .and_then(|stats| Ok(w.into_inner().map(|_| stats).map_err(|e| e.into_error())?))
                .with_context(|| format!("writing {}", path.display()));
            if res.is_err() {
                // Do not leave a partial pcap behind.
                let _ = std::fs::remove_file(&path);
            }
            let stats = res?;
            trace.phase("write file");
            eprintln!(
                "{} -> {}: {} packets, read {}/{} blocks ({} compressed bytes)",
                input.display(),
                path.display(),
                stats.packets_out,
                stats.blocks_read,
                stats.blocks_total,
                stats.compressed_read
            );
        }
        Cmd::Info { input, flows, filter } => {
            let data = archive::map_file(&input)?;
            let ar = Archive::open(&data)?;
            info(&ar, data.len(), flows || filter.is_some(), filter.as_deref())?;
        }
        Cmd::Search { filter, output, threads, paths } => {
            use libpzip::search::Depth;
            let e = Expr::parse(&filter)?;
            let archives = libpzip::search::find_archives(&paths)?;
            // Paths only: archives are opened only when their summary cannot decide.
            let depth = if output.is_some() { Depth::Packets } else { Depth::Exact };
            let (mut parts, mut hits, mut packets) = (Vec::new(), 0usize, 0usize);
            let stats = libpzip::search::search(&archives, &e, depth, threads.unwrap_or_else(default_threads), |hit| {
                println!("{}", hit.path.display());
                hits += 1;
                if let Some((s, pcap)) = hit.packets {
                    packets += s.packets_out;
                    parts.push(pcap);
                }
                Ok(())
            })?;
            for (p, err) in &stats.errors {
                eprintln!("warning: skipped {}: {err:#}", p.display());
            }
            eprintln!(
                "{} archives: {} decided by their summary, {} opened, {hits} match{}",
                stats.archives,
                stats.ruled_out + stats.ruled_in,
                stats.opened,
                if stats.errors.is_empty() { String::new() } else { format!(", {} unreadable", stats.errors.len()) }
            );
            if let Some(out) = output
                && !parts.is_empty()
            {
                let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
                write(&out, &libpzip::pcap::merge_by_time(&refs)?)?;
                eprintln!("wrote {} ({packets} packets from {hits} archives)", out.display());
            }
            if hits == 0 {
                std::process::exit(1);
            }
        }
        Cmd::Bench { inputs, runs, codec, variants, threads, block_sizes, filter, out } => {
            bench::run(&BenchArgs { inputs, runs, codecs: codec, threads, block_sizes, variants, filters: filter, out_dir: out })?;
        }
        Cmd::Explain { input, output, order, delta_coding, no_checksum, no_flow_ctx, header_layout, index } => {
            let pcap = PcapFile::parse(&read(&input)?)?;
            let st = Strategy { order: order.into(), delta: delta_coding, checksum: !no_checksum, flow_ctx: !no_flow_ctx, header_layout: header_layout.into(), index: index.into(), ..Strategy::default() };
            write(&output, &libpzip::explain::to_bytes(&libpzip::explain::explain(&pcap, st)))?;
        }
    }
    Ok(())
}

fn info(ar: &Archive, total: usize, list: bool, filter: Option<&str>) -> Result<()> {
    let flag = |f, s: &'static str| if ar.has(f) { Some(s) } else { None };
    let flags: Vec<&str> = [
        flag(F_SORTED, "sorted"),
        flag(F_COLUMNS, "columns"),
        flag(F_DELTA, "delta"),
        flag(F_CHECKSUM, "checksum"),
        flag(F_HAS_INDEX, "indexed"),
        flag(F_LOCAL_META, "block-local meta"),
        flag(F_DEDUP, "dedup"),
        flag(F_FLOW_CTX, "flow context"),
        flag(F_SERVICE_ORDER, "service order"),
        flag(F_HDR_GROUPED, "grouped headers"),
        flag(F_NO_INDEX_ADDRS, "no index addresses"),
        flag(F_TLS_STRIPPED, "tls-stripped (lossy)"),
    ]
    .into_iter()
    .flatten()
    .collect();
    let codec = format!("{} codec", ar.codec().name());
    println!("archive:   {total} bytes, {} packets, {} flows, {} blocks", ar.npackets, ar.nflows, ar.blocks.len());
    println!("pcap:      linktype {}, {} timestamps", ar.format.linktype, if ar.format.nanos { "ns" } else { "µs" });
    if ar.npackets > 0 {
        println!("time:      {} .. {}", format_time(ar.summary.start_ns), format_time(ar.summary.end_ns));
    }
    println!("features:  {}, {codec}", flags.join(", "));
    println!("delta:     {}", ar.delta);
    println!("{:<12} {:>12} {:>14} {:>8}", "section", "compressed", "uncompressed", "ratio");
    let row = |name: &str, c: u64, r: u64| {
        if c > 0 || r > 0 {
            println!("{name:<12} {c:>12} {r:>14} {:>7.2}x", r as f64 / c.max(1) as f64);
        }
    };
    for (name, s) in ["flow ids", "timestamps", "caplens", "origlens", "flow index"].iter().zip(&ar.globals) {
        row(name, s.clen, s.raw);
    }
    if let Some(b) = &ar.summary.addr_filter {
        row("addr filter", b.len_bytes() as u64, b.len_bytes() as u64);
    }
    row("block filters", ar.globals[6].clen, ar.globals[6].raw);
    let mut names: Vec<&str> = if ar.has(F_COLUMNS) { vec!["hdr lens", "headers", "payloads"] } else { vec!["records"] };
    if ar.has(F_COLUMNS) && ar.has(F_LOCAL_META) {
        names.push("block meta");
    }
    if ar.has(F_DEDUP) {
        names.push("dedup refs");
    }
    for (i, name) in names.iter().enumerate() {
        let (c, r) = ar.blocks.iter().map(|b| b.streams[i]).fold((0, 0), |a, s| (a.0 + s.clen, a.1 + s.raw));
        row(name, c, r);
    }
    if ar.has(F_DEDUP) {
        row("chunk table", ar.globals[5].clen, ar.globals[5].raw);
        let (c, r) = ar.store.iter().fold((0, 0), |a, (_, s)| (a.0 + s.clen, a.1 + s.raw));
        row("dedup store", c, r);
    }
    row("directory", ar.dir_len as u64, ar.dir_len as u64);
    if ar.blocks.len() > 1 {
        let raw: Vec<u64> = ar.blocks.iter().map(|b| b.streams.iter().map(|s| s.raw).sum()).collect();
        println!("block sizes: {} .. {} raw", fmt_size(*raw.iter().min().unwrap()), fmt_size(*raw.iter().max().unwrap()));
    }
    if list {
        let expr = filter.map(Expr::parse).transpose()?;
        let unit = ar.format.ts_unit();
        println!("\n{:>6} {:>8} {:>12} {:>20} {:>20}  flow", "id", "packets", "bytes", "start", "end");
        for (i, f) in ar.flows()?.iter().enumerate() {
            // A flow is listed if any of its packets can match (`time` is per packet).
            if expr.as_ref().is_some_and(|e| e.matches_flow(&f.info(unit)) == Match::None) {
                continue;
            }
            let key = match f.key {
                None => "(not dissected)".to_string(),
                // Without index addresses only protocol and ports are known.
                Some(k) if ar.has(F_NO_INDEX_ADDRS) => format!("{} *:{} <-> *:{}", libpzip::flow::proto_name(k.proto), k.pa, k.pb),
                Some(k) => k.to_string(),
            };
            println!(
                "{i:>6} {:>8} {:>12} {:>20} {:>20}  {key}",
                f.pkts,
                f.bytes,
                archive::ts_string(f.min_ts, unit),
                archive::ts_string(f.max_ts, unit)
            );
        }
    }
    Ok(())
}
