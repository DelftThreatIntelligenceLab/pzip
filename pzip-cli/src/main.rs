//! pzip: command-line front end for libpzip.

mod bench;
mod compare;
mod input;

mod memory;

use crate::bench::{BenchArgs, fmt_size};
use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use libpzip::archive::{
    self, Archive, Coder, F_DEDUP, F_FRAG_FLOWS, F_PARTIAL_L4, F_SERVICE_ORDER, F_TLS_STRIPPED,
    F_TS_SPLIT, G_CHUNKS, G_FIDS, G_INDEX, Options, PacketOrder, Side, Unkeyed,
};
use libpzip::bounded::{self, Bounds, Part};
use libpzip::codec::{Codec, Trace, default_threads};
use libpzip::dissect::Keying;
use libpzip::filter::{Expr, Match, format_time};
use libpzip::pcap::{Capture, PcapFile, PcapView};
use std::path::{Path, PathBuf};

// Section headings carry the ANSI bold + underline that clap's default style gives its own
// headings ("Usage:", "Options:"); clap strips the codes when colour is off (pipe, NO_COLOR).

/// Shown after `pzip --help`: the common tasks and the defaults that surprise.
const MAIN_AFTER_HELP: &str = "\
\x1b[1m\x1b[4mExamples:\x1b[0m
  pzip compress capture.pcap                    writes capture.pcap.pz, deletes capture.pcap
  pzip compress -k capture.pcap                 ... and keeps capture.pcap
  pzip compress captures/ -o archive/           every pcap below captures/, tree recreated in archive/
  pzip decompress capture.pcap.pz               writes capture.pcap, keeps the archive
  pzip decompress capture.pcap.pz -o dns.pcap -f \"port 53\"
  pzip info capture.pcap.pz --flows -f \"host 10.0.0.5\"
  pzip search -f \"host 198.51.100.7\" archive/   prints the archives that contain the host
  pzip merge a.pz b.pz -o ab.pz                 one archive, packets in timestamp order

\x1b[1m\x1b[4mNotes:\x1b[0m
  Input must be a classic pcap; convert pcapng first: editcap -F pcap in.pcapng out.pcap
  compress deletes each original after verifying its archive, unless -k (or --strip-tls).
  Filters (-f) are described in `pzip decompress --help`.
  Exit status: 0 on success, 1 on an error or when `search` finds nothing, 2 on a usage error.";

/// Shown after the long help (`--help`) of every command that takes a filter.
const FILTER_HELP: &str = "\
\x1b[1m\x1b[4mFilter language (-f):\x1b[0m
  Predicates combined with and, or, not and parentheses.
  host IP, net CIDR, port N       flows with this endpoint, in either direction
  proto tcp|udp|icmp|icmp6|N      flows of this protocol
  src | dst before host/net/port  single packets by sender or receiver, as in BPF
  packets CMP N  (pkts)           flows by packet count
  bytes CMP SIZE                  flows by captured bytes; SIZE takes K, M, G (x1024)
  duration CMP SPAN  (dur)        flows by first-to-last packet time; SPAN takes
                                  ns, us, ms, s (default), m, h, d
  start CMP TIME, end CMP TIME    flows by the time of their first or last packet
  time CMP TIME, time FROM .. TO  single packets by timestamp (FROM <= t < TO)
  CMP is =, !=, <, <=, > or >=. TIME is UTC: 2015-04-01, 2015-04-01T17:30,
  2015-04-01T17:30:05.25Z, or Unix seconds (1427909030.5).
  Packets that could not be dissected (ARP etc.) match only time and negations.

  Everything except time, src and dst is decided from the flow index, without
  decompressing packets, so those filters are the fastest.

\x1b[1m\x1b[4mFilter examples:\x1b[0m
  -f \"host 10.0.0.1 and (port 443 or proto udp)\"
  -f \"src net 10.0.0.0/8 and dst port 53\"
  -f \"proto tcp and bytes > 10M\"
  -f \"dur > 5m or packets > 10000\"
  -f \"time 2015-04-01T17:30 .. 2015-04-01T17:35\"";

#[derive(Parser)]
#[command(
    name = "pzip",
    version = env!("PZIP_VERSION"),
    about = "Flow-aware pcap compression on top of zstd and xz",
    long_about = "Flow-aware pcap compression on top of zstd and xz.\n\n\
        pzip compresses classic pcap files into .pz archives that are smaller, and faster to \
        produce, than with the codecs alone. Each archive keeps a flow index, so you can list \
        flows, decompress only the flows matching a filter, and search many archives for a host \
        or time window without decompressing them. Decompression restores the capture byte for \
        byte (unless it was compressed with --strip-tls).",
    after_help = MAIN_AFTER_HELP
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    #[command(visible_alias = "c")]
    /// Compress a pcap file into a .pz archive, or every pcap in a directory tree.
    ///
    /// A pcap compressed with gzip, xz or zstd (capture.pcap.gz) is converted directly: it is
    /// decompressed to a temporary file (in --tmp-dir, which needs room for the pcap) and
    /// becomes capture.pcap.pz.
    Compress {
        /// A pcap file, or a directory: every pcap below it, also inside gzip, xz or zstd
        /// (recognised by content, not name), is compressed to <name>.pz.
        input: PathBuf,
        /// Output file; for a directory, the directory to recreate the tree in (created if needed).
        /// Default: <input>.pz, or next to each pcap; a .gz, .xz or .zst extension is dropped
        /// first, unless another file in the tree already takes that name.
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
    /// Restore the pcap, optionally only the flows matching a filter. The archive is kept.
    #[command(visible_alias = "d", after_long_help = FILTER_HELP)]
    Decompress {
        input: PathBuf,
        /// Output path (default: <input> without .pz, or <input>.pcap).
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Filter, e.g. "host 10.0.0.1 and (port 443 or proto udp)", "bytes > 10M",
        /// "time 2015-04-01T17:30 .. 2015-04-01T17:35" (the language is described at the end of
        /// --help).
        #[arg(short, long)]
        filter: Option<String>,
        #[arg(short = 'j', long)]
        threads: Option<usize>,
        /// Memory bound (e.g. 512M), lowering the default: 80% of the available memory (see
        /// docs/GUIDE.md, Memory).
        #[arg(short = 'M', long, value_parser = parse_size)]
        memory: Option<usize>,
        /// Where temporary files go when the output does not fit in memory (removed when done).
        /// Default: next to the output.
        #[arg(long, value_name = "DIR")]
        tmp_dir: Option<PathBuf>,
    },
    /// Show archive layout and, optionally, the flow table, without decompressing packets.
    #[command(after_long_help = FILTER_HELP)]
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
    /// Paths go to standard output, counts to standard error. Exits with 1 if nothing matches.
    #[command(after_long_help = FILTER_HELP)]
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
    /// Compare pzip with gzip, xz and zstd on the given pcaps: size and compression and
    /// decompression speed, each output verified. With --self: pzip's own packet orders and
    /// block sizes, per codec, against each codec alone.
    Bench {
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
        /// Benchmark pzip's own settings (packet orders, block sizes, codecs) instead of comparing
        /// with other tools.
        #[arg(long = "self")]
        self_: bool,
        /// Tools to compare, as gzip[:LEVEL], xz[:LEVEL], zstd[:LEVEL] (default: the tool's own
        /// level) or pzip[:PROFILE] (default, ht, archive). Repeatable or comma-separated. Tools
        /// that are not installed are skipped.
        #[arg(short, long, value_delimiter = ',', conflicts_with = "self_",
              default_value = "gzip:6,gzip:9,xz:6,xz:9,zstd:3,zstd:19,pzip:ht,pzip:default,pzip:archive",
              value_parser = parse_tool_spec)]
        tools: Vec<compare::Tool>,
        /// Output: table (aligned, for the terminal), tsv (tab-separated with a header line) or
        /// json (an array of per-capture reports, printed at the end).
        #[arg(long, value_enum, default_value_t = compare::Format::Table, conflicts_with = "self_")]
        format: compare::Format,
        /// Timed repetitions per measurement (median and best are reported). Default: 3, or 5 with
        /// --self.
        #[arg(short, long)]
        runs: Option<usize>,
        /// Threads, for every tool that supports them (gzip does not). Default 1, so that every
        /// tool is compared single-threaded.
        #[arg(short = 'j', long, default_value_t = 1)]
        threads: usize,
        /// --self: codecs to compare, as NAME[:LEVEL] (xz, zstd; level default: the codec's own).
        /// Repeatable or comma-separated. Every variant runs with each.
        #[arg(short, long, value_delimiter = ',', default_value = "xz:6,zstd:12", value_parser = parse_codec_spec, requires = "self_")]
        codec: Vec<(Codec, u32)>,
        /// --self: only run variants whose name starts with one of these (e.g.
        /// plain,flows@16M,services).
        #[arg(long, value_delimiter = ',', requires = "self_")]
        variants: Vec<String>,
        /// --self: block sizes, besides a single block.
        #[arg(long, value_delimiter = ',', default_value = "1M,4M,16M,64M", value_parser = parse_size, requires = "self_")]
        block_sizes: Vec<usize>,
        /// --self: filter queries to time (default: busiest host and one mid-sized flow).
        /// Repeatable.
        #[arg(short, long, requires = "self_")]
        filter: Vec<String>,
        /// Directory for JSON reports and a summary of all inputs (the TSV, or the Markdown tables
        /// with --self).
        #[arg(short, long)]
        out: Option<PathBuf>,
    },
    /// Dump the pre-codec streams with per-byte pcap offsets (for analysis tools).
    #[command(hide = true)]
    Explain {
        input: PathBuf,
        output: PathBuf,
        #[arg(long, value_enum, default_value_t = OrderArg::Flows)]
        order: OrderArg,
    },
    #[command(
        about = "Print a shell completion script for pzip's subcommands and options",
        long_about = "Print a shell completion script for pzip's subcommands and options.\n\n\
            The .deb package installs these already. Otherwise, for example:\n  \
            bash: pzip completions bash > ~/.local/share/bash-completion/completions/pzip\n  \
            zsh:  pzip completions zsh > ~/.zfunc/_pzip   (with ~/.zfunc in $fpath)\n  \
            fish: pzip completions fish > ~/.config/fish/completions/pzip.fish"
    )]
    Completions {
        /// The shell to write the script for.
        shell: clap_complete::Shell,
    },
}

/// Compression options shared by `compress` and `merge`.
#[derive(clap::Args)]
struct CompressArgs {
    /// Preset; the options below override it. default: zstd 9, flow order. ht (high throughput):
    /// zstd 3, flow order. archive: xz -6 for every stream, service order (smallest).
    #[arg(short, long, value_enum, default_value_t = Profile::Default)]
    profile: Profile,
    /// Codec for every stream (default: the profile's): zstd (fast, tunable) or xz (smallest).
    #[arg(short, long, value_enum)]
    codec: Option<CodecArg>,
    /// Compression level for every stream: xz 0-9, zstd 1-22. Default: the profile's, or the
    /// codec's own (xz 6, zstd 19) when -c picks another codec. xz 7-9 give the same output as 6:
    /// pzip sizes the dictionary to each stream.
    #[arg(short, long, value_parser = clap::value_parser!(u32).range(0..=22))]
    level: Option<u32>,
    /// Order of the flows: flows (order of first appearance; fastest) or services (grouped by
    /// protocol, service port and server; smallest, and fast queries by service). Default: the
    /// profile's.
    #[arg(long, value_enum)]
    order: Option<OrderArg>,
    /// Uncompressed bytes per independently decompressible block (e.g. 4M, 16M; 0 = one block).
    /// Default: 16M.
    #[arg(short, long, value_parser = parse_size)]
    block_size: Option<usize>,
    /// Worker threads (default: all cores).
    #[arg(short = 'j', long)]
    threads: Option<usize>,
    /// LOSSY: zero and truncate TLS application data, keeping handshakes.
    #[arg(long)]
    strip_tls: bool,
    /// Format options to apply, comma-separated (default: all of them). partial-l4: index TCP/UDP
    /// packets whose header was cut off by a small snaplen with their ports. frag-flows: index IP
    /// fragments with their datagram's ports (later fragments with those of their first fragment).
    /// none: neither, as archives from earlier pzip versions. Port filters miss the packets an
    /// option left out.
    #[arg(long, value_enum, value_delimiter = ',', value_name = "LIST")]
    options: Option<Vec<FormatOption>>,
    /// Memory bound (e.g. 512M, 2G), lowering the default: 80% of the available memory (see
    /// docs/GUIDE.md, Memory). Captures that do not fit are sorted on disk, in --tmp-dir; the archive is
    /// the same either way.
    #[arg(short = 'M', long, value_parser = parse_size)]
    memory: Option<usize>,
    /// Where temporary files go: on-disk sorts when the capture does not fit in memory, and the
    /// decompressed pcap of a gzip, xz or zstd input (removed when done). Default: next to the
    /// output.
    #[arg(long, value_name = "DIR")]
    tmp_dir: Option<PathBuf>,
}

impl CompressArgs {
    /// Library options: the profile, overridden by the explicit options.
    fn options(&self) -> Result<Options> {
        let mut opts = match self.profile {
            Profile::Default => Options::default(),
            Profile::Ht => Options::high_throughput(),
            Profile::Archive => Options::archive(),
        };
        for side in [Side::Header, Side::Payload] {
            let base = opts.coder(side);
            let codec = self.codec.map_or(base.codec, Codec::from);
            let level = self.level.unwrap_or(if codec == base.codec {
                base.level
            } else {
                codec.default_level()
            });
            if level > codec.max_level() || (codec == Codec::Zstd && level == 0) {
                bail!("level {level} is out of range for {codec:?}");
            }
            let c = Coder { codec, level };
            match side {
                Side::Header => opts.header = c,
                Side::Payload => opts.payload = c,
            }
        }
        if self.level.is_some_and(|l| l > 6)
            && (opts.header.codec == Codec::Xz || opts.payload.codec == Codec::Xz)
        {
            eprintln!(
                "note: xz -{} gives the same output as -6: pzip sizes the dictionary to each stream",
                self.level.unwrap()
            );
        }
        if let Some(o) = self.order {
            opts.strategy.order = o.into();
        }
        if let Some(b) = self.block_size {
            opts.strategy.block_size = b;
        }
        opts.threads = self.threads.unwrap_or_else(default_threads);
        opts.tls_stripped = self.strip_tls;
        if let Some(list) = &self.options {
            ensure!(
                !list.contains(&FormatOption::None) || list.len() == 1,
                "--options: 'none' cannot be combined with other options"
            );
            opts.keying = Keying {
                partial_l4: list.contains(&FormatOption::PartialL4),
                frag_flows: list.contains(&FormatOption::FragFlows),
            };
        }
        Ok(opts)
    }
}

/// `--options`: the optional format features (archive flags).
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum FormatOption {
    /// Ports of truncated TCP/UDP headers (flag PARTIAL_L4).
    PartialL4,
    /// IP fragments keyed with their datagram's ports (flag FRAG_FLOWS).
    FragFlows,
    /// No optional features.
    None,
}

/// Presets for `compress --profile`.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum Profile {
    /// zstd 9, flow order, 16M blocks.
    Default,
    /// High throughput: zstd 3, flow order.
    #[value(alias = "high-throughput")]
    Ht,
    /// Smallest archives for low-throughput archival: xz -6 for every stream (with a longer
    /// match search for header streams), service order.
    Archive,
}

/// `--order`; maps onto `libpzip::archive::PacketOrder`.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum OrderArg {
    Flows,
    Services,
}

impl From<OrderArg> for PacketOrder {
    fn from(o: OrderArg) -> PacketOrder {
        match o {
            OrderArg::Flows => PacketOrder::Flows,
            OrderArg::Services => PacketOrder::Services,
        }
    }
}

/// Codec for every stream (`-c`); maps onto `libpzip::codec::Codec`.
#[derive(Clone, Copy, Debug, ValueEnum)]
enum CodecArg {
    /// xz / LZMA2: best ratio.
    Xz,
    /// Zstandard: tunable from fast to near-xz ratios.
    Zstd,
}

impl From<CodecArg> for Codec {
    fn from(c: CodecArg) -> Codec {
        match c {
            CodecArg::Xz => Codec::Xz,
            CodecArg::Zstd => Codec::Zstd,
        }
    }
}

/// "xz:9", "pzip:archive" for `pzip bench --tools`.
fn parse_tool_spec(s: &str) -> Result<compare::Tool, String> {
    compare::Tool::parse(s, |p| Profile::from_str(p, false).is_ok())
}

/// "zstd:12", "xz" for `pzip bench --codec`.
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
    num.parse::<usize>()
        .map(|n| n * mult)
        .map_err(|e| format!("invalid size '{s}': {e}"))
}

/// `<path>.pz`
fn with_pz(path: &Path) -> PathBuf {
    let mut p = path.as_os_str().to_owned();
    p.push(".pz");
    p.into()
}

struct Compressed {
    raw: usize,
    out: usize,
    packets: usize,
}

/// Compress one pcap to `out`, written to a temporary file first and renamed,
/// so an interrupted run never leaves a truncated archive. With `rm`, the
/// archive is decompressed and compared with the original before the
/// original is deleted. Peak memory stays under `cap`: in memory if the
/// capture fits, with on-disk sorts otherwise.
fn compress_file(
    input: &Path,
    out: &Path,
    opts: &Options,
    args: &CompressArgs,
    rm: bool,
    cap: usize,
) -> Result<Compressed> {
    let size = std::fs::metadata(input)
        .with_context(|| format!("reading {}", input.display()))?
        .len() as usize;
    let Some(threads) = memory::compress_threads(size, opts, cap) else {
        ensure!(
            !args.strip_tls,
            "{}: --strip-tls rewrites the capture in memory, which needs more than the memory bound of {} for this capture",
            input.display(),
            memory::mib(cap)
        );
        return compress_file_bounded(input, out, opts, args, rm, cap);
    };
    let opts = &Options {
        threads,
        memory_limit: cap,
        ..opts.clone()
    };
    let trace = Trace::new();
    // The capture is mapped, not read: packets are compressed straight from
    // the page cache. --strip-tls rewrites packets, so it works on a copy.
    let raw = archive::map_file(input)?;
    let raw_len = raw.len();
    trace.phase("map file");
    let mut tmp = out.as_os_str().to_owned();
    tmp.push(".partial");
    // Removed on failure; after the rename below there is nothing left to remove.
    let tmp = input::TempFile(PathBuf::from(tmp));
    let tmp = &tmp.0;
    let file = std::fs::File::create(tmp).with_context(|| format!("creating {}", tmp.display()))?;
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
        let (size, unkeyed) = archive::compress_to_report(&pcap, opts, &mut w)?;
        warn_unkeyed(input, unkeyed);
        (size, pcap.packets.len())
    } else {
        let pcap = PcapView::parse(&raw).with_context(|| input.display().to_string())?;
        trace.phase("index pcap");
        let (size, unkeyed) = archive::compress_to_report(&pcap, opts, &mut w)?;
        warn_unkeyed(input, unkeyed);
        (size, pcap.len())
    };
    w.into_inner()
        .map_err(|e| e.into_error())
        .with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(tmp, out)
        .with_context(|| format!("renaming {} to {}", tmp.display(), out.display()))?;
    trace.phase("write file");
    if rm {
        let data = archive::map_file(out)?;
        let ar = Archive::open(&data)?;
        let same = match memory::decompress_threads(&ar, opts.threads, cap, raw.len()) {
            Some(threads) => ar.verify(&raw, threads)?,
            None => {
                drop(ar);
                bounded::verify_file(
                    out,
                    input,
                    &Bounds::new(cap, tmp_parent(&args.tmp_dir, out)),
                    opts.threads,
                )?
            }
        };
        ensure!(
            same,
            "{}: archive does not decompress to the original; original kept",
            input.display()
        );
        drop(raw);
        std::fs::remove_file(input).with_context(|| format!("removing {}", input.display()))?;
        trace.phase("verify");
    }
    Ok(Compressed {
        raw: raw_len,
        out: size as usize,
        packets,
    })
}

/// Warn about packets that --options left without ports, which port filters
/// will miss.
fn warn_unkeyed(input: &Path, u: Unkeyed) {
    if u.partial > 0 {
        eprintln!(
            "warning: {}: {} TCP/UDP packets with a truncated header indexed without ports (--options without partial-l4); port filters will miss them",
            input.display(),
            u.partial
        );
    }
    if u.frags > 0 {
        eprintln!(
            "warning: {}: {} TCP/UDP IP fragments indexed without ports (--options without frag-flows); port filters will miss them",
            input.display(),
            u.frags
        );
    }
}

/// Warn when a port filter reads an archive whose keying leaves some
/// TCP/UDP packets without ports.
fn warn_port_filter(ar: &Archive, e: Option<&Expr>, input: &Path) {
    if !e.is_some_and(Expr::uses_ports) {
        return;
    }
    let missing: Vec<&str> = [
        (F_PARTIAL_L4, "partial-l4 (truncated headers)"),
        (F_FRAG_FLOWS, "frag-flows (IP fragments)"),
    ]
    .into_iter()
    .filter(|&(f, _)| !ar.has(f))
    .map(|(_, s)| s)
    .collect();
    if !missing.is_empty() {
        eprintln!(
            "warning: {}: archive written without {}; port filters may miss such TCP/UDP packets (recompress with this pzip and the default --options to index them)",
            input.display(),
            missing.join(", ")
        );
    }
}

/// Compress a pcap inside gzip, xz or zstd. It is decompressed to a temporary
/// file in `--tmp-dir` (or next to `out`), which is compressed and, with `rm`,
/// verified against the archive like any pcap; only then is `input` deleted.
fn compress_wrapped(
    input: &Path,
    wrapper: input::Wrapper,
    out: &Path,
    opts: &Options,
    args: &CompressArgs,
    rm: bool,
    cap: usize,
) -> Result<Compressed> {
    let name = out.file_name().context("output has no file name")?;
    let mut tmp_name = std::ffi::OsString::from(".");
    tmp_name.push(name);
    // `.partial`, so that a directory walk never takes it for a capture.
    tmp_name.push(".pcap.partial");
    let tmp = input::TempFile(tmp_parent(&args.tmp_dir, out).join(tmp_name));
    input::unwrap_to(input, wrapper, &tmp.0)?;
    let r = compress_file(&tmp.0, out, opts, args, rm, cap)
        .with_context(|| format!("{} ({})", input.display(), wrapper.name()))?;
    if rm {
        std::fs::remove_file(input).with_context(|| format!("removing {}", input.display()))?;
    }
    Ok(r)
}

/// Compress the capture `input` holds, as found by `input::kind`.
fn compress_any(
    input: &Path,
    kind: input::Kind,
    out: &Path,
    opts: &Options,
    args: &CompressArgs,
    rm: bool,
    cap: usize,
) -> Result<Compressed> {
    match kind {
        input::Kind::Wrapped(w) => compress_wrapped(input, w, out, opts, args, rm, cap),
        input::Kind::WrappedOther { wrapper, inner } => {
            let e = inner.check().expect_err("a pcap inside is Kind::Wrapped");
            bail!("{}: inside {}: {e}", input.display(), wrapper.name())
        }
        input::Kind::Pcap | input::Kind::Other => compress_file(input, out, opts, args, rm, cap),
    }
}

/// The default archive name for `input`: `<input>.pz`, without the extension
/// of a gzip, xz or zstd input (`capture.pcap.gz` → `capture.pcap.pz`).
fn default_out(input: &Path, kind: input::Kind) -> PathBuf {
    match kind {
        input::Kind::Wrapped(w) => with_pz(&input::unwrapped_name(input, w)),
        _ => with_pz(input),
    }
}

/// The directory for temporary files: `--tmp-dir`, or the one `out` is in.
fn tmp_parent(tmp_dir: &Option<PathBuf>, out: &Path) -> PathBuf {
    tmp_dir.clone().unwrap_or_else(|| match out.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    })
}

/// `compress_file` for a capture that does not fit in memory: on-disk sorts.
fn compress_file_bounded(
    input: &Path,
    out: &Path,
    opts: &Options,
    args: &CompressArgs,
    rm: bool,
    limit: usize,
) -> Result<Compressed> {
    let bounds = Bounds::new(limit, tmp_parent(&args.tmp_dir, out));
    let raw_len = std::fs::metadata(input)
        .with_context(|| format!("reading {}", input.display()))?
        .len() as usize;
    let mut tmp = out.as_os_str().to_owned();
    tmp.push(".partial");
    let tmp = PathBuf::from(tmp);
    let file =
        std::fs::File::create(&tmp).with_context(|| format!("creating {}", tmp.display()))?;
    let mut w = std::io::BufWriter::with_capacity(1 << 20, file);
    let report = match bounded::compress_file(input, opts, &bounds, &mut w) {
        Ok(r) => r,
        Err(e) => {
            drop(w);
            let _ = std::fs::remove_file(&tmp);
            return Err(e.context(input.display().to_string()));
        }
    };
    w.into_inner()
        .map_err(|e| e.into_error())
        .with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, out)
        .with_context(|| format!("renaming {} to {}", tmp.display(), out.display()))?;
    for d in &report.differs {
        eprintln!("note: {}: {d}", input.display());
    }
    warn_unkeyed(input, report.unkeyed);
    if rm {
        let same = bounded::verify_file(out, input, &bounds, opts.threads)?;
        ensure!(
            same,
            "{}: archive does not decompress to the original; original kept",
            input.display()
        );
        std::fs::remove_file(input).with_context(|| format!("removing {}", input.display()))?;
    }
    Ok(Compressed {
        raw: raw_len,
        out: report.size as usize,
        packets: report.packets,
    })
}

/// Compress every pcap below `root`: next to the original, or with `out_dir`
/// at the same relative path below it. Existing archives are skipped unless
/// `force`. Failures are reported and the walk goes on; the result is an
/// error if any file failed.
fn compress_tree(
    root: &Path,
    out_dir: Option<&Path>,
    opts: &Options,
    args: &CompressArgs,
    rm: bool,
    force: bool,
    cap: usize,
) -> Result<()> {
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
        ensure!(
            !o.is_file(),
            "{} is a file; with a directory as input, -o must be a directory",
            o.display()
        );
    }
    let mut files = Vec::new();
    walk(root, &mut files)?;
    let (mut done, mut skipped, mut other, mut failed) = (0usize, 0usize, 0usize, 0usize);
    let (mut archives, mut clashes) = (0usize, 0usize);
    let (mut raw_total, mut out_total) = (0usize, 0usize);
    // The archives this run writes, or found already there.
    let mut claimed = std::collections::HashSet::new();
    for input in files {
        if input
            .extension()
            .is_some_and(|e| e == "pz" || e == "partial")
        {
            archives += 1;
            continue;
        }
        let kind = input::kind(&input);
        if !matches!(kind, input::Kind::Pcap | input::Kind::Wrapped(_)) {
            other += 1;
            continue;
        }
        let rel = input.strip_prefix(root).expect("walked below root");
        let base = out_dir.map_or_else(|| input.clone(), |o| o.join(rel));
        let mut out = default_out(&base, kind);
        // `x.pcap` and `x.pcap.gz` both default to `x.pcap.pz`. The second
        // must not overwrite the first's archive (with --force), which may
        // be all that is left of it: it keeps its whole name instead.
        if claimed.contains(&out) {
            let full = with_pz(&base);
            if claimed.contains(&full) {
                eprintln!(
                    "skipped {}: {} and {} are taken by other files",
                    input.display(),
                    out.display(),
                    full.display()
                );
                clashes += 1;
                continue;
            }
            eprintln!(
                "note: {}: {} is taken by another file; writing {}",
                input.display(),
                out.display(),
                full.display()
            );
            out = full;
        }
        claimed.insert(out.clone());
        if out.exists() && !force {
            eprintln!(
                "skipped {}: {} exists (--force overwrites)",
                input.display(),
                out.display()
            );
            skipped += 1;
            continue;
        }
        if let Some(parent) = out.parent() {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("creating {}", parent.display()))?;
        }
        match compress_any(&input, kind, &out, opts, args, rm, cap) {
            Ok(r) => {
                println!(
                    "{}\t{} -> {} bytes\t{:.2}x",
                    out.display(),
                    r.raw,
                    r.out,
                    r.raw as f64 / r.out as f64
                );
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
        format!(
            " ({} -> {}, {:.2}x)",
            fmt_size(raw_total as u64),
            fmt_size(out_total as u64),
            raw_total as f64 / out_total as f64
        )
    } else {
        String::new()
    };
    let clashes = if clashes > 0 {
        format!(", {clashes} skipped (name clash)")
    } else {
        String::new()
    };
    eprintln!(
        "{done} pcaps compressed{sizes}{}, {skipped} skipped (archive exists){clashes}, {failed} failed; {archives} archives and {other} other files left alone",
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

/// The command line as completions offer it: clap_complete also lists hidden
/// subcommands, so they are left out here. The top level has no options of its
/// own besides --help and --version, which clap adds to the rebuilt command.
fn completion_command() -> clap::Command {
    use clap::CommandFactory;
    let full = Cli::command();
    let visible = full.get_subcommands().filter(|c| !c.is_hide_set()).cloned();
    clap::Command::new("pzip")
        .version(env!("PZIP_VERSION"))
        .about(full.get_about().cloned().unwrap_or_default())
        .subcommands(visible)
}

fn main() -> Result<()> {
    // Die quietly on a closed pipe (`pzip search ... | head`), like other
    // command-line tools, instead of panicking in println!.
    #[cfg(unix)]
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    // The memory bound counts resident memory, so freed buffers must go back
    // to the system. glibc raises its mmap threshold after a large buffer is
    // freed and then serves later large buffers from the heap, which it
    // keeps; a fixed threshold returns them (the bounded paths free and
    // reallocate block-sized buffers all the time).
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    unsafe {
        libc::mallopt(libc::M_MMAP_THRESHOLD, 128 << 10);
        libc::mallopt(libc::M_TRIM_THRESHOLD, 128 << 10);
    }
    match Cli::parse().cmd {
        Cmd::Compress {
            input,
            output,
            keep,
            force,
            args,
        } => {
            if args.strip_tls && !keep {
                eprintln!("note: keeping the originals: --strip-tls is lossy");
            }
            let rm = !keep && !args.strip_tls;
            let opts = args.options()?;
            let cap = memory::cap(args.memory);
            if input.is_dir() {
                compress_tree(&input, output.as_deref(), &opts, &args, rm, force, cap)?;
            } else {
                let kind = input::kind(&input);
                let out = output.unwrap_or_else(|| default_out(&input, kind));
                let r = compress_any(&input, kind, &out, &opts, &args, rm, cap)?;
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
        Cmd::Merge {
            inputs,
            output,
            append,
            args,
        } => {
            let opts = args.options()?;
            let cap = memory::cap(args.memory);
            let total: u64 = inputs
                .iter()
                .map(|p| std::fs::metadata(p).map(|m| m.len()))
                .sum::<std::io::Result<u64>>()?;
            let raw = inputs
                .iter()
                .map(|p| memory::raw_size(p).with_context(|| p.display().to_string()))
                .sum::<Result<usize>>()?;
            if memory::merge_fits(raw, &opts, cap) {
                let data = inputs.iter().map(|p| read(p)).collect::<Result<Vec<_>>>()?;
                let archives = data
                    .iter()
                    .zip(&inputs)
                    .map(|(d, p)| Archive::open(d).with_context(|| p.display().to_string()))
                    .collect::<Result<Vec<_>>>()?;
                let (out, packets) = archive::merge(&archives, append, &opts)?;
                write(&output, &out)?;
                eprintln!(
                    "{} archives ({total} bytes) -> {}: {} bytes, {packets} packets{}",
                    inputs.len(),
                    output.display(),
                    out.len(),
                    if append {
                        ", appended"
                    } else {
                        ", in timestamp order"
                    }
                );
            } else {
                let bounds = Bounds::new(cap, tmp_parent(&args.tmp_dir, &output));
                let mut tmp = output.as_os_str().to_owned();
                tmp.push(".partial");
                let tmp = PathBuf::from(tmp);
                let mut w = std::io::BufWriter::with_capacity(
                    1 << 20,
                    std::fs::File::create(&tmp)
                        .with_context(|| format!("creating {}", tmp.display()))?,
                );
                let r = bounded::merge_files(&inputs, append, &opts, &bounds, &mut w);
                let r =
                    r.and_then(|r| Ok(w.into_inner().map(|_| r).map_err(|e| e.into_error())?));
                if r.is_err() {
                    let _ = std::fs::remove_file(&tmp);
                }
                let r = r?;
                for d in &r.differs {
                    eprintln!("note: {}: {d}", output.display());
                }
                std::fs::rename(&tmp, &output).with_context(|| {
                    format!("renaming {} to {}", tmp.display(), output.display())
                })?;
                eprintln!(
                    "{} archives ({total} bytes) -> {}: {} bytes, {} packets{}",
                    inputs.len(),
                    output.display(),
                    r.size,
                    r.packets,
                    if append {
                        ", appended"
                    } else {
                        ", in timestamp order"
                    }
                );
            }
        }
        Cmd::Decompress {
            input,
            output,
            filter,
            threads,
            memory,
            tmp_dir,
        } => {
            let trace = Trace::new();
            let expr = filter.as_deref().map(Expr::parse).transpose()?;
            let path = output.unwrap_or_else(|| match input.extension() {
                Some(e) if e == "pz" => input.with_extension(""),
                _ => input.with_extension("pcap"),
            });
            if path == input {
                bail!("refusing to overwrite the input; pass -o");
            }
            let cap = memory::cap(memory);
            let threads = threads.unwrap_or_else(default_threads);
            // Mapped: a filtered read only touches the blocks it needs.
            let data = archive::map_file(&input)?;
            let ar = Archive::open(&data)?;
            warn_port_filter(&ar, expr.as_ref(), &input);
            trace.phase("map file");
            let file = std::fs::File::create(&path)
                .with_context(|| format!("creating {}", path.display()))?;
            let mut w = std::io::BufWriter::with_capacity(1 << 20, file);
            let res = match memory::decompress_threads(&ar, threads, cap, 0) {
                Some(threads) => ar.decompress_to(expr.as_ref(), threads, &mut w),
                None => {
                    drop(ar);
                    let bounds = Bounds::new(cap, tmp_parent(&tmp_dir, &path));
                    bounded::decompress_file(&input, &bounds, expr.as_ref(), threads, &mut |p| {
                        let b = match p {
                            Part::Header(b) | Part::Record(b) | Part::Trailer(b) => b,
                        };
                        Ok(std::io::Write::write_all(&mut w, b)?)
                    })
                }
            }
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
        Cmd::Info {
            input,
            flows,
            filter,
        } => {
            let data = archive::map_file(&input)?;
            let ar = Archive::open(&data)?;
            if let Some(f) = &filter {
                warn_port_filter(&ar, Some(&Expr::parse(f)?), &input);
            }
            info(
                &ar,
                data.len(),
                flows || filter.is_some(),
                filter.as_deref(),
            )?;
        }
        Cmd::Search {
            filter,
            output,
            threads,
            paths,
        } => {
            use libpzip::search::Depth;
            let e = Expr::parse(&filter)?;
            let archives = libpzip::search::find_archives(&paths)?;
            // Paths only: archives are opened only when their summary cannot decide.
            let depth = if output.is_some() {
                Depth::Packets
            } else {
                Depth::Exact
            };
            let (mut parts, mut hits, mut packets) = (Vec::new(), 0usize, 0usize);
            let stats = libpzip::search::search(
                &archives,
                &e,
                depth,
                threads.unwrap_or_else(default_threads),
                |hit| {
                    println!("{}", hit.path.display());
                    hits += 1;
                    if let Some((s, pcap)) = hit.packets {
                        packets += s.packets_out;
                        parts.push(pcap);
                    }
                    Ok(())
                },
            )?;
            for (p, err) in &stats.errors {
                eprintln!("warning: skipped {}: {err:#}", p.display());
            }
            eprintln!(
                "{} archives: {} decided by their summary, {} opened, {hits} match{}",
                stats.archives,
                stats.ruled_out + stats.ruled_in,
                stats.opened,
                if stats.errors.is_empty() {
                    String::new()
                } else {
                    format!(", {} unreadable", stats.errors.len())
                }
            );
            if let Some(out) = output
                && !parts.is_empty()
            {
                let refs: Vec<&[u8]> = parts.iter().map(Vec::as_slice).collect();
                write(&out, &libpzip::pcap::merge_by_time(&refs)?)?;
                eprintln!(
                    "wrote {} ({packets} packets from {hits} archives)",
                    out.display()
                );
            }
            if hits == 0 {
                std::process::exit(1);
            }
        }
        Cmd::Bench {
            inputs,
            self_,
            tools,
            format,
            runs,
            threads,
            codec,
            variants,
            block_sizes,
            filter,
            out,
        } => {
            if self_ {
                bench::run(&BenchArgs {
                    inputs,
                    runs: runs.unwrap_or(5),
                    codecs: codec,
                    threads,
                    block_sizes,
                    variants,
                    filters: filter,
                    out_dir: out,
                })?;
            } else {
                compare::run(&compare::CompareArgs {
                    inputs,
                    tools,
                    runs: runs.unwrap_or(3),
                    threads,
                    format,
                    out_dir: out,
                })?;
            }
        }
        Cmd::Explain {
            input,
            output,
            order,
        } => {
            let pcap = PcapFile::parse(&read(&input)?)?;
            write(
                &output,
                &libpzip::explain::to_bytes(&libpzip::explain::explain(&pcap, order.into())),
            )?;
        }
        Cmd::Completions { shell } => {
            clap_complete::generate(
                shell,
                &mut completion_command(),
                "pzip",
                &mut std::io::stdout(),
            );
        }
    }
    Ok(())
}

fn info(ar: &Archive, total: usize, list: bool, filter: Option<&str>) -> Result<()> {
    let flag = |f, s: &'static str| if ar.has(f) { Some(s) } else { None };
    let mut features: Vec<&str> = vec![if ar.has(F_SERVICE_ORDER) {
        "service order"
    } else {
        "flow order"
    }];
    features.extend(
        [
            flag(F_DEDUP, "dedup"),
            flag(F_TS_SPLIT, "split timestamps"),
            flag(F_TLS_STRIPPED, "tls-stripped (lossy)"),
            flag(F_PARTIAL_L4, "partial-l4"),
            flag(F_FRAG_FLOWS, "frag-flows"),
        ]
        .into_iter()
        .flatten(),
    );
    println!(
        "archive:   {total} bytes, {} packets, {} flows, {} blocks (format v{})",
        ar.npackets,
        ar.nflows,
        ar.blocks.len(),
        archive::VERSION
    );
    println!(
        "pcap:      linktype {}, {} timestamps",
        ar.format.linktype,
        if ar.format.nanos { "ns" } else { "µs" }
    );
    if ar.npackets > 0 {
        println!(
            "time:      {} .. {}",
            format_time(ar.summary.start_ns),
            format_time(ar.summary.end_ns)
        );
    }
    println!("features:  {}", features.join(", "));
    println!(
        "codecs:    {} for headers and the flow index, {} for payloads",
        ar.codec(Side::Header).name(),
        ar.codec(Side::Payload).name()
    );
    println!(
        "{:<12} {:>12} {:>14} {:>8}",
        "section", "compressed", "uncompressed", "ratio"
    );
    let row = |name: &str, c: u64, r: u64| {
        if c > 0 || r > 0 {
            println!(
                "{name:<12} {c:>12} {r:>14} {:>7.2}x",
                r as f64 / c.max(1) as f64
            );
        }
    };
    for (name, g) in [("flow ids", G_FIDS), ("flow index", G_INDEX)] {
        row(name, ar.globals[g].clen, ar.globals[g].raw);
    }
    if let Some(b) = &ar.summary.addr_filter {
        row("addr filter", b.len_bytes() as u64, b.len_bytes() as u64);
    }
    let mut names = vec!["hdr lens", "headers", "payloads", "block meta"];
    if ar.has(F_DEDUP) {
        names.push("dedup refs");
    }
    for (i, name) in names.iter().enumerate() {
        let (c, r) = ar
            .blocks
            .iter()
            .map(|b| b.streams[i])
            .fold((0, 0), |a, s| (a.0 + s.clen, a.1 + s.raw));
        row(name, c, r);
    }
    if ar.has(F_DEDUP) {
        row(
            "chunk table",
            ar.globals[G_CHUNKS].clen,
            ar.globals[G_CHUNKS].raw,
        );
        let (c, r) = ar
            .store
            .iter()
            .fold((0, 0), |a, (_, s)| (a.0 + s.clen, a.1 + s.raw));
        row("dedup store", c, r);
    }
    row("directory", ar.dir_len as u64, ar.dir_len as u64);
    if ar.blocks.len() > 1 {
        let raw: Vec<u64> = ar
            .blocks
            .iter()
            .map(|b| b.streams.iter().map(|s| s.raw).sum())
            .collect();
        println!(
            "block sizes: {} .. {} raw",
            fmt_size(*raw.iter().min().unwrap()),
            fmt_size(*raw.iter().max().unwrap())
        );
    }
    if list {
        let expr = filter.map(Expr::parse).transpose()?;
        let unit = ar.format.ts_unit();
        println!(
            "\n{:>6} {:>8} {:>12} {:>20} {:>20}  flow",
            "id", "packets", "bytes", "start", "end"
        );
        for (i, f) in ar.flows()?.iter().enumerate() {
            // A flow is listed if any of its packets can match (`time` is per packet).
            if expr
                .as_ref()
                .is_some_and(|e| e.matches_flow(&f.info(unit)) == Match::None)
            {
                continue;
            }
            let key = match f.key {
                None => "(not dissected)".to_string(),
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
