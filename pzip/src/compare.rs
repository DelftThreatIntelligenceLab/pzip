//! `pzip bench`: compare pzip with gzip, xz and zstd on real inputs.
//!
//! Every tool runs as a subprocess, pzip included (this binary), reading
//! the capture from a file and writing its output to a file, so all of them
//! are timed the same way. Each output is decompressed again and compared
//! byte for byte with the input before its numbers are reported. Tools that
//! are not installed are skipped.

use crate::bench::{Reports, median, now_unix};
use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Instant;

/// One contender: an external compressor at a level, or pzip with a profile.
#[derive(Clone, Debug, PartialEq)]
pub enum Tool {
    Gzip(u32),
    Xz(u32),
    Zstd(u32),
    /// A `pzip compress --profile` name.
    Pzip(String),
}

impl Tool {
    /// Parses NAME[:LEVEL] for gzip, xz and zstd, and pzip[:PROFILE]; the
    /// level defaults to the tool's own, the profile to "default".
    /// `is_profile` checks pzip profile names.
    pub fn parse(s: &str, is_profile: impl Fn(&str) -> bool) -> Result<Tool, String> {
        let (name, arg) = s.split_once(':').map_or((s, None), |(n, a)| (n, Some(a)));
        let level = |default: u32, range: std::ops::RangeInclusive<u32>| -> Result<u32, String> {
            let l = match arg {
                None => default,
                Some(a) => a
                    .parse()
                    .map_err(|_| format!("bad level '{a}' for {name}"))?,
            };
            if !range.contains(&l) {
                return Err(format!(
                    "{name} levels are {}-{}, not {l}",
                    range.start(),
                    range.end()
                ));
            }
            Ok(l)
        };
        match name {
            "gzip" => Ok(Tool::Gzip(level(6, 1..=9)?)),
            "xz" => Ok(Tool::Xz(level(6, 0..=9)?)),
            "zstd" => Ok(Tool::Zstd(level(3, 1..=22)?)),
            "pzip" => {
                let profile = arg.unwrap_or("default");
                if !is_profile(profile) {
                    return Err(format!("unknown pzip profile '{profile}'"));
                }
                Ok(Tool::Pzip(profile.to_string()))
            }
            _ => Err(format!(
                "unknown tool '{name}' (expected gzip, xz, zstd or pzip)"
            )),
        }
    }

    /// Display name, e.g. "xz -9", "pzip archive".
    pub fn label(&self) -> String {
        match self {
            Tool::Gzip(l) => format!("gzip -{l}"),
            Tool::Xz(l) => format!("xz -{l}"),
            Tool::Zstd(l) => format!("zstd -{l}"),
            Tool::Pzip(p) => format!("pzip {p}"),
        }
    }

    fn program(&self) -> Result<PathBuf> {
        Ok(match self {
            Tool::Gzip(_) => "gzip".into(),
            Tool::Xz(_) => "xz".into(),
            Tool::Zstd(_) => "zstd".into(),
            Tool::Pzip(_) => std::env::current_exe().context("locating the pzip binary")?,
        })
    }

    /// Arguments that compress `input` into `out`. The external tools write to
    /// stdout, which the caller redirects to `out`; pzip writes `out` itself.
    fn compress_args(&self, input: &Path, out: &Path, threads: usize) -> Vec<String> {
        let input = input.display().to_string();
        match self {
            Tool::Gzip(l) => vec![format!("-{l}"), "-c".into(), input],
            Tool::Xz(l) => vec![format!("-{l}"), format!("-T{threads}"), "-c".into(), input],
            Tool::Zstd(l) => {
                let mut a = vec![
                    format!("-{l}"),
                    format!("-T{threads}"),
                    "-q".into(),
                    "-c".into(),
                ];
                if *l > 19 {
                    a.push("--ultra".into());
                }
                a.push(input);
                a
            }
            Tool::Pzip(p) => vec![
                "compress".into(),
                "--keep".into(),
                format!("--profile={p}"),
                format!("--threads={threads}"),
                format!("--output={}", out.display()),
                input,
            ],
        }
    }

    /// Arguments that decompress `archive` into `out`, as for `compress_args`.
    fn decompress_args(&self, archive: &Path, out: &Path, threads: usize) -> Vec<String> {
        let archive = archive.display().to_string();
        match self {
            Tool::Gzip(_) => vec!["-dc".into(), archive],
            Tool::Xz(_) => vec!["-dc".into(), format!("-T{threads}"), archive],
            Tool::Zstd(_) => vec!["-dc".into(), "-q".into(), archive],
            Tool::Pzip(_) => vec![
                "decompress".into(),
                format!("--threads={threads}"),
                format!("--output={}", out.display()),
                archive,
            ],
        }
    }

    fn writes_stdout(&self) -> bool {
        !matches!(self, Tool::Pzip(_))
    }

    /// First line of `--version`, or None if the tool is not installed.
    fn version(&self) -> Result<Option<String>> {
        if let Tool::Pzip(_) = self {
            return Ok(Some(format!("pzip {}", env!("PZIP_VERSION"))));
        }
        let out = match Command::new(self.program()?).arg("--version").output() {
            Ok(out) => out,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).context(format!("running {}", self.label())),
        };
        // xz and zstd print to stdout; some gzip builds print to stderr.
        let text = if out.stdout.is_empty() {
            out.stderr
        } else {
            out.stdout
        };
        Ok(Some(
            String::from_utf8_lossy(&text)
                .lines()
                .next()
                .unwrap_or_default()
                .trim()
                .to_string(),
        ))
    }

    /// Runs one compression or decompression; returns the elapsed seconds.
    fn run(&self, args: &[String], out: &Path) -> Result<f64> {
        let mut cmd = Command::new(self.program()?);
        cmd.args(args).stdin(Stdio::null()).stderr(Stdio::piped());
        cmd.stdout(if self.writes_stdout() {
            Stdio::from(File::create(out).with_context(|| format!("creating {}", out.display()))?)
        } else {
            Stdio::null()
        });
        let t = Instant::now();
        let res = cmd
            .output()
            .with_context(|| format!("running {}", self.label()))?;
        let secs = t.elapsed().as_secs_f64();
        if !res.status.success() {
            bail!(
                "{} {} failed: {}",
                self.label(),
                args.join(" "),
                String::from_utf8_lossy(&res.stderr).trim()
            );
        }
        Ok(secs)
    }
}

pub struct CompareArgs {
    pub inputs: Vec<PathBuf>,
    pub tools: Vec<Tool>,
    pub runs: usize,
    pub threads: usize,
    pub out_dir: Option<PathBuf>,
}

#[derive(Serialize)]
struct ToolResult {
    tool: String,
    version: String,
    size: u64,
    ratio: f64,
    /// Size against the smallest output of this input.
    vs_smallest_pct: f64,
    compress_mbps_median: f64,
    compress_mbps_best: f64,
    decompress_mbps_median: f64,
    decompress_mbps_best: f64,
}

#[derive(Serialize)]
struct Report {
    input: String,
    input_bytes: u64,
    threads: usize,
    runs: usize,
    pzip_version: &'static str,
    unix_time: u64,
    results: Vec<ToolResult>,
    /// Tools that were requested but are not installed.
    skipped: Vec<String>,
}

/// A scratch directory, removed when dropped.
struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Result<Self> {
        let dir = std::env::temp_dir().join(format!("pzip-bench-{}", std::process::id()));
        std::fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
        Ok(ScratchDir(dir))
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn files_equal(a: &Path, b: &Path) -> Result<bool> {
    let open = |p: &Path| -> Result<(BufReader<File>, u64)> {
        let f = File::open(p).with_context(|| format!("opening {}", p.display()))?;
        let len = f.metadata()?.len();
        Ok((BufReader::with_capacity(1 << 20, f), len))
    };
    let ((mut ra, la), (mut rb, lb)) = (open(a)?, open(b)?);
    if la != lb {
        return Ok(false);
    }
    let (mut ba, mut bb) = (vec![0; 1 << 20], vec![0; 1 << 20]);
    loop {
        let n = ra.read(&mut ba)?;
        if n == 0 {
            return Ok(true);
        }
        rb.read_exact(&mut bb[..n])?;
        if ba[..n] != bb[..n] {
            return Ok(false);
        }
    }
}

fn speeds(mb: f64, times: &[f64]) -> (f64, f64) {
    let mut s: Vec<f64> = times.iter().map(|t| mb / t).collect();
    let best = s.iter().cloned().fold(0.0, f64::max);
    (median(&mut s), best)
}

fn compare_one(
    input: &Path,
    tools: &[(Tool, String)],
    skipped: &[String],
    a: &CompareArgs,
    scratch: &Path,
) -> Result<Report> {
    let input_bytes = std::fs::metadata(input)
        .with_context(|| format!("reading {}", input.display()))?
        .len();
    let mb = input_bytes as f64 / 1e6;
    eprintln!("== {} ({mb:.1} MB)", input.display());

    let packed = scratch.join("packed");
    let unpacked = scratch.join("unpacked");
    let mut results = Vec::new();
    for (tool, version) in tools {
        eprint!("   {:<16}", tool.label());
        let mut ctimes = Vec::new();
        let mut dtimes = Vec::new();
        for _ in 0..a.runs.max(1) {
            let _ = std::fs::remove_file(&packed);
            ctimes.push(tool.run(&tool.compress_args(input, &packed, a.threads), &packed)?);
        }
        let size = std::fs::metadata(&packed)?.len();
        for _ in 0..a.runs.max(1) {
            let _ = std::fs::remove_file(&unpacked);
            dtimes.push(tool.run(
                &tool.decompress_args(&packed, &unpacked, a.threads),
                &unpacked,
            )?);
        }
        ensure!(
            files_equal(input, &unpacked)?,
            "{}: {} does not decompress to the original",
            input.display(),
            tool.label()
        );
        let (cm, cb) = speeds(mb, &ctimes);
        let (dm, db) = speeds(mb, &dtimes);
        eprintln!("{size:>14} B  {cm:>8.2} MB/s  {dm:>8.2} MB/s");
        results.push(ToolResult {
            tool: tool.label(),
            version: version.clone(),
            size,
            ratio: input_bytes as f64 / size as f64,
            vs_smallest_pct: 0.0,
            compress_mbps_median: cm,
            compress_mbps_best: cb,
            decompress_mbps_median: dm,
            decompress_mbps_best: db,
        });
    }
    let _ = std::fs::remove_file(&packed);
    let _ = std::fs::remove_file(&unpacked);
    if let Some(smallest) = results.iter().map(|r| r.size).min() {
        for r in &mut results {
            r.vs_smallest_pct = (r.size as f64 / smallest as f64 - 1.0) * 100.0;
        }
    }
    Ok(Report {
        input: input.display().to_string(),
        input_bytes,
        threads: a.threads,
        runs: a.runs,
        pzip_version: env!("PZIP_VERSION"),
        unix_time: now_unix(),
        results,
        skipped: skipped.to_vec(),
    })
}

fn markdown(r: &Report) -> String {
    let mut s = format!(
        "### {}\n\n{} bytes — {} thread(s) (gzip always uses 1), {} run(s), medians\n\n",
        r.input, r.input_bytes, r.threads, r.runs
    );
    s += "| tool | size (B) | ratio | vs smallest | comp MB/s | decomp MB/s |\n";
    s += "|---|---:|---:|---:|---:|---:|\n";
    for t in &r.results {
        s += &format!(
            "| {} | {} | {:.2} | {:+.1}% | {:.2} | {:.1} |\n",
            t.tool,
            t.size,
            t.ratio,
            t.vs_smallest_pct,
            t.compress_mbps_median,
            t.decompress_mbps_median
        );
    }
    if !r.skipped.is_empty() {
        s += &format!("\nNot installed, skipped: {}\n", r.skipped.join(", "));
    }
    s
}

pub fn run(a: &CompareArgs) -> Result<()> {
    // Check every tool once up front, so missing ones are skipped and the
    // versions go into the report.
    let mut tools = Vec::new();
    let mut skipped = Vec::new();
    for tool in &a.tools {
        match tool.version()? {
            Some(v) => tools.push((tool.clone(), v)),
            None => {
                eprintln!("note: {} is not installed; skipping it", tool.label());
                skipped.push(tool.label());
            }
        }
    }
    ensure!(
        !tools.is_empty(),
        "none of the requested tools are installed"
    );

    let scratch = ScratchDir::new()?;
    let mut out = Reports::new(a.out_dir.clone());
    for input in &a.inputs {
        let report = compare_one(input, &tools, &skipped, a, &scratch.0)?;
        out.add(
            input,
            &serde_json::to_string_pretty(&report)?,
            &markdown(&report),
        )?;
    }
    out.finish()
}

#[cfg(test)]
mod tests {
    use super::Tool;

    fn parse(s: &str) -> Result<Tool, String> {
        Tool::parse(s, |p| ["default", "ht", "archive"].contains(&p))
    }

    #[test]
    fn tool_specs() {
        assert_eq!(parse("gzip"), Ok(Tool::Gzip(6)));
        assert_eq!(parse("xz:9"), Ok(Tool::Xz(9)));
        assert_eq!(parse("zstd:19"), Ok(Tool::Zstd(19)));
        assert_eq!(parse("pzip"), Ok(Tool::Pzip("default".into())));
        assert_eq!(parse("pzip:archive"), Ok(Tool::Pzip("archive".into())));
        assert!(parse("gzip:10").is_err());
        assert!(parse("zstd:0").is_err());
        assert!(parse("pzip:fast").is_err());
        assert!(parse("bzip2").is_err());
    }
}
