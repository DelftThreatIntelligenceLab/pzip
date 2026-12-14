//! The memory bound of a run (docs/GUIDE.md, Memory): every `compress`, `decompress`
//! and `merge` stays below it. The in-memory paths are used when their
//! estimated peak fits under the bound, the bounded paths (`libpzip::bounded`,
//! which sort on disk) otherwise; both write the same archive.

use libpzip::archive::{Archive, Coder, Options};
use libpzip::bounded::BASE_MEM;
use libpzip::codec::compress_memory;
use std::path::Path;

/// Share of the available memory a run plans to use: other processes may
/// take some of it while pzip runs.
const MARGIN_PERCENT: usize = 80;

/// The bound when the system does not say how much memory is available.
const FALLBACK: usize = 4 << 30;

/// The memory bound for this run: the smallest of `-M`, 80% of the memory
/// available now, and (on Linux) the room left in this process's cgroups.
/// A `-M` above what is available is lowered to it, with a note.
pub fn cap(user: Option<usize>) -> usize {
    let sys = available().map(|a| a / 100 * MARGIN_PERCENT);
    match (user, sys) {
        (Some(u), Some(s)) if u > s => {
            eprintln!(
                "note: -M {} is more than the memory available ({} usable); using {}",
                mib(u),
                mib(s),
                mib(s)
            );
            s
        }
        (Some(u), _) => u,
        (None, Some(s)) => s,
        (None, None) => FALLBACK,
    }
}

pub fn mib(b: usize) -> String {
    format!("{} MiB", b.div_ceil(1 << 20))
}

/// Memory available to this process now, if the system says: on Linux
/// `MemAvailable` and the room left in its cgroup (v2) and every ancestor;
/// on macOS half the physical memory, as there is no cheap "available"
/// figure.
fn available() -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        linux_available()
    }
    #[cfg(target_os = "macos")]
    {
        macos_physical().map(|m| m / 2)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        None
    }
}

#[cfg(target_os = "linux")]
fn linux_available() -> Option<usize> {
    let meminfo = std::fs::read_to_string("/proc/meminfo").ok()?;
    let kb = meminfo
        .lines()
        .find_map(|l| l.strip_prefix("MemAvailable:"))?
        .trim()
        .trim_end_matches("kB")
        .trim()
        .parse::<usize>()
        .ok()?;
    let mut avail = kb * 1024;
    // cgroup v2: "0::/path"; a limit anywhere up the tree applies.
    if let Ok(cg) = std::fs::read_to_string("/proc/self/cgroup")
        && let Some(rel) = cg.lines().find_map(|l| l.strip_prefix("0::"))
    {
        let root = Path::new("/sys/fs/cgroup");
        let mut dir = root.join(rel.trim_start_matches('/'));
        while dir.starts_with(root) {
            let read = |f: &str| {
                std::fs::read_to_string(dir.join(f))
                    .ok()
                    .and_then(|v| v.trim().parse::<usize>().ok())
            };
            if let (Some(max), Some(cur)) = (read("memory.max"), read("memory.current")) {
                // memory.current counts the page cache, which the kernel
                // reclaims before the limit bites: subtract the inactive part
                // (the working set, as container runtimes count it), or a
                // warm cache shrinks the bound to a fraction of the room.
                let inactive_file = std::fs::read_to_string(dir.join("memory.stat"))
                    .ok()
                    .and_then(|s| {
                        s.lines().find_map(|l| {
                            l.strip_prefix("inactive_file ")?
                                .trim()
                                .parse::<usize>()
                                .ok()
                        })
                    })
                    .unwrap_or(0);
                avail = avail.min(max.saturating_sub(cur.saturating_sub(inactive_file)));
            }
            if !dir.pop() {
                break;
            }
        }
    }
    Some(avail)
}

#[cfg(target_os = "macos")]
fn macos_physical() -> Option<usize> {
    let mut v: u64 = 0;
    let mut len = std::mem::size_of::<u64>();
    // SAFETY: a fixed-size integer out-parameter for a known sysctl name.
    let r = unsafe {
        libc::sysctlbyname(
            c"hw.memsize".as_ptr(),
            &mut v as *mut u64 as *mut libc::c_void,
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    (r == 0).then_some(v as usize)
}

/// Memory of one block job: the coder's state and about four times the
/// block's streams.
fn block_job(opts: &Options, input: usize) -> usize {
    let block = if opts.strategy.block_size == 0 {
        input
    } else {
        opts.strategy.block_size.min(input.max(1))
    };
    let coder = |c: Coder| compress_memory(c.codec, c.level, block);
    coder(opts.header).max(coder(opts.payload)) + 4 * block
}

/// Threads with which compressing a capture of `input` bytes in memory stays
/// under `cap`, or `None` if not even one does. The capture's own share is
/// estimated before reading it at 3.5 times its size: the mapped capture,
/// per-packet state, the flow table and the archive took 1.9 to 3.3 times
/// the capture on real captures (bench/EXPERIMENTS.md, format v7).
pub fn compress_threads(input: usize, opts: &Options, cap: usize) -> Option<usize> {
    let fixed = BASE_MEM + input / 2 * 7;
    let job = block_job(opts, input);
    let room = cap.checked_sub(fixed)?;
    (room >= job).then(|| (room / job).clamp(1, opts.threads.max(1)))
}

/// Threads with which decompressing `ar` in memory stays under `cap` while
/// `extra` bytes are held besides it (the original, when verifying), or
/// `None` if not even one does.
pub fn decompress_threads(ar: &Archive, threads: usize, cap: usize, extra: usize) -> Option<usize> {
    let fixed = BASE_MEM + extra + ar.decode_fixed();
    let job = 3 * ar
        .blocks
        .iter()
        .map(|b| b.streams.iter().map(|s| s.raw as usize).sum::<usize>())
        .max()
        .unwrap_or(0);
    let room = cap.checked_sub(fixed)?;
    (room >= job).then(|| (room / job.max(1)).clamp(1, threads.max(1)))
}

/// Whether merging archives whose decompressed captures total `raw` bytes
/// fits under `cap` in memory: every capture decompressed, the merged copy,
/// and its compression.
pub fn merge_fits(raw: usize, opts: &Options, cap: usize) -> bool {
    compress_threads(raw, opts, cap.saturating_sub(2 * raw)).is_some()
}

/// The decompressed size of the archive at `path`, from its block table.
pub fn raw_size(path: &Path) -> anyhow::Result<usize> {
    let ar = Archive::open_file(path)?;
    Ok(ar
        .blocks
        .iter()
        .flat_map(|b| &b.streams)
        .map(|s| s.raw as usize)
        .sum::<usize>()
        + ar.store.iter().map(|(_, s)| s.raw as usize).sum::<usize>())
}
