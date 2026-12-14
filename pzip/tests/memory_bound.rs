//! The memory bound: the peak resident memory of `pzip compress`,
//! `decompress` and `merge` stays below `-M`, measured from outside the
//! process, and the archive does not depend on the bound.

#![cfg(target_os = "linux")]

use libpzip::synth::{Scenario, generate};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Run pzip; returns whether it succeeded and its peak RSS in bytes.
#[allow(clippy::zombie_processes)] // reaped by wait4 below
fn run_peak(args: &[&str]) -> (bool, u64) {
    let child = Command::new(env!("CARGO_BIN_EXE_pzip"))
        .args(args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let (mut status, mut ru) = (0, unsafe { std::mem::zeroed::<libc::rusage>() });
    // wait4 reports this child's own peak, unlike getrusage(RUSAGE_CHILDREN),
    // which other tests' children running in parallel would distort.
    let r = unsafe { libc::wait4(child.id() as i32, &mut status, 0, &mut ru) };
    assert_eq!(r, child.id() as i32);
    (
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        ru.ru_maxrss as u64 * 1024,
    )
}

fn dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("pzip-membound-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

#[test]
fn memory_bound_holds_for_compress_decompress_and_merge() {
    let d = dir();
    const LIMIT: u64 = 48 << 20;
    let m = "48M";
    // A capture several times the bound's working share: about 200 KB of
    // packets per MB of bound.
    let pcap = generate(Scenario::Telescope, 7, 150_000);
    let bytes = pcap.to_bytes();
    let input = d.join("t.pcap");
    std::fs::write(&input, &bytes).unwrap();
    let pz = d.join("t.pcap.pz");

    // Without -M the capture fits in memory: the in-memory path's archive.
    let free = d.join("free.pz");
    let (ok, _) = run_peak(&[
        "compress",
        "-k",
        "-p",
        "ht",
        "-b",
        "256K",
        s(&input),
        "-o",
        s(&free),
    ]);
    assert!(ok, "compress without -M failed");

    // Compress, verify and delete the original, as by default.
    let (ok, peak) = run_peak(&["compress", "-p", "ht", "-b", "256K", "-M", m, s(&input)]);
    assert!(ok, "compress failed");
    assert!(peak <= LIMIT, "compress peaked at {} MiB", peak >> 20);
    assert!(!input.exists(), "verified original is removed");
    assert!(
        std::fs::read(&pz).unwrap() == std::fs::read(&free).unwrap(),
        "the archive depends on the memory bound"
    );

    let out = d.join("back.pcap");
    let (ok, peak) = run_peak(&["decompress", "-M", m, s(&pz), "-o", s(&out)]);
    assert!(ok, "decompress failed");
    assert!(peak <= LIMIT, "decompress peaked at {} MiB", peak >> 20);
    assert!(
        std::fs::read(&out).unwrap() == bytes,
        "decompressed capture differs"
    );

    let merged = d.join("m.pz");
    let (ok, peak) = run_peak(&[
        "merge",
        "-p",
        "ht",
        "-b",
        "256K",
        "-M",
        "64M",
        s(&pz),
        s(&pz),
        "-o",
        s(&merged),
    ]);
    assert!(ok, "merge failed");
    assert!(peak <= 64 << 20, "merge peaked at {} MiB", peak >> 20);

    // Below the floor: refused up front, nothing written.
    let (ok, _) = run_peak(&[
        "compress",
        "-k",
        "-M",
        "30M",
        s(&out),
        "-o",
        s(&d.join("x.pz")),
    ]);
    assert!(!ok && !d.join("x.pz").exists() && !d.join("x.pz.partial").exists());

    assert!(
        std::fs::read_dir(&d).unwrap().all(|e| !e
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".pzip-tmp")),
        "temporary files left behind"
    );
    let _ = std::fs::remove_dir_all(&d);
}
