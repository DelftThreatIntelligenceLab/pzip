//! The pzip command line on directory trees.

use std::path::{Path, PathBuf};
use std::process::Command;

fn pzip(args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_pzip"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../testdata")
        .join(name)
}

/// A tree with pcaps (one without a pcap-like name), a non-pcap file and a
/// corrupt pcap.
fn tree(name: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("pzip-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("a/b")).unwrap();
    std::fs::copy(testdata("synth-web.pcap"), root.join("a/x.pcap")).unwrap();
    std::fs::copy(testdata("synth-dns.pcap"), root.join("a/b/snort.log.1")).unwrap();
    std::fs::write(root.join("notes.txt"), "not a capture").unwrap();
    std::fs::write(root.join("a/broken.pcap"), b"\xd4\xc3\xb2\xa1short").unwrap();
    root
}

fn s(p: &Path) -> &str {
    p.to_str().unwrap()
}

/// Decompress `pz` (to a file outside the tree) and compare with `orig`.
fn restores(pz: &Path, orig: &[u8]) -> bool {
    // Tests run in parallel in one process: a counter keeps the names apart.
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let out = std::env::temp_dir().join(format!("pzip-cli-check-{}-{n}.pcap", std::process::id()));
    let ok = pzip(&["decompress", s(pz), "-o", s(&out)]).0 && std::fs::read(&out).unwrap() == orig;
    let _ = std::fs::remove_file(&out);
    ok
}

#[test]
fn compress_a_tree_in_place_and_resume() {
    let root = tree("inplace");
    let (ok, err) = pzip(&["compress", "-k", s(&root)]);
    assert!(!ok, "the corrupt pcap fails the run: {err}");
    assert!(
        err.contains("2 pcaps compressed") && err.contains("1 failed"),
        "{err}"
    );
    let x = std::fs::read(root.join("a/x.pcap")).unwrap();
    assert!(
        restores(&root.join("a/x.pcap.pz"), &x),
        "originals are kept and archives restore them"
    );
    assert!(
        root.join("a/b/snort.log.1.pz").exists(),
        "pcaps are found by content, not name"
    );
    assert!(!root.join("notes.txt.pz").exists());
    let (_, err) = pzip(&["compress", "-k", s(&root)]);
    assert!(
        err.contains("0 pcaps compressed") && err.contains("2 skipped"),
        "a second run resumes: {err}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn compress_a_tree_into_a_new_directory_removing_originals() {
    let root = tree("mirror");
    std::fs::remove_file(root.join("a/broken.pcap")).unwrap();
    let out = root.with_extension("out");
    let _ = std::fs::remove_dir_all(&out);
    let dns = std::fs::read(root.join("a/b/snort.log.1")).unwrap();
    let (ok, err) = pzip(&["compress", s(&root), "-o", s(&out)]);
    assert!(ok, "{err}");
    assert!(
        restores(&out.join("a/b/snort.log.1.pz"), &dns),
        "the tree is recreated under -o"
    );
    assert!(
        !root.join("a/b/snort.log.1").exists() && !root.join("a/x.pcap").exists(),
        "verified originals are removed by default"
    );
    assert!(
        root.join("notes.txt").exists(),
        "other files are left alone"
    );
    // --strip-tls is lossy: the original stays even without -k.
    let single = root.join("tls.pcap");
    std::fs::copy(testdata("synth-tls.pcap"), &single).unwrap();
    let (ok, err) = pzip(&["compress", "--strip-tls", s(&single)]);
    assert!(ok && single.exists() && err.contains("lossy"), "{err}");
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn version_flag() {
    let out = Command::new(env!("CARGO_BIN_EXE_pzip"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(out.status.success());
    let stdout = String::from_utf8(out.stdout).unwrap();
    let version = stdout
        .trim()
        .strip_prefix("pzip ")
        .expect("starts with 'pzip '");
    // X.Y.Z on a tag, dev@<hash>[+dirty] otherwise (see build.rs).
    assert!(
        version.starts_with("dev@") || version.split('.').count() == 3,
        "unexpected version {version:?}"
    );
}

#[test]
fn bench_compares_tools() {
    // pzip is always available; external tools may not be.
    let out = Command::new(env!("CARGO_BIN_EXE_pzip"))
        .args([
            "bench",
            "--runs=1",
            "--format=tsv",
            "--tools=pzip:ht,pzip:archive",
        ])
        .arg(testdata("synth-dns.pcap"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let tsv = String::from_utf8(out.stdout).unwrap();
    let rows: Vec<Vec<&str>> = tsv.lines().map(|l| l.split('\t').collect()).collect();
    assert_eq!(rows.len(), 3, "{tsv}");
    assert_eq!(rows[0][1], "tool", "{tsv}");
    assert_eq!(rows[1][1], "pzip ht", "{tsv}");
    assert_eq!(rows[2][1], "pzip archive", "{tsv}");
    assert!(rows.iter().all(|r| r.len() == 7), "{tsv}");
}

#[test]
fn bench_json_output() {
    let out = Command::new(env!("CARGO_BIN_EXE_pzip"))
        .args(["bench", "--runs=1", "--format=json", "--tools=pzip:ht"])
        .arg(testdata("synth-dns.pcap"))
        .arg(testdata("synth-tls.pcap"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reports: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let reports = reports.as_array().expect("an array of reports");
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0]["results"][0]["tool"], "pzip ht");
}
