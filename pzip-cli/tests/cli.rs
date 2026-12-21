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

/// `data` compressed in each format `pzip compress` reads directly.
fn wrapped(data: &[u8]) -> [(&'static str, Vec<u8>); 3] {
    use std::io::Write;
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(data).unwrap();
    [
        ("gz", gz.finish().unwrap()),
        ("xz", xz2::read::XzEncoder::new(data, 6).bytes_all()),
        ("zst", zstd::encode_all(data, 3).unwrap()),
    ]
}

trait ReadAll {
    fn bytes_all(self) -> Vec<u8>;
}

impl<R: std::io::Read> ReadAll for R {
    fn bytes_all(mut self) -> Vec<u8> {
        let mut v = Vec::new();
        self.read_to_end(&mut v).unwrap();
        v
    }
}

/// The files directly in `dir`, by name.
fn names(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    v.sort();
    v
}

#[test]
fn compress_gzip_xz_and_zstd_pcaps_directly() {
    let pcap = std::fs::read(testdata("synth-web.pcap")).unwrap();
    for (ext, data) in wrapped(&pcap) {
        let dir =
            std::env::temp_dir().join(format!("pzip-cli-wrapped-{ext}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let input = dir.join(format!("web.pcap.{ext}"));
        std::fs::write(&input, &data).unwrap();

        // -k: the compressed original stays, the extension is dropped from the archive name.
        let (ok, err) = pzip(&["compress", "-k", s(&input)]);
        assert!(ok, "{ext}: {err}");
        assert!(restores(&dir.join("web.pcap.pz"), &pcap), "{ext}");
        let mut expected = vec![format!("web.pcap.{ext}"), "web.pcap.pz".to_string()];
        expected.sort();
        assert_eq!(names(&dir), expected, "{ext}: no temporary files left");

        // Without -k the original goes once the archive is verified.
        std::fs::remove_file(dir.join("web.pcap.pz")).unwrap();
        let (ok, err) = pzip(&["compress", s(&input)]);
        assert!(ok && err.contains("original removed"), "{ext}: {err}");
        assert_eq!(names(&dir), ["web.pcap.pz"], "{ext}");
        assert!(restores(&dir.join("web.pcap.pz"), &pcap), "{ext}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn compress_a_tree_with_compressed_pcaps() {
    let root = tree("wrapped");
    std::fs::remove_file(root.join("a/broken.pcap")).unwrap();
    let dns = std::fs::read(testdata("synth-dns.pcap")).unwrap();
    let [(_, gz), (_, xz), (_, zst)] = wrapped(&dns);
    std::fs::write(root.join("a/d.pcap.gz"), gz).unwrap();
    std::fs::write(root.join("a/b/d.xz"), xz).unwrap();
    // No telling extension: recognised by content, named <name>.pz.
    std::fs::write(root.join("a/b/rotated.1"), zst).unwrap();
    // Compressed, but not a capture: left alone.
    let [(_, text), _, _] = wrapped(b"not a capture at all");
    std::fs::write(root.join("notes.txt.gz"), text).unwrap();
    let out = root.with_extension("out");
    let _ = std::fs::remove_dir_all(&out);
    let (ok, err) = pzip(&["compress", "-k", s(&root), "-o", s(&out)]);
    assert!(ok, "{err}");
    assert!(
        err.contains("5 pcaps compressed") && err.contains("2 other files"),
        "{err}"
    );
    for pz in ["a/d.pcap.pz", "a/b/d.pz", "a/b/rotated.1.pz"] {
        assert!(restores(&out.join(pz), &dns), "{pz}");
    }
    assert!(!out.join("notes.txt.gz.pz").exists());
    let _ = std::fs::remove_dir_all(&root);
    let _ = std::fs::remove_dir_all(&out);
}

#[test]
fn clashing_names_in_a_tree_do_not_overwrite_each_other() {
    // x.pcap and x.pcap.gz both default to x.pcap.pz. Even with --force and
    // the originals removed, each capture must end up in its own archive.
    let dir = std::env::temp_dir().join(format!("pzip-cli-clash-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dns = std::fs::read(testdata("synth-dns.pcap")).unwrap();
    let web = std::fs::read(testdata("synth-web.pcap")).unwrap();
    let bulk = std::fs::read(testdata("synth-bulk.pcap")).unwrap();
    std::fs::write(dir.join("x.pcap"), &dns).unwrap();
    let [(_, gz), _, _] = wrapped(&web);
    std::fs::write(dir.join("x.pcap.gz"), gz).unwrap();
    // x.pcap.gz.xz defaults to x.pcap.gz.pz, the fallback of x.pcap.gz.
    let [_, (_, xz), _] = wrapped(&bulk);
    std::fs::write(dir.join("x.pcap.gz.xz"), xz).unwrap();
    for force in [false, true] {
        let mut args = vec!["compress", "-k", s(&dir)];
        if force {
            args.push("--force");
        }
        let (ok, err) = pzip(&args);
        assert!(ok, "{err}");
        assert!(err.contains("x.pcap.pz is taken by another file"), "{err}");
        assert!(
            err.contains("x.pcap.gz.pz is taken by another file"),
            "{err}"
        );
    }
    let (ok, err) = pzip(&["compress", "--force", s(&dir)]);
    assert!(ok, "{err}");
    assert!(err.contains("3 pcaps compressed"), "{err}");
    assert_eq!(
        names(&dir),
        ["x.pcap.gz.pz", "x.pcap.gz.xz.pz", "x.pcap.pz"]
    );
    assert!(restores(&dir.join("x.pcap.pz"), &dns));
    assert!(restores(&dir.join("x.pcap.gz.pz"), &web));
    assert!(restores(&dir.join("x.pcap.gz.xz.pz"), &bulk));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn compressed_pcapng_and_other_data_are_refused() {
    let dir = std::env::temp_dir().join(format!("pzip-cli-wrapped-bad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut pcapng = vec![0x0a, 0x0d, 0x0d, 0x0a];
    pcapng.extend_from_slice(&[0; 60]);
    let [(_, ng), _, _] = wrapped(&pcapng);
    std::fs::write(dir.join("c.pcapng.gz"), ng).unwrap();
    let (ok, err) = pzip(&["compress", s(&dir.join("c.pcapng.gz"))]);
    assert!(
        !ok && err.contains("pcapng") && err.contains("editcap"),
        "{err}"
    );
    let [_, (_, xz), _] = wrapped(b"hello");
    std::fs::write(dir.join("t.xz"), xz).unwrap();
    let (ok, err) = pzip(&["compress", s(&dir.join("t.xz"))]);
    assert!(!ok && err.contains("not a classic pcap"), "{err}");
    assert_eq!(
        names(&dir),
        ["c.pcapng.gz", "t.xz"],
        "inputs kept, nothing written"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn completions_cover_the_visible_subcommands() {
    for shell in ["bash", "zsh", "fish", "elvish", "powershell"] {
        let out = Command::new(env!("CARGO_BIN_EXE_pzip"))
            .args(["completions", shell])
            .output()
            .unwrap();
        assert!(out.status.success(), "{shell}");
        let script = String::from_utf8(out.stdout).unwrap();
        for cmd in ["compress", "decompress", "info", "search", "merge", "bench"] {
            assert!(script.contains(cmd), "{shell}: {cmd}");
        }
        assert!(
            !script.contains("explain"),
            "{shell}: hidden subcommands stay hidden"
        );
    }
}

/// Records in a little-endian pcap file.
fn count_packets(path: &Path) -> usize {
    let d = std::fs::read(path).unwrap();
    let (mut off, mut n) = (24, 0);
    while off + 16 <= d.len() {
        off += 16 + u32::from_le_bytes(d[off + 8..off + 12].try_into().unwrap()) as usize;
        n += 1;
    }
    n
}

#[test]
fn port_filters_with_and_without_format_options() {
    let dir = std::env::temp_dir().join(format!("pzip-cli-options-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Per capture from testdata/gen_keying.py (the issue's repros): its port
    // filter, and per --options the packets it keeps and whether compression
    // warns that an option left some packets without ports.
    let cases = [
        (
            "frag.pcap",
            "port 53",
            [
                (None, 4, false),
                (Some("partial-l4,frag-flows"), 4, false),
                (Some("frag-flows"), 4, false),
                (Some("partial-l4"), 1, true),
                (Some("none"), 1, true),
            ],
        ),
        (
            "syn68.pcap",
            "port 443",
            [
                (None, 4, false),
                (Some("frag-flows,partial-l4"), 4, false),
                (Some("partial-l4"), 4, false),
                (Some("frag-flows"), 2, true),
                (Some("none"), 2, true),
            ],
        ),
    ];
    for (name, filter, runs) in cases {
        let input = testdata(name);
        let orig = std::fs::read(&input).unwrap();
        for (options, want, warns) in runs {
            let ctx = format!("{name} --options {options:?}");
            let pz = dir.join(format!("{name}.pz"));
            let mut args = vec!["compress", "-f", "-k", s(&input), "-o", s(&pz)];
            if let Some(o) = options {
                args.extend(["--options", o]);
            }
            let (ok, err) = pzip(&args);
            assert!(ok, "{ctx}: {err}");
            assert_eq!(err.contains("indexed without ports"), warns, "{ctx}: {err}");
            assert!(restores(&pz, &orig), "{ctx}");
            let out = dir.join("out.pcap");
            let (ok, err) = pzip(&["decompress", s(&pz), "-o", s(&out), "-f", filter]);
            assert!(ok, "{ctx}: {err}");
            assert_eq!(count_packets(&out), want, "{ctx}");
            // Reading a port filter warns whenever an option is off.
            let all = options.is_none_or(|o| o.contains("partial-l4") && o.contains("frag-flows"));
            assert_eq!(
                !err.contains("archive written without"),
                all,
                "{ctx}: {err}"
            );
        }
    }
    let (ok, err) = pzip(&[
        "compress",
        "-k",
        s(&testdata("frag.pcap")),
        "--options",
        "none,frag-flows",
    ]);
    assert!(!ok && err.contains("cannot be combined"), "{err}");
    let _ = std::fs::remove_dir_all(&dir);
}
