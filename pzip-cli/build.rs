//! Derives the version shown by `pzip --version` from git:
//!
//! - `X.Y.Z` when HEAD is a clean checkout of a `vX.Y.Z` tag,
//! - `dev@<hash>` for any other clean commit,
//! - `dev@<hash>+dirty` when tracked files have uncommitted changes.
//!
//! Outside a git checkout of this repository (e.g. a source tarball or a
//! crate from crates.io) it falls back to the version in Cargo.toml.

use std::path::{Path, PathBuf};
use std::process::Command;

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim().to_owned())
}

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let version =
        git_version(&manifest_dir).unwrap_or_else(|| std::env::var("CARGO_PKG_VERSION").unwrap());
    println!("cargo:rustc-env=PZIP_VERSION={version}");
}

fn git_version(dir: &Path) -> Option<String> {
    // Only trust a repository whose root is this workspace: a crate unpacked
    // from crates.io may sit inside some unrelated repository (say, a home
    // directory kept in git), whose commits say nothing about pzip.
    let top = git(dir, &["rev-parse", "--show-toplevel"])?;
    if Path::new(&top).canonicalize().ok()? != dir.join("..").canonicalize().ok()? {
        return None;
    }
    let hash = git(dir, &["rev-parse", "--short", "HEAD"]).filter(|h| !h.is_empty())?;
    watch_git(dir);

    let dirty = !git(dir, &["status", "--porcelain", "--untracked-files=no"])?.is_empty();
    if dirty {
        return Some(format!("dev@{hash}+dirty"));
    }
    let tags = git(
        dir,
        &[
            "tag",
            "--points-at",
            "HEAD",
            "--list",
            "v[0-9]*",
            "--sort=-v:refname",
        ],
    )?;
    Some(match tags.lines().next() {
        Some(tag) => tag.trim_start_matches('v').to_owned(),
        None => format!("dev@{hash}"),
    })
}

/// Re-run this script when the commit, tags, staged state or sources change.
/// (Unstaged edits outside the watched sources are noticed on the next
/// commit or `git add`.)
fn watch_git(dir: &Path) {
    let path = |args: &[&str]| git(dir, args).map(|p| dir.join(p));
    let watch = |p: &Path| println!("cargo:rerun-if-changed={}", p.display());

    if let Some(git_dir) = path(&["rev-parse", "--git-dir"]) {
        watch(&git_dir.join("HEAD"));
        watch(&git_dir.join("index"));
    }
    if let Some(common) = path(&["rev-parse", "--git-common-dir"]) {
        watch(&common.join("packed-refs"));
        watch(&common.join("refs/tags"));
        if let Some(branch) = git(dir, &["symbolic-ref", "-q", "HEAD"]) {
            watch(&common.join(branch));
        }
    }
    let root = dir.join("..");
    for p in [
        "pzip-cli/src",
        "pzip-cli/build.rs",
        "pzip-cli/Cargo.toml",
        "libpzip/src",
        "Cargo.toml",
        "Cargo.lock",
    ] {
        watch(&root.join(p));
    }
}
