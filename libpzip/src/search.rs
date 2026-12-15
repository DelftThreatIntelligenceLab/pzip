//! Search many archives at once. Each archive is first checked against its
//! summary (time span and address filter, read from the footer and the
//! start of the directory); only those the summary cannot rule out are
//! opened.

use crate::archive::{Archive, ReadStats, map_file, read_summary};
use crate::filter::{Expr, Match};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// How far to look into an archive the summary cannot decide on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Depth {
    /// Far enough to know whether any packet matches (`Archive::any_match`).
    Exact,
    /// Decompress the matching packets.
    Packets,
}

/// An archive with matching packets.
pub struct Hit {
    pub path: PathBuf,
    /// With `Depth::Packets`: what was read and the matching packets as a
    /// pcap file.
    pub packets: Option<(ReadStats, Vec<u8>)>,
}

#[derive(Default)]
pub struct SearchStats {
    /// Archives looked at.
    pub archives: usize,
    /// Of those, decided by their summary alone: no packet can match, or
    /// every packet matches.
    pub ruled_out: usize,
    pub ruled_in: usize,
    /// Of those, opened.
    pub opened: usize,
    /// Files that could not be read as archives, with the reason.
    pub errors: Vec<(PathBuf, anyhow::Error)>,
}

/// The archives under `paths`: files as given, directories searched
/// recursively for files ending in `.pz`, in path order.
pub fn find_archives(paths: &[PathBuf]) -> Result<Vec<PathBuf>> {
    fn walk(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
        let mut entries = std::fs::read_dir(dir)
            .with_context(|| format!("cannot read directory {}", dir.display()))?
            .map(|e| e.map(|e| e.path()))
            .collect::<std::io::Result<Vec<_>>>()?;
        entries.sort();
        for p in entries {
            if p.is_dir() {
                walk(&p, out)?;
            } else if p.extension().is_some_and(|e| e == "pz") {
                out.push(p);
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    for p in paths {
        if p.is_dir() {
            walk(p, &mut out)?;
        } else {
            out.push(p.clone());
        }
    }
    Ok(out)
}

/// Search `archives` for packets matching `e`; `on_hit` is called for each
/// matching archive, in order. Unreadable files are collected in
/// `SearchStats::errors`, not fatal.
pub fn search(
    archives: &[PathBuf],
    e: &Expr,
    depth: Depth,
    threads: usize,
    mut on_hit: impl FnMut(Hit) -> Result<()>,
) -> Result<SearchStats> {
    let mut st = SearchStats::default();
    for path in archives {
        st.archives += 1;
        let summary = std::fs::File::open(path)
            .map_err(anyhow::Error::from)
            .and_then(|mut f| read_summary(&mut f));
        match summary {
            Err(err) => {
                st.errors.push((path.clone(), err));
                continue;
            }
            Ok(s) if s.matches(e) == Match::None => {
                st.ruled_out += 1;
                continue;
            }
            // Every packet matches (a time window around the whole capture):
            // nothing to check unless the packets are wanted.
            Ok(s) if depth == Depth::Exact && s.matches(e) == Match::All => {
                st.ruled_in += 1;
                on_hit(Hit {
                    path: path.clone(),
                    packets: None,
                })?;
                continue;
            }
            Ok(_) => {}
        }
        st.opened += 1;
        // Mapped, not read: only what the filter needs comes from disk.
        let found = map_file(path).and_then(|data| {
            let ar = Archive::open(&data)?;
            Ok(match depth {
                Depth::Packets => {
                    let (pcap, stats) = ar.decompress(Some(e), threads)?;
                    (stats.packets_out > 0).then_some(Some((stats, pcap)))
                }
                Depth::Exact => ar.any_match(e, threads)?.then_some(None),
            })
        });
        match found {
            Err(err) => st.errors.push((path.clone(), err)),
            Ok(Some(packets)) => on_hit(Hit {
                path: path.clone(),
                packets,
            })?,
            Ok(None) => {}
        }
    }
    Ok(st)
}
