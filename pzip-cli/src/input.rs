//! Captures as input: a classic pcap, or one compressed with gzip, xz or zstd
//! (`capture.pcap.gz`), recognised by content, not by name.

use anyhow::{Context, Result};
use libpzip::pcap::{MAGIC_LEN, Magic};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};

/// A general-purpose compression format around a capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wrapper {
    Gzip,
    Xz,
    Zstd,
}

impl Wrapper {
    /// The wrapper a file with this magic number is in, if any.
    fn from_magic(m: Magic) -> Option<Wrapper> {
        match m {
            Magic::Gzip => Some(Wrapper::Gzip),
            Magic::Xz => Some(Wrapper::Xz),
            Magic::Zstd => Some(Wrapper::Zstd),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Wrapper::Gzip => "gzip",
            Wrapper::Xz => "xz",
            Wrapper::Zstd => "zstd",
        }
    }

    /// The file name extensions files in this format usually have.
    fn extensions(self) -> &'static [&'static str] {
        match self {
            Wrapper::Gzip => &["gz", "gzip"],
            Wrapper::Xz => &["xz"],
            Wrapper::Zstd => &["zst", "zstd"],
        }
    }

    /// A reader of the decompressed bytes. Concatenated streams (`cat a.gz
    /// b.gz`, `pigz`, `xz -T`) are read to the end, as the command-line tools do.
    fn reader<'a>(self, r: impl Read + 'a) -> Result<Box<dyn Read + 'a>> {
        Ok(match self {
            Wrapper::Gzip => Box::new(flate2::read::MultiGzDecoder::new(r)),
            Wrapper::Xz => Box::new(xz2::read::XzDecoder::new_multi_decoder(r)),
            Wrapper::Zstd => Box::new(zstd::stream::read::Decoder::new(r)?),
        })
    }
}

/// What a file holds, judged from its first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A classic pcap.
    Pcap,
    /// A classic pcap inside gzip, xz or zstd.
    Wrapped(Wrapper),
    /// Gzip, xz or zstd around something else: `inner` is what (`Unknown`
    /// also when it cannot be decompressed).
    WrappedOther { wrapper: Wrapper, inner: Magic },
    /// Anything else, including a file that cannot be read.
    Other,
}

/// Reads up to `buf.len()` bytes, fewer only at the end of `r`.
fn read_full(r: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

/// What `path` holds. For a compressed file, only the start is decompressed.
pub fn kind(path: &Path) -> Kind {
    let Ok(mut f) = std::fs::File::open(path) else {
        return Kind::Other;
    };
    let mut head = [0u8; MAGIC_LEN];
    let Ok(n) = read_full(&mut f, &mut head) else {
        return Kind::Other;
    };
    let magic = Magic::of(&head[..n]);
    if magic == Magic::Pcap {
        return Kind::Pcap;
    }
    let Some(wrapper) = Wrapper::from_magic(magic) else {
        return Kind::Other;
    };
    let mut inner = [0u8; MAGIC_LEN];
    let inner = std::fs::File::open(path)
        .map_err(anyhow::Error::from)
        .and_then(|f| wrapper.reader(BufReader::new(f)))
        .and_then(|mut r| Ok(read_full(&mut r, &mut inner)?))
        .map_or(Magic::Unknown, |n| Magic::of(&inner[..n]));
    match inner {
        Magic::Pcap => Kind::Wrapped(wrapper),
        inner => Kind::WrappedOther { wrapper, inner },
    }
}

/// `capture.pcap.gz` → `capture.pcap`: the name without the extension of its
/// compression format, if it has one.
pub fn unwrapped_name(path: &Path, wrapper: Wrapper) -> PathBuf {
    match path.extension().and_then(|e| e.to_str()) {
        Some(e)
            if wrapper
                .extensions()
                .iter()
                .any(|x| x.eq_ignore_ascii_case(e)) =>
        {
            path.with_extension("")
        }
        _ => path.to_path_buf(),
    }
}

/// Decompresses `input` to `to`, streaming. Returns the bytes written.
pub fn unwrap_to(input: &Path, wrapper: Wrapper, to: &Path) -> Result<u64> {
    let f = std::fs::File::open(input).with_context(|| format!("reading {}", input.display()))?;
    let mut r = wrapper.reader(BufReader::with_capacity(1 << 20, f))?;
    let file = std::fs::File::create(to).with_context(|| format!("creating {}", to.display()))?;
    let mut w = BufWriter::with_capacity(1 << 20, file);
    let n = std::io::copy(&mut r, &mut w).with_context(|| {
        format!(
            "decompressing {} ({}) to {}",
            input.display(),
            wrapper.name(),
            to.display()
        )
    })?;
    w.flush()
        .with_context(|| format!("writing {}", to.display()))?;
    Ok(n)
}

/// A file that is removed when this is dropped, if it still exists.
pub struct TempFile(pub PathBuf);

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_lose_only_their_own_extension() {
        let p = |s: &str| PathBuf::from(s);
        assert_eq!(
            unwrapped_name(&p("a/x.pcap.gz"), Wrapper::Gzip),
            p("a/x.pcap")
        );
        assert_eq!(unwrapped_name(&p("x.pcap.XZ"), Wrapper::Xz), p("x.pcap"));
        assert_eq!(unwrapped_name(&p("x.zst"), Wrapper::Zstd), p("x"));
        assert_eq!(unwrapped_name(&p("x.pcap.gz"), Wrapper::Xz), p("x.pcap.gz"));
        assert_eq!(
            unwrapped_name(&p("snort.log.1"), Wrapper::Gzip),
            p("snort.log.1")
        );
    }

    #[test]
    fn wrappers_from_magic() {
        assert_eq!(Wrapper::from_magic(Magic::Gzip), Some(Wrapper::Gzip));
        assert_eq!(Wrapper::from_magic(Magic::Xz), Some(Wrapper::Xz));
        assert_eq!(Wrapper::from_magic(Magic::Zstd), Some(Wrapper::Zstd));
        assert_eq!(Wrapper::from_magic(Magic::Pcap), None);
        assert_eq!(Wrapper::from_magic(Magic::Pcapng), None);
    }
}
