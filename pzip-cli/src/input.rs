//! Captures as input: a classic pcap, or one compressed with gzip, xz or zstd
//! (`capture.pcap.gz`), recognised by content, not by name.

use anyhow::{Context, Result};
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
    /// From the first bytes of a file.
    fn sniff(head: &[u8]) -> Option<Wrapper> {
        if head.starts_with(&[0x1f, 0x8b]) {
            Some(Wrapper::Gzip)
        } else if head.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0]) {
            Some(Wrapper::Xz)
        } else if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            Some(Wrapper::Zstd)
        } else {
            None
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
    /// Gzip, xz or zstd around something else; `pcapng` if that is a pcapng.
    WrappedOther { wrapper: Wrapper, pcapng: bool },
    /// Anything else, including a file that cannot be read.
    Other,
}

/// Whether `m` starts with a classic pcap magic number (either byte order, µs or ns).
fn is_pcap_magic(m: &[u8]) -> bool {
    matches!(
        m,
        [0xa1, 0xb2, 0xc3, 0xd4, ..]
            | [0xd4, 0xc3, 0xb2, 0xa1, ..]
            | [0xa1, 0xb2, 0x3c, 0x4d, ..]
            | [0x4d, 0x3c, 0xb2, 0xa1, ..]
    )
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
    let mut head = [0u8; 6];
    let Ok(n) = read_full(&mut f, &mut head) else {
        return Kind::Other;
    };
    if is_pcap_magic(&head[..n]) {
        return Kind::Pcap;
    }
    let Some(wrapper) = Wrapper::sniff(&head[..n]) else {
        return Kind::Other;
    };
    let mut inner = [0u8; 4];
    let got = std::fs::File::open(path)
        .map_err(anyhow::Error::from)
        .and_then(|f| wrapper.reader(BufReader::new(f)))
        .and_then(|mut r| Ok(read_full(&mut r, &mut inner)?));
    match got {
        Ok(4) if is_pcap_magic(&inner) => Kind::Wrapped(wrapper),
        _ => Kind::WrappedOther {
            wrapper,
            pcapng: inner == [0x0a, 0x0d, 0x0d, 0x0a],
        },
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
    fn sniffs_the_formats() {
        assert_eq!(
            Wrapper::sniff(&[0x1f, 0x8b, 8, 0, 0, 0]),
            Some(Wrapper::Gzip)
        );
        assert_eq!(
            Wrapper::sniff(&[0xfd, b'7', b'z', b'X', b'Z', 0]),
            Some(Wrapper::Xz)
        );
        assert_eq!(
            Wrapper::sniff(&[0x28, 0xb5, 0x2f, 0xfd, 0, 0]),
            Some(Wrapper::Zstd)
        );
        assert_eq!(Wrapper::sniff(&[0xd4, 0xc3, 0xb2, 0xa1, 0, 0]), None);
        assert_eq!(Wrapper::sniff(&[0x1f]), None);
    }
}
