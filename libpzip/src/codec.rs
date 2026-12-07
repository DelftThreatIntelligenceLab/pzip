//! Varint encoding, codec helpers and a tiny parallel map.

use anyhow::{Context, Result, bail};
use std::io::{Read, Write};
use xz2::stream::{Check, Filters, LzmaOptions, Stream};

pub fn put_uvarint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

pub fn put_ivarint(out: &mut Vec<u8>, v: i64) {
    put_uvarint(out, ((v << 1) ^ (v >> 63)) as u64);
}

/// Cursor over a byte slice with varint helpers.
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    pub fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    pub fn uvarint(&mut self) -> Result<u64> {
        let mut v = 0u64;
        let mut shift = 0;
        loop {
            let Some(&b) = self.buf.get(self.pos) else {
                bail!("truncated varint");
            };
            self.pos += 1;
            if shift >= 64 {
                bail!("varint overflow");
            }
            v |= ((b & 0x7f) as u64) << shift;
            if b < 0x80 {
                return Ok(v);
            }
            shift += 7;
        }
    }

    pub fn ivarint(&mut self) -> Result<i64> {
        let u = self.uvarint()?;
        Ok(((u >> 1) as i64) ^ -((u & 1) as i64))
    }

    pub fn usize(&mut self) -> Result<usize> {
        Ok(usize::try_from(self.uvarint()?)?)
    }

    /// Everything not yet consumed.
    pub fn rest(&mut self) -> &'a [u8] {
        let s = &self.buf[self.pos.min(self.buf.len())..];
        self.pos = self.buf.len();
        s
    }

    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).filter(|&e| e <= self.buf.len());
        let Some(end) = end else {
            bail!("truncated data: wanted {n} bytes at offset {}", self.pos);
        };
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
}

/// xz-compress `data` as a standalone .xz stream. The dictionary is clamped to
/// the input size, which never hurts the ratio but saves a lot of memory for
/// the many small streams pzip writes. Since the dictionary no longer depends
/// on the level, and xz presets 6 to 9 differ only in dictionary size, levels
/// 7 to 9 give the same output as 6.
pub fn xz_compress(data: &[u8], level: u32) -> Vec<u8> {
    xz_compress_with(data, level, None)
}

/// As `xz_compress`, optionally with a longer `nice_len` than the preset's.
fn xz_compress_with(data: &[u8], level: u32, nice_len: Option<u32>) -> Vec<u8> {
    let preset = level.min(9);
    let mut opts = LzmaOptions::new_preset(preset).expect("valid xz preset");
    if let Some(n) = nice_len {
        opts.nice_len(n);
    }
    let want = (data.len().max(4096) as u64).next_power_of_two().min(1 << 26) as u32;
    opts.dict_size(want);
    let mut filters = Filters::new();
    filters.lzma2(&opts);
    let stream = Stream::new_stream_encoder(&filters, Check::Crc32).expect("xz encoder");
    let mut enc = xz2::write::XzEncoder::new_stream(Vec::with_capacity(data.len() / 4 + 64), stream);
    enc.write_all(data).expect("in-memory write");
    enc.finish().expect("in-memory finish")
}

/// Brotli-compress `data`. As with xz, the window is clamped to the input size;
/// brotli's standard maximum is 16 MiB (lgwin 24).
pub fn brotli_compress(data: &[u8], level: u32) -> Vec<u8> {
    let lgwin = (data.len() + 16).next_power_of_two().trailing_zeros().clamp(10, 24);
    let params = brotli::enc::BrotliEncoderParams {
        quality: level.min(11) as i32,
        lgwin: lgwin as i32,
        size_hint: data.len(),
        ..Default::default()
    };
    let mut out = Vec::with_capacity(data.len() / 4 + 64);
    brotli::BrotliCompress(&mut &data[..], &mut out, &params).expect("in-memory brotli");
    out
}

/// Entropy coder used for every stream of an archive.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize)]
pub enum Codec {
    /// xz / LZMA2: best ratio.
    Xz,
    /// zlib / deflate: much faster, weaker model and only a 32 KiB window.
    Deflate,
    /// Zstandard: tunable from deflate-like speed to near-xz ratios.
    #[default]
    Zstd,
    /// Brotli: literals coded with context from the previous two bytes.
    Brotli,
}

impl Codec {
    /// Lowercase name, as on the command line.
    pub fn name(self) -> &'static str {
        match self {
            Codec::Xz => "xz",
            Codec::Deflate => "deflate",
            Codec::Zstd => "zstd",
            Codec::Brotli => "brotli",
        }
    }

    /// Level used when none is given.
    pub fn default_level(self) -> u32 {
        match self {
            Codec::Xz => 6,
            Codec::Deflate => 6,
            Codec::Zstd => 19,
            Codec::Brotli => 11,
        }
    }

    pub fn max_level(self) -> u32 {
        match self {
            Codec::Xz | Codec::Deflate => 9,
            Codec::Zstd => 22,
            Codec::Brotli => 11,
        }
    }
}

pub fn compress(codec: Codec, data: &[u8], level: u32) -> Vec<u8> {
    match codec {
        Codec::Xz => xz_compress(data, level),
        Codec::Deflate => {
            let level = flate2::Compression::new(level.min(9));
            let mut enc = flate2::write::ZlibEncoder::new(Vec::with_capacity(data.len() / 3 + 64), level);
            enc.write_all(data).expect("in-memory write");
            enc.finish().expect("in-memory finish")
        }
        Codec::Zstd => zstd::bulk::compress(data, level.clamp(1, 22) as i32).expect("in-memory zstd"),
        Codec::Brotli => brotli_compress(data, level),
    }
}

/// Approximate memory one `compress` call takes besides its input and
/// output: the coder's match finder and window. Exact for zstd (from its own
/// estimate), a rule of thumb for the others. Used to bound how many streams
/// are compressed at once under `Options::memory_limit`.
pub fn compress_memory(codec: Codec, level: u32, len: usize) -> usize {
    match codec {
        Codec::Zstd => {
            // SAFETY: pure functions of their arguments.
            unsafe {
                let cp = zstd::zstd_safe::zstd_sys::ZSTD_getCParams(level.clamp(1, 22) as i32, len as u64, 0);
                zstd::zstd_safe::zstd_sys::ZSTD_estimateCCtxSize_usingCParams(cp)
            }
        }
        Codec::Xz => {
            // `xz_compress_with` sizes the dictionary to the stream; binary
            // tree match finders (presets 4-9) take about 11 bytes per
            // dictionary byte, hash chains (0-3) about 7.5.
            let dict = (len.max(4096) as u64).next_power_of_two().min(1 << 26) as usize;
            if level >= 4 { dict * 11 } else { dict * 15 / 2 }
        }
        Codec::Brotli => {
            let win = 1usize << (len + 16).next_power_of_two().trailing_zeros().clamp(10, 24);
            win * if level >= 10 { 6 } else { 2 }
        }
        Codec::Deflate => 300 << 10,
    }
}

/// Compress a block's header stream: as `compress`, but at xz levels 4-9
/// (normal mode) with `nice_len` in place of the preset's, if given.
pub fn compress_headers(codec: Codec, data: &[u8], level: u32, nice_len: Option<u32>) -> Vec<u8> {
    match codec {
        Codec::Xz if level >= 4 && nice_len.is_some() => xz_compress_with(data, level, nice_len),
        _ => compress(codec, data, level),
    }
}

pub fn decompress(codec: Codec, data: &[u8], size_hint: usize) -> Result<Vec<u8>> {
    match codec {
        Codec::Xz => xz_decompress(data, size_hint),
        Codec::Deflate => {
            let mut out = Vec::with_capacity(size_hint);
            flate2::read::ZlibDecoder::new(data)
                .read_to_end(&mut out)
                .context("deflate decompression failed")?;
            Ok(out)
        }
        // `size_hint` is the exact stream size recorded in the archive.
        Codec::Zstd => zstd::bulk::decompress(data, size_hint).context("zstd decompression failed"),
        Codec::Brotli => {
            let mut out = Vec::with_capacity(size_hint);
            brotli::BrotliDecompress(&mut &data[..], &mut out).context("brotli decompression failed")?;
            Ok(out)
        }
    }
}

pub fn xz_decompress(data: &[u8], size_hint: usize) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(size_hint);
    xz2::read::XzDecoder::new(data)
        .read_to_end(&mut out)
        .context("xz decompression failed")?;
    Ok(out)
}

/// Counts the bytes written through it.
struct Counting<'w, W: Write + ?Sized> {
    w: &'w mut W,
    n: u64,
}

impl<W: Write + ?Sized> Write for Counting<'_, W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.w.write(b)?;
        self.n += n as u64;
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.w.flush()
    }
}

/// Compress `len` bytes from `r` to `w` as one stream, without holding them
/// in memory; returns the compressed size. Uses the settings of `compress`
/// for a stream of `len` bytes, except that with `max_mem > 0` the coder
/// takes at most about that much memory (a lower zstd level, a smaller xz
/// dictionary or brotli window). The bytes may differ from `compress`'s, but
/// either decodes with `decompress`.
pub fn compress_reader(codec: Codec, level: u32, r: &mut dyn Read, len: u64, w: &mut dyn Write, max_mem: usize) -> Result<u64> {
    if len == 0 {
        return Ok(0);
    }
    let mut cw = Counting { w, n: 0 };
    let mut r = r.take(len);
    match codec {
        Codec::Zstd => {
            let mut level = level.clamp(1, 22);
            while max_mem > 0 && level > 1 && compress_memory(codec, level, len as usize) > max_mem {
                level -= 1;
            }
            let mut enc = zstd::stream::write::Encoder::new(&mut cw, level as i32)?;
            enc.set_pledged_src_size(Some(len))?;
            enc.include_contentsize(true)?;
            std::io::copy(&mut r, &mut enc)?;
            enc.finish()?;
        }
        Codec::Xz => {
            let mut opts = LzmaOptions::new_preset(level.min(9)).expect("valid xz preset");
            let mut want = (len.max(4096)).next_power_of_two().min(1 << 26);
            while max_mem > 0 && want > 1 << 16 && compress_memory(codec, level, want as usize) > max_mem {
                want >>= 1;
            }
            opts.dict_size(want as u32);
            let mut filters = Filters::new();
            filters.lzma2(&opts);
            let stream = Stream::new_stream_encoder(&filters, Check::Crc32).expect("xz encoder");
            let mut enc = xz2::write::XzEncoder::new_stream(&mut cw, stream);
            std::io::copy(&mut r, &mut enc)?;
            enc.finish()?;
        }
        Codec::Deflate => {
            let mut enc = flate2::write::ZlibEncoder::new(&mut cw, flate2::Compression::new(level.min(9)));
            std::io::copy(&mut r, &mut enc)?;
            enc.finish()?;
        }
        Codec::Brotli => {
            let mut lgwin = (len + 16).next_power_of_two().trailing_zeros().clamp(10, 24);
            while max_mem > 0 && lgwin > 16 && compress_memory(codec, level, (1usize << lgwin) - 16) > max_mem {
                lgwin -= 1;
            }
            let params = brotli::enc::BrotliEncoderParams { quality: level.min(11) as i32, lgwin: lgwin as i32, size_hint: len as usize, ..Default::default() };
            brotli::BrotliCompress(&mut r, &mut cw, &params)?;
        }
    }
    Ok(cw.n)
}

/// A reader of the decompressed bytes of one compressed stream read from `r`.
pub fn decompress_reader<'r>(codec: Codec, r: impl Read + 'r) -> Result<Box<dyn Read + 'r>> {
    let r = std::io::BufReader::with_capacity(64 << 10, r);
    Ok(match codec {
        Codec::Zstd => Box::new(zstd::stream::read::Decoder::with_buffer(r)?),
        Codec::Xz => Box::new(xz2::read::XzDecoder::new(r)),
        Codec::Deflate => Box::new(flate2::bufread::ZlibDecoder::new(r)),
        Codec::Brotli => Box::new(brotli::Decompressor::new(r, 64 << 10)),
    })
}

/// Map `f` over `items` using up to `threads` scoped worker threads,
/// preserving order. Workers claim contiguous chunks (about 8 per thread)
/// and collect results locally, so cheap per-item work does not contend on
/// shared state; with few, heavy items each chunk is a single item.
pub fn par_map<T: Sync, R: Send>(items: &[T], threads: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    par_map_chunked(items, threads, items.len().div_ceil(threads.max(1) * 8), f)
}

pub(crate) fn par_map_chunked<T: Sync, R: Send>(items: &[T], threads: usize, chunk: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = threads.max(1).min(items.len());
    if threads <= 1 {
        return items.iter().map(f).collect();
    }
    let chunk = chunk.max(1);
    let nchunks = items.len().div_ceil(chunk);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let parts: Vec<Vec<(usize, Vec<R>)>> = std::thread::scope(|s| {
        let workers: Vec<_> = (0..threads)
            .map(|_| {
                s.spawn(|| {
                    let mut done = Vec::new();
                    loop {
                        let c = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if c >= nchunks {
                            break done;
                        }
                        let range = c * chunk..((c + 1) * chunk).min(items.len());
                        done.push((c, items[range].iter().map(&f).collect()));
                    }
                })
            })
            .collect();
        workers.into_iter().map(|w| w.join().expect("worker panicked")).collect()
    });
    let mut chunks: Vec<(usize, Vec<R>)> = parts.into_iter().flatten().collect();
    chunks.sort_unstable_by_key(|(c, _)| *c);
    chunks.into_iter().flat_map(|(_, r)| r).collect()
}

/// Like `par_map`, but starts the most expensive items first (by `cost`), so
/// one large item does not end up last and leave the other threads idle.
pub fn par_map_largest_first<T: Sync, R: Send>(
    items: &[T],
    threads: usize,
    cost: impl Fn(&T) -> usize,
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    let mut idx: Vec<usize> = (0..items.len()).collect();
    idx.sort_by_key(|&i| std::cmp::Reverse(cost(&items[i])));
    // One item per claim: chunking would hand the largest items to the same thread.
    let out = par_map_chunked(&idx, threads, 1, |&i| f(&items[i]));
    let mut res: Vec<Option<R>> = (0..items.len()).map(|_| None).collect();
    for (i, r) in idx.into_iter().zip(out) {
        res[i] = Some(r);
    }
    res.into_iter().map(|r| r.unwrap()).collect()
}

/// Phase timings on stderr when `PZIP_TRACE` is set (for profiling).
pub struct Trace(Option<std::cell::Cell<std::time::Instant>>);

impl Default for Trace {
    fn default() -> Self {
        Trace::new()
    }
}

impl Trace {
    pub fn new() -> Trace {
        Trace(std::env::var_os("PZIP_TRACE").map(|_| std::cell::Cell::new(std::time::Instant::now())))
    }

    pub fn on(&self) -> bool {
        self.0.is_some()
    }

    pub fn phase(&self, name: &str) {
        if let Some(t) = &self.0 {
            eprintln!("trace: {name:<16} {:>8.3}s{}", t.get().elapsed().as_secs_f64(), rss_note());
            t.set(std::time::Instant::now());
        }
    }
}

/// Resident memory now and at its peak, on Linux (empty elsewhere).
fn rss_note() -> String {
    let Ok(st) = std::fs::read_to_string("/proc/self/status") else { return String::new() };
    let kib = |k: &str| st.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok()).unwrap_or(0);
    format!("  rss {:>5} MiB  peak {:>5} MiB", kib("VmRSS:") >> 10, kib("VmHWM:") >> 10)
}

pub fn default_threads() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varints_roundtrip() {
        let mut buf = Vec::new();
        let vals = [0i64, 1, -1, 63, -64, 1 << 40, i64::MIN, i64::MAX];
        for &v in &vals {
            put_ivarint(&mut buf, v);
            put_uvarint(&mut buf, v as u64);
        }
        let mut r = Reader::new(&buf);
        for &v in &vals {
            assert_eq!(r.ivarint().unwrap(), v);
            assert_eq!(r.uvarint().unwrap(), v as u64);
        }
        assert!(r.is_empty());
    }

    #[test]
    fn xz_roundtrip() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let c = xz_compress(&data, 6);
        assert!(c.len() < data.len() / 10);
        assert_eq!(xz_decompress(&c, 0).unwrap(), data);
    }

    #[test]
    fn deflate_roundtrip() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        let c = compress(Codec::Deflate, &data, 6);
        assert!(c.len() < data.len() / 10);
        assert_eq!(decompress(Codec::Deflate, &c, 0).unwrap(), data);
    }

    #[test]
    fn zstd_roundtrip() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        for level in [1, 3, 19] {
            let c = compress(Codec::Zstd, &data, level);
            assert!(c.len() < data.len() / 10);
            assert_eq!(decompress(Codec::Zstd, &c, data.len()).unwrap(), data);
        }
    }

    #[test]
    fn brotli_roundtrip() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8).collect();
        for level in [0, 5, 11] {
            let c = compress(Codec::Brotli, &data, level);
            assert!(c.len() < data.len() / 10);
            assert_eq!(decompress(Codec::Brotli, &c, data.len()).unwrap(), data);
        }
        assert_eq!(decompress(Codec::Brotli, &compress(Codec::Brotli, &[], 11), 0).unwrap(), b"");
        assert!(decompress(Codec::Brotli, b"not brotli", 0).is_err());
    }

    #[test]
    fn header_nice_len_applies_to_xz_normal_mode_only() {
        // Columns of mostly repeated values, changing about every 97 bytes.
        let mut x: u32 = 12345;
        let mut rnd = || {
            x = x.wrapping_mul(1103515245).wrapping_add(12345) & 0x7fff_ffff;
            x >> 16
        };
        let mut data = Vec::new();
        for _ in 0..6 {
            let mut v = (rnd() & 0xff) as u8;
            for _ in 0..20_000 {
                if rnd() % 97 == 0 {
                    v = (rnd() & 0xff) as u8;
                }
                data.push(v);
            }
        }
        let tuned = compress_headers(Codec::Xz, &data, 6, Some(128));
        assert_ne!(tuned, xz_compress(&data, 6));
        assert_eq!(xz_decompress(&tuned, 0).unwrap(), data);
        assert_eq!(compress_headers(Codec::Xz, &data, 6, None), xz_compress(&data, 6));
        assert_eq!(compress_headers(Codec::Xz, &data, 3, Some(128)), xz_compress(&data, 3));
        assert_eq!(compress_headers(Codec::Zstd, &data, 12, Some(128)), compress(Codec::Zstd, &data, 12));
    }

    #[test]
    fn par_map_preserves_order() {
        for n in [0u32, 1, 5, 63, 1000, 12_345] {
            let v: Vec<u32> = (0..n).collect();
            let want: Vec<u32> = v.iter().map(|x| x * 2).collect();
            for t in [1, 2, 3, 8, 64] {
                assert_eq!(par_map(&v, t, |x| x * 2), want);
                assert_eq!(par_map_largest_first(&v, t, |&x| (x % 7) as usize, |x| x * 2), want);
            }
        }
    }
}
