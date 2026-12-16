//! Classic libpcap file reading and writing.

use anyhow::{Result, bail};

pub const GLOBAL_HEADER_LEN: usize = 24;
pub const RECORD_HEADER_LEN: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packet {
    pub ts_sec: u32,
    /// Microseconds or nanoseconds, depending on the file header.
    pub ts_frac: u32,
    pub orig_len: u32,
    pub data: Vec<u8>,
}

impl Packet {
    pub fn as_ref(&self) -> PacketRef<'_> {
        PacketRef {
            ts_sec: self.ts_sec,
            ts_frac: self.ts_frac,
            orig_len: self.orig_len,
            data: &self.data,
        }
    }
}

/// A packet whose bytes are borrowed, e.g. from a memory-mapped capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketRef<'a> {
    pub ts_sec: u32,
    pub ts_frac: u32,
    pub orig_len: u32,
    pub data: &'a [u8],
}

impl PacketRef<'_> {
    pub fn to_owned(&self) -> Packet {
        Packet {
            ts_sec: self.ts_sec,
            ts_frac: self.ts_frac,
            orig_len: self.orig_len,
            data: self.data.to_vec(),
        }
    }
}

/// Format properties decoded from the 24-byte global header.
#[derive(Clone, Copy, Debug)]
pub struct Format {
    pub big_endian: bool,
    pub nanos: bool,
    pub linktype: u32,
}

/// What a file holds, judged from its first [`MAGIC_LEN`] bytes: a classic
/// pcap, which is what [`Format::parse`] accepts, or what it most often gets
/// instead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Magic {
    /// A classic pcap (either byte order, µs or ns timestamps).
    Pcap,
    /// A pcapng file, which pzip does not read.
    Pcapng,
    Gzip,
    Xz,
    Zstd,
    /// Anything else, including too few bytes to tell.
    Unknown,
}

/// Bytes enough for [`Magic::of`] to tell every kind apart.
pub const MAGIC_LEN: usize = 6;

impl Magic {
    /// From the first bytes of a file.
    pub fn of(head: &[u8]) -> Magic {
        match head {
            [0xa1, 0xb2, 0xc3, 0xd4, ..]
            | [0xd4, 0xc3, 0xb2, 0xa1, ..]
            | [0xa1, 0xb2, 0x3c, 0x4d, ..]
            | [0x4d, 0x3c, 0xb2, 0xa1, ..] => Magic::Pcap,
            [0x0a, 0x0d, 0x0d, 0x0a, ..] => Magic::Pcapng,
            [0x1f, 0x8b, ..] => Magic::Gzip,
            [0xfd, b'7', b'z', b'X', b'Z', 0, ..] => Magic::Xz,
            [0x28, 0xb5, 0x2f, 0xfd, ..] => Magic::Zstd,
            _ => Magic::Unknown,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Magic::Pcap => "pcap",
            Magic::Pcapng => "pcapng",
            Magic::Gzip => "gzip",
            Magic::Xz => "xz",
            Magic::Zstd => "zstd",
            Magic::Unknown => "unknown",
        }
    }

    /// `Ok` for a classic pcap; otherwise an error that says what the data is
    /// instead.
    pub fn check(self) -> Result<()> {
        match self {
            Magic::Pcap => Ok(()),
            Magic::Pcapng => bail!(
                "a pcapng file, and pzip reads only classic pcap; convert it first, e.g. \
                 `editcap -F pcap in.pcapng out.pcap`"
            ),
            Magic::Gzip | Magic::Xz | Magic::Zstd => bail!(
                "{}-compressed data, not a classic pcap; decompress it first",
                self.name()
            ),
            Magic::Unknown => bail!("not a classic pcap file (no pcap magic number)"),
        }
    }
}

impl Format {
    pub fn parse(h: &[u8]) -> Result<Format> {
        if h.is_empty() {
            bail!("empty file, not a pcap");
        }
        Magic::of(h).check()?;
        if h.len() < GLOBAL_HEADER_LEN {
            bail!("file too short for a pcap header");
        }
        let le = u32::from_le_bytes(h[0..4].try_into().unwrap());
        let be = u32::from_be_bytes(h[0..4].try_into().unwrap());
        let (big_endian, nanos) = match (le, be) {
            (0xa1b2c3d4, _) => (false, false),
            (0xa1b23c4d, _) => (false, true),
            (_, 0xa1b2c3d4) => (true, false),
            (_, 0xa1b23c4d) => (true, true),
            _ => unreachable!("checked by Magic::check"),
        };
        let f = Format {
            big_endian,
            nanos,
            linktype: 0,
        };
        let linktype = f.u32(&h[20..24]) & 0x0fff_ffff;
        Ok(Format { linktype, ..f })
    }

    /// Timestamp sub-second units per second.
    pub fn ts_unit(&self) -> u64 {
        if self.nanos { 1_000_000_000 } else { 1_000_000 }
    }

    pub fn u32(&self, b: &[u8]) -> u32 {
        let a: [u8; 4] = b[..4].try_into().unwrap();
        if self.big_endian {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        }
    }

    pub fn put_u32(&self, out: &mut Vec<u8>, v: u32) {
        out.extend_from_slice(&if self.big_endian {
            v.to_be_bytes()
        } else {
            v.to_le_bytes()
        });
    }

    pub fn write_record(&self, out: &mut Vec<u8>, p: &Packet) {
        self.write_record_ref(out, p.as_ref());
    }

    pub fn write_record_ref(&self, out: &mut Vec<u8>, p: PacketRef) {
        self.put_u32(out, p.ts_sec);
        self.put_u32(out, p.ts_frac);
        self.put_u32(out, p.data.len() as u32);
        self.put_u32(out, p.orig_len);
        out.extend_from_slice(p.data);
    }

    /// Parse one record header + data, returning the packet and bytes consumed.
    pub fn read_record(&self, b: &[u8]) -> Option<(Packet, usize)> {
        self.read_record_ref(b)
            .map(|(p, used)| (p.to_owned(), used))
    }

    /// As `read_record`, borrowing the packet bytes from `b`.
    pub fn read_record_ref<'a>(&self, b: &'a [u8]) -> Option<(PacketRef<'a>, usize)> {
        if b.len() < RECORD_HEADER_LEN {
            return None;
        }
        let caplen = self.u32(&b[8..12]) as usize;
        let end = RECORD_HEADER_LEN
            .checked_add(caplen)
            .filter(|&e| e <= b.len())?;
        let p = PacketRef {
            ts_sec: self.u32(&b[0..4]),
            ts_frac: self.u32(&b[4..8]),
            orig_len: self.u32(&b[12..16]),
            data: &b[RECORD_HEADER_LEN..end],
        };
        Some((p, end))
    }
}

/// A parsed capture that the compressor can read packets from by index:
/// an owned [`PcapFile`] or a [`PcapView`] borrowing a (memory-mapped) file.
pub trait Capture: Sync {
    fn header(&self) -> &[u8; GLOBAL_HEADER_LEN];
    fn format(&self) -> Format;
    /// Bytes after the last complete record.
    fn trailer(&self) -> &[u8];
    fn len(&self) -> usize;
    fn packet(&self, i: usize) -> PacketRef<'_>;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Capture for PcapFile {
    fn header(&self) -> &[u8; GLOBAL_HEADER_LEN] {
        &self.header
    }
    fn format(&self) -> Format {
        self.format
    }
    fn trailer(&self) -> &[u8] {
        &self.trailer
    }
    fn len(&self) -> usize {
        self.packets.len()
    }
    fn packet(&self, i: usize) -> PacketRef<'_> {
        self.packets[i].as_ref()
    }
}

/// A capture parsed in place: the record offsets of a pcap file whose bytes
/// stay where they are (8 bytes per packet instead of a copy of every packet).
#[derive(Clone, Debug)]
pub struct PcapView<'a> {
    pub header: [u8; GLOBAL_HEADER_LEN],
    pub format: Format,
    bytes: &'a [u8],
    offsets: Vec<u64>,
    trailer_off: usize,
}

impl<'a> PcapView<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<PcapView<'a>> {
        let format = Format::parse(bytes)?;
        let mut offsets = Vec::new();
        let mut pos = GLOBAL_HEADER_LEN;
        while let Some((_, used)) = format.read_record_ref(&bytes[pos..]) {
            offsets.push(pos as u64);
            pos += used;
        }
        offsets.shrink_to_fit();
        Ok(PcapView {
            header: bytes[..GLOBAL_HEADER_LEN].try_into().unwrap(),
            format,
            bytes,
            offsets,
            trailer_off: pos,
        })
    }

    /// The whole file, as given to `parse`.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Byte offset of record `i` in the file.
    pub fn record_offset(&self, i: usize) -> usize {
        self.offsets[i] as usize
    }
}

impl Capture for PcapView<'_> {
    fn header(&self) -> &[u8; GLOBAL_HEADER_LEN] {
        &self.header
    }
    fn format(&self) -> Format {
        self.format
    }
    fn trailer(&self) -> &[u8] {
        &self.bytes[self.trailer_off..]
    }
    fn len(&self) -> usize {
        self.offsets.len()
    }
    fn packet(&self, i: usize) -> PacketRef<'_> {
        self.format
            .read_record_ref(&self.bytes[self.offsets[i] as usize..])
            .expect("record checked by parse")
            .0
    }
}

#[derive(Clone, Debug)]
pub struct PcapFile {
    /// Global header, kept verbatim for lossless output.
    pub header: [u8; GLOBAL_HEADER_LEN],
    pub format: Format,
    pub packets: Vec<Packet>,
    /// Bytes after the last complete record (e.g. a truncated capture).
    pub trailer: Vec<u8>,
}

impl PcapFile {
    pub fn parse(bytes: &[u8]) -> Result<PcapFile> {
        let format = Format::parse(bytes)?;
        let mut packets = Vec::new();
        let mut pos = GLOBAL_HEADER_LEN;
        while let Some((p, used)) = format.read_record(&bytes[pos..]) {
            packets.push(p);
            pos += used;
        }
        Ok(PcapFile {
            header: bytes[..GLOBAL_HEADER_LEN].try_into().unwrap(),
            format,
            packets,
            trailer: bytes[pos..].to_vec(),
        })
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let size: usize = self
            .packets
            .iter()
            .map(|p| p.data.len() + RECORD_HEADER_LEN)
            .sum();
        let mut out = Vec::with_capacity(GLOBAL_HEADER_LEN + size + self.trailer.len());
        out.extend_from_slice(&self.header);
        for p in &self.packets {
            self.format.write_record(&mut out, p);
        }
        out.extend_from_slice(&self.trailer);
        out
    }
}

/// Build a global header for the given format (used by tests and the synthesizer).
/// Merge pcap files into one, packets ordered by timestamp (ties keep input
/// order, then file order). The output uses the first file's global header;
/// all inputs must share its link type and timestamp unit.
pub fn merge_by_time(parts: &[&[u8]]) -> Result<Vec<u8>> {
    combine(parts, true)
}

/// Concatenate pcap files: all packets of the first, then the second, ...
/// Same header rules as `merge_by_time`.
pub fn concat(parts: &[&[u8]]) -> Result<Vec<u8>> {
    combine(parts, false)
}

fn combine(parts: &[&[u8]], by_time: bool) -> Result<Vec<u8>> {
    let files = parts
        .iter()
        .map(|b| PcapView::parse(b))
        .collect::<Result<Vec<_>>>()?;
    let Some(first) = files.first() else {
        anyhow::bail!("nothing to merge")
    };
    for f in &files[1..] {
        anyhow::ensure!(
            f.format.linktype == first.format.linktype && f.format.nanos == first.format.nanos,
            "cannot merge captures with different link types or timestamp units"
        );
    }
    let mut all: Vec<PacketRef> = files
        .iter()
        .flat_map(|f| (0..f.len()).map(|i| f.packet(i)))
        .collect();
    if by_time {
        all.sort_by_key(|p| (p.ts_sec, p.ts_frac));
    }
    let size: usize = all.iter().map(|p| p.data.len() + RECORD_HEADER_LEN).sum();
    let mut out = Vec::with_capacity(GLOBAL_HEADER_LEN + size);
    out.extend_from_slice(&first.header);
    for p in all {
        first.format.write_record_ref(&mut out, p);
    }
    Ok(out)
}

pub fn make_header(big_endian: bool, nanos: bool, linktype: u32) -> [u8; GLOBAL_HEADER_LEN] {
    let f = Format {
        big_endian,
        nanos,
        linktype,
    };
    let mut out = Vec::with_capacity(GLOBAL_HEADER_LEN);
    f.put_u32(&mut out, if nanos { 0xa1b23c4d } else { 0xa1b2c3d4 });
    let ver = if big_endian {
        [0, 2, 0, 4]
    } else {
        [2, 0, 4, 0]
    };
    out.extend_from_slice(&ver);
    out.extend_from_slice(&[0; 8]);
    f.put_u32(&mut out, 262_144);
    f.put_u32(&mut out, linktype);
    out.try_into().unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn magic_tells_the_formats_apart() {
        for (be, ns) in [(false, false), (false, true), (true, false), (true, true)] {
            assert_eq!(Magic::of(&make_header(be, ns, 1)), Magic::Pcap);
        }
        assert_eq!(Magic::of(&[0x0a, 0x0d, 0x0d, 0x0a, 0, 0]), Magic::Pcapng);
        assert_eq!(Magic::of(&[0x1f, 0x8b, 8, 0, 0, 0]), Magic::Gzip);
        assert_eq!(Magic::of(&[0xfd, b'7', b'z', b'X', b'Z', 0]), Magic::Xz);
        assert_eq!(Magic::of(&[0x28, 0xb5, 0x2f, 0xfd, 0, 0]), Magic::Zstd);
        assert_eq!(Magic::of(&[0xfd, b'7', b'z']), Magic::Unknown);
        assert_eq!(Magic::of(&[0x1f]), Magic::Unknown);
        assert_eq!(Magic::of(b"hello"), Magic::Unknown);
    }

    #[test]
    fn parse_errors_say_what_the_data_is() {
        let err = |h: &[u8]| Format::parse(h).unwrap_err().to_string();
        assert!(err(&[0x0a, 0x0d, 0x0d, 0x0a, 0, 0]).contains("pcapng"));
        assert!(err(&[0x1f, 0x8b, 8, 0, 0, 0]).contains("gzip-compressed"));
        assert!(err(&[0x28, 0xb5, 0x2f, 0xfd, 0, 0]).contains("zstd-compressed"));
        assert!(err(b"hello").contains("not a classic pcap"));
        assert!(err(b"").contains("empty"));
        assert!(err(&make_header(false, false, 1)[..10]).contains("too short"));
        assert_eq!(
            Format::parse(&make_header(true, true, 101))
                .unwrap()
                .linktype,
            101
        );
    }
}
