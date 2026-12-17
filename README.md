# pzip - Efficient, Searchable compression for network packets

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25322533.svg)](https://doi.org/10.5281/zenodo.25322533)

Pzip is a compression library and CLI utility that improves the compression and
searchability of classic PCAPs, offering consistent storage savings and speedup
over a large variety of captures:

<p align="center">
  <img src="docs/ratio_speed_all_dark.png" width="49%" alt="pzip vs. general-purpose compressors, whole corpus">
  <img src="docs/ratio_speed_telescope_dark.png" width="49%" alt="pzip vs. general-purpose compressors, network-telescope captures">
</p>

Left: the whole corpus, every PCAP listed at
<https://www.netresec.com/?page=PcapFiles> plus a sample of the TU Delft network
telescope. Right: the telescope captures alone.

The main rationale behind pzip compression is that characteristics of network flows can be exploited to increase the effectiveness of compression algorithms by removing redundant information and storing similar data closer together.
Note that this is not a new compression algorithm, but rather a way to optimize the storage of network packets to maximize the effectiveness of compression algorithms.

## Quick Start

If you're on a **Debian** derivative, you can install pzip from the `.deb` file
in the [Releases](https://github.com/DelftThreatIntelligenceLab/pzip/releases)
(ARM64 and x86-64):

```sh
curl -LO https://github.com/DelftThreatIntelligenceLab/pzip/releases/download/v0.1.0/pzip_0.1.0_$(dpkg --print-architecture).deb
sudo dpkg -i pzip_0.1.0_$(dpkg --print-architecture).deb
```

On other OSes, such as macOS and Windows, you can either use the `.deb` inside a
Docker container (the ARM64 one runs natively on Apple silicon), or install pzip
from [crates.io](https://crates.io/crates/pzip-cli) with
[`rustup`](https://rust-lang.org/tools/install/) and a C compiler (see
[Building From Source](#building-from-source)):

```sh
cargo install --locked pzip-cli
```

Then, use the `pzip` like you would use any other compression tool:

```
pzip compress traffic.pcap      # generates traffic.pcap.pz and removes traffic.pcap
pzip decompress traffic.pcap.pz # the converse
```

If you're curious to see how `pzip` performs on your data, you can run `pzip
bench` which provides an overview of relevant statistics for compressing and
decompressing the capture under various algorithms:

```
$ pzip bench honeypot-capture.pcap
honeypot-capture.pcap (100.0 MB, 3 runs, 1 thread)
  tool                size    ratio      compress    decompress
  gzip -6           2.6 MB   38.68x    250.7 MB/s    458.8 MB/s
  gzip -9           2.5 MB   39.68x    126.2 MB/s    463.7 MB/s
  xz -6             1.2 MB   82.21x     43.4 MB/s    795.0 MB/s
  xz -9             1.2 MB   85.54x     37.9 MB/s    763.3 MB/s
  zstd -3           1.7 MB   60.07x   2963.2 MB/s   7174.7 MB/s
  zstd -19          1.4 MB   71.32x     55.2 MB/s   7391.0 MB/s
  pzip ht         387.5 kB  258.09x    578.0 MB/s   1675.5 MB/s
  pzip default    350.7 kB  285.17x    498.1 MB/s   1681.2 MB/s
  pzip archive    304.5 kB  328.45x    118.6 MB/s   1350.1 MB/s
```

## Building From Source

Building pzip yourself, whether with `cargo install --locked pzip-cli` or from a
clone of this repository, needs [`rustup`](https://rust-lang.org/tools/install/)
and a C compiler, because the build also compiles the bundled xz and zstd
libraries: on macOS run `xcode-select --install`, and on Windows install the
Visual Studio C++ build tools that rustup offers during setup. To build the
latest commit from a clone of the repository:

```sh
git clone https://github.com/DelftThreatIntelligenceLab/pzip
cd pzip
cargo install --locked --path pzip-cli
```

Either way, cargo builds an optimized `pzip` and puts it in `~/.cargo/bin`
(`%USERPROFILE%\.cargo\bin` on Windows), which rustup has already added to your
`PATH`. If you'd rather not install it, `cargo build --release --locked` leaves
the binary in `target/release/pzip`.

If you want to use pzip from your own Rust code, the format, transforms and
filtered reads live in the [`libpzip`](https://crates.io/crates/libpzip) crate.

## Usage

Where pzip differs from other compression tools is that it lets you search and
filter, even though compressing and decompressing work just as you'd expect.
Searching and filtering (`-f`) are mostly for analysts and researchers digging
through captures, while `merge` is meant for the automated side, as part of a
cronjob that keeps storage in check.

```sh
pzip compress capture.pcap                  # regular compression
pzip decompress capture.pcap.pz             # regular decompression

# decompress specific flows with BPF-like filtering
pzip decompress capture.pcap.pz -o web.pcap -f "host 10.0.0.5 and port 443"

# peek flows without decompression
pzip info capture.pcap.pz --flows -f "proto udp"

# search through collections of .pz archives
pzip search -f "host 198.51.100.7" archives/   # which archives contain this address?
pzip search -f "host 198.51.100.7" archives/ -o hits.pcap   # ... and their packets

# merge archives, further optimizing storage
pzip merge a.pz b.pz c.pz -o day.pz             # merges packets and reindexes

# profiles trading speed for size (default: zstd 9)
pzip compress --profile ht capture.pcap         # zstd 3: highest throughput
pzip compress --profile archive capture.pcap    # xz -6: smallest, for low-throughput archival
pzip compress --strip-tls capture.pcap          # lossy: drop TLS application data
```

Searching is cheap because pzip only opens an archive when its summary (i.e. a
bloom filter) can't rule the query out.


## How it works

pzip uses what we know about network traffic to rearrange and predict a capture
before handing it to a standard codec (zstd or xz), because a general-purpose
compressor on its own sees very little of that structure. To gzip or xz, a pcap
is one long stream of bytes in which the packets of thousands of conversations
interleave, each one a timestamp, a few dozen bytes of headers and then a
payload, so it can only exploit repetitions that happen to sit close together.
How much this leaves on the table shows on the honeypot tap, which `xz -9`
compresses 84× and the same xz, after pzip has restructured the capture, 313×.

### Why it compresses better

The first thing we do is group packets by flow, meaning by their bidirectional
5-tuple, so that the headers of one conversation end up back to back and its
payloads read almost like the reassembled stream. To put everything back in
order we keep one flow id per packet instead of a full permutation, and because
consecutive packets mostly belong to the same few flows, those ids compress to
under a bit per packet (7.5 KB for the 99,592 packets of one tap capture).

We then split each packet into its headers and its payload and put those,
together with the record metadata, into separate streams, since there is little
to gain from asking a codec to model TCP headers and HTTP bodies in the same
context. Within the header stream we go one step further and group headers by
length, which in practice means by layout, and store them field by field, so
that all the source MACs sit together, then all the IP ids, and so on.

For each of the header fields that change from packet to packet, we predict the
value from earlier packets of the same flow. A sequence number is usually the
previous one plus the bytes that were sent, an ack usually acknowledges one of
the peer's last few segments, SACK blocks sit just above the ack, pzip can
recompute checksums from the packet itself, and the flow index already holds the
addresses and ports. So we store each of these fields as its difference from the
prediction, which in a steady flow turns into long runs of zeros, and timestamps
get the same treatment as steps from the flow's previous packet.

Finally, because clients fetch the same image or software update over several
connections, we look for payload chunks that occur in more than one block and
store them only once, in a shared store that every block can refer to. How much
this saves depends on the traffic: across our evaluation corpus, archives
without it are 1.8% larger, but on its intrusion-detection capture they are
51% larger.

None of this loses information, since the decoder can undo every transform using
only what it already has at that point (earlier packets in the same block and
the flow index), and so decompression gives you back the capture byte for byte,
corrupt checksums and truncated packets included.

### Why it is fast and searchable

Speed and searchability both come from cutting the packets into blocks of about
16 MiB and compressing every stream of every block on its own, which means
compression and decompression can use all your cores, and a reader only has to
decompress the blocks it actually needs.

To know which blocks those are, every archive carries a flow index that records
each flow's endpoints, protocol, packet and byte counts and time range, while
each block records which range of flows it holds. That way pzip decides a filter
like `host`, `port` or `bytes > 10M` per flow from the index before it reads any
packet data; only `time`, `src` and `dst` need to look at the packets
themselves.

pzip writes the directory that points to all of this last, at the end of the
file, so that it can stream everything else out in one pass. And because the
directory starts with the capture's time span and a compact address filter,
`pzip search` can rule out an archive whose filter doesn't contain the host, or
whose time span misses the window, after reading just those first few bytes,
without decompressing anything at all.

### File layout

The layout is easiest to read from the bottom up, because that is how a reader
goes through it, starting at the footer, which points to the directory, which in
turn holds the summary (time span and address filter) and the offset of every
stream. From there, a full decompression decodes the flow ids and the flow
index, then each block, and interleaves the packets back into their original
order, while a filtered one decodes only the flow index, picks the flows that
match and reads just the blocks whose flow range covers them.

```text
  [H] header-side stream: xz if HEADER_XZ, else zstd    each stream compressed
  [P] payload-side stream: xz if PAYLOAD_XZ, else zstd  on its own, located by
  uvarint = LEB128, container integers little-endian    the directory

 offset 0
 +----------------------------------------------------------------------+
 | HEAD                                                       31 bytes  |
 |   magic        "PZIP"                                         4 B    |
 |   version      0x07                                           1 B    |
 |   flags        u16: TLS_STRIPPED  TS_SPLIT  DEDUP             2 B    |
 |                     SERVICE_ORDER HEADER_XZ PAYLOAD_XZ               |
 |   pcap header  the input's 24-byte global header, verbatim   24 B    |
 |                (record byte order, us/ns unit, link type)            |
 +----------------------------------------------------------------------+
 | GLOBAL STREAMS                                                       |
 | +------------------------------------------------------------------+ |
 | | 0 flow ids      [H] one uvarint per packet, original order,      | |
 | |                     move-to-front coded: the packet's flow       | |
 | +------------------------------------------------------------------+ |
 | | 1 flow index    [H] one entry per flow, stored as columns:       | |
 | |                     family + protocol, initiator / responder     | |
 | |                     address and port, packet count, byte count,  | |
 | |                     first timestamp, duration, time exceptions   | |
 | +------------------------------------------------------------------+ |
 | | 2 chunk lengths [H] uvarint length per dedup chunk  (DEDUP only) | |
 | +------------------------------------------------------------------+ |
 +----------------------------------------------------------------------+
 | BLOCK 0         packets in storage order (grouped by flow),          |
 |                 about 16 MiB of raw packet data                      |
 | +------------------------------------------------------------------+ |
 | | header lengths  [H] uvarint per packet: size of the header part  | |
 | |                     (link + IP + TCP/UDP headers)                | |
 | +------------------------------------------------------------------+ |
 | | headers         [H] header parts after the checksum, delta and   | |
 | |                     address transforms; grouped by header        | |
 | |                     length, then laid out field by field         | |
 | +------------------------------------------------------------------+ |
 | | payloads        [P] the rest of every packet, concatenated;      | |
 | |                     with DEDUP, shared chunks are cut out        | |
 | +------------------------------------------------------------------+ |
 | | metadata        [H] three columns, one value per packet:         | |
 | |                     timestamp delta | caplen | origlen - caplen  | |
 | +------------------------------------------------------------------+ |
 | | dedup refs      [H] (gap, chunk id) pairs: where to splice store | |
 | |                     chunks back into the payloads  (DEDUP only)  | |
 | +------------------------------------------------------------------+ |
 +----------------------------------------------------------------------+
 | BLOCK 1 ... BLOCK n-1         the same 4 (or 5 with DEDUP) streams   |
 +----------------------------------------------------------------------+
 | DEDUP STORE BLOCKS                                     (DEDUP only)  |
 |   store 0..m-1    [P] about 1 MiB each: payload chunks that occur in |
 |                       two or more blocks, concatenated in id order   |
 +----------------------------------------------------------------------+ <- directory offset
 | DIRECTORY                                  uncompressed, uvarints    |
 |   time range    earliest timestamp, span                             |
 |   filter        address filter (binary fuse), length-prefixed:       |
 |                 "might address X be in this capture?"                |
 |   counts        npackets, nflows                                     |
 |   trailer       bytes after the last complete pcap record,           |
 |                 length-prefixed, verbatim                            |
 |   globals       3 x stream ref (offset, compressed len, raw len)     |
 |   blocks        nblocks x { first position, packet count,            |
 |                             flow range, 4|5 x stream ref }           |
 |   store         nstore x { first chunk id, chunk count,              |
 |                            stream ref }               (DEDUP only)   |
 +----------------------------------------------------------------------+ <- EOF - 12
 | FOOTER                                                     12 bytes  |
 |   dir offset    u64 LE: where the directory starts            8 B    |
 |   magic         "PZIP"                                        4 B    |
 +----------------------------------------------------------------------+ EOF
```

## Documentation

If you want to go further than this overview, the [guide](docs/GUIDE.md) covers
memory use and the `-M` bound, the techniques and codecs in detail, the filter
language, searching and merging archives, `--strip-tls` and the benchmark
harness, while [docs/FORMAT.md](docs/FORMAT.md) specifies the archive format
down to the byte, with the reasoning behind each choice in §10. The benchmark
results and experiment log behind the format are not part of this repository.

## AI Usage

We have used AI extensively for writing code and evaluating various proposed
layout techniques. 

## Citing

If you use our tool within a publication, please cite us:

```bibtext 
@software{harmgriffioen_2026_25322533,
  author       = {HarmGriffioen and
                  Zohar Cochavi},
  title        = {DelftThreatIntelligenceLab/pzip: pzip 0.1.0: flow-
                   aware, searchable compression for pcaps
                  },
  month        = dec,
  year         = 2026,
  publisher    = {Zenodo},
  version      = {v0.1.0},
  doi          = {10.5281/zenodo.25322533},
  url          = {https://doi.org/10.5281/zenodo.25322533},
}
```
