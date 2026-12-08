# pzip

Faster, smaller and searchable compression for classic PCAPs using standard
codecs.

By reordering and indexing flows before handing them to the same codecs you
would normally use, pzip compresses classic PCAPs smaller and faster than those
codecs manage on their own, and because the flow index stays in the archive, you
can search it and decompress just the flows you need without unpacking the rest.

If you would rather build pzip into tooling that already works with PCAPs and
archives than call it from the command line, we also make it available as a
library (libpzip), currently for Rust, with C/C++ and Go bindings still in the
works.

How much pzip gains depends on how much structure the traffic leaves for it to
find, which is why we measured it on four datasets that range from mostly
payload to mostly headers. On the office captures of FIRST 2015, whose payloads
make up 84% of the bytes and barely compress (`xz -9` manages 1.31×), pzip is 3%
smaller than `xz -9` while compressing 54× faster. On the honeypot tap, whose
300 MB come from about 120 flows per capture carrying repetitive filler
payloads, `--profile archive` shrinks the capture to under 1 MB, 3.7× smaller
than `xz -9`. The synthetic mixed captures
show the other side of this: their payloads compress well on their own, so there
the codec matters more than the restructuring, and the default profile's zstd
(2.11×) falls behind `xz -9` (2.19×) until `--profile archive` brings xz to the
restructured streams (2.25×).

| dataset | | `gzip -9` | `xz -9` | `pzip` | `pzip --profile archive` |
|---|---|--:|--:|--:|--:|
| **FIRST 2015**, 58 captures, 4.38 GB | ratio | 1.22× | 1.31× | 1.36× | **1.37×** |
| | compress | 46 MB/s | 3.5 MB/s | **190 MB/s** | 7.9 MB/s |
| | decompress | 217 MB/s | 36 MB/s | **733 MB/s** | 109 MB/s |
| **honeypot tap**, 3 captures, 300 MB | ratio | 37.6× | 84.1× | 273× | **313×** |
| | compress | 122 MB/s | 33 MB/s | **458 MB/s** | 105 MB/s |
| | decompress | 477 MB/s | 800 MB/s | **1,816 MB/s** | 1,264 MB/s |
| **synthetic mixed**, 5 captures, 152 MB | ratio | 1.96× | 2.19× | 2.11× | **2.25×** |
| | compress | 43 MB/s | 3.1 MB/s | **118 MB/s** | 4.1 MB/s |
| | decompress | 234 MB/s | 63 MB/s | **826 MB/s** | 103 MB/s |
| **synthetic telescope**, 1M packets, 78 MB | ratio | 2.24× | 2.63× | 3.37× | **3.65×** |
| | compress | 4.9 MB/s | 3.0 MB/s | **78 MB/s** | 8.5 MB/s |
| | decompress | 269 MB/s | 72 MB/s | **301 MB/s** | 68 MB/s |

FIRST 2015 is the public *Hands-on Network Forensics* training set of office
traffic, the honeypot tap is a client-side capture in front of an HTTP server,
and we generated the synthetic captures with `libpzip/examples/gen_corpus.rs`.

We measured every number with one thread (`-j 1`, `xz -T1`) as the best of 3
runs (2 for FIRST), compressing to a file and decompressing to `/dev/null`, on a
5-core VM with 2 GB of memory and format v7.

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

Searching is cheap because pzip only opens an archive when its summary can't
rule the query out: on the 58 FIRST archives (3.2 GB, not in the page cache),
finding the 12 that contain a given host takes 34 ms.

## Getting Started

You build pzip from source with Cargo, which needs Rust 1.85 or newer and a C
compiler, since pzip links xz statically. From a clone of this repository:

```sh
cargo install --path pzip       # installs pzip to ~/.cargo/bin
```

Like xz, `pzip compress` deletes the original once it has verified that the
archive decompresses to an identical copy, unless you pass `-k` to keep it.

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
 ┌──────────────────────────────────────────────────────────────────────┐
 │ HEAD                                                       31 bytes  │
 │   magic        "PZIP"                                         4 B    │
 │   version      0x07                                           1 B    │
 │   flags        u16: TLS_STRIPPED  TS_SPLIT  DEDUP             2 B    │
 │                     SERVICE_ORDER HEADER_XZ PAYLOAD_XZ               │
 │   pcap header  the input's 24-byte global header, verbatim   24 B    │
 │                (record byte order, µs/ns unit, link type)            │
 ├──────────────────────────────────────────────────────────────────────┤
 │ GLOBAL STREAMS                                                       │
 │ ┌──────────────────────────────────────────────────────────────────┐ │
 │ │ 0 flow ids      [H] one uvarint per packet, original order,      │ │
 │ │                     move-to-front coded: the packet's flow       │ │
 │ ├──────────────────────────────────────────────────────────────────┤ │
 │ │ 1 flow index    [H] one entry per flow, stored as columns:       │ │
 │ │                     family + protocol, initiator / responder     │ │
 │ │                     address and port, packet count, byte count,  │ │
 │ │                     first timestamp, duration, time exceptions   │ │
 │ ├──────────────────────────────────────────────────────────────────┤ │
 │ │ 2 chunk lengths [H] uvarint length per dedup chunk  (DEDUP only) │ │
 │ └──────────────────────────────────────────────────────────────────┘ │
 ├──────────────────────────────────────────────────────────────────────┤
 │ BLOCK 0         packets in storage order (grouped by flow),          │
 │                 about 16 MiB of raw packet data                      │
 │ ┌──────────────────────────────────────────────────────────────────┐ │
 │ │ header lengths  [H] uvarint per packet: size of the header part  │ │
 │ │                     (link + IP + TCP/UDP headers)                │ │
 │ ├──────────────────────────────────────────────────────────────────┤ │
 │ │ headers         [H] header parts after the checksum, delta and   │ │
 │ │                     address transforms; grouped by header        │ │
 │ │                     length, then laid out field by field         │ │
 │ ├──────────────────────────────────────────────────────────────────┤ │
 │ │ payloads        [P] the rest of every packet, concatenated;      │ │
 │ │                     with DEDUP, shared chunks are cut out        │ │
 │ ├──────────────────────────────────────────────────────────────────┤ │
 │ │ metadata        [H] three columns, one value per packet:         │ │
 │ │                     timestamp delta │ caplen │ origlen − caplen  │ │
 │ ├──────────────────────────────────────────────────────────────────┤ │
 │ │ dedup refs      [H] (gap, chunk id) pairs: where to splice store │ │
 │ │                     chunks back into the payloads  (DEDUP only)  │ │
 │ └──────────────────────────────────────────────────────────────────┘ │
 ├──────────────────────────────────────────────────────────────────────┤
 │ BLOCK 1 … BLOCK n−1           the same 4 (or 5 with DEDUP) streams   │
 ├──────────────────────────────────────────────────────────────────────┤
 │ DEDUP STORE BLOCKS                                     (DEDUP only)  │
 │   store 0 … m−1   [P] about 1 MiB each: payload chunks that occur in │
 │                       two or more blocks, concatenated in id order   │
 ├──────────────────────────────────────────────────────────────────────┤ ◄─ directory offset
 │ DIRECTORY                                  uncompressed, uvarints    │
 │   time range    earliest timestamp, span                             │
 │   filter        address filter (binary fuse), length-prefixed:       │
 │                 "might address X be in this capture?"                │
 │   counts        npackets, nflows                                     │
 │   trailer       bytes after the last complete pcap record,           │
 │                 length-prefixed, verbatim                            │
 │   globals       3 × stream ref (offset, compressed len, raw len)     │
 │   blocks        nblocks × { first position, packet count,            │
 │                             flow range, 4|5 × stream ref }           │
 │   store         nstore × { first chunk id, chunk count,              │
 │                            stream ref }               (DEDUP only)   │
 ├──────────────────────────────────────────────────────────────────────┤ ◄─ EOF − 12
 │ FOOTER                                                     12 bytes  │
 │   dir offset    u64 LE: where the directory starts            8 B    │
 │   magic         "PZIP"                                        4 B    │
 └──────────────────────────────────────────────────────────────────────┘ EOF
```

## Documentation

If you want to go further than this overview, the [guide](docs/GUIDE.md) covers
memory use and the `-M` bound, the techniques and codecs in detail, the filter
language, searching and merging archives, `--strip-tls` and the benchmark
harness, while [docs/FORMAT.md](docs/FORMAT.md) specifies the archive format
down to the byte, with the reasoning behind each choice in §10. We logged every
experiment, dead end and conclusion that shaped the format in
[bench/EXPERIMENTS.md](bench/EXPERIMENTS.md), and you can find the evaluations,
with charts, in [bench/eval/](bench/eval/README.md).
