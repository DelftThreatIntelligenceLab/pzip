# pzip

Faster, smaller and searchable compression for classic PCAPs using standard
codecs. By reordering and indexing flows, pzip can achieve smaller and faster
compression using the same algorithms normally used for compression, while
providing the ability to search without decompressing and allowing for
decompressing specific flows.

We have made pzip available as a standalone CLI, and as a library (libpzip) for
Rust, C/C++, and Go (WIP), allowing you to integrate this into existing tooling
that works with PCAPs and archives.

| dataset | | `gzip -9` | `xz -9` | `pzip` | `pzip --profile archive` |
|---|---|--:|--:|--:|--:|
| **FIRST 2015**, 58 captures, 4.38 GB | ratio | 1.22× | 1.31× | 1.36× | **1.36×** |
| | compress | 50 MB/s | 3.9 MB/s | **142 MB/s** | 8.3 MB/s |
| | decompress | 244 MB/s | 39 MB/s | **1,272 MB/s** | 116 MB/s |
| **honeypot tap**, 3 captures, 300 MB | ratio | 37.6× | 84.1× | 278× | **315×** |
| | compress | 127 MB/s | 37 MB/s | **559 MB/s** | 119 MB/s |
| | decompress | 470 MB/s | 858 MB/s | **2,330 MB/s** | 1,567 MB/s |
| **synthetic mixed**, 5 captures, 152 MB | ratio | 1.96× | 2.19× | 2.14× | **2.25×** |
| | compress | 44 MB/s | 3.3 MB/s | **64 MB/s** | 4.2 MB/s |
| | decompress | 283 MB/s | 67 MB/s | **1,379 MB/s** | 121 MB/s |
| **synthetic telescope**, 1M packets, 78 MB | ratio | 2.24× | 2.63× | 3.26× | **3.39×** |
| | compress | 4.7 MB/s | 3.1 MB/s | **54 MB/s** | 6.7 MB/s |
| | decompress | **273 MB/s** | 76 MB/s | 221 MB/s | 72 MB/s |

## Usage

It's not very different from other compression solutions, aside from the fact
that it allows you to search and filter. The `search` and filter (`-f`) option
might be useful for analysts and researchers, while `merge` can be used as part
of an automated cronjob to shrink storage.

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

# preset profiles optimizing for various contexts
pzip compress --profile archive capture.pcap    # xz -6: smallest, for low-throughput archival
pzip compress --profile telescope tel.pcap      # discard ip-index, use bloom filters instead
pzip compress --strip-tls capture.pcap          # lossy: drop TLS application data
```

## Getting Started

pzip is built from source with Cargo, which needs Rust 1.85 or newer and a C
compiler (xz is linked statically). From a clone of this repository:

```sh
cargo install --path pzip       # installs pzip to ~/.cargo/bin
```

Like xz, `pzip compress` deletes the original once the archive has been
verified to decompress to an identical copy; `-k` keeps it.

### Memory

Without a bound, the capture is memory-mapped while it is compressed (so it
must not change until `pzip compress` finishes), and compression peaks at
about 4× the capture size for captures of small packets such as telescope
traffic, about 2.5× for mixed traffic, plus about 70 MB per thread at zstd 15
and 16M blocks.

`-M` bounds the peak resident memory of `compress`, `decompress` and `merge`
regardless of the input size. Captures and archives are then read as files,
and whatever grows with the input is sorted on disk, in a temporary directory
next to the output (`--tmp-dir` to choose another, removed when done):

```sh
pzip compress -M 512M day.pcap            # stays below 512 MiB, any capture size
pzip decompress -M 256M day.pcap.pz
pzip merge -M 1G a.pz b.pz c.pz -o all.pz # a streaming merge
```

The archive is byte for byte the one pzip writes without `-M`. Two
exceptions keep the bound fixed, and pzip prints a note when either happens:
a capture with more distinct addresses than the bound can build the address
filter for (about 40 bytes each) goes without it, so `pzip search` has to open
that archive instead of ruling it out from its summary; and a flow index or
flow-id column too large to compress in one piece within the bound is
compressed in parts, which decodes the same but gives slightly different bytes.

The bound has a floor: one block being compressed and its coder, about
135 MiB at zstd 15 with 4M blocks; pzip refuses a lower bound up front and
says what it needs (`--block-size 1M` lowers it). Bounded compression stores
packets in flow or service order (not `--order arrival`) with per-block
metadata (the default) and reads the capture twice, so the input must be a regular file. It is 2–5× slower than
unbounded compression of a capture that fits in memory. See
bench/EXPERIMENTS.md.

## How it works

The byte-level archive format is specified in [docs/FORMAT.md](docs/FORMAT.md),
but we combine several techniques to structure the PCAP data such that
compression algorithms have an easier time finding similar blocks:

1. **Separating Headers and Payloads**: Headers (up to L4), payloads, header
   lengths, timestamps, caplens and origlens each go into their own stream
   (`columns`), so codecs don't have to compress, for example, HTTP payloads
   and TCP headers in the same context.

2. **Flow-level Index**: Packets are grouped by flow, their bidirectional
   5-tuple (`--order`), so a flow's payloads end up contiguous, close to the
   reassembled stream. The original order is rebuilt from a per-packet
   flow-id column, so no permutation is stored. Whole flows are packed into
   independently compressed blocks of about 16 MB (`--block-size`), and an
   index records every flow's endpoints, packet and byte counts, and first
   and last timestamps. A filtered read only decompresses the blocks holding
   matching flows, and the index doubles as context: addresses and ports in the
   headers become a single direction byte, and timestamps are stored relative
   to the flow's start.

3. **Header Stream Layout**: Within a block, headers are grouped by length,
   so packets of the same kind (pure ACKs, data segments, DNS queries) sit
   together, and each group is stored field by field: all MACs, then all IP
   ids, and so on (`--header-layout columns`, the default; `groups` keeps
   whole headers, `rows` does neither).

4. **Delta Transforms**: Per flow direction, header fields are stored
   relative to a prediction (`delta`): the TCP sequence number from the
   previous one plus the bytes sent; the ack as one of the peer's last few
   segment ends; window, IPv4 id and MACs from the previous packet; TSval
   from the previous one plus the elapsed time at the sender's clock rate;
   TSecr from the peer's last TSval; SACK blocks relative to the ack; IP
   and UDP lengths from the captured length. In a steady flow these fields
   become runs of zeros. `--delta-coding` picks the predictions, as names
   joined by `+`: `mac`, `ipid`, `seq`, `ack`, `ack-rank`, `win`, `ts`,
   `ts-clock`, `sack`, `len`, and `roles` (flow index endpoints stored as
   initiator and responder); `all` is the default, `none` turns them off.

5. **Checksums**: IPv4, TCP and UDP checksums are recomputed and replaced by
   a code (`csum`): 0 if valid, 1 for a transmit-offload placeholder, and a
   unique code otherwise, so that the transform stays lossless.

6. **Long-range Dedup**: Because blocks are compressed independently, the
   codec can't see content repeated across them (the same object fetched
   over two connections). Payload chunks (content-defined, ~190 B) that occur
   in two or more blocks move into a shared store, of which a query loads
   only the parts it needs. Disable with `--no-dedup`.

7. **Parallelization**: Blocks, and the streams within them, are compressed
   independently, so compression and decompression use all cores (`-j`).

The codec and level come from the profile (`--profile`), and `-c` / `-l`
override them:

| profile | codec | other settings | for |
|---|---|---|---|
| `default` | zstd 12 | | general use: within ~1% of the `archive` profile on the FIRST captures at 15–20× the compression speed |
| `telescope` | zstd 15 | no addresses in the flow index, per-block address filters | network telescopes, scans (see below) |
| `archive` | xz -6 | header streams searched for longer matches (`nice_len` 128) | smallest output when throughput doesn't matter |

| codec | `-l` range | character |
|---|---|---|
| `zstd` | 1–22 | fast, tunable; fastest decompression. `-c zstd` alone means level 19 under the `archive` profile |
| `xz` | 0–9 (6) | smallest output; slowest. 7–9 give the same output as 6, because pzip sizes the dictionary to each stream |
| `brotli` | 0–11 (11) | literals coded with context from the previous two bytes; at 11 the smallest output, but compression is very slow (about 1 MB/s per stream). Decompresses 1.4–2.7× faster than xz |
| `deflate` | 0–9 (6) | 32 KiB window; widest decoder availability |

Set `PZIP_TRACE=1` to print per-phase timings and the largest
streams.

### Filter language

Predicates, combined with `and`, `or`, `not` and parentheses:

| predicate | matches |
|---|---|
| `host IP`, `net CIDR`, `port N`, `proto tcp\|udp\|icmp\|icmp6\|N` | flows by endpoint or protocol, in either direction |
| `src` / `dst` before `host`, `net` or `port` | single packets by sender or receiver, as in BPF; `src or dst` is the default, `src and dst` needs both |
| `packets CMP N` (`pkts`) | flows by packet count |
| `bytes CMP SIZE` | flows by captured bytes; `SIZE` takes `K`, `M`, `G` (×1024) |
| `duration CMP SPAN` (`dur`) | flows by time between their first and last packet; `SPAN` takes `ns`, `us`, `ms`, `s` (default), `m`, `h`, `d` |
| `start CMP TIME`, `end CMP TIME` | flows by the time of their first or last packet |
| `time CMP TIME`, `time FROM .. TO` | single packets by timestamp; `FROM .. TO` keeps FROM ≤ time < TO |

`CMP` is `=`, `!=`, `<`, `<=`, `>` or `>=`. `TIME` is a UTC date and time
(`2015-04-01`, `2015-04-01T17:30`, `2015-04-01T17:30:05.25Z`) or Unix seconds
(`1427909030.5`). Packets that couldn't be dissected (ARP etc.) match `time`
and negated predicates only.

```sh
pzip d capture.pz -o slice.pcap -f "time 2015-04-01T17:30 .. 2015-04-01T17:35"
pzip d capture.pz -o big.pcap -f "proto tcp and bytes > 10M"
pzip d capture.pz -o out.pcap -f "src net 10.0.0.0/8 and dst port 53"
pzip info capture.pz --flows -f "dur > 5m or packets > 10000"
```

Everything except `time`, `src` and `dst` is decided per flow from the flow
index, so only the blocks holding matching flows are decompressed. With
`time`, the blocks of every flow active in the window are read and their
packets checked one by one; with `src`/`dst`, those of every flow with a
matching endpoint (the index doesn't record which side sent how many
packets).

### Address lookups and high-cardinality captures

Every archive carries an address filter of all IP addresses in the capture
(a binary fuse filter, stored uncompressed at the start of the directory):
8-bit fingerprints, about 9 bits per address, 0.39% false positives.
`--filter-bits` changes the fingerprint width (false positives 2⁻ᵇⁱᵗˢ),
0 drops it.

`pzip search` finds the archives with packets matching a filter, among
files and directories (searched recursively for `*.pz`), and prints their
paths. Each archive is checked as cheaply as the filter allows:

1. its summary at the start of the directory (time span and address
   filter): an absent host or a time window outside the capture rules it
   out, a window around the whole capture rules it in, without opening it;
2. its flow index: a flow whose packets all match (`host`, `port`,
   `bytes > ...` with addresses in the index) settles it without
   decompressing a block;
3. only then the blocks of the flows that may match.

Archives are memory-mapped, so only these parts are read from disk. On the
58 FIRST captures (3.1 GB of archives, not in the page cache), a host
search takes 0.06 s, `bytes > 50M` 0.25 s.

```sh
pzip search -f "host 198.51.100.7" captures/                   # paths of matching archives
pzip search -f "time 2015-04-01T17:30 .. 2015-04-01T17:35" captures/ -o window.pcap
pzip search -f "port 53 and bytes > 1M" captures/2015-03-*/ -o dns.pcap
```

With `-o`, the matching packets of all archives are also merged into one
pcap in timestamp order (all archives must share a link type and timestamp
unit). Paths go to standard output, counts to standard error; the exit
status is 1 if nothing matched.

`pzip merge` combines archives into one, for example a day's hourly
captures: packets in timestamp order, or with `--append` one archive after
another. It decompresses the inputs and compresses the result again, so it
takes the same options as `compress` and can also change the profile
(`pzip merge --profile archive ...`). Five FIRST captures of one day
(560 MB of archives, 923,521 packets) merge in 8 s.

Filtered decompression uses the same filter: a `host` query for an absent
address returns at once without reading anything else.

In network-telescope data nearly every packet is its own flow, from its own
source to its own port, and the flow index grows to about half the archive.
`--profile telescope` (or `--index ports`) keeps the IP addresses out of
the index. Ports and protocol stay there and are still removed from the
packet headers; the addresses stay in the headers; each block gets a small
address filter (4-bit fingerprints, `--block-filter-bits`) that `host` queries
use to pick blocks. On a 2-million-packet synthetic telescope capture
(`Scenario::Telescope`, 157 MB, 10 threads):

| codec | layout | archive | flow index | one-off `host` query |
|---|---|---:|---:|---:|
| zstd 12 | full index (default) | 48.26 MB | 22.97 MB | 0.17 s |
| zstd 15 | IPs dropped (`--profile telescope`) | 48.35 MB | 9.62 MB | 0.18 s |
| xz 6 | full index (`--profile archive`) | 46.47 MB | 21.59 MB | 0.96 s |
| xz 6 | IPs dropped | 46.58 MB | 9.09 MB | 0.64 s |

With zstd the large index decodes quickly, so dropping the IPs mainly
shrinks what a query has to read and hold in memory; with xz it also makes
queries a third faster.

### `--strip-tls` (lossy)

TCP flows whose stream starts with a TLS handshake record are reassembled by
sequence number, which handles reordering and retransmissions. The bodies of
`application_data` records are zeroed, and packets that end in application
data are truncated: caplen shrinks and origlen is kept, just like a snaplen
cut. Handshake, alert and ChangeCipherSpec records stay intact.

Caveats:
- TLS 1.3 sends its encrypted handshake messages as application data, so they
  are removed too.
- QUIC is not handled.
- Data after a capture gap can't be classified, so it is kept.

## Benchmarks

`pzip bench` runs a matrix of strategies over the same container code, so any
size difference comes only from the technique that was toggled. Every
variant runs with every codec given by `--codec` (default `xz:6,zstd:12`),
and is compared with that codec on the raw pcap:

| variant | sort | columns | delta | csum | local meta | index | blocks |
|---|---|---|---|---|---|---|---|
| `plain` | the codec alone on the whole pcap (baseline for that codec) |||||||
| `sort` | ✓ | | | | | | 1 |
| `sort+columns` | ✓ | ✓ | | | | | 1 |
| `sort+columns+delta` | ✓ | ✓ | ✓ | | | | 1 |
| `sort+columns+delta+csum` | ✓ | ✓ | ✓ | ✓ | | | 1 |
| `sort+columns+delta+csum+local` | ✓ | ✓ | ✓ | ✓ | ✓ | | 1 |
| `no-sort+columns+delta+csum` | | ✓ | ✓ | ✓ | | | 1 |
| `indexed@single` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | 1 |
| `indexed@<size>` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | `--block-sizes` |
| `indexed@<size>/no-dedup`, `/order-services`, `/index-ports` | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | `--block-sizes` |
| `telescope@<size>` | `Strategy::telescope()` |||||| `--block-sizes` |
| `indexed@single/no-flow-ctx`, `/header-rows`, `/groups` | ablations of single v5 transforms |||||| 1 |
| `indexed@single/delta-v5`, `/delta-no-<name>` | the v5 predictions only, and every v6 prediction left out on its own (`--delta-coding`) |||||| 1 |

Head-to-head evaluations against gzip and xz on real captures, with charts, are
in [bench/eval/](bench/eval/README.md). On FIRST 2015 forensics captures (4.38
GB), pzip is 2–3% smaller than `xz -9`, 1.6× faster to compress and 3× faster to
decompress. On header-heavy tap traffic it is 70% smaller than `xz -9` (73% with
`--profile archive`).

All results, dead ends and conclusions are logged in
[bench/EXPERIMENTS.md](bench/EXPERIMENTS.md). Research helpers: `cargo run
--release -p libpzip --example header_entropy -- file.pcap` shows which header
bytes still carry entropy after the transforms.
