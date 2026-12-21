# pzip guide

Using pzip in depth: memory use, the techniques and codecs behind the
archives, the filter language, searching collections of archives, lossy TLS
stripping and the benchmark harness. The byte-level archive format is
specified in [FORMAT.md](FORMAT.md); the README has a high-level overview of
it.

## Memory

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
says what it needs (`--block-size 1M` lowers it). Bounded compression reads
the capture twice, so the input must be a regular file. It is 2–5× slower than
unbounded compression of a capture that fits in memory.

## Techniques and codecs

The byte-level archive format is specified in [FORMAT.md](FORMAT.md),
but we combine several techniques to structure the PCAP data such that
compression algorithms have an easier time finding similar blocks:

1. **Separating Headers and Payloads**: Headers (up to L4), payloads, header
   lengths, timestamps, caplens and origlens each go into their own stream,
   so codecs don't have to compress, for example, HTTP payloads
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
   ids, and so on.

4. **Delta Transforms**: Per flow direction, header fields are stored
   relative to a prediction: the TCP sequence number from the previous one
   plus the bytes sent; the ack as one of the peer's last few segment ends;
   window, IPv4 id and MACs from the previous packet; TSval from the
   previous one; TSecr from the peer's last TSval; SACK blocks relative to
   the ack; IP and UDP lengths from the captured length. In a steady flow
   these fields become runs of zeros.

5. **Checksums**: IPv4, TCP and UDP checksums are recomputed and replaced by
   a code: 0 if valid, 1 for a transmit-offload placeholder, and a
   unique code otherwise, so that the transform stays lossless.

6. **Long-range Dedup**: Because blocks are compressed independently, the
   codec can't see content repeated across them (the same object fetched
   over two connections). Payload chunks (content-defined, ~190 B) that occur
   in two or more blocks move into a shared store, of which a query loads
   only the parts it needs.

7. **Parallelization**: Blocks, and the streams within them, are compressed
   independently, so compression and decompression use all cores (`-j`).

The codec and level come from the profile (`--profile`), and `-c` / `-l`
override them:

| profile | codec | other settings | for |
|---|---|---|---|
| `default` | zstd 12 | | general use: within ~1% of the `archive` profile on the FIRST captures at 15–20× the compression speed |
| `archive` | xz -6 | header streams searched for longer matches (`nice_len` 128) | smallest output when throughput doesn't matter |

| codec | `-l` range | character |
|---|---|---|
| `zstd` | 1–22 | fast, tunable; fastest decompression. `-c zstd` alone means level 19 under the `archive` profile |
| `xz` | 0–9 (6) | smallest output; slowest. 7–9 give the same output as 6, because pzip sizes the dictionary to each stream |

Set `PZIP_TRACE=1` to print per-phase timings and the largest
streams.

## Filter language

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

`port` also matches TCP and UDP packets whose header was cut off by a small
snaplen (68 and 96 bytes are common in older datasets), as long as the 4
bytes of the ports were captured, and IP fragments: the first fragment by
its own ports, later ones by those of their first fragment (same addresses,
protocol and fragment id, nearest in time within 30 s). These are format
options, both on by default: `compress --options partial-l4,frag-flows`.
Leave one out (or pass `--options none`) and port filters miss those
packets, as on archives from older pzip versions; pzip warns about both.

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

## Address lookups and high-cardinality captures

Every archive carries an address filter of all IP addresses in the capture
(a binary fuse filter, stored uncompressed at the start of the directory):
8-bit fingerprints, about 9 bits per address, 0.39% false positives.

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

## `--strip-tls` (lossy)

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

We evaluated pzip head-to-head against gzip and xz on real captures. On
FIRST 2015 forensics captures (4.38 GB), pzip is 2–3% smaller than `xz -9`,
1.6× faster to compress and 3× faster to decompress. On header-heavy tap
traffic it is 70% smaller than `xz -9` (73% with `--profile archive`).

The full results and experiment log are not part of this repository.

To run the comparison on your own captures:

```sh
pzip bench capture.pcap                  # gzip, xz, zstd and pzip head-to-head
pzip bench -t xz:9,zstd:19,pzip:archive capture.pcap
pzip bench --self capture.pcap           # pzip's packet orders and block sizes per codec
```

The head-to-head runs every tool as a command (the installed `gzip`, `xz`
and `zstd`, skipping any that are missing, and pzip itself), file in and file
out, and checks that each output decompresses to the original. It uses one
thread per tool unless you pass `-j`; gzip is always single-threaded.
Process start-up is part of each timing, so speeds are only meaningful on
captures of several megabytes or more.

By default it prints an aligned table, a row as each tool finishes.
`--format tsv` prints tab-separated rows instead (file, tool, input and output
bytes, ratio, and median compression and decompression MB/s), also as each
tool finishes, and `--format json` prints an array of per-capture reports at
the end, with tool versions and best as well as median speeds. Notes go to
stderr. `-o DIR` also writes a JSON report per capture and a TSV of all of
them.

Research helpers: `cargo run --release -p libpzip --example header_entropy --
file.pcap` shows which header bytes still carry entropy after the transforms.
