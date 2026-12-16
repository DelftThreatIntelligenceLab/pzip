---
name: pzip
description: Compress, decompress, inspect and search packet captures with the pzip CLI (.pz archives). Use when a task involves storing pcap files compactly, reading .pz archives, extracting the traffic of a host, port or time window from one or many captures, listing the flows in a capture, or merging captures.
---

# pzip

pzip compresses classic pcap files into `.pz` archives. It groups packets by
flow and predicts header fields before handing them to zstd or xz, so archives
are smaller than `xz -9` and compress much faster. Every archive has a flow
index, so you can list flows, extract only matching traffic, and search many
archives without decompressing them. Decompression is lossless: the original
capture comes back byte for byte (unless it was compressed with `--strip-tls`).

Run `pzip --help` and `pzip <command> --help` for the full options of the
installed version; the filter language is at the end of
`pzip decompress --help`.

## Before you start

- **pzip reads classic pcap only, not pcapng.** Check with `file capture`
  ("pcapng capture file" versus "pcap capture file"), and convert with
  `editcap -F pcap in.pcapng out.pcap` (from Wireshark). When compressing a
  directory, pzip silently leaves pcapng files alone and only counts them as
  "other files".
- **`pzip compress` deletes the original** once it has verified that the archive
  decompresses to an identical copy, like `xz`. Pass `-k` to keep it, and
  always pass `-k` when the user has not said the original may go.
- `--strip-tls` is lossy (TLS application data is dropped); use it only when
  the user asks for it. pzip then keeps the original.
- `pzip decompress` keeps the archive.

## Common tasks

```sh
# compress one capture (writes capture.pcap.pz)
pzip compress -k capture.pcap

# compress every pcap below a directory; -o recreates the tree elsewhere.
# Existing archives are skipped unless -f.
pzip compress -k captures/ -o archive/

# restore a capture (writes capture.pcap next to the archive)
pzip decompress capture.pcap.pz

# extract only matching traffic, as a pcap that Wireshark or tshark can read
pzip decompress capture.pcap.pz -o dns.pcap -f "port 53"

# see what is inside without decompressing packets: layout, then one line per flow
pzip info capture.pcap.pz
pzip info capture.pcap.pz --flows -f "proto udp"

# which archives contain a host? (paths on stdout, one per line)
pzip search -f "host 198.51.100.7" archive/
# ... and all their matching packets, merged in time order into one pcap
pzip search -f "host 198.51.100.7 and time 2015-04-01 .. 2015-04-02" archive/ -o hits.pcap

# combine archives (e.g. a day's hourly captures) into one, in timestamp order
pzip merge a.pz b.pz c.pz -o day.pz
```

To analyse a `.pz` archive with other tools, decompress it (filtered, if only
part of the traffic matters) and run those tools on the resulting pcap.

## Filters (`-f`)

Used by `decompress`, `info` and `search`. Predicates combine with `and`, `or`,
`not` and parentheses:

| predicate | matches |
|---|---|
| `host IP`, `net CIDR`, `port N`, `proto tcp\|udp\|icmp\|icmp6\|N` | flows, either direction |
| `src` / `dst` before `host`, `net`, `port` | single packets by sender or receiver |
| `packets CMP N`, `bytes CMP SIZE` (K, M, G) | flows by size |
| `duration CMP SPAN` (ns, us, ms, s, m, h, d) | flows by first-to-last packet time |
| `start CMP TIME`, `end CMP TIME` | flows by their first or last packet |
| `time CMP TIME`, `time FROM .. TO` | single packets, `FROM <= t < TO` |

`CMP` is `=`, `!=`, `<`, `<=`, `>`, `>=`. Times are UTC (`2015-04-01`,
`2015-04-01T17:30`, `2015-04-01T17:30:05.25Z`) or Unix seconds. Filters
without `time`, `src` or `dst` are answered from the flow index and are the
fastest. The syntax looks like BPF but is not BPF: there is no `tcp port 80`
shorthand; write `proto tcp and port 80`.

## Choosing options

- `--profile default` (zstd 9): the right choice almost always.
- `--profile ht` (zstd 3): fastest, for compressing traffic as it is captured.
- `--profile archive` (xz): smallest, but compresses over 10× slower; for cold storage.
  It also works on `merge`, to recompress existing archives.
- `-j N`: threads; default all cores.
- `-M SIZE` (e.g. `-M 512M`): memory limit for `compress`, `decompress` and
  `merge`; the default is 80% of available memory. Captures that do not fit
  are sorted on disk in `--tmp-dir` (default: next to the output). The
  archive is the same either way.
  Use it on shared or small machines.

## Exit status and output

- 0 on success; 1 on an error, or when `pzip search` matches nothing; 2 on a
  usage error. For `search`, tell "no match" from a failure by standard error:
  errors start with `Error:`.
- Results go to standard output (archive paths for `search`, per-file lines
  `path<TAB>raw -> compressed bytes<TAB>ratio` for directory `compress`);
  progress, notes and summaries go to standard error.
- The output of `info` is a table meant for people; read it, do not rely on
  its exact columns.
