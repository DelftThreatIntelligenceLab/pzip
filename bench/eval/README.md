# Compressing packet captures with flow structure: pzip vs. gzip, xz and zstd

pzip is a lossless pcap compressor. Before handing data to a general-purpose
coder (xz, zstd or deflate), it restructures the capture around flows. It
also stays *searchable*: one host or connection can be extracted without
decompressing the whole archive.

This report covers:
- what a packet capture is actually made of
- which parts pzip shrinks and why
- how it compares with gzip, xz and zstd across their compression levels
- what searchability costs
- how it scales across cores

**TL;DR**
- **Headers are pzip's territory.** Protocol headers shrink about 21–23×
  and pcap record headers 8–22×, on both corpora. Payload decides
  everything else: here it either compresses 850× (filler) or 1.2×
  (encrypted and compressed content).
- **pzip owns the ratio-vs-speed frontier.** Across gzip, xz and zstd at
  every level tested, no plain tool reaches pzip's ratio at any speed pzip
  can run at. Plain zstd only wins where pzip cannot go: compression faster
  than ~0.4–0.8 GB/s, or decompression faster than ~1 GB/s per core.
- **Typical traffic** (FIRST 2015, 4.4 GB of office captures):

  | pzip codec | vs. xz -9 | speed vs. xz -9 |
  |---|---:|---|
  | xz | **−3.3%**, smaller on all 58 captures | — |
  | zstd -9 | **−2.6%**, smaller on all 58 captures | **42× faster** compression, **31× faster** decompression |
  | zstd -3 | −1.8%, smaller on 55 of 58 | **69× faster** compression, **28× faster** decompression |

- **On header-dominated traffic** (the tap captures), pzip is 63% smaller
  than xz.
- **Searchability costs ≈ nothing in size.** Long-range deduplication puts
  blocked archives within 0.1% of a single block. Depending on block size,
  a single-flow query reads 1–41% of the archive.
- **pzip scales across cores.** With xz it reaches 3.6× on 6 threads, where
  `xz -9 -T6` gains nothing on files of this size.
- **`--strip-tls` (lossy) cuts a browsing-heavy capture by 30%.**

---

## 1. How pzip works

| step | what it does | why it helps |
|---|---|---|
| **dissect** | link layer, IP and TCP/UDP are parsed with etherparse's per-layer parsers (only those pzip needs) | flow keys and field offsets for the steps below |
| **sort** | groups packets by bidirectional flow; the original order is rebuilt from a per-packet flow-id column | puts related packets and payload bytes next to each other |
| **columns** | headers, payloads, header lengths, timestamps and lengths go into separate streams | the coder models each kind of data separately instead of switching every packet |
| **delta** | per flow direction: TCP seq relative to its prediction, ack and IPv4 id relative to the previous packet | most of these fields become small constants |
| **checksum** | IPv4/TCP/UDP checksums stored as their rank among predicted values: 0 = valid, 1 = transmit-offload placeholder, otherwise a one-to-one code | a random 16-bit field per packet becomes a constant |
| **blocks + index** | flows are packed into independently compressed ~16 MiB blocks; a flow index records endpoints, counts and times | `-f "host … and port …"` decompresses only matching blocks |
| **dedup** | payload chunks (content-defined, ~190 B) that occur in two or more blocks move into a shared store of small blocks | repeats *across* blocks are stored once, while blocks stay independent |
| **coder** | every stream is compressed with xz (`-c xz`, default), zstd (`-c zstd`) or deflate (`-c deflate`), in parallel | ratio vs. speed (§6) |

Every transform is exactly reversible. Without a filter, decompression
returns the original file byte for byte, including invalid checksums,
truncated packets and trailing garbage.

---

## 2. Setup

### Data

| corpus | captures | size | packets | flows | source |
|---|---:|---:|---:|---:|---|
| **tap** (hpktap3, 2026) | 3 | 300 MB | 0.30 M | 112–136 per capture | client-side tap in front of an HTTP server (not public) |
| **FIRST 2015** (snort rotations) | 58 | 4.38 GB | 9.5 M | 338 k (median 5.6 k per capture) | the public *Hands-on Network Forensics* training set: office traffic |
| **outliers** (subset of FIRST 2015) | 4 | 525 MB | 1.03 M | 61 k | the three captures where blocking hurt (03-06, 03-11, 03-17) plus a typical capture (03-18) as a control |

### Method

- **Codecs:**
  - `gzip` 1.13 / `pigz` 2.8 (parallel gzip)
  - `xz` (XZ Utils 5.8.1)
  - `zstd` 1.5.7
  - pzip at its defaults (16 MiB blocks, dedup on) with `-c xz` (liblzma),
    `-c zstd` (libzstd 1.5.7, the same version as the command-line tool) or
    `-c deflate` (zlib-rs)
- **Build:** release profile, `opt-level = 3`, full LTO, one codegen unit.
- **Verification:** every output in every experiment was decompressed and
  compared byte for byte with its input.
- **Machine:** a 10-core aarch64 VM with 7 GB RAM.
- **Throughput:** total original bytes ÷ total wall time.
  - The corpus runs (§4, §5) ran three captures concurrently, each codec
    single-threaded.
  - The level sweep (§6) and the threading runs (§8) ran every
    configuration alone.
- **Tools:** all in `bench/`, listed under *Reproduce*.

---

## 3. What a capture is made of

`examples/composition.rs` splits every byte of every original capture into
three categories:
- **pcap record headers:** 16 bytes per packet (timestamp and lengths)
- **protocol headers:** Ethernet, IP and TCP/UDP, plus frames pzip cannot
  dissect, which it stores with the headers
- **payload**

The top bar of each pair below shows the result. The bottom bar shows the
same categories in the pzip archive:

![Where the bytes are: original capture vs. pzip archive](composition.svg)

| corpus | protocol headers | payload | record headers | mean packet |
|---|---:|---:|---:|---:|
| tap | 17.0 MB (5.7%) | 278.3 MB (92.8%) | 4.8 MB (1.6%) | 986 B |
| FIRST 2015 | 543.1 MB (12.4%) | 3.68 GB (84.1%) | 152.5 MB (3.5%) | 443 B |

**Both corpora are mostly payload.** What differs is what that payload is.
Payload by service (from the server port):

| corpus | TLS (443) | HTTP (80/8080) | other TCP | UDP |
|---|---:|---:|---:|---:|
| tap | 0.0% | 100.0% | 0.0% | 0.0% |
| FIRST 2015 | 28.1% | 66.7% | 2.7% | 2.4% |

**The tap payload is filler.** In pcap6:
- 98% of the payload bytes are client uploads to port 8080.
- 97% are a single repeated byte: 54,663 packets of 1,340 × `B` and
  12,613 of 1,340 × `A`.
- Only 1,076 distinct payloads occur among 70,924 data packets.

This looks like a load test or a large-body attack against an HTTP server.
The other two captures compress to nearly identical sizes.

**The FIRST payload is the opposite.**
- **TLS records**, which are encrypted.
- **HTTP downloads of already-compressed content:** software updates,
  images, video. The least compressible capture (1.08×) is 99% a single
  156 MB Windows-update download.

---

## 4. Where pzip's gains come from

### Per category

![How much each category shrinks](composition-factors.svg)

| | tap: original → pzip | factor | FIRST 2015: original → pzip | factor |
|---|---:|---:|---:|---:|
| protocol headers | 17.0 MB → 747 KB | **22.7×** | 543.1 MB → 25.8 MB | **21.0×** |
| record headers → timestamps + lengths | 4.8 MB → 214 KB | 22.4× | 152.5 MB → 19.0 MB | 8.0× |
| payload (incl. dedup store) | 278.3 MB → 327 KB | 852× | 3.68 GB → 3.18 GB | 1.2× |
| flow index + flow ids (new) | — → 27 KB | | — → 5.8 MB | |
| **total** | 300.0 MB → 1.31 MB | **228×** | 4.38 GB → 3.23 GB | **1.36×** |

(pzip default codec, xz.)

- **Headers shrink about 21–23× in both corpora.** This is pzip's work, and
  it does not depend on the traffic.
- **Timestamps compress less on FIRST** (8× vs. 22×): its 338 k mostly
  short flows have irregular timing, while the tap holds a few long
  uploads.
- **Payload alone explains why the tap compresses 228× and FIRST 1.36×.**
- **The tap archive is 73% headers and timestamps**, against 7% of the
  original. Once the filler is gone, headers are what is left to pay for,
  and that is where pzip beats the plain tools.

### Per technique

The tap captures show each technique's contribution best, because headers
are what remains there:

![Tap captures: archive size as % of xz as techniques are added](tap-ablation.svg)

| step | % of xz (mean of 3) | marginal |
|---|---:|---:|
| sort by flow | 97.4% | −2.6 pts |
| columns | 67.2% | **−30.2 pts** |
| TCP seq/ack and IPv4 id deltas | 51.9% | −15.3 pts |
| checksum rank coding | 35.1% | **−16.8 pts** |
| + index, one block (searchable) | 35.6% | +0.5 pts |
| … 16M blocks, no dedup | 39.1% | +3.5 pts |
| … **16M blocks + dedup (default)** | **36.8%** | **+1.2 pts** |

**Sorting alone barely matters.** xz's 64 MiB window already finds repeats
across interleaved packets. Sorting is what makes the next steps work.

**Columns are the biggest single win.** In a separate stream, consecutive
headers differ in a handful of bytes, which the coder handles very cheaply.
Mixed in between payloads, every header costs a context switch.

**Checksums were the surprise.**
- After the delta step, headers were still 70% of the archive. A per-byte
  entropy scan
  ([`examples/header_entropy.rs`](../../examples/header_entropy.rs))
  pointed at the checksum fields.
- 69% of the TCP checksums were invalid. Every one of them was the Linux
  `CHECKSUM_PARTIAL` placeholder: the tap sees outgoing packets before the
  NIC fills in the checksum.
- Rank coding turns both the valid checksums and the placeholders into
  constants. A plain XOR with the valid checksum would have saved 9%; rank
  coding saves 33%.

---

## 5. Head to head

### FIRST 2015 (58 captures, 4.38 GB)

![FIRST 2015: total size per codec](first-2015-totals.svg)

| codec | total | ratio | vs. gzip -9 | vs. xz -9 | compress | decompress |
|---|---:|---:|---:|---:|---:|---:|
| gzip -9 | 3.60 GB | 1.22× | — | +7.8% | 28.0 MB/s | 120 MB/s |
| xz -9 | 3.34 GB | 1.31× | −7.2% | — | 2.5 MB/s | 20 MB/s |
| pzip, deflate -6 | 3.31 GB | 1.32× | −7.8% | −0.7% | 71.6 MB/s | 460 MB/s |
| **pzip, zstd -3** | 3.28 GB | 1.34× | −8.9% | −1.8% | **174.6 MB/s** | 562 MB/s |
| **pzip, zstd -9** | 3.25 GB | 1.35× | −9.6% | −2.6% | 105.5 MB/s | **610 MB/s** |
| **pzip, xz -9** | **3.23 GB** | **1.36×** | −10.3% | **−3.3%** | 5.6 MB/s | 73 MB/s |

(Plain zstd was not run on the full corpus; §6 compares it on the tap and
outlier captures. The totals chart shows gzip, xz and pzip with xz.)

- **pzip with xz** is smaller than xz -9 on every capture (−1.6% to −14%,
  median −5.4%) and still faster than xz in both directions.
- **pzip with zstd -9** is smaller than xz -9 on every capture (−2.6% total)
  and within 0.7% of pzip with xz. It compresses 42× and decompresses 31×
  faster than xz -9, and is still 3.8× / 5.1× faster than gzip -9.
- **pzip with zstd -3** is smaller than gzip -9 on every capture and than
  xz -9 on 55 of 58, at 6× gzip's compression speed.
- **pzip with deflate** is smaller than gzip -9 on every capture. It is
  dominated by zstd (§6) and is kept only for compatibility.

![FIRST 2015: pzip (xz) size relative to xz per capture](first-2015-vs-xz.svg)

pzip's lead over xz grows with how compressible a capture is:

| subset | captures | xz ratio | pzip (xz) vs. xz |
|---|---:|---:|---:|
| xz ratio < 1.3 (mostly encrypted / compressed) | 22 | 1.16× | −2.3% |
| xz ratio ≥ 1.3 | 36 | 1.73× | −6.1% |

### Tap (3 captures, 300 MB)

| codec | total | ratio | vs. xz -9 | compress | decompress |
|---|---:|---:|---:|---:|---:|
| gzip -9 | 7.96 MB | 38× | +123% | 149 MB/s | 1,409 MB/s |
| zstd -19 | 4.22 MB | 71× | +18% | 48 MB/s | 6,123 MB/s |
| xz -9 | 3.57 MB | 84× | — | 35 MB/s | 741 MB/s |
| **pzip, zstd -3** | **1.82 MB** | **165×** | −49% | **840 MB/s** | 1,200 MB/s |
| **pzip, zstd -9** | **1.53 MB** | **196×** | −57% | 719 MB/s | 1,240 MB/s |
| **pzip, xz -9** | **1.31 MB** | **228×** | **−63%** | 121 MB/s | 857 MB/s |

(From the level sweep: single-threaded, each configuration run alone.)

Every codec removes the filler. The difference between codecs is the
headers, where pzip's restructuring matters far more than the choice of
coder.

---

## 6. Choosing a codec: ratio vs. speed

`bench/eval_levels.py` ran every codec at several levels, alone and on one
thread, on the tap and outlier captures:

| codec | levels |
|---|---|
| gzip | 1, 6, 9 |
| xz | 1, 6, 9 |
| zstd | 1, 3, 6, 9, 12, 15, 19 |
| pzip with deflate | 1, 6, 9 |
| pzip with xz | 1, 6, 9 |
| pzip with zstd | 1, 3, 6, 9, 12, 15, 19 |

All 182 outputs were verified. The dashed staircase is the **Pareto
frontier**: configurations that no other configuration beats on both ratio
and speed.

![Ratio vs. compression speed, all codecs and levels](pareto-compress.svg)

![Ratio vs. decompression speed, all codecs and levels](pareto-decompress.svg)

Full table: [pareto.md](pareto.md). Key points on the outliers (payload-heavy):

| configuration | ratio | compress MB/s | decompress MB/s | on frontier (compress / decompress) |
|---|---:|---:|---:|:---:|
| pzip, xz -9 | 1.616× | 9.9 | 113 | ★ / · |
| **pzip, zstd -19** | 1.614× | 16.1 | **1,008** | ★ / ★ |
| **pzip, zstd -9** | 1.588× | 233 | 934 | ★ / · |
| **pzip, zstd -3** | 1.573× | 367 | 884 | ★ / · |
| xz -9 | 1.549× | 4.3 | 45 | · / · |
| pzip, deflate -6 | 1.538× | 92 | 629 | · / · |
| zstd -19 | 1.453× | 7.4 | 3,343 | · / ★ |
| zstd -3 | 1.360× | 635 | 4,007 | ★ / · |
| gzip -9 | 1.266× | 61 | 400 | · / · |

What the frontier shows:
- **No gzip or xz configuration is on either frontier, in either corpus.**
  pzip with zstd beats them on both axes.
- **On the compression frontier, pzip covers everything up to ~390 MB/s
  (outliers) or ~840 MB/s (tap).** Plain `zstd -3` / `-1` appear only
  beyond those speeds, at much lower ratios: 1.36× vs. 1.57× on the
  outliers, 56× vs. 165× on the tap.
- **Decompression:** pzip+zstd sits at about 1 GB/s with high ratios.
  Plain zstd decompresses at 3–7 GB/s, at much lower ratios. pzip's
  decoder rebuilds every packet, which costs more than the zstd decoding
  itself (§8).
- **pzip+zstd -19 almost matches pzip+xz -9** (−0.14% ratio on the
  outliers, −4.4% on tap). On payload-heavy data it decompresses about 9×
  faster (1,008 vs. 113 MB/s); on the tap data, where xz decodes the filler
  quickly, only 1.15×. It is the natural default for anything that is read
  again.
- **pzip+deflate is dominated by pzip+zstd at every level.** zstd -3 is
  smaller and faster. Deflate only remains useful where nothing but zlib
  may be linked.

---

## 7. Searchability, blocks and deduplication

A filtered extraction (`pzip decompress -f "host 10.0.0.5 and port 443"`)
decompresses only the blocks that hold matching flows. Every block,
however, restarts the coder's dictionary.

### The problem: repeats across connections

With 16 MiB blocks and no dedup, three FIRST captures lost to xz. The
worst, 2015-03-06, came out **17% larger** than xz. That capture repeats
large content in *different connections*, for example an object fetched
again later. pzip packs whole flows into blocks, so the copies ended up in
different blocks, out of each other's reach.

### The fix: long-range dedup

The payload of every block is cut into content-defined chunks with a gear
rolling hash, ~190 B on average.
- Chunks that occur in **two or more blocks** move into a shared store,
  itself split into 1 MiB blocks. Each block keeps a list of references.
- No block references another data block. A query loads its own blocks
  plus the store blocks they reference.
- Large chunks (~10 KiB) only caught whole repeated objects. Small chunks
  also catch repeated fragments (markup, scripts, embedded headers). The
  full sweep is in [EXPERIMENTS.md](../EXPERIMENTS.md).

| pzip (xz) layout, FIRST 2015 | total | vs. xz | captures worse than xz | compress | decompress |
|---|---:|---:|---:|---:|---:|
| 16M blocks, no dedup | 3.271 GB | −1.98% | 2 | 6.2 MB/s | 83 MB/s |
| **16M blocks + dedup (default)** | **3.226 GB** | **−3.31%** | **0** | 5.6 MB/s | 73 MB/s |
| single block | 3.224 GB | −3.40% | 0 | 3.2 MB/s | 72 MB/s |

![FIRST 2015: size change per capture from turning dedup on](first-2015-no-dedup-compare.svg)

- **What dedup does:** shrinks 03-06 by 19% and 03-17 by 9%, and never
  makes a capture bigger. It costs ~10% of throughput.
- **Default vs. single block:** the blocked default is within 0.09% of a
  single block, and 1.75× faster to compress.

### What a query costs

The table shows one small flow: the share of compressed bytes read, and the
time (`pzip bench`, xz, 4 threads).

| layout | tap: size vs. xz | tap: one flow | outliers: size vs. xz | outliers: one flow |
|---|---:|---:|---:|---:|
| index, single block | −63.9 to −65.2% | 100%, 85–91 ms | −3.0 to −6.0% | 100%, 0.4–1.8 s |
| 16M + dedup (default) | −62.3 to −64.0% | 21–41%, 10–21 ms | −2.6 to −7.2% | 8–29%, 130–240 ms |
| 4M + dedup | −59.7 to −61.2% | 17–28%, 9–10 ms | −2.2 to −6.9% | 2–8%, 43–86 ms |
| 1M + dedup | −52.3 to −54.6% | 12–15%, 5–6 ms | −2.0 to −6.4% | 1–3%, 22–51 ms |
| 4M, *no dedup* | −55.0 to −59.0% | 14–26%, 10–11 ms | **+24.0** to −4.8% | 2–8%, 43–70 ms |

Without dedup, 1–4M blocks lost to plain xz on three of the four outliers,
by up to +26%. With dedup, every block size beats xz everywhere. The cost
is that queries also read the referenced store blocks, for example 19% →
21% of an archive.

---

## 8. Speed and multi-threading

Each configuration ran alone, at 1, 2, 4 and 6 threads, and every output
was verified. The cap is 6 threads because the machine has 7 GB RAM, and
`xz -9 -T8` alone would want 5.8–10 GB.

### xz family (outlier set, 525 MB)

![Outliers: speedup vs. threads](outliers-threads-speedup.svg)

| codec | output (MB) | compress (MB/s), 1 → 6 threads | decompress (MB/s), 1 → 6 threads |
|---|---:|---:|---:|
| `xz -9 -T N` | 339.0 | 4.3 → 4.3 (1.0×) | 44 → 45 (1.0×) |
| `xz -9 -T N --block-size=16MiB` | 365.1 | 8.5 → 28.0 (3.3×) | 42 → 148 (3.5×) |
| **pzip, xz** | **324.8** | **10.0 → 35.7 (3.6×)** | **120 → 332 (2.8×)** |

**Plain `xz -T N` cannot parallelise these files.** xz splits input into
blocks of 3× the dictionary, 192 MiB at `-9`, and every capture here is
smaller than that. With 16 MiB blocks xz scales, but its output grows by
12% compared with pzip: the cross-block redundancy problem from §7, without
dedup to fix it.

### Fast codecs (tap + outliers, 825 MB)

![Codec throughput vs. threads](codecs-threads-throughput.svg)

| codec | outliers: output | compress (MB/s), 1 → 6 threads | decompress (MB/s), 1 → 6 threads |
|---|---:|---:|---:|
| `pigz -6 -p N` | 414.7 MB | 68 → 316 | 401 → 368 |
| `zstd -3 -T N` | 385.9 MB | 545 → 1,810 | 3,143 → 3,343 |
| pzip, deflate -6 | 341.4 MB | 93 → 309 | 694 → 1,089 |
| **pzip, zstd -3** | **333.6 MB** | **224 → 691** | **699 → 1,224** |
| pzip, zstd -9 | 330.6 MB | 200 → 532 | 344 → 799 |
| pzip, zstd -19 | 325.2 MB | 15 → 53 | 734 → 1,400 |

Full tables: [codecs-threads.md](codecs-threads.md).

- **pzip+zstd -3 compresses 2.2× faster than pigz,** with 20% smaller
  output.
- **Plain `zstd -3` is still 2.6× faster than pzip+zstd -3,** at 16%
  larger output. At fast levels the codec is no longer pzip's bottleneck;
  pzip's own per-packet work is (next section).
- **One unreproduced reading:** pzip+zstd -9 decompression in this run (344
  MB/s at 1 thread) is half of what the level sweep measured (934 MB/s)
  under cleaner conditions. Use the sweep figure.

### Parallelising pzip itself

With fast coders, pzip's own code shows. `PZIP_TRACE=1` prints per-phase
timings. Profiling found two problems, plus one experiment:
- **Dedup ran serially.** It now runs in four stages, three of them
  parallel. Identical chunks always fall in the same hash shard, so shards
  can be grouped independently.
- **The per-item lock in the work queue made dissection slower on 6
  threads than on 1.** Workers now claim contiguous chunks of items.
- **Largest-first scheduling of streams and blocks.** The first version
  made things worse: the two largest streams landed on the same thread.
  With heavy items claimed one at a time, it is neutral.

The output is byte-identical to the serial implementation: 17 of 17
archives matched across 1–10 threads and two coders.

| compression at 6 threads | tap, before → after | outliers, before → after |
|---|---:|---:|
| pzip, deflate -6 | 827 → **1,705 MB/s** (2.1×) | 218 → **309 MB/s** (+42%) |
| pzip, xz -9 | 269 → 383 MB/s (+42%) | 30.4 → 35.7 MB/s (+17%) |

**Also:**
- A single 62 MB flow had serialised one capture's compression. Blocks are
  now also cut inside flows larger than the block size.
- Dissection moved to etherparse's per-layer parsers. It costs 30 ns per
  packet, as fast as the earlier hand-written parser, and produced
  identical archives on all 9.8 M packets.

**What limits speed now:**
- **Block granularity:** about 10 large payload streams per 160 MB capture.
- **Per-packet work at fast levels:** parsing, dissection and dedup when
  compressing; rebuilding every packet as its own allocation when
  decompressing.

---

## 9. Lossy mode: dropping TLS application data

`--strip-tls` reassembles each TCP direction and walks the TLS record
layer.
- **Kept:** record headers, handshake, alert and ChangeCipherSpec records.
- **Zeroed:** application-data bodies.
- **Truncated:** packets that end in application data (caplen shrinks,
  origlen is kept).

| capture | lossless | `--strip-tls` | change | TLS flows | app data removed |
|---|---:|---:|---:|---:|---:|
| 2015-03-17 (browsing) | 88.35 MB | **61.49 MB** | **−30.4%** | 1,297 | 23.4 MB |
| 2015-03-09 (one big HTTP download) | 148.10 MB | 147.82 MB | −0.2% | 12 | 0.17 MB |

TLS is 28% of FIRST's payload, and §3 showed payload is what limits the
ratio. Strip-tls is therefore the one setting that moves the needle on
modern traffic. Non-TLS bulk transfers would need a different lossy policy,
such as a per-flow payload cap.

---

## 10. Conclusions

1. **Captures are mostly payload. Payload decides the ratio, headers decide
   the margin.** pzip shrinks headers ~22× regardless of traffic. When the
   payload compresses well, headers dominate what is left and pzip wins big
   (−63% vs. xz). When the payload is encrypted, the margin is small
   (−3.3%) but consistent.
2. **Restructuring matters more than the coder.** Across 26 configurations,
   pzip configurations make up almost the entire Pareto frontier, and no
   gzip or xz setting is on it.
3. **zstd is pzip's best coder for most uses.** At -19 it nearly matches xz
   and, on payload-heavy data, decompresses 9× faster; at -3 to -9 it
   compresses at hundreds of MB/s per core.
4. **Searchability is nearly free.** Dedup removed the data-dependent cost
   of blocks.
5. **pzip scales with cores; `xz -9` does not.** At fast levels the next
   gains are in pzip's own per-packet work.

**Profiles:**

| profile | settings | for |
|---|---|---|
| **smallest** (current default) | `-c xz -l 9` | cold storage; the last 0.1–4% |
| **default candidate** | `-c zstd -l 19` | read-mostly archives: −0.1% to −4% of *smallest*'s ratio, up to 9× faster to decompress |
| **fast** | `-c zstd -l 3` (or `-l 9`) | ingest: 0.2–0.4 GB/s per core, still smaller than xz -9 on payload-heavy data |
| **query** | any of the above + `-b 4M` (or `1M`) | forensic triage: one flow reads 1–8% of the archive (FIRST) |
| **lossy-tls** | any of the above + `--strip-tls` | when TLS content is not needed: −30% on browsing traffic |

The single-block "archive" profile from earlier drafts is gone. It is 0.1%
smaller than the default, compresses 1.75× slower and cannot be searched.
Deflate is no longer recommended for any profile.

### Threats to validity

- **The tap payload is synthetic-looking filler.** Its 228× ratio says
  little about real traffic; its header numbers do. The checksum gain also
  depends on the capture point (transmit offload).
- **FIRST 2015 is from 2015.** Current traffic is more TLS/QUIC-heavy,
  which would shrink lossless gains further and make strip-tls more
  valuable. QUIC is not handled.
- **Tuning data:** dedup's chunk size was tuned on the outliers plus one
  control capture. The full-corpus runs show it never hurts.
- **Timings** come from one VM. Ratios are deterministic; throughput
  numbers are indicative. Corpus runs (three concurrent jobs), the level
  sweep and the threading runs (each alone) are not directly comparable
  with each other.

---

## Reproduce

```sh
cargo build --release
# FIRST-2015_Hands-on_Network_Forensics_PCAP.zip and the tap captures go into bench/data/ (gitignored)
bench/prepare-corpus.sh   # unpacks the tap captures into bench/corpus
Z=bench/data/FIRST-2015_Hands-on_Network_Forensics_PCAP.zip; P=target/release/pzip; E=bench/eval
mkdir -p bench/corpus/first-2015-outliers
for f in 03-06_snort.log.1425600057 03-11_snort.log.1426032013 03-17_snort.log.1426550408 03-18_snort.log.1426636809; do
  ln -f bench/corpus/first-2015/2015-$f bench/corpus/first-2015-outliers/; done
SUB="bench/corpus/hpktap3-* bench/corpus/first-2015-outliers/*"

# corpus runs (§4, §5, §7)
bench/eval_codecs.py --pzip $P --extract-dir bench/corpus/first-2015 -o $E/first-2015.csv $Z
for v in "single-block:-b 0" "no-dedup:--no-dedup" "deflate:-c deflate -l 6" "zstd3:-c zstd -l 3" "zstd9:-c zstd -l 9"; do
  bench/eval_codecs.py --pzip $P --extract-dir bench/corpus/first-2015 --pzip-args="${v#*:}" \
      --reuse $E/first-2015.csv -o $E/first-2015-${v%%:*}.csv $Z
done
bench/plot_eval.py $E/first-2015.csv --title "FIRST 2015 forensics captures"
bench/plot_eval.py $E/first-2015-no-dedup.csv --title "FIRST 2015, pzip without dedup" \
    --compare $E/first-2015.csv --labels "no dedup,dedup" \
    --compare-title "FIRST 2015: pzip size change from turning dedup on"

# composition (§3, §4)
bench/eval_codecs.py --pzip $P -o $E/tap.csv bench/corpus/hpktap3-*
cargo run --release --example composition -- bench/corpus/hpktap3-* bench/corpus/first-2015/* > $E/composition.csv
bench/plot_composition.py --composition $E/composition.csv -o $E/composition \
    --corpus "Tap captures=hpktap:$E/tap.csv" --corpus "FIRST 2015=2015:$E/first-2015.csv"

# level sweep and Pareto frontier (§5, §6)
bench/eval_levels.py --pzip $P -o $E/levels.csv $SUB
bench/plot_pareto.py $E/levels.csv --group "Tap captures=hpktap" --group "FIRST outliers=2015" -o $E/pareto

# threading (§8) and technique ablation / query costs (§4, §7)
bench/eval_threads.py --pzip $P -t 1,2,4,6 -c xz,xz-16M,pzip -o $E/outliers-threads.csv bench/corpus/first-2015-outliers/*
bench/plot_threads.py $E/outliers-threads.csv --title "FIRST 2015 outliers"
bench/eval_threads.py --pzip $P -t 1,2,4,6 -c pigz6,zstd3,zstd19,pzip-deflate6,pzip-zstd3,pzip-zstd9,pzip-zstd19,pzip \
    -o $E/codecs-threads.csv $SUB
bench/plot_threads.py $E/codecs-threads.csv --title "pzip codecs vs gzip and zstd" --series pigz6,zstd3,pzip-zstd3,pzip \
    --metric both --group tap=hpktap --group "FIRST outliers=2015"
$P bench --runs 1 -j 4 --block-sizes 1M,4M,16M --out bench/results/run5 $SUB
bench/plot_ablation.py --title "Tap captures: what each technique contributes" \
    -o $E/tap-ablation bench/results/run5/*hpktap*.json

bench/render_pdf.sh       # this report -> README.pdf
```

### Data

| file | contents |
|---|---|
| [composition.csv](composition.csv), [composition.md](composition.md) | original bytes per category and payload by service, per capture |
| [first-2015.csv](first-2015.csv), [tap.csv](tap.csv) | per capture: gzip, xz and pzip (default) sizes and timings, plus pzip section sizes |
| [first-2015-zstd3.csv](first-2015-zstd3.csv), [first-2015-zstd9.csv](first-2015-zstd9.csv), [first-2015-deflate.csv](first-2015-deflate.csv), [tap-deflate.csv](tap-deflate.csv) | the same with other pzip codecs |
| [first-2015-no-dedup.csv](first-2015-no-dedup.csv), [first-2015-single-block.csv](first-2015-single-block.csv) | pzip `--no-dedup` / `-b 0` |
| [levels.csv](levels.csv), [pareto.md](pareto.md) | level sweep: every codec and level, per capture; frontier tables |
| [outliers-threads.csv](outliers-threads.csv), [codecs-threads.csv](codecs-threads.csv) | threading sweeps: time, size and peak memory per codec, thread count and capture ([deflate before](deflate-threads-before.csv) the parallelisation work) |
| [tap-ablation.csv](tap-ablation.csv), [strip-tls.csv](strip-tls.csv) | technique ablation; lossless vs. `--strip-tls` |
| [../EXPERIMENTS.md](../EXPERIMENTS.md) | the lab notebook: every run, dead end and design decision, in order |
