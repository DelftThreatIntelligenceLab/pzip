# The `.pz` archive format, version 7

This document specifies the byte-level layout of a pzip archive and the
transforms needed to turn it back into the original pcap. It is written for
someone implementing a reader, or reviewing the writer, without reading the
Rust source.

Version 7 is the first final version of the format: every technique that
earlier versions made optional is now always applied, and the head records
only what still varies between archives (§2). The choices come from
our benchmark experiments; the `pre-v7` tag in the repository holds the last
version with every option, for comparing them.

Conventions:
- **u8 / u16 / u32 / u64:** unsigned integers. The byte order is given
  wherever it matters: the container uses little-endian, packet fields are
  big-endian (network order).
- **uvarint:** unsigned LEB128. 7 bits per byte, least significant group
  first, high bit set on every byte except the last. At most 10 bytes
  (64 bits).
- **ivarint:** a signed value `v` zigzag-mapped to `(v << 1) ^ (v >> 63)`
  and stored as a uvarint.
- **"must"** marks a rule a reader relies on. Everything marked *encoder
  choice* may differ between writers without affecting readers.

Contents:
1. [Overview](#1-overview)
2. [Container](#2-container)
3. [Directory](#3-directory)
4. [Stream encodings](#4-stream-encodings)
5. [Packet order and blocks](#5-packet-order-and-blocks)
6. [Per-block streams](#6-per-block-streams)
7. [Per-packet transforms](#7-per-packet-transforms)
8. [Dissection](#8-dissection)
9. [Decoding algorithm](#9-decoding-algorithm)
10. [Domain knowledge behind the format](#10-domain-knowledge-behind-the-format)
11. [Version history](#11-version-history)

---

## 1. Overview

A pcap is a 24-byte global header followed by records. Each record is a
16-byte header (timestamp seconds, timestamp fraction, captured length,
original length) followed by the captured bytes.

pzip:
- groups packets by flow
- splits every packet into a **header** part (link + IP + TCP/UDP headers)
  and a **payload** part
- rewrites a few predictable header fields
- stores headers, payloads and per-packet metadata in separate
  **streams**, cut into independently compressed **blocks**

A directory at the end of the file locates every stream, so a reader can
decompress only the blocks it needs.

```text
offset 0
┌────────────────────────────────────────────────┐
│ head: "PZIP", version, flags, pcap header      │ 31 bytes
├────────────────────────────────────────────────┤
│ compressed streams, back to back:              │
│   3 global streams                             │
│   per block: 4 or 5 streams                    │
│   dedup store blocks                           │
├────────────────────────────────────────────────┤
│ directory (uvarints, uncompressed)             │
├────────────────────────────────────────────────┤
│ footer: directory offset (u64 LE), "PZIP"      │ 12 bytes
└────────────────────────────────────────────────┘
```

---

## 2. Container

### Head (31 bytes)

| offset | size | field | value |
|---:|---:|---|---|
| 0 | 4 | magic | `50 5A 49 50` ("PZIP") |
| 4 | 1 | version | `07` |
| 5 | 2 | flags | u16 LE, see below |
| 7 | 24 | pcap global header | copied verbatim from the input |

The pcap global header determines:
- **byte order** of the original records: magic `a1b2c3d4` / `a1b23c4d`,
  read as LE or BE
- **timestamp unit**: µs for `a1b2c3d4`, ns for `a1b23c4d`
- **link type**: the u32 at offset 20, masked with `0x0FFFFFFF`

Readers must reject any version other than 7.

### Flags (u16, little-endian)

| bit | value | name | meaning |
|---:|---:|---|---|
| 0 | 0x0001 | `TLS_STRIPPED` | the input was transformed by `--strip-tls` (lossy) before compression; readers decode as usual |
| 1 | 0x0002 | `TS_SPLIT` | timestamps use the split encoding (§4.4) |
| 2 | 0x0004 | `DEDUP` | blocks carry dedup references and payload chunks shared between blocks live in the dedup store (§6.2) |
| 3 | 0x0008 | `SERVICE_ORDER` | flows are stored in service order instead of order of first appearance (§5) |
| 4 | 0x0010 | `HEADER_XZ` | header-side streams are xz streams; otherwise zstd frames |
| 5 | 0x0020 | `PAYLOAD_XZ` | payload-side streams are xz streams; otherwise zstd frames |
| 6 | 0x0040 | `PARTIAL_L4` | unfragmented TCP/UDP packets whose header was truncated (by the snaplen) are keyed with their ports (§8.3); dissection depends on it |
| 7 | 0x0080 | `FRAG_FLOWS` | IP fragments of TCP/UDP datagrams are indexed with the datagram's ports (§8.4); readers decode as usual |

Readers must reject bits 8–15.
Readers from before bits 6 and 7 reject archives that have them, rather
than decoding them wrongly.

Every archive of this version has: packets grouped by flow (§5), a flow
index and per-packet flow ids (§4.1, §4.2), separate header, payload and
metadata streams per block (§6), header rows as field columns (§6.3), and
all transforms of §7. Earlier versions had a flag for each.

**Codecs.** Each stream belongs to one side, which decides its codec:
- **header side:** the global streams (flow ids, flow index, dedup chunk
  lengths), and every block's header lengths, headers, metadata and dedup
  references;
- **payload side:** every block's payloads and the dedup store blocks.

A side's stream is an **.xz stream** (XZ container, LZMA2) if its flag is
set, else a **zstd frame** (RFC 8878).

*Encoder choices for the codecs:*
- **xz:** CRC32 check; the LZMA2 preset from the level; dictionary size
  `max(4096, raw length)` rounded up to a power of two, at most 64 MiB,
  at every level (so presets 7–9, which differ from 6 only in dictionary
  size, give the same output as 6). The `archive` profile codes header
  streams with `nice_len` 128 instead of the preset's.
- **zstd:** the level; content size recorded in the frame.
- **profiles:** `default` zstd 9 on both sides; `ht` zstd 3 on both sides;
  `archive` xz -6 on both sides.

Readers should accept any valid stream of the indicated codec.

### Streams
### Streams

Each stream is identified by a **stream reference**, written in the
directory as three uvarints:

| field | meaning |
|---|---|
| `off` | absolute file offset of the compressed bytes |
| `clen` | compressed length |
| `raw` | decompressed length |

- **Empty streams:** a stream with `raw = 0` has `clen = 0` and no bytes in
  the file.
- **Consistency checks:** readers must check that `off + clen` does not
  exceed the directory offset, and that the decompressed length equals
  `raw`.

*Encoder choice:* streams are written back to back after the head, in this
order:
1. the 3 global streams
2. every block's streams, in block order
3. the dedup store blocks

Readers must not assume any order and must use the offsets.

### Footer (12 bytes)

| offset from end | size | field |
|---:|---:|---|
| −12 | 8 | directory offset, u64 LE |
| −4 | 4 | magic `PZIP` |

The directory runs from its offset to the start of the footer.

---

## 3. Directory

The directory is uncompressed and consists of uvarints and raw bytes, in
this order:

```text
start           uvarint   earliest packet timestamp, file units (0 if no packets)
span            uvarint   latest − earliest packet timestamp
filter_len      uvarint   length of the capture's address filter, 0 = none
filter          bytes     the capture's address filter (§4.5), uncompressed
npackets        uvarint   packets in the original pcap
nflows          uvarint   entries in the flow index (also the flow-id range)
trailer_len     uvarint
trailer         bytes     bytes after the last complete pcap record, verbatim
global[0..3]    3 × stream ref   (off, clen, raw)
nblocks         uvarint
blocks          nblocks × block entry
if DEDUP:
  nstore        uvarint
  store         nstore × store entry
```

The trailer exists because pzip is lossless even for truncated captures.

The time span and the capture's address filter come first, so that a
reader can rule an archive out of a search (an address certainly absent, a
time window outside the capture) without reading anything else: the footer
gives the directory offset, and the filter follows three varints.
Searching many archives this way reads a few kilobytes to megabytes per
file. Timestamps are in file units (`sec × unit + fraction`, §4.2).

### Global streams

| # | content | present when |
|---:|---|---|
| 0 | flow ids, one per packet in original order (§4.1) | always |
| 1 | flow index (§4.2) | always |
| 2 | dedup chunk lengths (§4.3) | `DEDUP` |

A stream that isn't present is empty (`clen = raw = 0`).

### Block entry

```text
first_pos     uvarint   storage position of the block's first packet (§5)
npkts         uvarint   packets in the block
flow_start    uvarint   flow positions that may occur in the block: [flow_start, flow_end)
flow_end      uvarint
streams       k × stream ref
```

`k` is 4, or 5 with `DEDUP`: header lengths, headers, payloads, metadata,
and with `DEDUP` dedup refs (§6).

Block rules:
- **Coverage:** blocks are contiguous in storage order, start at position
  0 and together cover all `npackets` positions.
- **Flow range:** the range holds the *flow positions* (§5) of the block's
  first and last packet and everything in between. A flow's position is
  its flow id, or its service rank with `SERVICE_ORDER`. A flow larger than
  the block size spans consecutive blocks, and then appears in the range of
  each of them.

### Store entry (only with `DEDUP`)

```text
first_chunk   uvarint   first chunk id held by this store block
nchunks       uvarint
stream        stream ref    chunks first_chunk .. first_chunk+nchunks-1, concatenated
```

Store blocks cover the chunk ids `0 .. total-1` in order, without gaps.
*Encoder choice:* about 1 MiB of raw chunk data per store block.

---

## 4. Stream encodings

### 4.1 Flow ids (global stream 0)

Every dissected packet belongs to a **flow**, identified by its canonical
key (§8.3). All packets that cannot be dissected share one extra flow with
no key.

- **Numbering:** flow ids `0 .. nflows-1` are assigned in order of first
  appearance in the original pcap.
- **Coding:** the stream holds `npackets` uvarint codes, one per packet in
  original order, produced by a move-to-front coder with a list of 16
  entries.

```text
state: recent = []   (most recent first, at most 16 ids)
       seen   = 0    (number of distinct ids seen so far)

decode(code):
  if code == 0:            id = seen;                        pos = none
  elif 1 <= code <= 16:    id = recent[code-1];              pos = code-1
  else:                    id = seen - (code - 16);          pos = index of id in recent, or none
                           (code - 16 must be in 1 .. seen)
  if pos is some:  move recent[pos] to the front
  else:            insert id at the front; drop the last entry if there are more than 16
  if id == seen:   seen += 1
  return id
```

The encoder emits code 0 for a new flow (always `id == seen`), the MTF
position + 1 when the id is in `recent`, and `16 + (seen − id)` otherwise.

### 4.2 Flow index (global stream 1)

The flow index has one entry per flow id, stored as **10 sections**:
sections 0–8 hold one field each for all flows in id order, section 9 a
list of exceptions. The stream starts with the byte lengths of sections
0–8 as uvarints. Section 9 is the rest of the stream.

| section | per flow | encoding |
|---:|---|---|
| 0 | family, protocol | `00` for the undissected flow; otherwise `04` or `06` (IPv4/IPv6), plus `0x80` if the flow's first packet was sent by endpoint `b`, followed by the IP protocol number (u8) |
| 1 | initiator address | the address of the endpoint that sent the flow's first packet: 4 or 16 bytes, network order (keyed flows only) |
| 2 | responder address | the other endpoint's address: 4 or 16 bytes |
| 3 | initiator port | u16 BE; 0 for protocols without ports |
| 4 | responder port | u16 BE |
| 5 | packets | uvarint |
| 6 | captured bytes | uvarint: the sum of captured lengths |
| 7 | first timestamp | ivarint: delta from the previous flow's first timestamp (the first flow's is relative to 0) |
| 8 | duration | ivarint: last timestamp − first timestamp |
| 9 | time-range exceptions | see below; usually empty |

- **Endpoints:** the flow key's `(a, port a)` is the lexicographically
  smaller endpoint (§8.3). Sections 1–4 store the endpoints in the roles
  of the flow's first packet instead, so each column holds one kind of
  value (client addresses and ephemeral ports, server addresses and
  service ports): without the `0x80` bit the initiator is `a`, with it
  `b`, and a reader swaps them back.
- **Timestamps:** in file units: `sec × unit + fraction`, with unit 10⁶ or
  10⁹. *First* and *last* are the timestamps of the flow's first and last
  packet in original order. The first timestamp is also the starting point
  of the flow's timestamps in the metadata (§4.4).
- **Earliest and latest time.** A flow's earliest and latest packet
  timestamp are its first and last timestamp, unless the flow is listed in
  section 9. Section 9 lists exactly the flows where they differ (time
  goes backwards inside the flow), in increasing id order:
  ```text
  repeat until the section ends:
    id_gap    uvarint   id = next + id_gap, where next starts at 0 and becomes id + 1
    before    uvarint   earliest = first − before
    after     uvarint   latest   = last + after
  ```
  Filters on flow times (`start`, `end`, `duration`, and `time` when it
  decides which blocks to read) use the earliest and latest time.

### 4.3 Dedup chunk lengths (global stream 2)

One uvarint per chunk id, in id order: the chunk's length in bytes. A
chunk's position inside its store block is the sum of the lengths of the
preceding chunks in that store block.

### 4.4 Metadata: timestamps, captured lengths, original lengths

Each block has one metadata stream with three columns, one value per packet
of the block, in the block's **storage** order:
- **timestamps:**
  - without `TS_SPLIT`: per packet, uvarint `(t − ref) mod 2⁶⁴`, with
    `t = sec × unit + fraction`. `ref` is the timestamp of the previous
    packet of the same flow in this block, or, for the flow's first packet
    in the block, the flow's first timestamp from the flow index (§4.2). A
    reader computes `t = (ref + v) mod 2⁶⁴`. A backwards step in time wraps
    around and costs a 10-byte varint; every other step needs no sign bit.
    (A flow's packets come in one run within a block, §5, so a reader only
    keeps the current flow's previous time.)
  - with `TS_SPLIT`: per packet, ivarint `sec − sec_prev` (`sec_prev`
    starting at 0 in every block) followed by uvarint `fraction`. The
    encoder sets `TS_SPLIT` when any fraction is ≥ unit, which can't be
    represented in `t`.
- **captured lengths:** uvarint caplen per packet.
- **original lengths:** ivarint `orig_len − caplen` per packet (usually 0).

```text
ts_len     uvarint
cap_len    uvarint
ts         ts_len bytes   (the timestamp column)
cap        cap_len bytes  (the captured-length column)
olen       the rest       (the original-length column)
```

### 4.5 Address filter (directory)

The address filter in the directory (§3) answers "might address X occur in
this capture?" with no false negatives, so a search can rule out an archive
without decompressing anything. It lists the two addresses of every flow
key (§8.3); packets without a key contribute none. An archive may have no
filter (`filter_len` 0); a reader then answers from the flow index.

The filter is a binary fuse filter (Graf & Lemire, *Binary Fuse Filters:
Fast and Smaller Than Xor Filters*, 2022), 3-wise, with `b`-bit
fingerprints:

```text
b        u8        fingerprint bits, 1–16
seed     uvarint
seglog   u8        segment length L = 2^seglog, at most 2^24
S        uvarint   segment count; 0 = an empty set (contains nothing)
F        ⌈(S + 2) × L × b / 8⌉ bytes of fingerprints; fingerprint i is the
                   b-bit value at bit offset i × b, least significant bit first
```

**Lookup of an address.** The address is hashed as one family byte (`04`
or `06`) followed by its 4 or 16 bytes. All arithmetic is mod 2⁶⁴:

```text
fnv  = FNV-1a 64 of those bytes (offset basis 0xcbf29ce484222325, prime 0x100000001b3)
mix(z): z += 0x9e3779b97f4a7c15
        z = (z ^ (z >> 30)) × 0xbf58476d1ce4e5b9
        z = (z ^ (z >> 27)) × 0x94d049bb133111eb
        return z ^ (z >> 31)
h  = mix(mix(fnv) + seed)
p0 = ⌊h × (S × L) / 2⁶⁴⌋                    (high 64 bits of the 128-bit product)
p1 = (p0 + L) XOR ((h >> 18) AND (L − 1))
p2 = (p0 + 2L) XOR (h AND (L − 1))
fp = (h XOR (h >> 32)) AND (2^b − 1)
```

The address may occur if `fp = F[p0] XOR F[p1] XOR F[p2]`, and certainly
does not otherwise. Example: `10.0.0.1` gives `mix(fnv)` =
`0x6ad5aaee24072ce0`. A filter of n addresses gives false positives at
rate about 2⁻ᵇ.

*Encoder choices.* The reference construction: for n distinct addresses,
seglog = ⌊ln n / ln 3.33 + 2.25⌋ (at most 18), capacity =
round(n × max(1.125, 0.875 + 0.25 × ln 10⁶ / ln n)), S = max(1,
⌈capacity / L⌉ − 2); peel the 3-hypergraph, retrying with seed + 1 (and
after every 8 failures one more segment) until it peels. This takes about
1.125 × b bits per address for large n.

*Encoder choice, size.* pzip builds the filter with b = 16 and keeps the
widest b from 16 down to 4 whose encoded filter is at most 0.1% of the
archive written before the directory; if not even b = 4 fits (6.25% false
positives), the archive has no filter. Keeping each slot's low `b'` bits of
a b-bit filter gives exactly the filter the construction builds with `b'`:
seeds, segments and peeling don't depend on b, and the slots are XORs of
fingerprints.

---

## 5. Packet order and blocks

**Storage order.** Packets are stored in blocks in *storage order*: sorted
by the position `pos(f)` of their flow, ties kept in original order, so
storage order is a stable counting sort of the flow-id column:
```text
start[p]  = number of packets whose flow position is < p
for i in 0 .. npackets-1 (original order):
    order[start[pos(fid[i])]++] = i
```
- **Without `SERVICE_ORDER`,** `pos(f) = f`: flows in order of first
  appearance.
- **With `SERVICE_ORDER`,** `pos(f)` is the flow's *service rank*: its
  index after sorting all flow ids by this key, which a reader computes
  from the flow index (§4.2):
  1. undissected flow (no key) last;
  2. IP protocol;
  3. service port: `port b` if `port b < port a`, else `port a`;
  4. IP version (IPv4 first);
  5. the address of the endpoint with that port, as 16 bytes (IPv4 in
     the first 4, the rest zero), compared bytewise;
  6. flow id.

  Flows of the same service (all DNS, all HTTP to one server) are then
  stored next to each other. Nothing extra is stored.

*Encoder choice, block cutting.* Packets are walked in storage order,
accumulating `caplen + 16` per packet. A block is closed before a new flow
when that flow would push the block past the block size (default 16 MiB),
and also closed inside a flow once the block reaches the block size. Block
size 0 means a single block.

---

## 6. Per-block streams

### 6.1 Streams

| stream | content |
|---|---|
| header lengths | per packet, in storage order: uvarint `h`, the length of the header part (`hdr_len` from §8, at most caplen) |
| headers | the first `h` bytes of every packet, **after** the transforms in §7, rearranged as in §6.3 |
| payloads | the remaining `caplen − h` bytes of every packet, concatenated in storage order. With `DEDUP` this is the *stripped* payload stream (§6.2). The transforms never touch payload bytes |
| metadata | §4.4 |
| dedup refs | §6.2 (only with `DEDUP`) |

A packet's caplen comes from the metadata.

### 6.2 Dedup

The payload stream of a block is the concatenation of its packets' payload
parts. With `DEDUP`, byte ranges ("chunks") of this stream that also occur
in another block are removed from it and stored once in the dedup store.
The block's **refs** stream records where they go:

```text
if the stream is empty: no references
else:
  count       uvarint
  repeat count times:
    gap       uvarint   stripped bytes to copy before this chunk
    id_delta  ivarint   id = prev + 1 + id_delta  (prev starts at -1)
```

**Rebuilding the payload stream:**

```text
pos = 0; out = []
for each (gap, id):
    out += stripped[pos .. pos+gap];  pos += gap
    out += chunk(id)                  (from the store block holding id, §3)
out += stripped[pos ..]
```

*Encoder choice, chunking.* Readers never re-chunk.
- Chunks are content-defined: gear rolling hash, minimum 64 B, cut where
  the low 7 hash bits are 0 (about 190 B on average), maximum 64 KiB.
- Identical chunks are verified byte for byte.
- A chunk is moved to the store if it occurs in two or more distinct
  blocks. Chunk ids are numbered in order of first occurrence.

---

### 6.3 Header stream layout

A block's header stream holds the *rows* (each packet's first `h` bytes,
in storage order) in a different order. A reader decodes the whole header-length stream first,
then undoes the reordering.

**Groups.** The packets of the block are grouped by header length `h`.
Groups are ordered by the first appearance of their length in the
header-length stream; within a group, packets keep storage order.

```text
mode        u8        0 = grouped rows, 1 = field columns; anything else is invalid
if mode 1, per group in group order:
  nfields   uvarint
  widths    nfields × uvarint, summing to the group's header length
bytes       the rows' bytes, in the order below
```

- **Mode 0, grouped rows:** for each group, the rows of its packets, one
  after the other.
- **Mode 1, field columns:** for each group, for each field `j` (with
  offset `o_j` = sum of the widths before it), bytes `o_j .. o_j + width_j`
  of every row in the group, packet after packet; then the next field.

The byte count after the prefix must equal the sum of the header lengths.
A group of length 0 has 0 fields.

*Encoder choices.* The field widths of a group come from the dissection of
the group's first packet: destination MAC, source MAC, the link header up
to IP, every IPv4/IPv6 header field, IP options as one field, every TCP or
UDP header field, TCP options with the timestamps option's TSval and TSecr
as separate fields. pzip writes mode 1, and mode 0 only for an empty header
stream. Readers accept either mode in any block.

## 7. Per-packet transforms

Three in-place, fixed-width transforms make header fields predictable.
They operate on a packet's captured bytes using the offsets from dissection
(§8). Dissection never reads the bytes they modify for anything but the
flow key, with one exception that dissection reads the same way before and
after (the length fields of §7.2 step 0), so the decoder can dissect a
transformed packet and get the same offsets. The address transform (§7.3)
changes the key; the decoder replaces it with the key from the flow index.

**Order of application:**
- **Encode:** checksum transform, then delta transform, then address
  transform (§7.3). All three use the dissection of the original packet.
- **Decode:** dissect the stored packet; inverse address transform (§7.3),
  which also yields the real flow key and direction; inverse delta
  transform (§7.2); inverse checksum transform (§7.1). The last two use the
  dissection with the real key and direction.

No transform applies to a packet without a flow key (§8).

### 7.1 Checksum rank coding

Each checksum field is replaced by its *rank* among predicted values.

**Predicted values.** Let `sum` be the RFC 1071 ones'-complement sum of
16-bit big-endian words (an odd trailing byte is padded with a zero byte on
the right), and `fold(x)` the ones'-complement of `sum` after folding carries
into 16 bits.

| field | applies when | offset | predicted values, in order |
|---|---|---|---|
| IPv4 header checksum | IPv4 | IPv4 header start + 10 | `[ fold(IPv4 header with the field counted as 0) ]` |
| TCP / UDP checksum | the whole L4 segment (as declared by the IP header) was captured | L4 start + 16 (TCP) / + 6 (UDP) | `[ full, partial ]` |

For TCP/UDP:
- `pseudo` = `sum` of source address, destination address, `0x00` +
  protocol, and the L4 segment length as 16-bit words. Source and
  destination follow the packet's direction (§8.3).
- `full` = `fold(pseudo + sum(segment with the field counted as 0))`: the
  correct checksum.
- `partial` = `~fold(pseudo)`: the folded pseudo-header sum. This is what
  Linux leaves in the field for transmit checksum offload.

**Rank code.** A bijection on u16 (for the acks of §7.2, the same
definition on u32) that maps the distinct predicted values
`u[0..k]` (duplicates removed, order kept) to `0..k-1`, and every other
value to the remaining codes in increasing order:

```text
encode(v): if v == u[j]: return j
           return v - |{ c in u : c < v }| + k
decode(x): if x < k: return u[x]
           v = x - k
           for c in sorted(u): if c <= v: v += 1
           return v
```

Valid checksums become 0 and offload placeholders become 1. Any other
value, including corrupt or truncated checksums, round-trips exactly.

### 7.2 Delta coding

**State.** Kept per flow key and direction, and reset at the start of every
block, so each block decodes independently. For a packet in direction `d`,
`st` is the state of `d` and `peer` that of the other direction:
- `tcp`: whether this direction has coded a TCP segment, initially false
- `next_seq`: u32, initially 0
- `ends`: list of up to 4 u32, most recent first, initially empty
- `ack`: u32, initially 0
- `win`: u16, initially 0
- `ipid`: u16, initially 0
- `tsval`, `tsecr`: u32 or *none*, initially none
- `mac`: 12 bytes or *none*, initially none

A flow's packets come in one run within a block (§5), so a reader only
keeps the state of the current flow: when a packet's key differs from the
previous keyed packet's, the state of every other flow is dropped.

Below, "store `x − p`" means: replace the big-endian field `x` by
`x − p` (wrapping), then update the state with the original `x`.
Decoding adds instead of subtracting and updates the state with the
restored value. Each step applies only if the field's bytes were captured
(offset + width ≤ caplen).

**Per packet, in storage order:**
0. **Length fields.** `swap(o, L)`: if the u16 at `o` equals `L`, store 0;
   if it is 0, store `L`; otherwise leave it. Skip if `L` > 65535 or the
   field was not captured. Applying it twice restores the field, so the
   decoder does the same. The lax IP parser reads 0 as "the captured
   length" (§8.2), and dissection does not use the UDP length (§8.3), so
   the swap never changes the dissection.
   - IPv4: `swap(IPv4 header start + 2, caplen − IPv4 header start)`;
     IPv6: `swap(IPv6 header start + 4, caplen − IPv6 header start − 40)`.
   - UDP (no `tcp`, protocol 17, `port_off` present, not a partial
     header (§8.3), and the L4 payload end ≥ `port_off` + 8):
     `swap(port_off + 4, L4 payload end − port_off)`, the payload end
     being the end of the IP payload (§8.3).
1. **MAC addresses** (`mac_off`, 12 bytes: destination, then source):
   the prediction `p` is `st.mac`; else `peer.mac` with its two 6-byte
   halves swapped; else 12 zero bytes. Store `bytes XOR p`; then `st.mac`
   = the original 12 bytes.
2. **IPv4 identification** (`ipid_off`): store `id − ipid`.
3. **TCP** (if the 8 bytes from `seq_off` were captured; otherwise stop
   here):
   - **sequence number:** the prediction is `st.next_seq` if `st.tcp`,
     else `peer.ack` if `peer.tcp`, else 0. Store `seq − prediction`; then
     `next_seq = seq + payload_len + SYN + FIN`, where `payload_len` is the
     L4 payload length declared by the IP header (§8.2) and SYN/FIN are 1
     if the flag is set in the TCP flags byte (header offset 13). If
     `st.ends` is empty or its first entry differs from `next_seq`, insert
     `next_seq` at its front and keep at most 4 entries.
   - **acknowledgement number:** the candidates are `e − st.ack` for each
     `e` in `peer.ends`, in order. Store `rank(ack − st.ack)` with the rank
     code of §7.1 on u32; then `st.ack` = the original ack.
   - set `st.tcp = true`.
   - **window** (if the 2 bytes at `seq_off` + 10 were captured): store
     `window − st.win`.
4. **TCP timestamps option** (`ts_off`, 8 bytes: TSval, then TSecr):
   - **TSval:** the prediction is `st.tsval`; without it `peer.tsecr`, else
     0. Store `TSval − prediction`; then `st.tsval` = TSval.
   - **TSecr:** the prediction is `peer.tsval`, else `st.tsecr`, else 0.
     Store `TSecr − prediction`.
5. **TCP SACK option** (`sack_off`, `n` blocks of 8 bytes: left edge,
   then right edge): for each block whose 8 bytes were captured, in order,
   store `left − st.ack` (the ack as updated in step 3), then
   `right − left`.

A peer echoes the most recent TSval it received, so TSecr usually codes
to 0; TSval ticks with the sender's clock, so it codes to the ticks since
the direction's previous packet.

### 7.3 Addresses and ports

The flow index already holds both endpoints of every flow, so a packet's
addresses and ports follow from its flow id and direction. For a packet
with a flow key, with `w` = 4 (IPv4) or 16 (IPv6) and `addr_off` and
`port_off` from §8.3:
- **Encode:** set the `2w` address bytes at `addr_off` (source, then
  destination) to zero, then set the first one to the direction (0 or 1).
  If `port_off` is present and its 4 bytes were captured, set the source
  and destination ports to zero.
- **Decode:** `dir` = the byte at `addr_off`; it must be 0 or 1. Take the
  key of the packet's flow (`fid[i]`) from the flow index; its IP version
  and protocol must match the dissected packet's. Write back the source
  endpoint (`a`, port `a` if `dir` = 0, else `b`, port `b`) and the
  destination endpoint (the other one). The packet's flow key is that key
  and its direction `dir`; but if the packet has no `port_off` and the
  key's protocol is TCP or UDP, its ports are set to 0. (With
  `FRAG_FLOWS`, a fragment's flow has its datagram's ports, while the
  encoder's per-flow state (§7.2) used the packet's own key, with ports 0.
  Without it such keys have ports 0 anyway.)

---

## 8. Dissection

Dissection must be identical on encode and decode, so it is part of the
format. The reference implementation uses etherparse 0.21's per-layer
parsers. Its rules:

### 8.1 Link layer → IP bytes

| link type | IP bytes start | condition |
|---|---|---|
| 1 (Ethernet) | after the 14-byte Ethernet II header, and up to 3 VLAN tags (ether types 0x8100, 0x88A8, 0x9100, 4 bytes each) | final ether type 0x0800 or 0x86DD |
| 101, 228, 229 (raw IP) | offset 0 | – |
| 0, 108 (BSD loopback) | offset 4 | – |
| 113 (Linux SLL) | offset 16 | ether type at offset 14 is 0x0800 or 0x86DD |
| 276 (Linux SLL2) | offset 20 | ether type at offset 0 is 0x0800 or 0x86DD |
| anything else | – | undissectable |

### 8.2 IP

IP is parsed in etherparse's *lax* mode:
- **Version:** IPv4 or IPv6 is chosen by the version nibble, not the ether
  type.
- **Extension headers:** IPv6 extension headers and IPv4 AH are skipped.
- **Length fallback:** if the IPv4 total length or IPv6 payload length is
  0, too small or larger than the captured bytes, the captured length is
  used instead (this covers TSO captures).

Definitions:
- **IP payload:** the bytes after all IP headers, clipped to the declared
  length.
- **`declared`:**
  - IPv4: `total_length − (L4 offset − IPv4 header start)` when
    `total_length` is at least the header length; otherwise the captured
    IP payload length.
  - IPv6: `payload_length − extension header bytes` when `payload_length`
    > 0; otherwise the captured IP payload length.
- **Fragments:** an IPv4 packet with the more-fragments flag or a nonzero
  fragment offset, or an IPv6 packet with a fragment header that has
  either, carries a fragmented IP payload. Its fragment offset and id
  (IPv4 identification, IPv6 fragment identification) are those of that
  header. A fragmented payload, first fragment included, is never parsed
  as a complete TCP/UDP header.

### 8.3 Transport, key and offsets

| case | key ports | `hdr_len` | `payload_len` | `port_off` | `seq_off` | checksum field |
|---|---|---|---|---|---|---|
| TCP, not fragmented, header parses | TCP ports | TCP start + data offset × 4 | `declared − data offset × 4` | TCP start | TCP start + 4 | TCP start + 16 |
| UDP, not fragmented, 8 bytes present | UDP ports | UDP start + 8 | `declared − 8` | UDP start | – | UDP start + 6 |
| partial header (only with `PARTIAL_L4`): TCP or UDP not covered above, not fragmented, at least 4 bytes of IP payload | the first 4 bytes | L4 start + `h` | `declared − h` | L4 start | – | – |
| any other IP payload | 0, 0 | L4 start | `declared` | – | – | – |
| undissectable | no key | caplen | – | – | – | – |

The TCP/UDP checksum field is only used if
`L4 start + declared ≤ caplen` (§7.1).

For a partial header, `h` is the header length as far as it was captured:
8 for UDP; for TCP the data offset × 4 if header byte 12 was captured,
else the captured length; then at least 4 and at most the captured IP
payload. It covers truncated headers: a snaplen of 68 cuts a SYN's
options. Partial headers have no TCP fields and no checksum; the rules
read lengths, the data offset and the fragment fields only, which no
transform changes. Fragments are never partial headers; §8.4 indexes
them.

Further offsets, for packets with a flow key:
- **`mac_off`:** 0 for link type 1 (Ethernet), absent otherwise.
- **`addr_off`:** the source address: IPv4 header start + 12, or IPv6
  header start + 8. The destination address follows it.
- **`ipid_off`:** IPv4 header start + 4; absent for IPv6.
- **`ts_off`** (TCP only): walk the TCP options (header bytes 20 up to the
  data offset). Kind 0 ends the walk; kind 1 is one byte; any other kind
  is followed by a length byte, and the walk ends if the length is below 2
  or runs past the options. The first option with kind 8 and length 10
  gives `ts_off` = its offset + 2 (TSval, then TSecr).
- **`sack_off`, `n`** (TCP only, the same walk): the first option with
  kind 5 and a length `L` ≥ 10 where `L − 2` is a multiple of 8 gives
  `sack_off` = its offset + 2 and `n = (L − 2) / 8` blocks.
  The walk reads only kinds and lengths, which no transform changes.

**Flow key and direction.** The flow key is (IP version, protocol, `a`,
port `a`, `b`, port `b`), where `(a, port a) ≤ (b, port b)` compares the
16-byte addresses (IPv4 in the first 4 bytes, the rest zero) and then the
port. **Direction** is 0 if the packet's source is endpoint `a`, else 1.

### 8.4 Fragment flows (`FRAG_FLOWS`)

*Encoder only*: the decoder takes keys from the flow index (§7.3), so this
rule decides which flow a packet is indexed under, not how it is coded.

Every IP fragment (§8.2) of a TCP or UDP datagram is keyed by §8.3 with
ports 0. Its fragment key is (IP version, protocol, source address,
destination address, fragment id), taken from the original packet.
- A **first fragment** (offset 0) with at least 4 bytes of IP payload is
  indexed under the key made from the ports in those 4 bytes (source
  port, then destination port), with its direction from that key.
- A **later fragment** (offset > 0) is indexed under the flow of the
  first fragment with the same fragment key that is nearest in time, at
  most 30 s away (Linux's reassembly timeout), the earlier one on a tie:
  under the key made from that first fragment's ports, in the packet's own
  direction.
- Any other fragment (a first one with fewer than 4 bytes, a later one
  without a first one) keeps its key with ports 0.

The reference encoder sorts the fragment records by (fragment key, time,
capture index) and matches them in one pass.

---

## 9. Decoding algorithm

```text
1. Read the head and check the magic, version and flags. Read the footer
   and parse the directory.
2. With a filter: if it cannot match given the directory's time span and
   address filter (a required `host` certainly absent, a `time` window
   outside the span), stop: the output is the pcap global header alone.
3. Decode the flow ids (§4.1) and the flow index (§4.2).
4. Compute the storage order (§5). With a filter, evaluate it per flow and
   select the blocks whose [flow_start, flow_end) contains the position of a
   matching flow.
5. If DEDUP: decode global stream 2, read each selected block's refs, and
   decompress the store blocks they reference.
6. For each selected block, independently (in parallel if desired):
     decompress its streams, each with its side's codec (§2); if DEDUP,
     rebuild its payload stream (§6.2); decode all header lengths and
     restore the rows (§6.3); decode the metadata (§4.4)
     for each storage position p in [first_pos, first_pos + npkts):
         i = order[p]
         h = next header length; caplen from the metadata
         data = next h header bytes + next (caplen - h) payload bytes
         dissect(data) (§8)
         inverse address transform (§7.3) with the key of flow fid[i]; go on
             with the real key and direction
         inverse delta (§7.2), state per block
         inverse checksum (§7.1)
         packet i = (ts, orig_len, data)
7. Write the pcap global header, then the packets in original order
   (filtered: only those of matching flows). Without a filter, append the
   trailer. The result is byte-identical to the input.
```

---

## 10. Domain knowledge behind the format

This section is informative: it explains *why* the format looks the way it
does. A general-purpose coder sees a pcap as a byte stream; pzip uses what
is known about network traffic to rearrange and predict that stream before
the coder sees it. Each entry gives the observation, how the format uses
it, and where it is specified. Figures are from our benchmark experiments
("tap": a honeypot tap capture; "FIRST": the FIRST 2015 forensics corpus).

### 10.1 Traffic is made of flows

| observation | how pzip uses it | § |
|---|---|---|
| Packets belong to conversations: the same 5-tuple, similar headers, payloads that continue each other | Packets are stored grouped by flow (bidirectional key), so a flow's headers repeat back to back and its payloads read like the reassembled stream | 5, 8.3 |
| The original interleaving is determined by *which flow comes next*; new flows appear in order, and recently active flows are likely to recur | Flow ids are numbered by first appearance, so a new flow is always code 0; known flows are coded by move-to-front position. The storage order is rebuilt from this column alone, with no stored permutation | 4.1, 5 |
| A flow has two directions with mirrored endpoints | One canonical key per flow; direction 0/1 is derived by comparing the endpoints, never stored separately | 8.3 |
| The port (usually the lower one) identifies the service; flows of one service look alike | Optionally, flows are stored grouped by service (`SERVICE_ORDER`, the `archive` profile), derived from the index: 8% smaller telescope archives, and queries by service read few blocks | 5 |

Separating headers from payloads (columns) was worth −33% on the tap, the
predictions below a further −24% relative; sorting by flow alone only −3%,
since xz's window already reaches across interleaved packets.

### 10.2 Header fields are predictable

| observation | how pzip uses it | § |
|---|---|---|
| A header's length determines its layout (Ethernet + IPv4 + TCP with or without options, + UDP, ...) | Header rows are grouped by length and stored as field columns (each field of all packets together) | 6.3 |
| TCP sequence numbers advance by exactly the bytes sent (+1 for SYN and FIN); a direction's first sequence number is what the peer last acknowledged | Seq is stored as its difference from the prediction: almost always 0 | 7.2 |
| An ack acknowledges the end of one of the peer's latest segments: the latest near the receiver, an earlier one near the sender | Stored as its rank among the peer's last four segment ends (relative to the previous ack); other values as the difference from the previous ack (FIRST headers −6%, synthetic −23%) | 7.2 |
| IPv4 ids and receive windows change by small, repetitive steps within a direction | Stored as the difference from the previous value in that direction (window: −7% headers on the tap) | 7.2 |
| The TCP timestamps option: TSval ticks with the sender's clock; TSecr echoes the peer's latest TSval | TSval predicted from the previous one, TSecr from the peer's TSval: usually 0 (−13% header stream on FIRST samples). Version 6 also scaled TSval by the elapsed capture time, which changed no capture's archive by more than 0.01%, so version 7 dropped it | 7.2, 8.3 |
| TCP SACK blocks hold absolute sequence numbers just above the ack | left edge from the ack, right edge from the left: −19% archive on the honeypot tap (zstd 12), where loss makes SACK common; nothing where SACK is rare | 7.2, 8.3 |
| IP and UDP length fields repeat what the captured length already says | Swapped with 0 when they match, which dissection reads the same way | 7.2 |
| A flow direction always crosses the same link: the same two MAC addresses, swapped in the other direction | MACs XORed with the previous frame's, or the peer's swapped: zeros | 7.2 |
| Checksums are functions of the rest of the packet; captures from the sending host carry the transmit-offload placeholder (the folded pseudo-header sum) instead | Checksums are replaced by their rank among the recomputed value and the placeholder: valid → 0, offload → 1, anything else still exact (−33% on the tap, where 69% of TCP checksums were placeholders) | 7.1 |
| A packet's addresses and ports are already in the flow index | Addresses and ports are rebuilt from the index and the direction, which takes one byte | 7.3 |

### 10.3 Record headers are predictable

| observation | how pzip uses it | § |
|---|---|---|
| Within a flow, packets are close together in time; across flows, times jump | Timestamps are coded per flow, as the step from the flow's previous packet; a flow's first packet is anchored on the first timestamp the index already holds | 4.4 |
| Time rarely goes backwards | Steps are unsigned with wrap-around: no sign bit for the usual case, one long varint for the rare backwards step | 4.4 |
| Captures are rarely truncated by the snap length | The original length is stored as `orig_len − caplen`, almost always 0 | 4.4 |
| The flow index, in flow-id order, holds similar values together | Stored column by column, first timestamps as differences, endpoints by role (initiator, responder) rather than by address order | 4.2 |

### 10.4 Payloads repeat across flows

| observation | how pzip uses it | § |
|---|---|---|
| The same object is often fetched more than once (images, scripts, updates), but blocks restart the coder's dictionary | Payloads are cut into content-defined chunks; chunks seen in two or more blocks are stored once in a shared store (`DEDUP`). On one FIRST capture, 16M blocks with dedup beat a single block by 3.4% | 6.2 |
| Encrypted and already-compressed payload cannot be compressed further | Nothing in the format tries; it is coded as is. (`--strip-tls` is a lossy, opt-in exception that drops TLS application data before compression) | 2 |

### 10.5 Searching captures

| observation | how pzip uses it | § |
|---|---|---|
| Most queries name a host, a port or a time window | The directory starts with the capture's time span and an address filter, so an archive is ruled out by reading a few bytes; blocks list the flows they hold, so a query decompresses only matching blocks | 3, 4.5, 5 |
| A flow either matches a host/port query entirely or not at all | Query evaluation is per flow (all/none/some), and per packet only where needed (`time`) | 4.2 |
| Network telescopes see huge numbers of distinct addresses, one packet per flow, so the index grows to half the archive | Leaving addresses out of the index (versions 5–6) made archives larger, not smaller: without flow context the addresses stay in every packet. The address filter is sized to the archive instead, and left out where it would not pay | 4.2, 4.5 |

### 10.6 What keeps it lossless

Every transform is a bijection given information the decoder already has:
predictions use only earlier packets of the same block and the flow index;
rank codes and XORs are invertible for any value, including corrupt
checksums; and the transforms only rewrite bytes that dissection ignores
(§8), so the decoder dissects the transformed packet and finds the same
offsets. What does not fit the model is stored as captured: frames that
cannot be dissected (ARP, other link types) entirely, and for IP fragments
and protocols other than TCP and UDP everything beyond the IP header.

---

## 11. Version history

| version | change |
|---:|---|
| 7 (later) | Flags `PARTIAL_L4` (ports of truncated TCP/UDP headers, §8.3) and `FRAG_FLOWS` (IP fragments indexed with their datagram's ports, §8.4), independent and set by default. Archives without them decode as before; readers that predate them reject archives with them |
| 7 | First final version: what earlier versions made optional is always applied (flow order or service order, flow ids and the full flow index, separate streams with per-block metadata and field-column headers, checksum ranks, flow context and every prediction), and the flags `SORTED`, `COLUMNS`, `DELTA`, `HAS_FIDS`, `HAS_INDEX`, `LOCAL_META`, `CHECKSUM`, `FLOW_CTX`, `HDR_GROUPED` and `NO_INDEX_ADDRS` are gone, with the delta-coding field (the head shrinks to 31 bytes). The TSval clock-rate prediction is dropped. Codecs: zstd and xz only, chosen separately for the header side and the payload side (`HEADER_XZ`, `PAYLOAD_XZ`); deflate and brotli are gone. Global streams: flow ids, flow index, dedup chunk lengths; per-block address filters are gone. The capture's address filter is sized to the archive |
| 6 | `DELTA` also codes the IP and UDP length fields (swapped with 0 when they match the captured length), acks by rank among the peer's latest segment ends, the TCP window as a difference, TSval from the capture time at the direction's clock rate, and SACK edges relative to the ack. The flow index stores endpoints in the roles of the flow's first packet (flag `0x80` in section 0). The head gains the delta coding field (one bit per prediction, `--delta-coding`) |
| 5 | `DELTA` also predicts MAC addresses, a direction's first sequence number (from the peer's ack) and the TCP timestamps option. New `FLOW_CTX` flag: addresses and ports are rebuilt from the flow index, and timestamps are coded per flow from each flow's first timestamp. Optional `SERVICE_ORDER` flag: flows stored grouped by service. `HDR_GROUPED`: header rows grouped by header length, optionally as field columns. Address filters (binary fuse filters) of IP addresses (in the directory and global stream 6) and `NO_INDEX_ADDRS`. The flow index gains section 9 (earliest/latest time exceptions). The codec field (bits 10 and 11) gains brotli |
| 4 | dissection switched to etherparse. Malformed packets may dissect differently than in v3, so v3 archives are rejected. Adds the `ZSTD` codec flag |
| 3 | dedup store and the `DEDUP` / `DEFLATE` flags. During development, v3 also changed to the column-wise flow index (§4.2) and MTF-coded flow ids (§4.1) without a version bump; v3 archives from before that change are not readable |
| 2 | 16-bit flags; checksum rank coding |
| 1 | initial format |
