//! Long-range deduplication across blocks.
//!
//! Blocks restart the LZMA dictionary, so content that repeats in *different*
//! blocks (e.g. the same object fetched over two connections) is compressed
//! once per block. This pass finds such repeats with content-defined chunking
//! and moves every chunk that occurs in two or more blocks into a shared
//! chunk store. Each block keeps a short list of references in place of the
//! removed bytes. Repeats inside a single block are left alone: LZMA already
//! handles them.
//!
//! Blocks never reference each other, only the store, which is itself split
//! into small independently compressed store blocks. A filtered read
//! therefore still decompresses only the data blocks it needs, plus the
//! store blocks they reference.

use crate::codec::{Reader, par_map, put_ivarint, put_uvarint};
use anyhow::{Result, ensure};
use std::collections::HashMap;
use std::hash::{BuildHasher, BuildHasherDefault, DefaultHasher};

const MIN_CHUNK: usize = 64;
const MAX_CHUNK: usize = 64 << 10;
/// Cut when the low 7 hash bits are zero: ~190 B average chunks. Tuned on
/// FIRST 2015 (see bench/EXPERIMENTS.md): small chunks also catch repeated
/// fragments (markup, headers inside payloads), not just whole objects.
const CUT_MASK: u64 = (1 << 7) - 1;

pub(crate) fn gear_table() -> [u64; 256] {
    // splitmix64; any fixed random table works, decoding never re-chunks.
    let mut t = [0u64; 256];
    let mut x = 0x9e37_79b9_7f4a_7c15u64;
    for v in &mut t {
        x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = x;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        *v = z ^ (z >> 31);
    }
    t
}

/// Content-defined chunk boundaries (gear rolling hash).
pub(crate) fn chunks(data: &[u8], gear: &[u64; 256]) -> Vec<(usize, usize)> {
    let mut out = Vec::with_capacity(data.len() / 8192 + 1);
    let mut start = 0;
    while start < data.len() {
        let end_max = (start + MAX_CHUNK).min(data.len());
        let mut end = end_max;
        let mut h = 0u64;
        let mut i = start + MIN_CHUNK;
        while i < end_max {
            h = (h << 1).wrapping_add(gear[data[i] as usize]);
            if h & CUT_MASK == 0 {
                end = i + 1;
                break;
            }
            i += 1;
        }
        out.push((start, end - start));
        start = end;
    }
    out
}

pub struct Dedup {
    /// Per block: the payload stream with shared chunks removed.
    pub payloads: Vec<Vec<u8>>,
    /// Per block: encoded references (see `encode_refs`).
    pub refs: Vec<Vec<u8>>,
    /// Shared chunks, concatenated in order of first occurrence.
    pub store: Vec<u8>,
    pub chunk_lens: Vec<u32>,
}

/// A reference: insert chunk `id` after `gap` more bytes of the stripped stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ref {
    pub gap: u64,
    pub id: u32,
}

fn encode_refs(refs: &[Ref]) -> Vec<u8> {
    let mut out = Vec::new();
    put_uvarint(&mut out, refs.len() as u64);
    let mut prev = -1i64;
    for r in refs {
        put_uvarint(&mut out, r.gap);
        // Repeated objects reference runs of consecutive chunk ids.
        put_ivarint(&mut out, r.id as i64 - prev - 1);
        prev = r.id as i64;
    }
    out
}

pub fn decode_refs(raw: &[u8], nchunks: usize) -> Result<Vec<Ref>> {
    let mut r = Reader::new(raw);
    if r.is_empty() {
        return Ok(Vec::new());
    }
    let n = r.usize()?;
    let mut out = Vec::with_capacity(n.min(raw.len()));
    let mut prev = -1i64;
    for _ in 0..n {
        let gap = r.uvarint()?;
        let id = prev + 1 + r.ivarint()?;
        ensure!(
            id >= 0 && (id as usize) < nchunks,
            "corrupt dedup reference"
        );
        out.push(Ref { gap, id: id as u32 });
        prev = id;
    }
    Ok(out)
}

/// Rebuild a block's payload stream from its stripped stream and references.
pub fn splice<'a>(
    stripped: &[u8],
    refs: &[Ref],
    chunk: impl Fn(u32) -> Result<&'a [u8]>,
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(stripped.len());
    let mut pos = 0usize;
    for r in refs {
        let end = pos
            .checked_add(r.gap as usize)
            .filter(|&e| e <= stripped.len());
        let Some(end) = end else {
            anyhow::bail!("corrupt dedup gap")
        };
        out.extend_from_slice(&stripped[pos..end]);
        out.extend_from_slice(chunk(r.id)?);
        pos = end;
    }
    out.extend_from_slice(&stripped[pos..]);
    Ok(out)
}

/// Move chunks that occur in two or more blocks into a shared store.
/// Equivalent to `plan` over in-memory payloads followed by `strip` per block.
pub fn dedup(payloads: &[Vec<u8>], threads: usize) -> Dedup {
    let plan = plan(payloads.len(), threads, |b| payloads[b].clone());
    let blocks: Vec<usize> = (0..payloads.len()).collect();
    let built = par_map(&blocks, threads, |&b| plan.strip(b, &payloads[b]));
    let (payloads, refs) = built.into_iter().unzip();
    Dedup {
        payloads,
        refs,
        store: plan.store,
        chunk_lens: plan.chunk_lens,
    }
}

/// Which chunks of each block's payload stream move to the shared store.
pub struct DedupPlan {
    /// Shared chunks, concatenated in order of first occurrence.
    pub store: Vec<u8>,
    pub chunk_lens: Vec<u32>,
    /// Per block: (offset in the payload stream, length, store id) of every
    /// removed chunk, in stream order.
    removed: Vec<Vec<(usize, u32, u32)>>,
    /// Added to every store id (`plan_from`): the chunks before this plan's.
    pub id_base: u32,
}

impl DedupPlan {
    /// Block `b`'s stripped payload stream and its encoded references, given
    /// the block's full payload stream (the one `plan` was given).
    pub fn strip(&self, b: usize, payload: &[u8]) -> (Vec<u8>, Vec<u8>) {
        strip_with(&self.removed[b], self.id_base, payload)
    }
}

/// The hash dedup groups chunks by.
pub(crate) fn chunk_hash(b: &[u8]) -> u64 {
    BuildHasherDefault::<DefaultHasher>::default().hash_one(b)
}

/// A payload stream without the chunks `removed` ((offset, length, store
/// id), in stream order), and the encoded references that put them back.
pub(crate) fn strip_with(
    removed: &[(usize, u32, u32)],
    id_base: u32,
    payload: &[u8],
) -> (Vec<u8>, Vec<u8>) {
    let cut: usize = removed.iter().map(|&(_, l, _)| l as usize).sum();
    let mut stripped = Vec::with_capacity(payload.len() - cut);
    let mut refs = Vec::with_capacity(removed.len());
    let mut pos = 0;
    for &(s, l, id) in removed {
        stripped.extend_from_slice(&payload[pos..s]);
        refs.push(Ref {
            gap: (s - pos) as u64,
            id: id + id_base,
        });
        pos = s + l as usize;
    }
    stripped.extend_from_slice(&payload[pos..]);
    (
        stripped,
        if refs.is_empty() {
            Vec::new()
        } else {
            encode_refs(&refs)
        },
    )
}

/// Find the chunks that occur in two or more of `nblocks` payload streams.
/// `payload(b)` builds block `b`'s stream; it is called twice per block and
/// each stream is dropped right after use, so the streams never all reside
/// in memory together.
///
/// Stages (the result does not depend on the number of threads):
/// 1. per block: content-defined chunking and hashing; only (hash, length)
///    is kept
/// 2. per hash shard: the (hash, length) keys that occur in two or more
///    blocks; only chunks with such a key can be shared
/// 3. per block: copy out the bytes of those candidate chunks
/// 4. per shard: group identical candidates and count the blocks each
///    group occurs in
/// 5. serially: number shared chunks in order of first occurrence and build
///    the store
pub fn plan(
    nblocks: usize,
    threads: usize,
    payload: impl Fn(usize) -> Vec<u8> + Sync,
) -> DedupPlan {
    let gear = gear_table();
    let blocks: Vec<usize> = (0..nblocks).collect();

    // 1. Chunk and hash.
    let chunked: Vec<Vec<(u64, u32)>> = par_map(&blocks, threads, |&b| {
        let p = payload(b);
        chunks(&p, &gear)
            .into_iter()
            .map(|(s, l)| (chunk_hash(&p[s..s + l]), l as u32))
            .collect()
    });

    // 2. Candidate keys per shard. Shard lists are in (block, position)
    //    order, so the first member of a group is its first occurrence.
    const SHARDS: usize = 256;
    let mut shard_lists: Vec<Vec<(u32, u32)>> = vec![Vec::new(); SHARDS];
    for (b, cs) in chunked.iter().enumerate() {
        for (i, &(h, _)) in cs.iter().enumerate() {
            shard_lists[(h % SHARDS as u64) as usize].push((b as u32, i as u32));
        }
    }
    let candidate: Vec<Vec<bool>> = par_map(&shard_lists, threads, |list| {
        // Per key: distinct blocks (saturating at 2) and the last block seen.
        let mut seen: HashMap<(u64, u32), (u8, u32)> = HashMap::with_capacity(list.len());
        for &(b, i) in list {
            let e = seen
                .entry(chunked[b as usize][i as usize])
                .or_insert((0, u32::MAX));
            if e.1 != b {
                e.0 = (e.0 + 1).min(2);
                e.1 = b;
            }
        }
        list.iter()
            .map(|&(b, i)| seen[&chunked[b as usize][i as usize]].0 >= 2)
            .collect()
    });
    let mut is_cand: Vec<Vec<bool>> = chunked.iter().map(|cs| vec![false; cs.len()]).collect();
    for (list, cand) in shard_lists.iter().zip(&candidate) {
        for (&(b, i), &c) in list.iter().zip(cand) {
            is_cand[b as usize][i as usize] = c;
        }
    }
    drop(candidate);

    // 3. Candidate bytes per block, and each candidate's offset within them.
    struct Cands {
        bytes: Vec<u8>,
        /// Per chunk: offset into `bytes` (read for candidates only).
        at: Vec<usize>,
    }
    let cands: Vec<Cands> = par_map(&blocks, threads, |&b| {
        let p = payload(b);
        let (mut bytes, mut at, mut pos) =
            (Vec::new(), Vec::with_capacity(chunked[b].len()), 0usize);
        for (&(_, l), &c) in chunked[b].iter().zip(&is_cand[b]) {
            at.push(bytes.len());
            if c {
                bytes.extend_from_slice(&p[pos..pos + l as usize]);
            }
            pos += l as usize;
        }
        bytes.shrink_to_fit();
        Cands { bytes, at }
    });
    let cand_bytes = |b: u32, i: u32| {
        let l = chunked[b as usize][i as usize].1 as usize;
        let s = cands[b as usize].at[i as usize];
        &cands[b as usize].bytes[s..s + l]
    };

    // 4. Group identical candidates per shard.
    struct Shard {
        /// Group of each list entry (`None`: not a candidate).
        group: Vec<Option<u32>>,
        /// Per group: occurs in two or more blocks.
        shared: Vec<bool>,
    }
    let shards: Vec<Shard> = par_map(&shard_lists, threads, |list| {
        let mut by_key: HashMap<(u64, u32), Vec<u32>> = HashMap::new();
        // Per group: representative (block, chunk), distinct blocks, last block seen.
        let mut groups: Vec<((u32, u32), u32, u32)> = Vec::new();
        let mut group = Vec::with_capacity(list.len());
        for &(b, i) in list {
            if !is_cand[b as usize][i as usize] {
                group.push(None);
                continue;
            }
            let bytes = cand_bytes(b, i);
            let cands = by_key.entry(chunked[b as usize][i as usize]).or_default();
            let found = cands.iter().copied().find(|&g| {
                let (rb, ri) = groups[g as usize].0;
                cand_bytes(rb, ri) == bytes
            });
            let g = match found {
                Some(g) => g,
                None => {
                    groups.push(((b, i), 0, u32::MAX));
                    cands.push(groups.len() as u32 - 1);
                    groups.len() as u32 - 1
                }
            };
            let grp = &mut groups[g as usize];
            if grp.2 != b {
                grp.1 += 1;
                grp.2 = b;
            }
            group.push(Some(g));
        }
        Shard {
            group,
            shared: groups.iter().map(|g| g.1 >= 2).collect(),
        }
    });

    // 5. Store ids in order of first occurrence.
    let mut key: Vec<Vec<(u16, u32)>> = chunked
        .iter()
        .map(|cs| vec![(0, u32::MAX); cs.len()])
        .collect();
    for (sh, (list, res)) in shard_lists.iter().zip(&shards).enumerate() {
        for (&(b, i), g) in list.iter().zip(&res.group) {
            if let Some(g) = g {
                key[b as usize][i as usize] = (sh as u16, *g);
            }
        }
    }
    drop(shard_lists);
    let mut store_id: Vec<Vec<Option<u32>>> =
        shards.iter().map(|s| vec![None; s.shared.len()]).collect();
    let (mut store, mut chunk_lens) = (Vec::new(), Vec::new());
    let mut removed = Vec::with_capacity(nblocks);
    for (b, cs) in chunked.iter().enumerate() {
        let mut rm = Vec::new();
        let mut pos = 0usize;
        for (i, (&(_, l), &(sh, g))) in cs.iter().zip(&key[b]).enumerate() {
            if g != u32::MAX && shards[sh as usize].shared[g as usize] {
                let id = *store_id[sh as usize][g as usize].get_or_insert_with(|| {
                    store.extend_from_slice(cand_bytes(b as u32, i as u32));
                    chunk_lens.push(l);
                    chunk_lens.len() as u32 - 1
                });
                rm.push((pos, l, id));
            }
            pos += l as usize;
        }
        removed.push(rm);
    }
    DedupPlan {
        store,
        chunk_lens,
        removed,
        id_base: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synth::Rng;

    #[test]
    fn dedup_roundtrip_and_finds_cross_block_repeats() {
        let mut rng = Rng::new(3);
        let object = rng.bytes(300_000);
        let mut blocks = Vec::new();
        for i in 0..4 {
            let mut b = rng.bytes(50_000 + i * 1000);
            if i != 2 {
                b.extend_from_slice(&object);
            }
            b.extend(rng.bytes(20_000));
            blocks.push(b);
        }
        let d = dedup(&blocks, 3);
        // The object is stored (almost entirely) once.
        assert!(
            d.store.len() > 250_000 && d.store.len() < 320_000,
            "store {}",
            d.store.len()
        );
        let offsets: Vec<usize> = d
            .chunk_lens
            .iter()
            .scan(0usize, |o, &l| {
                let s = *o;
                *o += l as usize;
                Some(s)
            })
            .collect();
        for (b, orig) in blocks.iter().enumerate() {
            let refs = decode_refs(&d.refs[b], d.chunk_lens.len()).unwrap();
            let got = splice(&d.payloads[b], &refs, |id| {
                let s = offsets[id as usize];
                Ok(&d.store[s..s + d.chunk_lens[id as usize] as usize])
            })
            .unwrap();
            assert_eq!(&got, orig);
        }
        assert!(d.refs[2].is_empty());
    }

    #[test]
    fn chunking_is_content_defined() {
        let mut rng = Rng::new(4);
        let data = rng.bytes(200_000);
        let gear = gear_table();
        let a: Vec<_> = chunks(&data, &gear)
            .iter()
            .map(|&(s, l)| data[s..s + l].to_vec())
            .collect();
        let mut shifted = rng.bytes(777);
        shifted.extend_from_slice(&data);
        let b: Vec<_> = chunks(&shifted, &gear)
            .iter()
            .map(|&(s, l)| shifted[s..s + l].to_vec())
            .collect();
        let common = a.iter().filter(|c| b.contains(c)).count();
        assert!(
            common + 3 >= a.len(),
            "{common} of {} chunks survive a shift",
            a.len()
        );
    }
}
