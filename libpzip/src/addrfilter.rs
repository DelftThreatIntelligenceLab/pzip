//! Address filters: "might this capture (or block) contain IP address X?"
//! with no false negatives, without decompressing the flow index or any block.
//!
//! A binary fuse filter (Graf & Lemire, "Binary Fuse Filters: Fast and
//! Smaller Than Xor Filters", 2022), 3-wise, with `b`-bit fingerprints: false
//! positives at rate 2^-b, in about 1.125·b bits per address for large sets
//! (a bloom filter needs about 1.44·log2(1/rate)).
//!
//! **Address hash.** An address is hashed as its family byte (4 or 6)
//! followed by its 4 or 16 bytes: FNV-1a 64, then the SplitMix64 finalizer
//! `mix`, gives `key`.
//!
//! **Lookup.** `h = mix(key + seed)` (wrapping); with `L` the segment length
//! and `S` the segment count:
//! ```text
//! p0 = (h · S·L) >> 64                      (the high 64 bits of the 128-bit product)
//! p1 = (p0 + L) ^ ((h >> 18) & (L - 1))
//! p2 = (p0 + 2L) ^ (h & (L - 1))
//! fp = (h ^ (h >> 32)) & (2^b - 1)
//! may contain  <=>  fp == F[p0] ^ F[p1] ^ F[p2]
//! ```
//! `F[i]` is the `b`-bit value at bit offset `i·b` of the fingerprint bytes,
//! least significant bit first.
//!
//! ```text
//! b        u8        fingerprint bits, 1–16
//! seed     uvarint
//! log2 L   u8        segment length L = 2^log2 L
//! S        uvarint   segment count; 0 = empty set (contains nothing)
//! F        ⌈(S + 2)·L·b / 8⌉ bytes
//! ```

use crate::codec::{Reader, put_uvarint};
use crate::flow::FlowKey;
use anyhow::{Result, bail, ensure};
use std::net::IpAddr;

/// Fingerprint bits of the capture's filter: the widest from `MAX_BITS`
/// down to `MIN_BITS` (6.25% false positives) whose filter is at most
/// 1/`MAX_SHARE` of the archive; below that, no filter (FORMAT.md §4.5).
pub const MIN_BITS: u8 = 4;
pub const MAX_BITS: u8 = 16;
pub const MAX_SHARE: u64 = 1000;

/// The capture's address filter for the address hashes `keys`, encoded, for
/// an archive of `archive_len` bytes; empty if not even a `MIN_BITS` filter
/// fits its share. The filter is built once with `MAX_BITS` and narrowed.
pub fn capture_filter(keys: Vec<u64>, archive_len: u64) -> Vec<u8> {
    fit_capture_filter(&AddrFilter::build(keys, MAX_BITS), archive_len)
}

/// `capture_filter` from the filter built with `MAX_BITS`.
pub fn fit_capture_filter(full: &AddrFilter, archive_len: u64) -> Vec<u8> {
    let budget = archive_len / MAX_SHARE;
    let mut out = Vec::new();
    for bits in (MIN_BITS..=MAX_BITS).rev() {
        let f = full.narrowed(bits);
        out.clear();
        f.encode(&mut out);
        if out.len() as u64 <= budget {
            return out;
        }
    }
    Vec::new()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddrFilter {
    bits: u8,
    seed: u64,
    seg_log: u8,
    seg_count: u32,
    fps: Vec<u8>,
}

/// The bytes an address is hashed as: family, then the address.
pub fn addr_key(v6: bool, addr: &[u8; 16]) -> Vec<u8> {
    let w = if v6 { 16 } else { 4 };
    let mut k = Vec::with_capacity(1 + w);
    k.push(if v6 { 6 } else { 4 });
    k.extend_from_slice(&addr[..w]);
    k
}

pub fn ip_key(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(a) => [&[4u8][..], &a.octets()].concat(),
        IpAddr::V6(a) => [&[6u8][..], &a.octets()].concat(),
    }
}

/// Both addresses of a flow key, as hash input.
pub fn flow_keys(k: &FlowKey) -> [Vec<u8>; 2] {
    [addr_key(k.v6, &k.a), addr_key(k.v6, &k.b)]
}

fn mix(mut z: u64) -> u64 {
    z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// The 64-bit hash of an address's bytes (FNV-1a 64, then `mix`).
pub fn key_hash(key: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in key {
        h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01b3);
    }
    mix(h)
}

/// Segment length and count for `n` keys, as in the paper's reference code.
fn params(n: usize) -> (u8, u32) {
    let nf = n.max(2) as f64;
    let seg_log = ((nf.ln() / 3.33f64.ln() + 2.25).floor() as u8).min(18);
    let seg_len = 1u64 << seg_log;
    let size_factor = (0.875 + 0.25 * 1e6f64.ln() / nf.ln()).max(1.125);
    let capacity = (nf * size_factor).round() as u64;
    let seg_count = capacity.div_ceil(seg_len).saturating_sub(2).max(1);
    (seg_log, seg_count as u32)
}

impl AddrFilter {
    fn seg_len(&self) -> u64 {
        1 << self.seg_log
    }

    fn positions(&self, h: u64) -> [usize; 3] {
        let l = self.seg_len();
        let p0 = ((h as u128 * (self.seg_count as u64 * l) as u128) >> 64) as u64;
        let p1 = (p0 + l) ^ ((h >> 18) & (l - 1));
        let p2 = (p0 + 2 * l) ^ (h & (l - 1));
        [p0 as usize, p1 as usize, p2 as usize]
    }

    fn fingerprint(&self, h: u64) -> u32 {
        ((h ^ (h >> 32)) & ((1u64 << self.bits) - 1)) as u32
    }

    fn get(&self, i: usize) -> u32 {
        let bit = i * self.bits as usize;
        let mut v = 0u32;
        for k in 0..3 {
            v |= (*self.fps.get(bit / 8 + k).unwrap_or(&0) as u32) << (8 * k);
        }
        (v >> (bit % 8)) & ((1 << self.bits) - 1)
    }

    fn set(&mut self, i: usize, v: u32) {
        let bit = i * self.bits as usize;
        let mask = ((1u32 << self.bits) - 1) << (bit % 8);
        let v = v << (bit % 8);
        for k in 0..3 {
            if let Some(byte) = self.fps.get_mut(bit / 8 + k) {
                let m = (mask >> (8 * k)) as u8;
                *byte = (*byte & !m) | ((v >> (8 * k)) as u8 & m);
            }
        }
    }

    /// A filter for the given address hashes (`key_hash`), `bits`-bit
    /// fingerprints. Duplicates are ignored.
    pub fn build(mut keys: Vec<u64>, bits: u8) -> AddrFilter {
        assert!((1..=16).contains(&bits), "fingerprint bits must be 1-16");
        keys.sort_unstable();
        keys.dedup();
        let n = keys.len();
        if n == 0 {
            return AddrFilter {
                bits,
                seed: 0,
                seg_log: 0,
                seg_count: 0,
                fps: Vec::new(),
            };
        }
        let (seg_log, mut seg_count) = params(n);
        let mut seed = 0u64;
        loop {
            let mut f = AddrFilter {
                bits,
                seed,
                seg_log,
                seg_count,
                fps: Vec::new(),
            };
            if let Some(order) = f.peel(&keys) {
                let len = (seg_count as usize + 2) << seg_log;
                f.fps = vec![0; (len * bits as usize).div_ceil(8)];
                // Assign in reverse peeling order: each key's free cell
                // makes the three cells XOR to its fingerprint.
                for &(h, found) in order.iter().rev() {
                    let p = f.positions(h);
                    let v =
                        f.fingerprint(h) ^ f.get(p[(found + 1) % 3]) ^ f.get(p[(found + 2) % 3]);
                    f.set(p[found], v);
                }
                return f;
            }
            // Peeling fails rarely; retry with another seed, and make the
            // array a little larger after a few failures (small sets).
            seed += 1;
            if seed.is_multiple_of(8) {
                seg_count += 1;
            }
        }
    }

    /// Peel the 3-hypergraph of the keys: the order in which keys were
    /// removed, each with the index (0–2) of the cell it was alone in, or
    /// `None` if the graph has a 2-core.
    fn peel(&self, keys: &[u64]) -> Option<Vec<(u64, usize)>> {
        let len = (self.seg_count as usize + 2) << self.seg_log;
        let mut count = vec![0u32; len];
        let mut idx = vec![0u8; len];
        let mut xor = vec![0u64; len];
        for &k in keys {
            let h = mix(k.wrapping_add(self.seed));
            for (j, p) in self.positions(h).into_iter().enumerate() {
                count[p] += 1;
                idx[p] ^= j as u8;
                xor[p] ^= h;
            }
        }
        let mut alone: Vec<usize> = (0..len).filter(|&i| count[i] == 1).collect();
        let mut order = Vec::with_capacity(keys.len());
        while let Some(i) = alone.pop() {
            if count[i] != 1 {
                continue;
            }
            let (h, found) = (xor[i], idx[i] as usize);
            order.push((h, found));
            for (j, p) in self.positions(h).into_iter().enumerate() {
                count[p] -= 1;
                idx[p] ^= j as u8;
                xor[p] ^= h;
                if count[p] == 1 {
                    alone.push(p);
                }
            }
        }
        (order.len() == keys.len()).then_some(order)
    }

    /// False means the address is certainly absent.
    pub fn may_contain(&self, key: &[u8]) -> bool {
        if self.seg_count == 0 {
            return false;
        }
        let h = mix(key_hash(key).wrapping_add(self.seed));
        let [a, b, c] = self.positions(h);
        self.fingerprint(h) == self.get(a) ^ self.get(b) ^ self.get(c)
    }

    pub fn may_contain_ip(&self, ip: IpAddr) -> bool {
        self.may_contain(&ip_key(ip))
    }

    /// The same filter with `bits`-bit fingerprints (at most its own): each
    /// slot keeps its low bits. Fingerprints and slots are XORs, so this is
    /// exactly the filter `build` gives with `bits` for the same keys.
    pub fn narrowed(&self, bits: u8) -> AddrFilter {
        assert!(bits >= 1 && bits <= self.bits, "can only narrow a filter");
        let slots = if self.seg_count == 0 {
            0
        } else {
            (self.seg_count as usize + 2) << self.seg_log
        };
        let mut f = AddrFilter {
            bits,
            seed: self.seed,
            seg_log: self.seg_log,
            seg_count: self.seg_count,
            fps: vec![0; (slots * bits as usize).div_ceil(8)],
        };
        let mask = (1u32 << bits) - 1;
        for i in 0..slots {
            f.set(i, self.get(i) & mask);
        }
        f
    }

    /// Encoded size in bytes.
    pub fn len_bytes(&self) -> usize {
        self.fps.len()
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.bits);
        put_uvarint(out, self.seed);
        out.push(self.seg_log);
        put_uvarint(out, self.seg_count as u64);
        out.extend_from_slice(&self.fps);
    }

    pub fn decode(r: &mut Reader) -> Result<AddrFilter> {
        let bits = r.bytes(1)?[0];
        let seed = r.uvarint()?;
        let seg_log = r.bytes(1)?[0];
        let seg_count = u32::try_from(r.uvarint()?)?;
        ensure!(
            (1..=16).contains(&bits) && seg_log <= 24,
            "corrupt address filter"
        );
        let n = if seg_count == 0 {
            0
        } else {
            ((seg_count as usize + 2) << seg_log) * bits as usize
        };
        let Some(fps) = r.bytes(n.div_ceil(8)).ok() else {
            bail!("corrupt address filter")
        };
        Ok(AddrFilter {
            bits,
            seed,
            seg_log,
            seg_count,
            fps: fps.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filter_of(ips: &[IpAddr], bits: u8) -> AddrFilter {
        AddrFilter::build(ips.iter().map(|&ip| key_hash(&ip_key(ip))).collect(), bits)
    }

    #[test]
    fn no_false_negatives_and_the_expected_false_positive_rate() {
        let ips: Vec<IpAddr> = (0..50_000u32)
            .map(|i| IpAddr::from((0x0a00_0000 + i * 7919).to_be_bytes()))
            .collect();
        for (bits, max_rate) in [(8, 0.006), (4, 0.075), (12, 0.0006), (16, 0.0002)] {
            let f = filter_of(&ips, bits);
            assert!(
                ips.iter().all(|&ip| f.may_contain_ip(ip)),
                "{bits} bits: false negative"
            );
            let probes = 200_000u32;
            let fp = (0..probes)
                .filter(|i| f.may_contain_ip(IpAddr::from((0xc000_0000 + i).to_be_bytes())))
                .count();
            assert!(
                (fp as f64) < probes as f64 * max_rate,
                "{bits} bits: {fp} false positives"
            );
            // About 1.125 bits per fingerprint bit and address for millions of
            // addresses; somewhat more for smaller sets (1.19 at 50,000).
            let per_addr = f.len_bytes() as f64 * 8.0 / ips.len() as f64;
            assert!(
                per_addr < bits as f64 * 1.25,
                "{bits} bits: {per_addr:.2} bits per address"
            );
            let mut enc = Vec::new();
            f.encode(&mut enc);
            assert_eq!(AddrFilter::decode(&mut Reader::new(&enc)).unwrap(), f);
        }
    }

    #[test]
    fn small_and_empty_sets() {
        for n in 0..40u32 {
            let ips: Vec<IpAddr> = (0..n)
                .map(|i| IpAddr::from((0x0a00_0001 + i).to_be_bytes()))
                .collect();
            for bits in [1, 4, 8, 16] {
                let mut with_dups = ips.clone();
                with_dups.extend_from_slice(&ips);
                let f = filter_of(&with_dups, bits);
                assert!(
                    ips.iter().all(|&ip| f.may_contain_ip(ip)),
                    "n={n} bits={bits}"
                );
            }
        }
        assert!(!filter_of(&[], 8).may_contain_ip("1.2.3.4".parse().unwrap()));
        // IPv4 and IPv6 never share keys.
        assert_ne!(
            ip_key("1.2.3.4".parse().unwrap()),
            ip_key("::102:304".parse().unwrap())
        );
    }

    #[test]
    fn narrowing_equals_building_narrower() {
        for n in [0u32, 1, 7, 1000, 30_000] {
            let ips: Vec<IpAddr> = (0..n)
                .map(|i| IpAddr::from((0x0a00_0000 + i * 31).to_be_bytes()))
                .collect();
            let wide = filter_of(&ips, MAX_BITS);
            for bits in [MIN_BITS, 8, 13, MAX_BITS] {
                assert_eq!(
                    wide.narrowed(bits),
                    filter_of(&ips, bits),
                    "n={n} bits={bits}"
                );
            }
        }
    }

    #[test]
    fn capture_filter_takes_the_widest_that_fits() {
        let keys: Vec<u64> = (0..10_000u32)
            .map(|i| key_hash(&ip_key(IpAddr::from((0x0a00_0000 + i).to_be_bytes()))))
            .collect();
        let width = |enc: &[u8]| enc.first().copied();
        // About 1.2 bits per fingerprint bit and address: 16 bits need about
        // 24 KB, so 24 MB of archive; 4 bits about 6 KB.
        assert_eq!(
            width(&capture_filter(keys.clone(), 100 << 20)),
            Some(MAX_BITS)
        );
        let mid = capture_filter(keys.clone(), 12 << 20);
        assert!(
            (MIN_BITS + 1..MAX_BITS).contains(&width(&mid).unwrap()),
            "{:?}",
            width(&mid)
        );
        assert!(mid.len() as u64 <= (12 << 20) / MAX_SHARE);
        assert!(capture_filter(keys, 1 << 20).is_empty());
    }

    #[test]
    fn hash_is_stable() {
        // Pinned so that independent readers of the format can check theirs.
        assert_eq!(key_hash(&[4, 10, 0, 0, 1]), 0x6ad5_aaee_2407_2ce0);
    }
}
