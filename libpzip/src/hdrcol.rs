//! Layout of a block's header stream (`HDR_GROUPED`).
//!
//! The rows (one packet's header bytes each, in storage order) are grouped
//! by header length: all rows of the first length to appear, then all rows of
//! the next, each group in storage order. Rows of one length almost always
//! share one field layout, so a group holds packets of the same kind (pure
//! ACKs, data segments, DNS queries) back to back.
//!
//! Within a group the bytes go in one of two orders, chosen per block:
//! - **rows** (mode 0): row after row;
//! - **field columns** (mode 1): for each field of the group's layout, that
//!   field of every row, then the next field. The field widths are stored in
//!   a small table, so the decoder needs no dissection.
//!
//! Both are permutations of the row-major bytes. The decoder knows every
//! header length before it reads the header stream, so it can undo them.
//!
//! ```text
//! mode u8 (0 = rows, 1 = field columns)
//! mode 1 only, per group in order: nfields uvarint, nfields × width uvarint (sum = length)
//! the permuted header bytes
//! ```

use crate::codec::{Reader, put_uvarint};
use crate::dissect::Dissection;
use anyhow::{Result, ensure};
use std::collections::HashMap;

/// Packets grouped by header length, lengths in order of first appearance.
fn groups(lens: &[usize]) -> Vec<(usize, Vec<usize>)> {
    let mut at: HashMap<usize, usize> = HashMap::new();
    let mut g: Vec<(usize, Vec<usize>)> = Vec::new();
    for (i, &l) in lens.iter().enumerate() {
        let k = *at.entry(l).or_insert_with(|| {
            g.push((l, Vec::new()));
            g.len() - 1
        });
        g[k].1.push(i);
    }
    g
}

/// Call `f(j)` for every output position, in order, with `j` the position of
/// that byte in the row-major stream. `widths[g]` are the field widths of
/// group `g`; `None` keeps whole rows.
fn for_each_source(
    lens: &[usize],
    groups: &[(usize, Vec<usize>)],
    widths: Option<&[Vec<u32>]>,
    mut f: impl FnMut(usize),
) {
    let mut start = Vec::with_capacity(lens.len());
    let mut o = 0;
    for &l in lens {
        start.push(o);
        o += l;
    }
    for (g, (len, members)) in groups.iter().enumerate() {
        match widths {
            None => {
                for &p in members {
                    (start[p]..start[p] + len).for_each(&mut f);
                }
            }
            Some(w) => {
                let mut fo = 0;
                for &fw in &w[g] {
                    for &p in members {
                        (start[p] + fo..start[p] + fo + fw as usize).for_each(&mut f);
                    }
                    fo += fw as usize;
                }
            }
        }
    }
}

/// Field widths of a header of length `h` (the packet's `hdr_len`), from its
/// dissection: MAC addresses, the link header up to IP, each IPv4/IPv6 and
/// TCP/UDP header field, IP and TCP options (the timestamps option split
/// into TSval and TSecr). Bytes past the known fields form one last field.
pub fn field_widths(dis: &Dissection, h: usize) -> Vec<u32> {
    let mut b: Vec<usize> = Vec::new();
    if let Some(m) = dis.mac_off {
        b.extend([m + 6, m + 12]);
    }
    if let (Some(k), Some(a)) = (dis.key, dis.addr_off) {
        if k.v6 {
            let s = a - 8;
            b.extend([s, s + 4, s + 6, s + 7, s + 8, s + 24, s + 40]);
        } else {
            let s = a - 12;
            b.extend([
                s,
                s + 1,
                s + 2,
                s + 4,
                s + 6,
                s + 8,
                s + 9,
                s + 10,
                s + 12,
                s + 16,
                s + 20,
            ]);
        }
    }
    if let Some(t) = dis.tcp {
        let s = t.seq_off - 4;
        b.extend([
            s,
            s + 2,
            s + 4,
            s + 8,
            s + 12,
            s + 13,
            s + 14,
            s + 16,
            s + 18,
            s + 20,
        ]);
        if let Some(ts) = t.ts_off {
            b.extend([ts, ts + 4, ts + 8]);
        }
    } else if let Some(u) = dis.port_off {
        b.extend([u, u + 2, u + 4, u + 6, u + 8]);
    }
    b.push(h);
    b.retain(|&x| x > 0 && x <= h);
    b.sort_unstable();
    b.dedup();
    let mut prev = 0;
    b.into_iter()
        .map(|x| (x - std::mem::replace(&mut prev, x)) as u32)
        .collect()
}

/// The header stream for rows `rows` (row-major, lengths `lens`), and for
/// `pzip explain` the row-major position of every byte after the prefix.
/// `widths(i)` gives the field widths of packet `i`'s header (used for the
/// first packet of each length); `None` writes grouped rows (mode 0).
pub fn encode(
    rows: &[u8],
    lens: &[usize],
    widths: Option<&dyn Fn(usize) -> Vec<u32>>,
) -> (Vec<u8>, usize, Vec<usize>) {
    let mut src = Vec::with_capacity(rows.len());
    let (out, prefix) = encode_impl(rows, lens, widths, Some(&mut src));
    (out, prefix, src)
}

/// As `encode`, returning only the header stream.
pub fn encode_stream(
    rows: &[u8],
    lens: &[usize],
    widths: Option<&dyn Fn(usize) -> Vec<u32>>,
) -> Vec<u8> {
    encode_impl(rows, lens, widths, None).0
}

fn encode_impl(
    rows: &[u8],
    lens: &[usize],
    widths: Option<&dyn Fn(usize) -> Vec<u32>>,
    mut src: Option<&mut Vec<usize>>,
) -> (Vec<u8>, usize) {
    let g = groups(lens);
    let mut out = vec![widths.is_some() as u8];
    let w: Option<Vec<Vec<u32>>> = widths.map(|wf| g.iter().map(|(_, m)| wf(m[0])).collect());
    if let Some(w) = &w {
        for ws in w {
            put_uvarint(&mut out, ws.len() as u64);
            for &x in ws {
                put_uvarint(&mut out, x as u64);
            }
        }
    }
    let prefix = out.len();
    out.reserve_exact(rows.len());
    for_each_source(lens, &g, w.as_deref(), |j| {
        out.push(rows[j]);
        if let Some(s) = src.as_deref_mut() {
            s.push(j);
        }
    });
    (out, prefix)
}

/// Undo `encode`: the row-major header bytes.
pub fn decode(stream: &[u8], lens: &[usize]) -> Result<Vec<u8>> {
    let g = groups(lens);
    let mut r = Reader::new(stream);
    let mode = r.bytes(1)?[0];
    ensure!(mode <= 1, "corrupt header stream mode");
    let w = if mode == 1 {
        let mut w = Vec::with_capacity(g.len());
        for (len, _) in &g {
            let n = r.usize()?;
            ensure!(n <= *len, "corrupt header field table");
            let ws = (0..n)
                .map(|_| Ok(u32::try_from(r.uvarint()?)?))
                .collect::<Result<Vec<u32>>>()?;
            ensure!(
                ws.iter().map(|&x| x as usize).sum::<usize>() == *len,
                "corrupt header field table"
            );
            w.push(ws);
        }
        Some(w)
    } else {
        None
    };
    let data = r.rest();
    let total = lens.iter().try_fold(0usize, |a, &l| a.checked_add(l));
    ensure!(total == Some(data.len()), "header stream length mismatch");
    let total = data.len();
    let mut rows = vec![0u8; total];
    let mut k = 0;
    for_each_source(lens, &g, w.as_deref(), |j| {
        rows[j] = data[k];
        k += 1;
    });
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_layouts_roundtrip() {
        let lens = [54, 66, 54, 0, 42, 66, 54, 3, 42];
        let rows: Vec<u8> = (0..lens.iter().sum::<usize>())
            .map(|i| (i * 7 + i / 13) as u8)
            .collect();
        let widths = |i: usize| -> Vec<u32> {
            let l = lens[i] as u32;
            if l == 0 {
                vec![]
            } else {
                vec![l / 2, l - l / 2]
            }
        };
        for w in [None, Some(&widths as &dyn Fn(usize) -> Vec<u32>)] {
            let (s, prefix, src) = encode(&rows, &lens, w);
            assert_eq!(s.len() - prefix, rows.len());
            assert!(
                src.iter()
                    .enumerate()
                    .all(|(k, &j)| s[prefix + k] == rows[j])
            );
            assert_eq!(decode(&s, &lens).unwrap(), rows);
        }
        // Grouped rows: the 54-byte rows come first, then 66, then 0, 42, 3.
        let (s, _, _) = encode(&rows, &lens, None);
        assert_eq!(&s[1..55], &rows[..54]);
        assert_eq!(&s[55..109], &rows[120..174]);
    }

    #[test]
    fn corrupt_streams_are_rejected() {
        let lens = [4, 4];
        assert!(
            decode(&[2, 0, 0, 0, 0, 0, 0, 0, 0], &lens).is_err(),
            "unknown mode"
        );
        assert!(decode(&[0, 1, 2, 3], &lens).is_err(), "too short");
        assert!(
            decode(&[1, 2, 1, 1, 1, 2, 3, 4, 5, 6, 7, 8], &lens).is_err(),
            "widths do not add up"
        );
        assert!(decode(&[0], &[usize::MAX, 2]).is_err(), "length overflow");
    }
}
