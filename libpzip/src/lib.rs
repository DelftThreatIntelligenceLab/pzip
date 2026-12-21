//! libpzip: a pcap compressor that exploits flow structure before handing
//! data to a general-purpose coder (xz, zstd or deflate).
//!
//! [`archive::compress`] turns a parsed [`pcap::PcapFile`] into a `.pz`
//! archive; [`archive::Archive`] opens one and decompresses it, optionally
//! only the flows matching a [`filter::Expr`]. The byte-level format is
//! specified in `docs/FORMAT.md`. The `pzip` command-line tool is a thin
//! layer over this crate.
//!
//! ```
//! use libpzip::archive::{Archive, Options, compress};
//! use libpzip::filter::Expr;
//! use libpzip::synth::{Scenario, generate};
//!
//! # fn main() -> anyhow::Result<()> {
//! // Any pcap: `PcapFile::parse(&std::fs::read("capture.pcap")?)?`
//! let pcap = generate(Scenario::Mixed, 1, 2);
//! let pz = compress(&pcap, &Options::default())?;
//!
//! let archive = Archive::open(&pz)?;
//! let (restored, _) = archive.decompress(None, 4)?;
//! assert_eq!(restored, pcap.to_bytes()); // lossless
//!
//! let dns = Expr::parse("port 53")?;
//! let (only_dns, stats) = archive.decompress(Some(&dns), 4)?;
//! assert!(only_dns.len() < restored.len());
//! println!("{} of {} blocks read", stats.blocks_read, stats.blocks_total);
//! # Ok(())
//! # }
//! ```

pub mod addrfilter;
pub mod archive;
pub mod bounded;
pub mod codec;
pub mod dedup;
pub mod delta;
pub mod dissect;
#[doc(hidden)]
pub mod explain;
pub mod extsort;
pub mod filter;
pub mod flow;
pub mod frag;
pub mod hdrcol;
pub mod pcap;
pub mod search;
pub mod synth;
pub mod tls;
