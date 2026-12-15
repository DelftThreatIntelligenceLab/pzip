# Network telescope, 1 December 2026

gzip -9, xz -9 and pzip on 29 consecutive 15-minute telescope captures
(00:13 to 07:13 local time, 20.4 GB of pcap, 230 million packets, 204
million flows). pzip from master (78746de) and from this branch (7770613).
The raw traces are not in the repository (`testdata/12`, gitignored).

The results page is `site/index.html`, with one page per figure family
(per trace, composition, techniques, codecs and levels, dedup/blocks/index,
threads). Serve the folder over HTTP to view it; the pages fetch their data.

## Findings

| | ratio | compress | decompress |
|---|--:|--:|--:|
| gzip -9 | 2.66× | 5.4 MB/s | 714 MB/s |
| xz -9 | 3.77× | 2.3 MB/s | 78 MB/s |
| pzip, master | 4.91× | 31.0 MB/s | 143 MB/s |
| pzip, this branch | 4.91× | 41.5 MB/s | 195 MB/s |
| pzip, this branch, `-M 512M` | 4.91× | 21.6 MB/s | 93 MB/s |
| pzip `--profile archive` | 5.43× | 4.0 MB/s | 70 MB/s |

One thread per codec, three traces at a time.

- This branch writes byte-identical archives to master on all 29 traces
  (default and telescope profile, with and without `-M`), with 35% less
  median peak memory (3.28 to 2.13 GiB compressing) and faster in both
  directions.
- On macOS, `-M 512M` compression peaked at 615–1,295 MiB RSS. With
  `MallocLargeCache=0` it peaks at 383–425 MiB on every trace at the same
  speed: libmalloc keeps freed large buffers resident. The branch only
  works around allocator retention on Linux (`mallopt` in
  `pzip/src/main.rs`).
- The flow index is 46–51% of every archive (about 1.1 packets per flow).
  `--index none` saves only 3%, because flow context then stops removing
  addresses from the headers; `--index ports` (the telescope profile) is
  1.9% larger than the full index.
- `--order services` is 8% smaller than the default flow order on this
  data. Dedup changes the size by 0.02%; one block saves 0.6%.
- pzip speeds up 1.8× on 6 threads (xz with 16 MiB blocks: 4.5×), and
  still compresses 4.5× faster than threaded xz.

## Files

| file | what |
|---|---|
| `telescope-12.csv`, `main-run.log` | main run: every codec per trace (sizes, times, peak RSS in bytes) |
| `info/` | `pzip info` of the master archives (default, telescope, archive profile) |
| `eval/telescope*.csv` | eval_codecs.py format: base, `-b 0`, `--no-dedup` |
| `eval/composition.csv` | `examples/composition.rs` on all traces |
| `eval/ablation/` | `pzip bench -c zstd:12` on 05:28, 06:43, 07:13 |
| `eval/levels.csv` | `eval_levels.py` on the same three traces |
| `eval/xz-threads.csv`, `eval/codecs-threads.csv` | `eval_threads.py` on 05:28 and 06:43 |
| `eval/index-modes.csv` | `--index none` / `ports` sizes, three traces |
| `eval/lowmem-default-M512.csv` | this branch, default profile, `-M 512M`, with and without `MallocLargeCache=0` |
| `site/`, `page.template.html`, `data.json` | the results pages |

Notes:
- IPv4 addresses in the `pzip bench` output (the filter queries it times)
  are replaced by `x.x.x.x`.
- The level and thread CSVs come from scripts written for Linux: their
  `*_rss_mb` columns hold KiB on macOS.
- gzip in the level sweep is Apple gzip standing in for `pigz -p 1`; pigz
  was not installed, so the thread runs have no gzip.
- Runs that shared the machine (dedup, single block, ablation) are compared
  by size only.

## Reproduce

```sh
cargo build --release                       # this branch -> PZIP_LOWMEM
# build master separately -> PZIP_MASTER, and at target/release/pzip for run_eval.sh
PZIP_MASTER=... PZIP_LOWMEM=... bench/eval/telescope-12/bench_telescope.py \
    testdata/12 bench/corpus/telescope-12 bench/eval/telescope-12/telescope-12.csv 3
bench/eval/telescope-12/eval/run_eval.sh                 # composition, ablation, levels, threads
bench/eval/telescope-12/eval/run_lowmem_default_M.py 3   # expects this branch at target/lowmem-src
```
