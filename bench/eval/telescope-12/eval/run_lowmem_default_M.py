#!/usr/bin/env python3
"""low-memory-compress (7770613), default profile, -M 512M, one thread, on all
telescope traces. Each trace runs twice: with the macOS allocator's default
large-block cache, and with MallocLargeCache=0. Records size, wall time, peak
RSS and peak footprint (/usr/bin/time -l), verifies the round trip and checks
the archive against master's default archive size."""
import csv, os, re, subprocess, sys, tempfile, time, shutil
from concurrent.futures import ThreadPoolExecutor, as_completed

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../.."))
P = f"{ROOT}/target/lowmem-src/target/release/pzip"
C = f"{ROOT}/bench/corpus/telescope-12"
OUT = f"{ROOT}/bench/eval/telescope-12/eval/lowmem-default-M512.csv"
MAIN = f"{ROOT}/bench/eval/telescope-12/telescope-12.csv"
F = ["name", "bytes", "env", "size", "same_as_master", "comp_s", "comp_rss", "comp_fp", "decomp_s", "decomp_rss", "decomp_fp"]


def timed(cmd, env):
    t = time.perf_counter()
    p = subprocess.run(["/usr/bin/time", "-l", *cmd], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, env=env)
    dt = time.perf_counter() - t
    if p.returncode:
        raise RuntimeError(p.stderr[-1500:])
    g = lambda k: int(re.search(rf"(\d+)\s+{k}", p.stderr).group(1)) >> 20
    return round(dt, 3), g("maximum resident set size"), g("peak memory footprint")


def one(name, envname, master_size):
    src = f"{C}/{name}"
    env = dict(os.environ)
    if envname == "nocache":
        env["MallocLargeCache"] = "0"
    tmp = tempfile.mkdtemp(dir=os.path.dirname(OUT))
    try:
        a, b = f"{tmp}/a.pz", f"{tmp}/b.pcap"
        cs, cr, cf = timed([P, "compress", "-k", "-j", "1", "-M", "512M", src, "-o", a], env)
        ds, dr, df = timed([P, "decompress", "-j", "1", "-M", "512M", a, "-o", b], env)
        if subprocess.run(["cmp", "-s", src, b]).returncode:
            raise RuntimeError(f"{name} {envname}: round trip differs")
        size = os.path.getsize(a)
        return dict(name=name, bytes=os.path.getsize(src), env=envname, size=size, same_as_master=int(size == master_size),
                    comp_s=cs, comp_rss=cr, comp_fp=cf, decomp_s=ds, decomp_rss=dr, decomp_fp=df)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main():
    master = {r["name"]: int(r["pzm_bytes"]) for r in csv.DictReader(open(MAIN))}
    done = {}
    if os.path.exists(OUT):
        done = {(r["name"], r["env"]): r for r in csv.DictReader(open(OUT))}
    jobs = [(n, e) for e in ("default", "nocache") for n in sorted(master) if (n, e) not in done]
    print(f"{len(done)} done, {len(jobs)} to go", flush=True)
    rows = list(done.values())
    with ThreadPoolExecutor(int(sys.argv[1]) if len(sys.argv) > 1 else 3) as ex:
        futs = {ex.submit(one, n, e, master[n]): (n, e) for n, e in jobs}
        for f in as_completed(futs):
            try:
                r = f.result()
            except Exception as e:
                print("FAIL", futs[f], e, flush=True)
                continue
            rows.append(r)
            print(f"{r['name']} {r['env']}: comp {r['comp_rss']} MiB rss / {r['comp_fp']} fp, decomp {r['decomp_rss']} MiB, same={r['same_as_master']}", flush=True)
            rows.sort(key=lambda r: (r["env"], r["name"]))
            with open(OUT + ".tmp", "w", newline="") as fh:
                w = csv.DictWriter(fh, F); w.writeheader(); w.writerows(rows)
            os.replace(OUT + ".tmp", OUT)


if __name__ == "__main__":
    main()
