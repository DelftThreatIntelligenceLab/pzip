# testdata

Small synthetic captures that the test suite (`tests/samples.rs`) runs
through the full compress → decompress → filter cycle. They were generated
deterministically with:

```sh
cargo run --release -p libpzip --example gen_corpus -- testdata 4
```

| file | content |
|---|---|
| `synth-web.pcap` | short plaintext HTTP flows, some incompressible bodies |
| `synth-tls.pcap` | TLS handshakes + random application data |
| `synth-dns.pcap` | UDP DNS query/response pairs |
| `synth-bulk.pcap` | one long TCP flow of log text |
| `synth-mixed.pcap` | all of the above interleaved, IPv4/IPv6, some VLAN tags |

All packets carry correct checksums, and the files include occasional
retransmissions and reordering.

Real captures are not committed. Put them in `bench/data/` (gitignored) and
run `bench/prepare-corpus.sh`; see `bench/EXPERIMENTS.md`.
