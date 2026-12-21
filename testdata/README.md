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

Two more reproduce the issue of port filters missing TCP/UDP packets
without a complete header (format options `partial-l4` and `frag-flows`,
tested in `libpzip/tests/keying.rs` and `pzip-cli/tests/cli.rs`). They
were made with scapy:

```sh
cd testdata && uv run --no-project --with scapy python gen_keying.py
```

| file | content |
|---|---|
| `frag.pcap` | a DNS query and its 3 kB TXT response in three IP fragments |
| `syn68.pcap` | a TCP connection captured with snaplen 68, which cuts the options of the SYN and the SYN-ACK |

Real captures are not committed.
