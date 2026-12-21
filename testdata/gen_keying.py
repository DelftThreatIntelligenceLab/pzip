import struct
from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR, DNSRR, Raw, fragment, raw, wrpcap

C, S, R = "10.0.0.2", "192.0.2.10", "198.51.100.53"
E = lambda: Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")

# 1. frag.pcap: DNS query, 3 kB TXT response split into IP fragments
q = DNSQR(qname="example.com", qtype="TXT")
pkts = [E()/IP(src=C, dst=R)/UDP(sport=53000, dport=53)/DNS(id=1, rd=1, qd=q)]
resp = IP(src=R, dst=C, id=7)/UDP(sport=53, dport=53000)/DNS(
    id=1, qr=1, rd=1, ra=1, qd=q,
    an=[DNSRR(rrname="example.com", type="TXT", rdata=["x" * 250] * 12)])
pkts += [E()/f for f in fragment(resp, fragsize=1400)]
for i, p in enumerate(pkts):
    p.time = 1765000020 + i * 0.001
wrpcap("frag.pcap", pkts)

# 2. syn68.pcap: TCP connection captured with snaplen 68
syn_opts = [("MSS", 1460), ("SAckOK", b""), ("Timestamp", (1, 0)), ("NOP", None), ("WScale", 7)]
ts = [("NOP", None), ("NOP", None), ("Timestamp", (2, 1))]
pkts = [E()/IP(src=C, dst=S)/TCP(sport=42000, dport=443, flags="S", options=syn_opts),
        E()/IP(src=S, dst=C)/TCP(sport=443, dport=42000, flags="SA", options=syn_opts),
        E()/IP(src=C, dst=S)/TCP(sport=42000, dport=443, flags="A", options=ts),
        E()/IP(src=C, dst=S)/TCP(sport=42000, dport=443, flags="PA", options=ts)/Raw(b"x" * 500)]
out = struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 68, 1)  # pcap header, snaplen 68
for i, p in enumerate(pkts):
    r = raw(p)
    out += struct.pack("<IIII", 1765000600, i, min(len(r), 68), len(r)) + r[:68]
open("syn68.pcap", "wb").write(out)
