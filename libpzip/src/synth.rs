//! Deterministic synthetic traffic, used by tests and the benchmark corpus.
//!
//! Packets carry real checksums, per-host IP ids, interleaved flows, pure
//! ACKs, occasional retransmissions and reordering, so the byte statistics
//! are reasonably close to real captures. Real captures should still be part
//! of any benchmark (see `bench/fetch-corpus.sh`).

use crate::pcap::{Packet, PcapFile, make_header};

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }

    pub fn next_u64(&mut self) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn below(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next_u64() % n }
    }

    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.below(hi - lo)
    }

    pub fn chance(&mut self, p: f64) -> bool {
        (self.next_u64() >> 11) as f64 / (1u64 << 53) as f64 <= p
    }

    pub fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next_u64() as u8).collect()
    }

    pub fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len() as u64) as usize]
    }
}

fn checksum(chunks: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for c in chunks {
        for w in c.chunks(2) {
            sum += u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]) as u32;
        }
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Clone, Copy, Debug)]
pub struct Endpoint {
    pub ip: [u8; 16],
    pub port: u16,
    pub mac: [u8; 6],
}

/// Network-layer framing shared by all packets of a flow.
#[derive(Clone, Copy, Debug)]
pub struct Link {
    pub v6: bool,
    pub vlan: Option<u16>,
}

/// Build an Ethernet frame carrying an IPv4/IPv6 packet with the given L4 bytes.
/// For TCP/UDP the L4 checksum (at `csum_off`) is filled in.
pub fn frame(
    link: Link,
    src: &Endpoint,
    dst: &Endpoint,
    proto: u8,
    ipid: u16,
    l4: &[u8],
) -> Vec<u8> {
    let mut l4 = l4.to_vec();
    let csum_off = match proto {
        6 => Some(16),
        17 => Some(6),
        _ => None,
    };
    let mut out = Vec::with_capacity(l4.len() + 64);
    out.extend_from_slice(&dst.mac);
    out.extend_from_slice(&src.mac);
    if let Some(v) = link.vlan {
        out.extend_from_slice(&[0x81, 0x00]);
        out.extend_from_slice(&v.to_be_bytes());
    }
    let len = l4.len() as u16;
    if link.v6 {
        out.extend_from_slice(&[0x86, 0xdd, 0x60, 0, 0, 0]);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&[proto, 64]);
        out.extend_from_slice(&src.ip);
        out.extend_from_slice(&dst.ip);
        if let Some(o) = csum_off {
            let pseudo = [
                &src.ip[..],
                &dst.ip[..],
                &(len as u32).to_be_bytes(),
                &[0, 0, 0, proto],
            ];
            let c = checksum(&[pseudo[0], pseudo[1], pseudo[2], pseudo[3], &l4]);
            l4[o..o + 2].copy_from_slice(&c.to_be_bytes());
        }
    } else {
        out.extend_from_slice(&[0x08, 0x00]);
        let mut ip = vec![0x45, 0];
        ip.extend_from_slice(&(len + 20).to_be_bytes());
        ip.extend_from_slice(&ipid.to_be_bytes());
        ip.extend_from_slice(&[0x40, 0, 64, proto, 0, 0]);
        ip.extend_from_slice(&src.ip[..4]);
        ip.extend_from_slice(&dst.ip[..4]);
        let c = checksum(&[&ip]);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        out.extend_from_slice(&ip);
        if let Some(o) = csum_off {
            let c = checksum(&[
                &src.ip[..4],
                &dst.ip[..4],
                &[0, proto],
                &len.to_be_bytes(),
                &l4,
            ]);
            l4[o..o + 2].copy_from_slice(&c.to_be_bytes());
        }
    }
    out.extend_from_slice(&l4);
    // Ethernet minimum frame size padding.
    if out.len() < 60 {
        out.resize(60, 0);
    }
    out
}

pub fn tcp_header(
    sp: u16,
    dp: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    win: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut t = Vec::with_capacity(20 + payload.len());
    t.extend_from_slice(&sp.to_be_bytes());
    t.extend_from_slice(&dp.to_be_bytes());
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(&ack.to_be_bytes());
    t.extend_from_slice(&[0x50, flags]);
    t.extend_from_slice(&win.to_be_bytes());
    t.extend_from_slice(&[0, 0, 0, 0]);
    t.extend_from_slice(payload);
    t
}

pub fn udp_header(sp: u16, dp: u16, payload: &[u8]) -> Vec<u8> {
    let mut u = Vec::with_capacity(8 + payload.len());
    u.extend_from_slice(&sp.to_be_bytes());
    u.extend_from_slice(&dp.to_be_bytes());
    u.extend_from_slice(&(8 + payload.len() as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    u
}

pub const SYN: u8 = 0x02;
pub const ACK: u8 = 0x10;
pub const PSH: u8 = 0x08;
pub const FIN: u8 = 0x01;

/// A TCP connection that appends timestamped frames to `out`.
pub struct Conn {
    pub link: Link,
    pub c: Endpoint,
    pub s: Endpoint,
    pub c_seq: u32,
    pub s_seq: u32,
    pub c_ipid: u16,
    pub s_ipid: u16,
    pub t_us: u64,
    /// Probability that a data segment is retransmitted / swapped with the next one.
    pub loss: f64,
}

pub type Timeline = Vec<(u64, Vec<u8>)>;

impl Conn {
    pub fn new(rng: &mut Rng, link: Link, c: Endpoint, s: Endpoint, t_us: u64) -> Conn {
        Conn {
            link,
            c,
            s,
            c_seq: rng.next_u64() as u32,
            s_seq: rng.next_u64() as u32,
            c_ipid: rng.next_u64() as u16,
            s_ipid: rng.next_u64() as u16,
            t_us,
            loss: 0.01,
        }
    }

    fn emit(
        &mut self,
        out: &mut Timeline,
        rng: &mut Rng,
        from_client: bool,
        flags: u8,
        payload: &[u8],
    ) {
        let (src, dst, seq, ack, ipid) = if from_client {
            self.c_ipid = self.c_ipid.wrapping_add(1);
            (self.c, self.s, self.c_seq, self.s_seq, self.c_ipid)
        } else {
            self.s_ipid = self.s_ipid.wrapping_add(1);
            (self.s, self.c, self.s_seq, self.c_seq, self.s_ipid)
        };
        let ack = if flags & ACK != 0 { ack } else { 0 };
        let tcp = tcp_header(src.port, dst.port, seq, ack, flags, 502, payload);
        self.t_us += rng.range(5, 400);
        out.push((self.t_us, frame(self.link, &src, &dst, 6, ipid, &tcp)));
        let adv = payload.len() as u32 + (flags & (SYN | FIN) != 0) as u32;
        if from_client {
            self.c_seq = self.c_seq.wrapping_add(adv);
        } else {
            self.s_seq = self.s_seq.wrapping_add(adv);
        }
    }

    pub fn handshake(&mut self, out: &mut Timeline, rng: &mut Rng) {
        self.emit(out, rng, true, SYN, &[]);
        self.t_us += rng.range(1_000, 40_000);
        self.emit(out, rng, false, SYN | ACK, &[]);
        self.emit(out, rng, true, ACK, &[]);
    }

    /// Send application bytes in MSS-sized segments, with pure ACKs from the
    /// peer and occasional retransmission or reordering.
    pub fn send(&mut self, out: &mut Timeline, rng: &mut Rng, from_client: bool, data: &[u8]) {
        let mss = if self.link.v6 { 1428 } else { 1448 };
        let chunks: Vec<&[u8]> = data.chunks(mss).collect();
        for (i, chunk) in chunks.iter().enumerate() {
            let flags = if i + 1 == chunks.len() {
                ACK | PSH
            } else {
                ACK
            };
            let before = out.len();
            let seq_before = if from_client { self.c_seq } else { self.s_seq };
            self.emit(out, rng, from_client, flags, chunk);
            if rng.chance(self.loss) {
                if rng.chance(0.5) && before > 0 {
                    // Reorder: swap with the previous frame of this flow, keeping time order.
                    let n = out.len();
                    let (ta, tb) = (out[n - 2].0, out[n - 1].0);
                    out.swap(n - 2, n - 1);
                    out[n - 2].0 = ta;
                    out[n - 1].0 = tb;
                } else {
                    // Retransmit the same segment.
                    let seq_after = if from_client { self.c_seq } else { self.s_seq };
                    if from_client {
                        self.c_seq = seq_before
                    } else {
                        self.s_seq = seq_before
                    }
                    self.t_us += rng.range(10_000, 200_000);
                    self.emit(out, rng, from_client, flags, chunk);
                    if from_client {
                        self.c_seq = seq_after
                    } else {
                        self.s_seq = seq_after
                    }
                }
            }
            if i % 2 == 1 || i + 1 == chunks.len() {
                self.emit(out, rng, !from_client, ACK, &[]);
            }
        }
    }

    pub fn close(&mut self, out: &mut Timeline, rng: &mut Rng) {
        self.emit(out, rng, true, FIN | ACK, &[]);
        self.emit(out, rng, false, FIN | ACK, &[]);
        self.emit(out, rng, true, ACK, &[]);
    }
}

const WORDS: &[&str] = &[
    "the", "network", "packet", "server", "client", "request", "response", "data", "stream",
    "flow", "index", "compress", "value", "error", "warning", "session", "user", "account",
    "update", "delete", "create", "query", "result", "status", "token", "cache", "image", "video",
    "page", "search", "content", "header", "footer", "menu", "product", "price", "order", "cart",
    "checkout", "login", "logout", "profile", "settings", "message", "notify",
];

const HOSTS: &[&str] = &[
    "www.example.com",
    "api.example.com",
    "cdn.static-assets.net",
    "login.corp.internal",
    "mail.example.org",
    "updates.vendor.io",
    "tracker.ads-network.com",
    "images.photos.example",
    "video.stream.example",
    "docs.wiki.org",
];

pub fn words(rng: &mut Rng, n: usize) -> String {
    let mut s = String::new();
    for i in 0..n {
        if i > 0 {
            s.push(if rng.chance(0.08) { '\n' } else { ' ' });
        }
        s.push_str(rng.pick(WORDS));
    }
    s
}

fn http_request(rng: &mut Rng, host: &str) -> Vec<u8> {
    format!(
        "GET /{}/{}?id={} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Gecko/20100101 Firefox/131.0\r\nAccept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.5\r\nAccept-Encoding: gzip, deflate\r\nConnection: keep-alive\r\nCookie: session={:016x}\r\n\r\n",
        rng.pick(WORDS),
        rng.pick(WORDS),
        rng.below(100_000),
        rng.next_u64()
    )
    .into_bytes()
}

fn http_response(rng: &mut Rng) -> Vec<u8> {
    let body = if rng.chance(0.3) {
        // Already-compressed content (images, gzip): incompressible.
        {
            let n = rng.range(2_000, 60_000) as usize;
            rng.bytes(n)
        }
    } else {
        let w = rng.range(50, 4_000) as usize;
        format!(
            "<html><head><title>{}</title></head><body><p>{}</p></body></html>",
            words(rng, 4),
            words(rng, w)
        )
        .into_bytes()
    };
    let mut r = format!(
        "HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\nDate: Mon, 28 Oct 2026 12:{:02}:{:02} GMT\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: keep-alive\r\nCache-Control: max-age=3600\r\n\r\n",
        rng.below(60),
        rng.below(60),
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(&body);
    r
}

fn tls_record(ty: u8, body: &[u8]) -> Vec<u8> {
    let mut r = vec![ty, 3, 3];
    r.extend_from_slice(&(body.len() as u16).to_be_bytes());
    r.extend_from_slice(body);
    r
}

/// Fake but structurally valid-looking TLS 1.2 handshake + application data records.
pub struct TlsGen {
    certs: Vec<Vec<u8>>,
}

impl TlsGen {
    pub fn new(rng: &mut Rng) -> TlsGen {
        TlsGen {
            certs: (0..HOSTS.len())
                .map(|_| {
                    let n = rng.range(1_500, 4_000) as usize;
                    rng.bytes(n)
                })
                .collect(),
        }
    }

    pub fn client_hello(&self, rng: &mut Rng, sni: &str) -> Vec<u8> {
        let mut h = vec![1, 0, 0, 0, 3, 3];
        h.extend(rng.bytes(32));
        h.push(32);
        h.extend(rng.bytes(32));
        let suites: &[u8] = &[
            0x13, 0x01, 0x13, 0x03, 0x13, 0x02, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc, 0xa8,
            0xc0, 0x2c, 0xc0, 0x30,
        ];
        h.extend_from_slice(&(suites.len() as u16).to_be_bytes());
        h.extend_from_slice(suites);
        h.extend_from_slice(&[1, 0]);
        let mut ext = vec![0, 0];
        ext.extend_from_slice(&(sni.len() as u16 + 5).to_be_bytes());
        ext.extend_from_slice(&(sni.len() as u16 + 3).to_be_bytes());
        ext.push(0);
        ext.extend_from_slice(&(sni.len() as u16).to_be_bytes());
        ext.extend_from_slice(sni.as_bytes());
        ext.extend_from_slice(&[
            0, 0x0a, 0, 0x0c, 0, 0x0a, 0, 0x1d, 0, 0x17, 0, 0x18, 0, 0x19, 0x01, 0x00,
        ]);
        ext.extend_from_slice(&[
            0, 0x0b, 0, 2, 1, 0, 0, 0x23, 0, 0, 0, 0x10, 0, 0x0e, 0, 0x0c, 2, b'h', b'2', 8,
        ]);
        ext.extend_from_slice(b"http/1.1");
        h.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        h.extend(ext);
        let len = (h.len() - 4) as u32;
        h[1..4].copy_from_slice(&len.to_be_bytes()[1..]);
        tls_record(22, &h)
    }

    pub fn server_flight(&self, rng: &mut Rng, host_idx: usize) -> Vec<u8> {
        let mut sh = vec![2, 0, 0, 70, 3, 3];
        sh.extend(rng.bytes(32));
        sh.push(32);
        sh.extend(rng.bytes(32));
        sh.extend_from_slice(&[0xc0, 0x2f, 0]);
        let mut out = tls_record(22, &sh);
        let cert = &self.certs[host_idx % self.certs.len()];
        let mut c = vec![11];
        c.extend_from_slice(&(cert.len() as u32).to_be_bytes()[1..]);
        c.extend_from_slice(cert);
        out.extend(tls_record(22, &c));
        out.extend(tls_record(22, &[14, 0, 0, 0]));
        out
    }

    pub fn client_finish(&self, rng: &mut Rng) -> Vec<u8> {
        let mut out = tls_record(22, &rng.bytes(70));
        out.extend(tls_record(20, &[1]));
        out.extend(tls_record(22, &rng.bytes(40)));
        out
    }

    pub fn app_data(&self, rng: &mut Rng, len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        let mut left = len;
        while left > 0 {
            let n = left.min(16_384);
            out.extend(tls_record(23, &rng.bytes(n + 24)));
            left -= n;
        }
        out
    }
}

fn endpoint(rng: &mut Rng, v6: bool, net: u8, port: u16) -> Endpoint {
    let mut ip = [0u8; 16];
    if v6 {
        ip[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
        ip[4] = net;
        ip[8..].copy_from_slice(&rng.bytes(8));
    } else {
        ip[0] = net;
        ip[1..4].copy_from_slice(&rng.bytes(3));
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&rng.bytes(6));
    mac[0] &= 0xfe;
    Endpoint { ip, port, mac }
}

/// Fixed hosts, so flows repeat addresses like in real traffic.
struct Hosts {
    clients4: Vec<Endpoint>,
    clients6: Vec<Endpoint>,
    servers4: Vec<Endpoint>,
    servers6: Vec<Endpoint>,
}

impl Hosts {
    fn new(rng: &mut Rng) -> Hosts {
        Hosts {
            clients4: (0..40).map(|_| endpoint(rng, false, 10, 0)).collect(),
            clients6: (0..10).map(|_| endpoint(rng, true, 1, 0)).collect(),
            servers4: (0..HOSTS.len())
                .map(|_| endpoint(rng, false, 93, 0))
                .collect(),
            servers6: (0..HOSTS.len())
                .map(|_| endpoint(rng, true, 2, 0))
                .collect(),
        }
    }

    fn pair(&self, rng: &mut Rng, sport: u16) -> (Link, Endpoint, Endpoint, usize) {
        let v6 = rng.chance(0.2);
        let link = Link {
            v6,
            vlan: if rng.chance(0.1) { Some(100) } else { None },
        };
        let si = rng.below(HOSTS.len() as u64) as usize;
        let mut c = *rng.pick(if v6 { &self.clients6 } else { &self.clients4 });
        c.port = rng.range(32_768, 61_000) as u16;
        let mut s = if v6 {
            self.servers6[si]
        } else {
            self.servers4[si]
        };
        s.port = sport;
        (link, c, s, si)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scenario {
    /// Many short plaintext HTTP flows.
    Web,
    /// TLS flows: handshake + encrypted application data.
    Tls,
    /// DNS queries and responses over UDP.
    Dns,
    /// A few long flows carrying compressible log text.
    Bulk,
    /// All of the above, interleaved.
    Mixed,
    /// A network telescope: unsolicited packets into a dark /16 (and /48)
    /// from very many sources to very many ports, mostly one packet per flow.
    Telescope,
}

impl Scenario {
    pub const ALL: [Scenario; 6] = [
        Scenario::Web,
        Scenario::Tls,
        Scenario::Dns,
        Scenario::Bulk,
        Scenario::Mixed,
        Scenario::Telescope,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Scenario::Web => "web",
            Scenario::Tls => "tls",
            Scenario::Dns => "dns",
            Scenario::Bulk => "bulk",
            Scenario::Mixed => "mixed",
            Scenario::Telescope => "telescope",
        }
    }
}

/// Telescope traffic: `n` packets into a dark net, nearly all unsolicited
/// and unanswered. See `Scenario::Telescope`.
fn telescope(rng: &mut Rng, n: usize, t0: u64, span_us: u64) -> Timeline {
    const COMMON: [u16; 16] = [
        23, 22, 80, 443, 445, 3389, 8080, 2323, 5555, 1433, 3306, 6379, 8443, 21, 25, 5900,
    ];
    const UDP: [u16; 7] = [53, 123, 161, 1900, 5060, 11211, 19];
    let (router, sensor) = ([0x00, 0x16, 0x3e, 0, 0, 1], [0x00, 0x50, 0x56, 0x9c, 0, 2]);
    let v4 = |a: u32| {
        let mut ip = [0u8; 16];
        ip[..4].copy_from_slice(&a.to_be_bytes());
        ip
    };
    // A few heavy scanners (some with a fixed source port, like masscan) and
    // a long tail of sources seen once or twice.
    let scanners: Vec<(u32, Option<u16>)> = (0..40)
        .map(|_| {
            (
                rng.next_u64() as u32,
                rng.chance(0.5).then(|| rng.range(40_000, 65_000) as u16),
            )
        })
        .collect();
    let mut sweep: Vec<u16> = vec![1; scanners.len()];
    let mut tl = Vec::with_capacity(n);
    for _ in 0..n {
        let t = t0 + rng.below(span_us);
        let v6 = rng.chance(0.03);
        let dark = |rng: &mut Rng| {
            if v6 {
                let mut ip = [
                    0x20, 0x01, 0x0d, 0xb8, 0x0d, 0xa7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                ];
                ip[8..].copy_from_slice(&rng.bytes(8));
                ip
            } else {
                v4((198 << 24) | (18 << 16) | rng.below(1 << 16) as u32)
            }
        };
        let remote = |rng: &mut Rng| {
            if v6 {
                let mut ip = [0x2a, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                ip[2..].copy_from_slice(&rng.bytes(14));
                ip
            } else {
                v4(rng.next_u64() as u32)
            }
        };
        let link = Link { v6, vlan: None };
        let ipid = rng.next_u64() as u16;
        let r = rng.below(100);
        let (src, dst, proto, l4) = if r < 10 {
            // Backscatter: a DoS victim answers spoofed SYNs from the dark net.
            let src = Endpoint {
                ip: remote(rng),
                port: *rng.pick(&[80u16, 443, 53, 25, 22]),
                mac: router,
            };
            let dst = Endpoint {
                ip: dark(rng),
                port: rng.range(1024, 65_536) as u16,
                mac: sensor,
            };
            let flags = if rng.chance(0.6) { 0x12 } else { 0x14 };
            (
                src,
                dst,
                6,
                tcp_header(
                    src.port,
                    dst.port,
                    rng.next_u64() as u32,
                    rng.next_u64() as u32,
                    flags,
                    0,
                    &[],
                ),
            )
        } else {
            let (ip, sport) = if rng.chance(0.35) && !v6 {
                let k = rng.below(scanners.len() as u64) as usize;
                (v4(scanners[k].0), scanners[k].1.map(|p| (p, k)))
            } else {
                (remote(rng), None)
            };
            let sp = sport.map_or_else(|| rng.range(1024, 65_536) as u16, |(p, _)| p);
            let dp = match sport {
                // Heavy scanners sweep the port space.
                Some((_, k)) => {
                    sweep[k] = sweep[k].wrapping_add(1).max(1);
                    sweep[k]
                }
                None if rng.chance(0.5) => *rng.pick(&COMMON),
                None => rng.range(1, 65_536) as u16,
            };
            let src = Endpoint {
                ip,
                port: sp,
                mac: router,
            };
            let mut dst = Endpoint {
                ip: dark(rng),
                port: dp,
                mac: sensor,
            };
            if r < 85 {
                let win = *rng.pick(&[1024u16, 14_600, 29_200, 65_535]);
                (
                    src,
                    dst,
                    6,
                    tcp_header(sp, dp, rng.next_u64() as u32, 0, 0x02, win, &[]),
                )
            } else if r < 97 {
                dst.port = *rng.pick(&UDP);
                let n = *rng.pick(&[8usize, 16, 40, 48]);
                let pay = rng.bytes(n);
                (src, dst, 17, udp_header(sp, dst.port, &pay))
            } else {
                // ICMP echo request (no checksum needed for this test data).
                let mut icmp = vec![if v6 { 128 } else { 8 }, 0, 0, 0];
                icmp.extend_from_slice(&rng.bytes(4 + 32));
                (src, dst, if v6 { 58 } else { 1 }, icmp)
            }
        };
        tl.push((t, frame(link, &src, &dst, proto, ipid, &l4)));
    }
    tl
}

/// Generate a capture. `scale` is roughly the number of flows (packets for
/// `Telescope`).
pub fn generate(scenario: Scenario, seed: u64, scale: usize) -> PcapFile {
    let mut rng = Rng::new(seed);
    let hosts = Hosts::new(&mut rng);
    let tls = TlsGen::new(&mut rng);
    let mut tl: Timeline = Vec::new();
    let span_us = 60_000_000u64;
    let t0 = 1_793_000_000_000_000u64;

    let kinds: &[Scenario] = match scenario {
        Scenario::Telescope => {
            tl = telescope(&mut rng, scale, t0, span_us);
            &[]
        }
        Scenario::Mixed => &[Scenario::Web, Scenario::Tls, Scenario::Dns, Scenario::Bulk],
        s => std::slice::from_ref(match s {
            Scenario::Web => &Scenario::Web,
            Scenario::Tls => &Scenario::Tls,
            Scenario::Dns => &Scenario::Dns,
            _ => &Scenario::Bulk,
        }),
    };
    for i in 0..if kinds.is_empty() { 0 } else { scale } {
        let kind = kinds[i % kinds.len()];
        let start = t0 + rng.below(span_us);
        match kind {
            Scenario::Web => {
                let (link, c, s, si) = hosts.pair(&mut rng, 80);
                let mut conn = Conn::new(&mut rng, link, c, s, start);
                conn.handshake(&mut tl, &mut rng);
                for _ in 0..rng.range(1, 4) {
                    let req = http_request(&mut rng, HOSTS[si]);
                    conn.send(&mut tl, &mut rng, true, &req);
                    let resp = http_response(&mut rng);
                    conn.send(&mut tl, &mut rng, false, &resp);
                }
                conn.close(&mut tl, &mut rng);
            }
            Scenario::Tls => {
                let (link, c, s, si) = hosts.pair(&mut rng, 443);
                let mut conn = Conn::new(&mut rng, link, c, s, start);
                conn.handshake(&mut tl, &mut rng);
                let ch = tls.client_hello(&mut rng, HOSTS[si]);
                conn.send(&mut tl, &mut rng, true, &ch);
                let sf = tls.server_flight(&mut rng, si);
                conn.send(&mut tl, &mut rng, false, &sf);
                let cf = tls.client_finish(&mut rng);
                conn.send(&mut tl, &mut rng, true, &cf);
                for _ in 0..rng.range(1, 4) {
                    let n = rng.range(200, 800) as usize;
                    let a = tls.app_data(&mut rng, n);
                    conn.send(&mut tl, &mut rng, true, &a);
                    let n = rng.range(1_000, 80_000) as usize;
                    let a = tls.app_data(&mut rng, n);
                    conn.send(&mut tl, &mut rng, false, &a);
                }
                conn.close(&mut tl, &mut rng);
            }
            Scenario::Dns => {
                // DNS goes to one resolver over IPv4.
                let (link, _, mut s, si) = hosts.pair(&mut rng, 53);
                let link = Link { v6: false, ..link };
                let mut c = *rng.pick(&hosts.clients4);
                c.port = rng.range(32_768, 61_000) as u16;
                s.ip = hosts.servers4[0].ip;
                let id = rng.next_u64() as u16;
                let mut q = id.to_be_bytes().to_vec();
                q.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
                for label in HOSTS[si].split('.') {
                    q.push(label.len() as u8);
                    q.extend_from_slice(label.as_bytes());
                }
                q.extend_from_slice(&[0, 0, 1, 0, 1]);
                let mut r = q.clone();
                r[2..4].copy_from_slice(&[0x81, 0x80]);
                r[7] = 1;
                r.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4]);
                r.extend_from_slice(&s.ip[..4]);
                let ipid = rng.next_u64() as u16;
                tl.push((
                    start,
                    frame(link, &c, &s, 17, ipid, &udp_header(c.port, 53, &q)),
                ));
                let t = start + rng.range(500, 30_000);
                tl.push((
                    t,
                    frame(link, &s, &c, 17, ipid ^ 0x5a5a, &udp_header(53, c.port, &r)),
                ));
            }
            _ => {
                let (link, c, s, _) = hosts.pair(&mut rng, 514);
                let mut conn = Conn::new(&mut rng, link, c, s, start);
                conn.handshake(&mut tl, &mut rng);
                let mut log = String::new();
                let lines = rng.range(2_000, 10_000);
                for l in 0..lines {
                    let nw = rng.range(4, 14) as usize;
                    log.push_str(&format!(
                        "2026-10-28T12:{:02}:{:02}.{:03}Z {} app[{}]: {} id={}\n",
                        (l / 1000) % 60,
                        (l / 17) % 60,
                        rng.below(1000),
                        rng.pick(&["INFO", "INFO", "INFO", "WARN", "DEBUG", "ERROR"]),
                        rng.range(1000, 1010),
                        words(&mut rng, nw),
                        rng.below(1 << 20)
                    ));
                }
                conn.send(&mut tl, &mut rng, true, log.as_bytes());
                conn.close(&mut tl, &mut rng);
            }
        }
    }

    tl.sort_by_key(|(t, _)| *t);
    let packets = tl
        .into_iter()
        .map(|(t, data)| Packet {
            ts_sec: (t / 1_000_000) as u32,
            ts_frac: (t % 1_000_000) as u32,
            orig_len: data.len() as u32,
            data,
        })
        .collect();
    let header = make_header(false, false, 1);
    PcapFile {
        header,
        format: crate::pcap::Format::parse(&header).unwrap(),
        packets,
        trailer: Vec::new(),
    }
}
