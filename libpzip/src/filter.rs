//! A small flow filter language, evaluated against the flow index and, for
//! `time` and `src`/`dst`, against single packets.
//!
//! ```text
//! expr    := or
//! or      := and ("or" and)*
//! and     := unary ("and" unary)*
//! unary   := "not" unary | "(" expr ")" | prim
//! prim    := [DIR] ("host" IP | "net" IP/LEN | "port" N) | "proto" (tcp|udp|icmp|icmp6|N)
//!          | ("packets" | "pkts") CMP N
//!          | "bytes" CMP SIZE                 SIZE: N with optional K, M, G (×1024)
//!          | ("duration" | "dur") CMP SPAN    SPAN: N with optional ns, us, ms, s, m, h, d (default s)
//!          | "start" CMP TIME | "end" CMP TIME
//!          | "time" CMP TIME | "time" TIME ".." TIME
//! DIR     := "src" | "dst" | "src or dst" | "src and dst"
//! CMP     := "=" | "==" | "!=" | "<" | "<=" | ">" | ">="
//! TIME    := YYYY-MM-DD[THH:MM[:SS[.frac]]][Z] (UTC) | Unix seconds[.frac]
//! ```
//!
//! - Address, port and protocol predicates match bidirectionally: `host X`
//!   matches flows where either side is X. As in BPF, `src`/`dst` restrict
//!   `host`, `net` and `port` to the packet's sender or receiver; they are
//!   decided per packet, from its direction within the flow, unless both or
//!   neither of the flow's endpoints match. `src and dst` needs both.
//! - `packets`, `bytes`, `duration`, `start` and `end` are flow statistics
//!   from the flow index. `start`/`end` are the flow's earliest and latest
//!   packet time, `duration` their difference.
//! - `time` is per packet: `time A .. B` keeps the packets with
//!   A ≤ time < B, also those that could not be dissected.
//! - Packets that could not be dissected match only `time` and negated
//!   predicates.
//!
//! Evaluation is in two steps. [`Expr::matches_flow`] decides per flow,
//! from the index alone, whether all, none or some of its packets can
//! match; only flows with [`Match::Some`] need [`Expr::matches_packet`].

use crate::flow::FlowKey;
use anyhow::{Context, Result, anyhow, bail};
use std::net::IpAddr;

/// What the filter sees of a flow: its key and statistics. Times are
/// nanoseconds since the Unix epoch.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlowInfo {
    /// `None` for the packets that could not be dissected.
    pub key: Option<FlowKey>,
    /// False when the index holds no addresses (`--index ports`): the
    /// key's addresses are zeros, and `host`/`net` are decided per packet.
    pub addrs_known: bool,
    pub packets: u64,
    pub bytes: u64,
    /// Earliest and latest packet time.
    pub start_ns: u64,
    pub end_ns: u64,
}

/// How many of a flow's packets an expression can match.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Match {
    None,
    /// Some packets may match: decide per packet.
    Some,
    All,
}

impl Match {
    fn not(self) -> Match {
        match self {
            Match::None => Match::All,
            Match::Some => Match::Some,
            Match::All => Match::None,
        }
    }

    fn of(b: bool) -> Match {
        if b { Match::All } else { Match::None }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cmp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

impl Cmp {
    fn test(self, v: u64, x: u64) -> bool {
        match self {
            Cmp::Eq => v == x,
            Cmp::Ne => v != x,
            Cmp::Lt => v < x,
            Cmp::Le => v <= x,
            Cmp::Gt => v > x,
            Cmp::Ge => v >= x,
        }
    }

    /// Whether `v cmp x` holds for all, none or some `v` in `lo..=hi`.
    fn test_range(self, lo: u64, hi: u64, x: u64) -> Match {
        let (all, none) = match self {
            Cmp::Eq => (lo == x && hi == x, x < lo || x > hi),
            Cmp::Ne => (x < lo || x > hi, lo == x && hi == x),
            Cmp::Lt => (hi < x, lo >= x),
            Cmp::Le => (hi <= x, lo > x),
            Cmp::Gt => (lo > x, hi <= x),
            Cmp::Ge => (lo >= x, hi < x),
        };
        if all {
            Match::All
        } else if none {
            Match::None
        } else {
            Match::Some
        }
    }
}

/// Which endpoint of a packet `host`, `net` and `port` look at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// Either (`src or dst`, the default).
    Either,
    /// Both (`src and dst`).
    Both,
    /// The sender (`src`).
    Src,
    /// The receiver (`dst`).
    Dst,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stat {
    Packets,
    Bytes,
    /// Nanoseconds.
    Duration,
    /// Nanoseconds since the epoch.
    Start,
    End,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Expr {
    Host(Dir, IpAddr),
    Net(Dir, IpAddr, u8),
    Port(Dir, u16),
    Proto(u8),
    /// A flow statistic compared with a value.
    Stat(Stat, Cmp, u64),
    /// The packet timestamp (ns since the epoch) compared with a value.
    Time(Cmp, u64),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
}

impl Expr {
    pub fn parse(s: &str) -> Result<Expr> {
        let toks = tokens(s);
        let mut p = Parser {
            toks: toks.iter().map(String::as_str).collect(),
            pos: 0,
        };
        let e = p.or()?;
        if let Some(t) = p.toks.get(p.pos) {
            bail!("unexpected token '{t}' in filter");
        }
        Ok(e)
    }

    /// Combine the results of the predicates by `not`, `and`, `or`.
    fn eval(&self, prim: &dyn Fn(&Expr) -> Match) -> Match {
        match self {
            Expr::Not(e) => e.eval(prim).not(),
            Expr::And(a, b) => a.eval(prim).min(b.eval(prim)),
            Expr::Or(a, b) => a.eval(prim).max(b.eval(prim)),
            p => prim(p),
        }
    }

    /// Whether all, none or some packets of flow `f` match.
    pub fn matches_flow(&self, f: &FlowInfo) -> Match {
        self.eval(&|p| match p {
            Expr::Time(c, x) => c.test_range(f.start_ns, f.end_ns, *x),
            Expr::Host(..) | Expr::Net(..) if !f.addrs_known => {
                Match::of(f.key.is_some()).min(Match::Some)
            }
            p => f.key.as_ref().map_or(Match::None, |k| p.on_flow(k, f)),
        })
    }

    /// What a summary of a capture or block says: `None` if no packet there
    /// can match. `host X` is ruled out when the address filter
    /// (`may_contain`) says `X` is certainly absent, `time` by the span of
    /// packet times (ns), if known; everything else is unknown.
    pub fn matches_summary(
        &self,
        may_contain: &dyn Fn(IpAddr) -> bool,
        span_ns: Option<(u64, u64)>,
    ) -> Match {
        self.eval(&|p| match (p, span_ns) {
            (Expr::Host(_, ip), _) if !may_contain(*ip) => Match::None,
            (Expr::Time(c, x), Some((lo, hi))) => c.test_range(lo, hi, *x),
            _ => Match::Some,
        })
    }

    /// Whether a packet of flow `f` with direction `dir` (0 = sent by the
    /// key's endpoint `a`, as in [`crate::dissect::Dissection::dir`]) and
    /// timestamp `ts_ns` matches. `f.key` must hold the real addresses (the
    /// packet's own key when the index has none).
    pub fn matches_packet(&self, f: &FlowInfo, dir: u8, ts_ns: u64) -> bool {
        match self {
            Expr::Not(e) => !e.matches_packet(f, dir, ts_ns),
            Expr::And(a, b) => a.matches_packet(f, dir, ts_ns) && b.matches_packet(f, dir, ts_ns),
            Expr::Or(a, b) => a.matches_packet(f, dir, ts_ns) || b.matches_packet(f, dir, ts_ns),
            Expr::Time(c, x) => c.test(ts_ns, *x),
            prim => f.key.as_ref().is_some_and(|k| match prim.dir() {
                Some(d @ (Dir::Src | Dir::Dst)) => {
                    let (a, b) = prim.endpoints(k);
                    if (d == Dir::Src) == (dir == 0) { a } else { b }
                }
                _ => prim.on_flow(k, f) == Match::All,
            }),
        }
    }

    /// Whether the filter has a `port` predicate.
    pub fn uses_ports(&self) -> bool {
        match self {
            Expr::Not(e) => e.uses_ports(),
            Expr::And(a, b) | Expr::Or(a, b) => a.uses_ports() || b.uses_ports(),
            p => matches!(p, Expr::Port(..)),
        }
    }

    /// Whether the filter looks at packet directions (`src`, `dst`).
    pub fn directional(&self) -> bool {
        match self {
            Expr::Not(e) => e.directional(),
            Expr::And(a, b) | Expr::Or(a, b) => a.directional() || b.directional(),
            p => matches!(p.dir(), Some(Dir::Src | Dir::Dst)),
        }
    }

    fn dir(&self) -> Option<Dir> {
        match *self {
            Expr::Host(d, _) | Expr::Net(d, ..) | Expr::Port(d, _) => Some(d),
            _ => None,
        }
    }

    /// Whether `host`, `net` or `port` holds for the key's endpoint `a` and
    /// for endpoint `b`, ignoring the direction.
    fn endpoints(&self, k: &FlowKey) -> (bool, bool) {
        let at = |ip: IpAddr, port: u16| match *self {
            Expr::Host(_, x) => ip == x,
            Expr::Net(_, net, len) => in_net(ip, net, len),
            Expr::Port(_, p) => k.has_ports() && port == p,
            _ => unreachable!(),
        };
        (at(k.ip_a(), k.pa), at(k.ip_b(), k.pb))
    }

    /// Whether all, none or some packets of the flow with key `k` match a
    /// predicate other than `time`: some only for `src`/`dst` with one
    /// matching endpoint.
    fn on_flow(&self, k: &FlowKey, f: &FlowInfo) -> Match {
        match *self {
            Expr::Host(d, ..) | Expr::Net(d, ..) | Expr::Port(d, _) => {
                let (a, b) = self.endpoints(k);
                match d {
                    Dir::Either => Match::of(a || b),
                    Dir::Both => Match::of(a && b),
                    Dir::Src | Dir::Dst if a && b => Match::All,
                    Dir::Src | Dir::Dst => Match::of(a || b).min(Match::Some),
                }
            }
            Expr::Proto(p) => Match::of(k.proto == p),
            Expr::Stat(s, c, x) => Match::of(c.test(
                match s {
                    Stat::Packets => f.packets,
                    Stat::Bytes => f.bytes,
                    Stat::Duration => f.end_ns.saturating_sub(f.start_ns),
                    Stat::Start => f.start_ns,
                    Stat::End => f.end_ns,
                },
                x,
            )),
            _ => unreachable!(),
        }
    }
}

fn in_net(ip: IpAddr, net: IpAddr, len: u8) -> bool {
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(n)) => {
            let mask = u32::MAX.checked_shl(32 - len as u32).unwrap_or(0);
            u32::from(a) & mask == u32::from(n) & mask
        }
        (IpAddr::V6(a), IpAddr::V6(n)) => {
            let mask = u128::MAX.checked_shl(128 - len as u32).unwrap_or(0);
            u128::from(a) & mask == u128::from(n) & mask
        }
        _ => false,
    }
}

/// Split into words, parentheses, comparison operators and "..".
fn tokens(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut chars = s.chars().peekable();
    let flush = |w: &mut String, out: &mut Vec<String>| {
        if !w.is_empty() {
            out.push(std::mem::take(w));
        }
    };
    while let Some(c) = chars.next() {
        let op = match c {
            '(' | ')' => Some(c.to_string()),
            '<' | '>' | '!' | '=' => {
                let mut t = c.to_string();
                if chars.peek() == Some(&'=') {
                    t.push(chars.next().unwrap());
                }
                Some(t)
            }
            '.' if chars.peek() == Some(&'.') => {
                chars.next();
                Some("..".to_string())
            }
            c if c.is_whitespace() => {
                flush(&mut word, &mut out);
                None
            }
            c => {
                word.push(c);
                None
            }
        };
        if let Some(t) = op {
            flush(&mut word, &mut out);
            out.push(t);
        }
    }
    flush(&mut word, &mut out);
    out
}

fn parse_cmp(t: &str) -> Result<Cmp> {
    Ok(match t {
        "=" | "==" => Cmp::Eq,
        "!=" => Cmp::Ne,
        "<" => Cmp::Lt,
        "<=" => Cmp::Le,
        ">" => Cmp::Gt,
        ">=" => Cmp::Ge,
        t => bail!("expected a comparison (=, !=, <, <=, >, >=), got '{t}'"),
    })
}

/// A decimal number scaled by `unit`, e.g. "1.5" × 1e9. Exact for up to 9
/// fraction digits.
fn scaled(s: &str, unit: u64) -> Result<u64> {
    let (int, frac) = s.split_once('.').unwrap_or((s, ""));
    let bad = || anyhow!("bad number '{s}'");
    if int.is_empty() && frac.is_empty()
        || !int.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit())
    {
        return Err(bad());
    }
    let i: u64 = if int.is_empty() {
        0
    } else {
        int.parse().map_err(|_| bad())?
    };
    let mut v = i.checked_mul(unit).ok_or_else(bad)?;
    let mut place = unit;
    for d in frac.bytes() {
        place /= 10;
        v = v.checked_add((d - b'0') as u64 * place).ok_or_else(bad)?;
    }
    Ok(v)
}

fn split_suffix(s: &str) -> (&str, &str) {
    let i = s.find(|c: char| c.is_ascii_alphabetic()).unwrap_or(s.len());
    (&s[..i], &s[i..])
}

fn parse_size(s: &str) -> Result<u64> {
    let (n, suf) = split_suffix(s);
    let unit = match suf.to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "K" | "KB" | "KIB" => 1 << 10,
        "M" | "MB" | "MIB" => 1 << 20,
        "G" | "GB" | "GIB" => 1 << 30,
        _ => bail!("bad size suffix in '{s}' (use K, M or G)"),
    };
    scaled(n, unit)
}

fn parse_span(s: &str) -> Result<u64> {
    let (n, suf) = split_suffix(s);
    let unit = match suf {
        "ns" => 1,
        "us" | "µs" => 1_000,
        "ms" => 1_000_000,
        "" | "s" => 1_000_000_000,
        "m" | "min" => 60_000_000_000,
        "h" => 3_600_000_000_000,
        "d" => 86_400_000_000_000,
        _ => bail!("bad duration unit in '{s}' (use ns, us, ms, s, m, h or d)"),
    };
    scaled(n, unit)
}

/// Days from 1970-01-01 to the given civil date (proleptic Gregorian).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// A point in time as nanoseconds since the epoch: an ISO 8601 UTC date
/// and time, or Unix seconds.
pub fn parse_time(s: &str) -> Result<u64> {
    if !s.contains('-') {
        return scaled(s, 1_000_000_000).with_context(|| format!("bad time '{s}'"));
    }
    let bad = || anyhow!("bad time '{s}' (use YYYY-MM-DDTHH:MM:SS, UTC, or Unix seconds)");
    let t = s.strip_suffix('Z').unwrap_or(s);
    let (date, clock) = t.split_once('T').unwrap_or((t, ""));
    let num = |x: &str| x.parse::<i64>().map_err(|_| bad());
    let d: Vec<&str> = date.split('-').collect();
    let [y, mo, dd] = d[..] else {
        return Err(bad());
    };
    let (y, mo, dd) = (num(y)?, num(mo)?, num(dd)?);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&mo) || !(1..=31).contains(&dd) {
        return Err(bad());
    }
    let mut secs_ns = 0u64;
    if !clock.is_empty() {
        let c: Vec<&str> = clock.split(':').collect();
        let (h, mi, sec) = match c[..] {
            [h, mi] => (num(h)?, num(mi)?, 0),
            [h, mi, sec] => (
                num(h)?,
                num(mi)?,
                scaled(sec, 1_000_000_000).map_err(|_| bad())?,
            ),
            _ => return Err(bad()),
        };
        if !(0..24).contains(&h) || !(0..60).contains(&mi) || sec >= 61_000_000_000 {
            return Err(bad());
        }
        secs_ns = (h * 3600 + mi * 60) as u64 * 1_000_000_000 + sec;
    }
    Ok(days_from_civil(y, mo, dd) as u64 * 86_400_000_000_000 + secs_ns)
}

/// A time (ns since the epoch) as `YYYY-MM-DDTHH:MM:SS[.frac]Z`, the form
/// `parse_time` reads; the fraction has as many digits as needed, up to 9.
pub fn format_time(ns: u64) -> String {
    let (secs, frac) = (ns / 1_000_000_000, ns % 1_000_000_000);
    let (days, rem) = ((secs / 86_400) as i64, secs % 86_400);
    // Howard Hinnant's civil_from_days
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + (m <= 2) as i64;
    let mut out = format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}",
        rem / 3600,
        rem / 60 % 60,
        rem % 60
    );
    if frac > 0 {
        let f = format!("{frac:09}");
        out += ".";
        out += f.trim_end_matches('0');
    }
    out + "Z"
}

struct Parser<'a> {
    toks: Vec<&'a str>,
    pos: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<&'a str> {
        self.toks.get(self.pos).copied()
    }

    fn next(&mut self) -> Result<&'a str> {
        let t = self
            .peek()
            .ok_or_else(|| anyhow!("unexpected end of filter"))?;
        self.pos += 1;
        Ok(t)
    }

    fn or(&mut self) -> Result<Expr> {
        let mut e = self.and()?;
        while self.peek() == Some("or") {
            self.pos += 1;
            e = Expr::Or(Box::new(e), Box::new(self.and()?));
        }
        Ok(e)
    }

    fn and(&mut self) -> Result<Expr> {
        let mut e = self.unary()?;
        while self.peek() == Some("and") {
            self.pos += 1;
            e = Expr::And(Box::new(e), Box::new(self.unary()?));
        }
        Ok(e)
    }

    fn stat(&mut self, s: Stat, value: fn(&str) -> Result<u64>) -> Result<Expr> {
        let c = parse_cmp(self.next()?)?;
        Ok(Expr::Stat(s, c, value(self.next()?)?))
    }

    /// `host`, `net` or `port` (the keyword `kw`, already read) and its argument.
    fn endpoint(&mut self, d: Dir, kw: &str) -> Result<Expr> {
        match kw {
            "host" => Ok(Expr::Host(
                d,
                self.next()?.parse().context("bad host address")?,
            )),
            "net" => {
                let arg = self.next()?;
                let (ip, len) = arg
                    .split_once('/')
                    .ok_or_else(|| anyhow!("net needs CIDR notation"))?;
                let ip: IpAddr = ip.parse().context("bad net address")?;
                let len: u8 = len.parse().context("bad prefix length")?;
                if len > if ip.is_ipv4() { 32 } else { 128 } {
                    bail!("prefix length {len} too long");
                }
                Ok(Expr::Net(d, ip, len))
            }
            "port" => Ok(Expr::Port(d, self.next()?.parse().context("bad port")?)),
            t => bail!("expected host, net or port after src/dst, got '{t}'"),
        }
    }

    fn unary(&mut self) -> Result<Expr> {
        match self.next()? {
            "not" => Ok(Expr::Not(Box::new(self.unary()?))),
            "(" => {
                let e = self.or()?;
                if self.next()? != ")" {
                    bail!("expected ')' in filter");
                }
                Ok(e)
            }
            t @ ("host" | "net" | "port") => self.endpoint(Dir::Either, t),
            t @ ("src" | "dst") => {
                let mut d = if t == "src" { Dir::Src } else { Dir::Dst };
                // `src or dst`, `src and dst`, in either order.
                let other = if t == "src" { "dst" } else { "src" };
                if let Some(op @ ("or" | "and")) = self.peek()
                    && self.toks.get(self.pos + 1) == Some(&other)
                {
                    self.pos += 2;
                    d = if op == "or" { Dir::Either } else { Dir::Both };
                }
                let kw = self.next()?;
                self.endpoint(d, kw)
            }
            "proto" => Ok(Expr::Proto(match self.next()? {
                "tcp" => 6,
                "udp" => 17,
                "icmp" => 1,
                "icmp6" => 58,
                n => n.parse().context("bad protocol")?,
            })),
            "packets" | "pkts" => self.stat(Stat::Packets, |s| {
                s.parse().with_context(|| format!("bad packet count '{s}'"))
            }),
            "bytes" => self.stat(Stat::Bytes, parse_size),
            "duration" | "dur" => self.stat(Stat::Duration, parse_span),
            "start" => self.stat(Stat::Start, parse_time),
            "end" => self.stat(Stat::End, parse_time),
            "time" => {
                let t = self.next()?;
                if let Ok(c) = parse_cmp(t) {
                    return Ok(Expr::Time(c, parse_time(self.next()?)?));
                }
                let from = parse_time(t)?;
                if self.peek() != Some("..") {
                    bail!("expected 'time CMP TIME' or 'time FROM .. TO' after 'time {t}'");
                }
                self.pos += 1;
                let to = parse_time(self.next()?)?;
                Ok(Expr::And(
                    Box::new(Expr::Time(Cmp::Ge, from)),
                    Box::new(Expr::Time(Cmp::Lt, to)),
                ))
            }
            t => bail!("unexpected token '{t}' in filter"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(a: [u8; 4], pa: u16, b: [u8; 4], pb: u16) -> FlowKey {
        let mut x = [0; 16];
        let mut y = [0; 16];
        x[..4].copy_from_slice(&a);
        y[..4].copy_from_slice(&b);
        FlowKey::new(false, 6, x, pa, y, pb).0
    }

    const S: u64 = 1_000_000_000;

    fn flow() -> FlowInfo {
        let k = key([10, 0, 0, 1], 5555, [1, 2, 3, 4], 443);
        FlowInfo {
            key: Some(k),
            addrs_known: true,
            packets: 120,
            bytes: 3 << 20,
            start_ns: 1000 * S,
            end_ns: 1090 * S,
        }
    }

    #[test]
    fn parse_and_match() {
        let f = flow();
        let t = |s: &str| Expr::parse(s).unwrap().matches_flow(&f) == Match::All;
        assert!(t("host 1.2.3.4"));
        assert!(t("host 10.0.0.1 and port 443"));
        assert!(!t("port 80"));
        assert!(t("port 80 or (net 10.0.0.0/8 and proto tcp)"));
        assert!(t("not proto udp"));
        assert!(!t("not (host 1.2.3.4)"));
        let undissected = FlowInfo { key: None, ..f };
        assert_eq!(
            Expr::parse("host 1.2.3.4")
                .unwrap()
                .matches_flow(&undissected),
            Match::None
        );
        assert_eq!(
            Expr::parse("not host 1.2.3.4")
                .unwrap()
                .matches_flow(&undissected),
            Match::All
        );
        assert!(Expr::parse("host").is_err());
        assert!(Expr::parse("port 1 port").is_err());
    }

    #[test]
    fn flow_statistics() {
        let f = flow();
        let t = |s: &str| Expr::parse(s).unwrap().matches_flow(&f);
        assert_eq!(t("packets > 100"), Match::All);
        assert_eq!(t("pkts<=100"), Match::None);
        assert_eq!(t("bytes >= 3M and bytes < 3.5M"), Match::All);
        assert_eq!(t("bytes > 3145728"), Match::None);
        assert_eq!(t("duration = 90s"), Match::All);
        assert_eq!(t("dur >= 1.5m"), Match::All);
        assert_eq!(t("dur > 1.5m"), Match::None);
        assert_eq!(t("dur > 1m"), Match::All);
        assert_eq!(t("dur > 2m"), Match::None);
        assert_eq!(t("start >= 1000 and end < 1090.5"), Match::All);
        assert_eq!(t("start > 1970-01-01T00:16:40"), Match::None);
        assert!(Expr::parse("bytes > 3X").is_err());
        assert!(Expr::parse("packets 3").is_err());
        assert!(Expr::parse("dur > 1y").is_err());
    }

    #[test]
    fn time_is_per_packet() {
        let f = flow();
        let e = Expr::parse("time 1030 .. 1060").unwrap();
        assert_eq!(e.matches_flow(&f), Match::Some);
        assert!(!e.matches_packet(&f, 0, 1029 * S));
        assert!(e.matches_packet(&f, 0, 1030 * S));
        assert!(!e.matches_packet(&f, 0, 1060 * S));
        assert_eq!(
            Expr::parse("time >= 1000").unwrap().matches_flow(&f),
            Match::All
        );
        assert_eq!(
            Expr::parse("time > 1090").unwrap().matches_flow(&f),
            Match::None
        );
        assert_eq!(
            Expr::parse("not time < 1100").unwrap().matches_flow(&f),
            Match::None
        );
        // Undissected packets match time predicates too.
        let undissected = FlowInfo { key: None, ..f };
        assert!(e.matches_packet(&undissected, 0, 1040 * S));
        assert!(
            !Expr::parse("port 443 and time >= 0")
                .unwrap()
                .matches_packet(&undissected, 0, 1040 * S)
        );
        // Combining with a static predicate keeps "some" where it matters.
        assert_eq!(
            Expr::parse("port 80 and time >= 1030")
                .unwrap()
                .matches_flow(&f),
            Match::None
        );
        assert_eq!(
            Expr::parse("port 443 or time >= 1030")
                .unwrap()
                .matches_flow(&f),
            Match::All
        );
    }

    #[test]
    fn direction_is_per_packet() {
        // Endpoint a is 1.2.3.4:443, b is 10.0.0.1:5555; direction 0 is a sending.
        let f = flow();
        let flow_m = |s: &str| Expr::parse(s).unwrap().matches_flow(&f);
        let pkt = |s: &str, dir: u8| Expr::parse(s).unwrap().matches_packet(&f, dir, 1000 * S);
        assert_eq!(flow_m("src host 10.0.0.1"), Match::Some);
        assert!(!pkt("src host 10.0.0.1", 0) && pkt("src host 10.0.0.1", 1));
        assert!(pkt("dst host 10.0.0.1", 0) && !pkt("dst host 10.0.0.1", 1));
        assert!(pkt("src port 443", 0) && !pkt("src port 443", 1));
        assert!(pkt("dst net 10.0.0.0/8 and dst port 5555", 0));
        assert!(
            !pkt("src net 10.0.0.0/8 and dst port 443", 0)
                && pkt("src net 10.0.0.0/8 and dst port 443", 1)
        );
        assert_eq!(flow_m("src host 9.9.9.9"), Match::None);
        assert_eq!(flow_m("dst port 80"), Match::None);
        assert_eq!(flow_m("src net 0.0.0.0/0"), Match::All);
        assert_eq!(flow_m("not dst port 443"), Match::Some);
        assert!(pkt("not dst port 443", 0) && !pkt("not dst port 443", 1));
        // `src or dst` is the default; `src and dst` needs both endpoints.
        assert_eq!(flow_m("src or dst host 10.0.0.1"), Match::All);
        assert_eq!(flow_m("dst or src port 443"), Match::All);
        assert_eq!(flow_m("src and dst host 10.0.0.1"), Match::None);
        assert_eq!(flow_m("src and dst net 0.0.0.0/0"), Match::All);
        // `or`/`and` after a complete primitive are still operators.
        assert!(pkt("src host 10.0.0.1 or dst port 5555", 0));
        assert!(Expr::parse("src or dst").is_err());
        assert!(Expr::parse("src proto tcp").is_err());
        assert!(Expr::parse("src or port 80").is_err());
        assert!(Expr::parse("src host 10.0.0.1").unwrap().directional());
        assert!(
            !Expr::parse("src or dst host 10.0.0.1 and port 80")
                .unwrap()
                .directional()
        );
        // Undissected packets have no endpoints.
        let undissected = FlowInfo { key: None, ..f };
        assert_eq!(
            Expr::parse("src port 443")
                .unwrap()
                .matches_flow(&undissected),
            Match::None
        );
        // Without index addresses, the packet's own key decides.
        let no_addrs = FlowInfo {
            addrs_known: false,
            ..f
        };
        assert_eq!(
            Expr::parse("src host 10.0.0.1")
                .unwrap()
                .matches_flow(&no_addrs),
            Match::Some
        );
        assert_eq!(
            Expr::parse("src port 80").unwrap().matches_flow(&no_addrs),
            Match::None
        );
    }

    #[test]
    fn without_index_addresses() {
        let f = FlowInfo {
            addrs_known: false,
            ..flow()
        };
        let t = |s: &str| Expr::parse(s).unwrap().matches_flow(&f);
        assert_eq!(t("host 1.2.3.4"), Match::Some);
        assert_eq!(t("host 1.2.3.4 and port 80"), Match::None);
        assert_eq!(t("net 10.0.0.0/8 or port 443"), Match::All);
        assert_eq!(t("not host 1.2.3.4"), Match::Some);
        let undissected = FlowInfo { key: None, ..f };
        assert_eq!(
            Expr::parse("host 1.2.3.4")
                .unwrap()
                .matches_flow(&undissected),
            Match::None
        );
    }

    #[test]
    fn address_filter_rules_out_hosts() {
        let present: IpAddr = "10.0.0.1".parse().unwrap();
        let may = |ip: IpAddr| ip == present;
        let b = |s: &str| Expr::parse(s).unwrap().matches_summary(&may, None);
        assert_eq!(b("host 10.0.0.2"), Match::None);
        assert_eq!(b("host 10.0.0.2 and port 80"), Match::None);
        assert_eq!(b("host 10.0.0.1"), Match::Some);
        assert_eq!(b("host 10.0.0.2 or port 80"), Match::Some);
        assert_eq!(b("not host 10.0.0.2"), Match::All);
    }

    #[test]
    fn times_parse() {
        assert_eq!(parse_time("0").unwrap(), 0);
        assert_eq!(
            parse_time("1426550408.25").unwrap(),
            1_426_550_408_250_000_000
        );
        assert_eq!(
            parse_time("2015-03-17T00:00:08Z").unwrap(),
            1_426_550_408 * S
        );
        assert_eq!(
            parse_time("2015-03-17T00:00:08").unwrap(),
            1_426_550_408 * S
        );
        assert_eq!(parse_time("2015-03-17").unwrap(), 1_426_550_400 * S);
        assert_eq!(parse_time("2000-02-29T12:30").unwrap(), 951_827_400 * S);
        assert_eq!(
            parse_time("2015-03-17T00:00:08.000001").unwrap(),
            1_426_550_408 * S + 1000
        );
        for bad in [
            "2015-13-01",
            "2015-03-17T25:00",
            "2015-03",
            "yesterday",
            "1.2.3",
            "2015-03-17T10",
        ] {
            assert!(parse_time(bad).is_err(), "{bad}");
        }
        for ns in [
            0,
            1_426_550_408_250_000_000,
            951_827_400 * S,
            4_102_444_799_999_999_999,
        ] {
            assert_eq!(
                parse_time(&format_time(ns)).unwrap(),
                ns,
                "{}",
                format_time(ns)
            );
        }
        assert_eq!(
            format_time(1_426_550_408_250_000_000),
            "2015-03-17T00:00:08.25Z"
        );
        let toks = tokens("(bytes>=1M)and time 2015-03-17T10:00..2015-03-17T11:00");
        assert_eq!(
            toks,
            [
                "(",
                "bytes",
                ">=",
                "1M",
                ")",
                "and",
                "time",
                "2015-03-17T10:00",
                "..",
                "2015-03-17T11:00"
            ]
        );
    }
}
