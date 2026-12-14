//! Bidirectional flow keys.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Canonical (direction-independent) flow identifier: endpoint `a` is the
/// smaller of the two (address, port) pairs. IPv4 addresses occupy the first
/// four bytes of the 16-byte arrays. Non-TCP/UDP protocols use port 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    pub v6: bool,
    pub proto: u8,
    pub a: [u8; 16],
    pub pa: u16,
    pub b: [u8; 16],
    pub pb: u16,
}

impl FlowKey {
    /// Build a canonical key; also returns the packet direction
    /// (0 = sent by endpoint `a`, 1 = sent by endpoint `b`).
    pub fn new(
        v6: bool,
        proto: u8,
        src: [u8; 16],
        sp: u16,
        dst: [u8; 16],
        dp: u16,
    ) -> (FlowKey, u8) {
        if (src, sp) <= (dst, dp) {
            (
                FlowKey {
                    v6,
                    proto,
                    a: src,
                    pa: sp,
                    b: dst,
                    pb: dp,
                },
                0,
            )
        } else {
            (
                FlowKey {
                    v6,
                    proto,
                    a: dst,
                    pa: dp,
                    b: src,
                    pb: sp,
                },
                1,
            )
        }
    }

    pub fn ip_a(&self) -> IpAddr {
        to_ip(self.v6, &self.a)
    }

    pub fn ip_b(&self) -> IpAddr {
        to_ip(self.v6, &self.b)
    }

    pub fn has_ports(&self) -> bool {
        matches!(self.proto, 6 | 17)
    }
}

fn to_ip(v6: bool, b: &[u8; 16]) -> IpAddr {
    if v6 {
        IpAddr::V6(Ipv6Addr::from(*b))
    } else {
        IpAddr::V4(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
    }
}

pub fn proto_name(p: u8) -> String {
    match p {
        1 => "icmp".into(),
        6 => "tcp".into(),
        17 => "udp".into(),
        58 => "icmp6".into(),
        n => format!("ip-proto-{n}"),
    }
}

impl fmt::Display for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fmt_ep = |ip: IpAddr, port: u16| match (ip, self.has_ports()) {
            (IpAddr::V6(_), true) => format!("[{ip}]:{port}"),
            (_, true) => format!("{ip}:{port}"),
            _ => ip.to_string(),
        };
        write!(
            f,
            "{} {} <-> {}",
            proto_name(self.proto),
            fmt_ep(self.ip_a(), self.pa),
            fmt_ep(self.ip_b(), self.pb)
        )
    }
}
