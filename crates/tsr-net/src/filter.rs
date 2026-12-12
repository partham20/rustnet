//! Inbound packet filter: the tailnet's ACLs, as control sends them.
//!
//! Like Tailscale's own filter, it only judges packets coming in from the
//! tailnet, and lets replies to our own traffic through:
//!
//! * TCP: only a connection attempt (SYN without ACK) has to match a rule;
//!   other segments belong to a connection the OS already accepted or opened.
//! * UDP: a datagram is a reply if we sent one the other way recently.
//! * ICMP: echo replies and error messages are always let in.
//! * Non-first IP fragments carry no ports and are let in.
//!
//! Until control has sent a filter, everything is allowed, as before tsr
//! had one.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};
use tsr_control::tailcfg::FilterRule;

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;
const SCTP: u8 = 132;
/// Protocols a rule covers when it names none.
const DEFAULT_PROTOS: [u8; 4] = [TCP, UDP, ICMP, ICMPV6];
/// How long a UDP flow we started stays open for replies.
const UDP_FLOW_TIMEOUT: Duration = Duration::from_secs(120);
/// Most UDP flows remembered; the oldest are forgotten first.
const MAX_FLOWS: usize = 4096;

/// An inclusive address range within one family.
#[derive(Debug, Clone, Copy, PartialEq)]
struct IpRange {
    first: IpAddr,
    last: IpAddr,
}

impl IpRange {
    fn contains(&self, ip: IpAddr) -> bool {
        match (self.first, self.last, ip) {
            (IpAddr::V4(a), IpAddr::V4(b), IpAddr::V4(x)) => a <= x && x <= b,
            (IpAddr::V6(a), IpAddr::V6(b), IpAddr::V6(x)) => a <= x && x <= b,
            _ => false,
        }
    }
}

/// Parse "*", "ip", "ip/bits" or "ip-ip". `bits` is the deprecated separate
/// prefix length some servers send next to a plain IP.
fn parse_ranges(s: &str, bits: Option<u8>) -> Vec<IpRange> {
    let s = s.trim();
    if s == "*" {
        return vec![
            IpRange {
                first: Ipv4Addr::UNSPECIFIED.into(),
                last: Ipv4Addr::BROADCAST.into(),
            },
            IpRange {
                first: Ipv6Addr::UNSPECIFIED.into(),
                last: Ipv6Addr::from(u128::MAX).into(),
            },
        ];
    }
    if let Some((a, b)) = s.split_once('-') {
        return match (a.trim().parse::<IpAddr>(), b.trim().parse::<IpAddr>()) {
            (Ok(first), Ok(last)) if first.is_ipv4() == last.is_ipv4() && first <= last => {
                vec![IpRange { first, last }]
            }
            _ => Vec::new(),
        };
    }
    let net: Option<ipnet::IpNet> = match (s.parse::<ipnet::IpNet>(), s.parse::<IpAddr>()) {
        (Ok(n), _) => Some(n),
        (_, Ok(ip)) => {
            let max = if ip.is_ipv4() { 32 } else { 128 };
            ipnet::IpNet::new(ip, bits.unwrap_or(max).min(max)).ok()
        }
        _ => None,
    };
    net.map(|n| IpRange {
        first: n.network(),
        last: n.broadcast(),
    })
    .into_iter()
    .collect()
}

#[derive(Debug, Clone)]
struct Dst {
    ips: Vec<IpRange>,
    first: u16,
    last: u16,
}

#[derive(Debug, Clone)]
struct Rule {
    srcs: Vec<IpRange>,
    dsts: Vec<Dst>,
    protos: Vec<u8>,
}

impl Rule {
    fn from_wire(r: &FilterRule) -> Option<Rule> {
        let srcs: Vec<IpRange> = r
            .src_ips
            .iter()
            .flat_map(|s| parse_ranges(s, None))
            .collect();
        let dsts: Vec<Dst> = r
            .dst_ports
            .iter()
            .map(|d| Dst {
                ips: parse_ranges(&d.ip, d.bits),
                first: d.ports.first,
                last: d.ports.last,
            })
            .filter(|d| !d.ips.is_empty())
            .collect();
        // A rule with no destinations (e.g. one that only grants
        // capabilities) allows no traffic.
        if srcs.is_empty() || dsts.is_empty() {
            return None;
        }
        let protos = if r.ip_proto.is_empty() {
            DEFAULT_PROTOS.to_vec()
        } else {
            r.ip_proto
                .iter()
                .filter_map(|p| u8::try_from(*p).ok())
                .collect()
        };
        Some(Rule { srcs, dsts, protos })
    }

    fn allows(&self, p: &Parsed) -> bool {
        if !self.protos.contains(&p.proto) || !self.srcs.iter().any(|r| r.contains(p.src)) {
            return false;
        }
        self.dsts.iter().any(|d| {
            if !d.ips.iter().any(|r| r.contains(p.dst)) {
                return false;
            }
            match p.proto {
                TCP | UDP | SCTP => p
                    .dst_port
                    .is_some_and(|port| d.first <= port && port <= d.last),
                // ICMP has no ports; the address is enough.
                ICMP | ICMPV6 => true,
                // Other protocols only with a rule for all ports.
                _ => d.first == 0 && d.last == u16::MAX,
            }
        })
    }
}

/// The parts of an IP packet the filter looks at.
#[derive(Debug, PartialEq)]
struct Parsed {
    src: IpAddr,
    dst: IpAddr,
    proto: u8,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    /// TCP flags, or ICMP type.
    flags_or_type: u8,
    /// A fragment other than the first: no transport header.
    later_fragment: bool,
}

fn parse(p: &[u8]) -> Option<Parsed> {
    let (src, dst, mut proto, mut rest, later_fragment) = match p.first()? >> 4 {
        4 => {
            let ihl = usize::from(p[0] & 0x0f) * 4;
            if ihl < 20 || p.len() < ihl {
                return None;
            }
            let frag_offset = u16::from_be_bytes([p[6], p[7]]) & 0x1fff;
            (
                IpAddr::V4(Ipv4Addr::new(p[12], p[13], p[14], p[15])),
                IpAddr::V4(Ipv4Addr::new(p[16], p[17], p[18], p[19])),
                p[9],
                &p[ihl..],
                frag_offset != 0,
            )
        }
        6 => {
            if p.len() < 40 {
                return None;
            }
            let src: [u8; 16] = p[8..24].try_into().ok()?;
            let dst: [u8; 16] = p[24..40].try_into().ok()?;
            (
                IpAddr::V6(Ipv6Addr::from(src)),
                IpAddr::V6(Ipv6Addr::from(dst)),
                p[6],
                &p[40..],
                false,
            )
        }
        _ => return None,
    };
    let mut later_fragment = later_fragment;
    if src.is_ipv6() {
        // Skip extension headers: hop-by-hop, routing, destination options, fragment.
        loop {
            match proto {
                0 | 43 | 60 => {
                    let len = (usize::from(*rest.get(1)?) + 1) * 8;
                    proto = rest[0];
                    rest = rest.get(len..)?;
                }
                44 => {
                    let offset = u16::from_be_bytes([*rest.get(2)?, *rest.get(3)?]) >> 3;
                    later_fragment = offset != 0;
                    proto = rest[0];
                    rest = rest.get(8..)?;
                }
                _ => break,
            }
        }
    }
    let mut out = Parsed {
        src,
        dst,
        proto,
        src_port: None,
        dst_port: None,
        flags_or_type: 0,
        later_fragment,
    };
    if later_fragment {
        return Some(out);
    }
    match proto {
        TCP | UDP | SCTP => {
            if rest.len() < 4 {
                return None;
            }
            out.src_port = Some(u16::from_be_bytes([rest[0], rest[1]]));
            out.dst_port = Some(u16::from_be_bytes([rest[2], rest[3]]));
            if proto == TCP {
                out.flags_or_type = *rest.get(13)?;
            }
        }
        ICMP | ICMPV6 => out.flags_or_type = *rest.first()?,
        _ => {}
    }
    Some(out)
}

/// A UDP flow as seen from our side: (our addr, our port, peer addr, peer port).
type Flow = (IpAddr, u16, IpAddr, u16);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Accept,
    Drop,
}

#[derive(Default)]
pub struct Filter {
    /// `None` until control sends a filter: allow everything.
    rules: Option<Vec<Rule>>,
    udp_flows: HashMap<Flow, Instant>,
}

impl Filter {
    /// Replace the rules with the ones control sent.
    pub fn set_rules(&mut self, wire: &[FilterRule]) {
        let rules: Vec<Rule> = wire.iter().filter_map(Rule::from_wire).collect();
        tracing::info!(rules = rules.len(), "packet filter applied");
        self.rules = Some(rules);
    }

    /// Note a packet we send into the tailnet, so replies to it get in.
    pub fn outbound(&mut self, pkt: &[u8]) {
        let Some(p) = parse(pkt) else { return };
        if p.proto != UDP {
            return;
        }
        let (Some(sp), Some(dp)) = (p.src_port, p.dst_port) else {
            return;
        };
        if self.udp_flows.len() >= MAX_FLOWS {
            self.udp_flows.retain(|_, t| t.elapsed() < UDP_FLOW_TIMEOUT);
            if self.udp_flows.len() >= MAX_FLOWS {
                if let Some(oldest) = self
                    .udp_flows
                    .iter()
                    .min_by_key(|(_, t)| **t)
                    .map(|(k, _)| *k)
                {
                    self.udp_flows.remove(&oldest);
                }
            }
        }
        self.udp_flows
            .insert((p.src, sp, p.dst, dp), Instant::now());
    }

    /// Should this packet from the tailnet reach the OS?
    pub fn inbound(&self, pkt: &[u8]) -> Verdict {
        let Some(rules) = &self.rules else {
            return Verdict::Accept;
        };
        let Some(p) = parse(pkt) else {
            return Verdict::Drop;
        };
        if p.later_fragment {
            return Verdict::Accept;
        }
        let reply = match p.proto {
            // Anything but a fresh connection attempt (SYN set, ACK clear).
            TCP => p.flags_or_type & 0x12 != 0x02,
            UDP => match (p.src_port, p.dst_port) {
                (Some(sp), Some(dp)) => self
                    .udp_flows
                    .get(&(p.dst, dp, p.src, sp))
                    .is_some_and(|t| t.elapsed() < UDP_FLOW_TIMEOUT),
                _ => false,
            },
            // Echo reply, destination unreachable, time exceeded, parameter problem.
            ICMP => matches!(p.flags_or_type, 0 | 3 | 11 | 12),
            // Errors (1-4) and echo reply (129).
            ICMPV6 => matches!(p.flags_or_type, 1..=4 | 129),
            _ => false,
        };
        if reply || rules.iter().any(|r| r.allows(&p)) {
            Verdict::Accept
        } else {
            tracing::debug!(src = %p.src, dst = %p.dst, proto = p.proto, port = ?p.dst_port, "packet filter: dropped");
            Verdict::Drop
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tsr_control::tailcfg::{NetPortRange, PortRange};

    const ME: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
    const PEER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
    const OTHER: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 9);

    fn ipv4(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, l4: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 20];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
        p[8] = 64;
        p[9] = proto;
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p.extend_from_slice(l4);
        p
    }

    fn tcp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, flags: u8) -> Vec<u8> {
        let mut h = vec![0u8; 20];
        h[0..2].copy_from_slice(&sport.to_be_bytes());
        h[2..4].copy_from_slice(&dport.to_be_bytes());
        h[12] = 5 << 4;
        h[13] = flags;
        ipv4(TCP, src, dst, &h)
    }

    fn udp(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
        let mut h = vec![0u8; 8];
        h[0..2].copy_from_slice(&sport.to_be_bytes());
        h[2..4].copy_from_slice(&dport.to_be_bytes());
        ipv4(UDP, src, dst, &h)
    }

    fn icmp(src: Ipv4Addr, dst: Ipv4Addr, typ: u8) -> Vec<u8> {
        ipv4(ICMP, src, dst, &[typ, 0, 0, 0, 0, 0, 0, 0])
    }

    fn rule(src: &str, dst: &str, ports: (u16, u16), protos: &[i32]) -> FilterRule {
        FilterRule {
            src_ips: vec![src.into()],
            dst_ports: vec![NetPortRange {
                ip: dst.into(),
                bits: None,
                ports: PortRange {
                    first: ports.0,
                    last: ports.1,
                },
            }],
            ip_proto: protos.to_vec(),
        }
    }

    /// PEER may reach our SSH port; nothing else is allowed.
    fn ssh_only() -> Filter {
        let mut f = Filter::default();
        f.set_rules(&[rule("100.64.0.2", "100.64.0.1/32", (22, 22), &[])]);
        f
    }

    #[test]
    fn no_filter_yet_allows_everything() {
        let f = Filter::default();
        assert_eq!(f.inbound(&tcp(OTHER, ME, 1234, 80, 0x02)), Verdict::Accept);
    }

    #[test]
    fn empty_filter_drops_new_connections() {
        let mut f = Filter::default();
        f.set_rules(&[]);
        assert_eq!(f.inbound(&tcp(PEER, ME, 1234, 22, 0x02)), Verdict::Drop);
        assert_eq!(f.inbound(&icmp(PEER, ME, 8)), Verdict::Drop);
    }

    #[test]
    fn tcp_syn_must_match_a_rule() {
        let f = ssh_only();
        assert_eq!(f.inbound(&tcp(PEER, ME, 1234, 22, 0x02)), Verdict::Accept);
        assert_eq!(f.inbound(&tcp(PEER, ME, 1234, 80, 0x02)), Verdict::Drop);
        assert_eq!(f.inbound(&tcp(OTHER, ME, 1234, 22, 0x02)), Verdict::Drop);
        // SYN-ACK (reply to our connection) and plain ACKs pass.
        assert_eq!(f.inbound(&tcp(OTHER, ME, 80, 50000, 0x12)), Verdict::Accept);
        assert_eq!(f.inbound(&tcp(OTHER, ME, 80, 50000, 0x10)), Verdict::Accept);
    }

    #[test]
    fn udp_replies_need_an_outbound_flow() {
        let mut f = ssh_only();
        assert_eq!(f.inbound(&udp(OTHER, ME, 53, 40000)), Verdict::Drop);
        f.outbound(&udp(ME, OTHER, 40000, 53));
        assert_eq!(f.inbound(&udp(OTHER, ME, 53, 40000)), Verdict::Accept);
        // Same peer, another port: not a reply.
        assert_eq!(f.inbound(&udp(OTHER, ME, 53, 40001)), Verdict::Drop);
    }

    #[test]
    fn icmp_replies_pass_requests_need_a_rule() {
        let f = ssh_only();
        assert_eq!(f.inbound(&icmp(OTHER, ME, 0)), Verdict::Accept);
        assert_eq!(f.inbound(&icmp(OTHER, ME, 3)), Verdict::Accept);
        assert_eq!(f.inbound(&icmp(OTHER, ME, 8)), Verdict::Drop);
        // ICMP to an allowed destination passes whatever the ports say.
        assert_eq!(f.inbound(&icmp(PEER, ME, 8)), Verdict::Accept);
    }

    #[test]
    fn protocols_and_wildcards() {
        let mut f = Filter::default();
        f.set_rules(&[
            rule("*", "*", (0, 65535), &[i32::from(UDP)]),
            rule("100.64.0.0-100.64.0.5", "100.64.0.1", (0, 65535), &[47]),
        ]);
        assert_eq!(f.inbound(&udp(OTHER, ME, 1, 2)), Verdict::Accept);
        assert_eq!(f.inbound(&tcp(OTHER, ME, 1, 2, 0x02)), Verdict::Drop);
        assert_eq!(f.inbound(&ipv4(47, PEER, ME, &[0; 4])), Verdict::Accept);
        assert_eq!(f.inbound(&ipv4(47, OTHER, ME, &[0; 4])), Verdict::Drop);
    }

    #[test]
    fn later_fragments_pass() {
        let f = ssh_only();
        let mut p = tcp(OTHER, ME, 1, 80, 0x02);
        p[6] = 0x00;
        p[7] = 0x10; // fragment offset 16
        assert_eq!(f.inbound(&p), Verdict::Accept);
    }

    #[test]
    fn parses_ranges() {
        assert_eq!(parse_ranges("*", None).len(), 2);
        assert!(parse_ranges("100.64.0.0/10", None)[0].contains("100.127.1.1".parse().unwrap()));
        assert!(!parse_ranges("100.64.0.0/10", None)[0].contains("100.128.0.1".parse().unwrap()));
        assert!(parse_ranges("100.64.0.0", Some(24))[0].contains("100.64.0.200".parse().unwrap()));
        assert!(parse_ranges("fd7a:115c:a1e0::/48", None)[0]
            .contains("fd7a:115c:a1e0::5".parse().unwrap()));
        assert!(parse_ranges("1.2.3.4-1.2.3.1", None).is_empty());
        assert!(parse_ranges("not an ip", None).is_empty());
    }

    #[test]
    fn ipv6_tcp_is_parsed() {
        let mut p = vec![0u8; 40 + 20];
        p[0] = 0x60;
        p[6] = TCP;
        let src: Ipv6Addr = "fd7a:115c:a1e0::2".parse().unwrap();
        let dst: Ipv6Addr = "fd7a:115c:a1e0::1".parse().unwrap();
        p[8..24].copy_from_slice(&src.octets());
        p[24..40].copy_from_slice(&dst.octets());
        p[42..44].copy_from_slice(&22u16.to_be_bytes());
        p[53] = 0x02;
        let mut f = Filter::default();
        f.set_rules(&[rule(
            "fd7a:115c:a1e0::2",
            "fd7a:115c:a1e0::1",
            (22, 22),
            &[],
        )]);
        assert_eq!(f.inbound(&p), Verdict::Accept);
        p[43] = 23;
        assert_eq!(f.inbound(&p), Verdict::Drop);
    }
}
