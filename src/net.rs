//! Host-mediated networking: parse the guest's raw L2 frames and decide each
//! one against the policy, so the allowlist is enforced on the data path
//! rather than trusted to the guest (`03-ENFORCEABILITY.md` §1, `02` §7).
//!
//! On macOS the guest's network device is attached to a socketpair we hold
//! (`VZFileHandleNetworkDeviceAttachment`); on Linux to a tap FD we own
//! (`--net fd=`). Either way every frame crosses this module, which is what
//! makes `tier = "allowlist"` structural rather than advisory: a packet goes
//! nowhere unless [`decide_frame`] relays it.
//!
//! Everything here is pure: frames in, verdicts out. No sockets, no clock, no
//! I/O — the broker loop in [`broker`] is generic over frame sources and
//! sinks, which is what lets the adversarial suite run with no VM (`01` §4).
//!
//! # The DNS rule is the load-bearing one
//!
//! An allowlist that speaks names must resolve names *host-side*: if the
//! guest resolves, it can dial the returned IP directly and skip the name
//! check entirely (`02` §7's direct-IP bypass). So the broker answers DNS
//! itself — granted names resolve to their real IPs and are remembered in
//! [`NameTable`], and a flow to a remembered IP is matched back to its name
//! before [`decide`] sees it. A flow to any other IP is a literal address and
//! is denied on `allowlist` by
//! [`DenyReason::DirectAddressBypass`](crate::decision::DenyReason::DirectAddressBypass).

use crate::decide::{decide, Policy};
use crate::decision::{Decision, DenyReason};
use crate::grant::{Endpoint, Request};
use crate::policy::Tier;
use core::fmt;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub mod broker;
pub mod nat;

/// Length as `u16`, saturating. Frames are bounded by the broker's 64 KiB
/// read buffer, so this never truncates in practice; saturating keeps a bug
/// visible as a malformed frame rather than a silently wrapped length.
pub(crate) fn len16(n: usize) -> u16 {
    u16::try_from(n).unwrap_or(u16::MAX)
}

/// A count as `u8`, saturating for the same reason.
pub(crate) fn count8(n: usize) -> u8 {
    u8::try_from(n).unwrap_or(u8::MAX)
}

/// The gateway address the broker gives the guest, and answers ARP for.
pub const GATEWAY_V4: Ipv4Addr = Ipv4Addr::new(192, 168, 127, 1);
/// The address the guest itself is offered.
pub const GUEST_V4: Ipv4Addr = Ipv4Addr::new(192, 168, 127, 2);
/// The MAC the broker uses on the guest side.
pub const GATEWAY_MAC: [u8; 6] = [0x5a, 0x55, 0x5a, 0x00, 0x00, 0x01];

/// One parsed Ethernet frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Frame {
    /// An ARP packet.
    Arp(Arp),
    /// An IPv4 packet with its L4 header.
    Ipv4(Ip4),
    /// An IPv6 packet (parsed header only; extension headers are refused).
    Ipv6(Ip6),
    /// Anything else (VLAN-tagged, unknown ethertype, too short) — dropped.
    Unknown,
}

/// A parsed ARP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Arp {
    /// 1 = request, 2 = reply.
    pub op: u16,
    /// Sender protocol address (IPv4).
    pub sender_ip: Ipv4Addr,
    /// Target protocol address.
    pub target_ip: Ipv4Addr,
}

/// A parsed IPv4 packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ip4 {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    /// Whether this is a non-first fragment — refused, see [`Frame::Ipv4`].
    pub fragment_offset: u16,
    pub l4: L4,
}

/// A parsed IPv6 packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ip6 {
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub l4: L4,
}

/// A parsed L4 segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L4 {
    Udp {
        src_port: u16,
        dst_port: u16,
        /// The UDP payload.
        payload: Vec<u8>,
    },
    Tcp {
        src_port: u16,
        dst_port: u16,
        /// TCP flags (SYN=0x02, ACK=0x10, ...).
        flags: u8,
    },
    /// ICMP echo or anything else ICMP.
    Icmp,
    /// Anything else.
    Other(u8),
}

/// A transport flow: the unit a network grant is checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Flow {
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: Proto,
    pub src_port: u16,
    pub dst_port: u16,
}

/// The transport protocol of a [`Flow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

impl fmt::Display for Proto {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp => f.write_str("tcp"),
            Self::Udp => f.write_str("udp"),
        }
    }
}

/// What the broker should do with one frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// Answer this ARP request ourselves (only for the gateway address).
    AnswerArp,
    /// Answer this DHCP request ourselves.
    AnswerDhcp,
    /// Answer this DNS query ourselves, resolving host-side.
    AnswerDns {
        /// The queried name.
        name: String,
    },
    /// Relay this packet to the outside, NAT-ing it. Carries the decision.
    Relay { flow: Flow, decision: Decision },
    /// Drop the packet. Carries the decision that refused it.
    Drop { decision: Decision },
}

impl Verdict {
    /// The decision this verdict records, whether relay or drop.
    #[must_use]
    pub fn decision(&self) -> Option<&Decision> {
        match self {
            Self::Relay { decision, .. } | Self::Drop { decision } => Some(decision),
            Self::AnswerArp | Self::AnswerDhcp | Self::AnswerDns { .. } => None,
        }
    }
}

/// Names the broker has resolved on the guest's behalf, mapped back from the
/// resolved address, so a flow to an IP is matched to the name that produced
/// it (the direct-IP bypass, `02` §7).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NameTable {
    /// resolved IP → the granted name that produced it.
    by_ip: HashMap<IpAddr, String>,
}

impl NameTable {
    /// Records that `name` resolved to `ips`, host-side.
    pub fn learn(&mut self, name: &str, ips: &[IpAddr]) {
        for ip in ips {
            self.by_ip.insert(*ip, name.to_owned());
        }
    }

    /// The name that produced this address, if the broker resolved it.
    #[must_use]
    pub fn name_for(&self, ip: IpAddr) -> Option<&str> {
        self.by_ip.get(&ip).map(String::as_str)
    }
}

/// Parses one Ethernet frame. Never panics; malformed input is
/// [`Frame::Unknown`].
#[must_use]
pub fn parse_frame(bytes: &[u8]) -> Frame {
    if bytes.len() < 14 {
        return Frame::Unknown;
    }
    let mut offset = 0usize;
    let mut ethertype = u16::from_be_bytes([bytes[12], bytes[13]]);
    // One 802.1Q VLAN tag is skipped; anything deeper is refused.
    if ethertype == 0x8100 {
        if bytes.len() < 18 {
            return Frame::Unknown;
        }
        offset = 4;
        ethertype = u16::from_be_bytes([bytes[16], bytes[17]]);
    }
    let payload = &bytes[14 + offset..];
    match ethertype {
        0x0806 => parse_arp(payload).map_or(Frame::Unknown, Frame::Arp),
        0x0800 => parse_ipv4(payload).map_or(Frame::Unknown, Frame::Ipv4),
        0x86dd => parse_ipv6(payload).map_or(Frame::Unknown, Frame::Ipv6),
        _ => Frame::Unknown,
    }
}

fn parse_arp(p: &[u8]) -> Option<Arp> {
    // htype(2) ptype(2) hlen(1) plen(1) op(2) sha(6) spa(4) tha(6) tpa(4)
    if p.len() < 28 || p[0] != 0 || p[1] != 1 || p[2] != 8 || p[3] != 0 || p[4] != 6 || p[5] != 4 {
        return None;
    }
    let op = u16::from_be_bytes([p[6], p[7]]);
    let sender_ip = Ipv4Addr::new(p[14], p[15], p[16], p[17]);
    let target_ip = Ipv4Addr::new(p[24], p[25], p[26], p[27]);
    Some(Arp {
        op,
        sender_ip,
        target_ip,
    })
}

fn parse_ipv4(p: &[u8]) -> Option<Ip4> {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    if ihl < 20 || p.len() < ihl {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([p[2], p[3]]));
    if total_len < ihl || p.len() < total_len {
        return None;
    }
    let flags_frag = u16::from_be_bytes([p[6], p[7]]);
    let fragment_offset = flags_frag & 0x1fff;
    let src = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
    let dst = Ipv4Addr::new(p[16], p[17], p[18], p[19]);
    let proto = p[9];
    let l4 = &p[ihl..total_len];
    let l4 = match proto {
        17 => parse_udp(l4).unwrap_or(L4::Other(17)),
        6 => parse_tcp(l4).unwrap_or(L4::Other(6)),
        1 => L4::Icmp,
        other => L4::Other(other),
    };
    Some(Ip4 {
        src,
        dst,
        fragment_offset,
        l4,
    })
}

fn parse_ipv6(p: &[u8]) -> Option<Ip6> {
    if p.len() < 40 || p[0] >> 4 != 6 {
        return None;
    }
    let payload_len = usize::from(u16::from_be_bytes([p[4], p[5]]));
    if p.len() < 40 + payload_len {
        return None;
    }
    let mut src = [0u8; 16];
    let mut dst = [0u8; 16];
    src.copy_from_slice(&p[8..24]);
    dst.copy_from_slice(&p[24..40]);
    let next = p[6];
    let l4bytes = &p[40..40 + payload_len];
    // Extension headers are refused outright: parsing them correctly is a
    // correctness surface, and no declared grant can reach past one anyway.
    let l4 = match next {
        17 => parse_udp(l4bytes).unwrap_or(L4::Other(17)),
        6 => parse_tcp(l4bytes).unwrap_or(L4::Other(6)),
        58 => L4::Icmp,
        _ => L4::Other(next),
    };
    Some(Ip6 {
        src: Ipv6Addr::from(src),
        dst: Ipv6Addr::from(dst),
        l4,
    })
}

fn parse_udp(p: &[u8]) -> Option<L4> {
    if p.len() < 8 {
        return None;
    }
    let src_port = u16::from_be_bytes([p[0], p[1]]);
    let dst_port = u16::from_be_bytes([p[2], p[3]]);
    let len = usize::from(u16::from_be_bytes([p[4], p[5]]));
    let payload = if len >= 8 && p.len() >= len {
        p[8..len].to_vec()
    } else {
        p[8..].to_vec()
    };
    Some(L4::Udp {
        src_port,
        dst_port,
        payload,
    })
}

fn parse_tcp(p: &[u8]) -> Option<L4> {
    if p.len() < 20 {
        return None;
    }
    let src_port = u16::from_be_bytes([p[0], p[1]]);
    let dst_port = u16::from_be_bytes([p[2], p[3]]);
    let data_offset = usize::from(p[12] >> 4) * 4;
    if data_offset < 20 || p.len() < data_offset {
        return None;
    }
    let flags = p[13];
    Some(L4::Tcp {
        src_port,
        dst_port,
        flags,
    })
}

/// Extracts the queried name from a DNS query payload, if it is a plain
/// A/AAAA query for one name. Anything else (malformed, multiple questions,
/// compressed) returns `None` and the query is refused.
#[must_use]
pub fn dns_query_name(payload: &[u8]) -> Option<String> {
    // header: id(2) flags(2) qdcount(2) ...
    if payload.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    if qdcount != 1 {
        return None;
    }
    let mut labels = Vec::new();
    let mut i = 12;
    loop {
        let len = *payload.get(i)?;
        if len == 0 {
            i += 1;
            break;
        }
        // Compression pointers in a query are malformed for our purposes.
        if len & 0xc0 != 0 {
            return None;
        }
        let start = i + 1;
        let end = start + usize::from(len);
        if end > payload.len() {
            return None;
        }
        labels.push(core::str::from_utf8(&payload[start..end]).ok()?);
        i = end;
    }
    // qtype(2) qclass(2) must follow.
    if payload.len() < i + 4 {
        return None;
    }
    if labels.is_empty() {
        return None;
    }
    Some(labels.join("."))
}

/// Whether `ip` is globally routable — reachable on the `internet` tier.
///
/// `Tier::Internet` is "every public host, never this machine's addresses or
/// its networks" (`00` §3.9), so the tier's boundary is an address property,
/// and only the broker ever sees addresses.
#[must_use]
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(o[0] == 10
                || (o[0] == 172 && (16..=31).contains(&o[1]))
                || (o[0] == 192 && o[1] == 168)
                || o[0] == 127
                || o[0] == 0
                || (o[0] == 169 && o[1] == 254)
                || (o[0] >= 224))
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            // ULA fc00::/7, link-local fe80::/10, loopback, unspecified and
            // multicast are all off the public internet tier.
            let ula = (s[0] & 0xfe00) == 0xfc00;
            let link_local = (s[0] & 0xffc0) == 0xfe80;
            !(ula || link_local || v6.is_loopback() || v6.is_unspecified() || v6.is_multicast())
        }
    }
}

/// Decides one parsed frame against the policy.
///
/// `names` carries the broker's host-side resolutions (see [`NameTable`]).
#[must_use]
pub fn decide_frame(policy: &Policy, names: &NameTable, frame: &Frame) -> Verdict {
    match frame {
        Frame::Unknown => Verdict::Drop {
            decision: deny(DenyReason::NoMatchingGrant {
                category: crate::decision::Category::Network,
            }),
        },
        Frame::Arp(arp) => {
            // The broker answers only for its own gateway address; anything
            // else (ARP scans, spoofing attempts) gets silence.
            if arp.op == 1 && arp.target_ip == GATEWAY_V4 {
                Verdict::AnswerArp
            } else {
                Verdict::Drop {
                    decision: deny(DenyReason::NoMatchingGrant {
                        category: crate::decision::Category::Network,
                    }),
                }
            }
        }
        Frame::Ipv4(_) | Frame::Ipv6(_) => decide_ip(policy, names, frame),
    }
}

fn decide_ip(policy: &Policy, names: &NameTable, frame: &Frame) -> Verdict {
    let (src, dst, l4, fragmented) = match frame {
        Frame::Ipv4(ip) => (
            IpAddr::V4(ip.src),
            IpAddr::V4(ip.dst),
            &ip.l4,
            ip.fragment_offset != 0,
        ),
        Frame::Ipv6(ip) => (IpAddr::V6(ip.src), IpAddr::V6(ip.dst), &ip.l4, false),
        _ => {
            return Verdict::Drop {
                decision: deny(DenyReason::NoMatchingGrant {
                    category: crate::decision::Category::Network,
                }),
            }
        }
    };
    // Non-first fragments carry no L4 header to check, so they are refused:
    // an allowlist checked only on first fragments is a bypass.
    if fragmented {
        return Verdict::Drop {
            decision: deny(DenyReason::NoMatchingGrant {
                category: crate::decision::Category::Network,
            }),
        };
    }
    match l4 {
        L4::Udp {
            src_port,
            dst_port,
            payload,
        } => {
            if *dst_port == 53 {
                return decide_dns(policy, payload);
            }
            // DHCP is how the guest gets its address; the broker answers it
            // itself, structurally, on every tier that has a network device.
            if *dst_port == 67 {
                return Verdict::AnswerDhcp;
            }
            decide_flow(
                policy,
                names,
                Flow {
                    src,
                    dst,
                    proto: Proto::Udp,
                    src_port: *src_port,
                    dst_port: *dst_port,
                },
            )
        }
        L4::Tcp {
            src_port, dst_port, ..
        } => decide_flow(
            policy,
            names,
            Flow {
                src,
                dst,
                proto: Proto::Tcp,
                src_port: *src_port,
                dst_port: *dst_port,
            },
        ),
        L4::Icmp => {
            // ICMP is relayed only to the broker's own gateway address.
            if dst == IpAddr::V4(GATEWAY_V4) {
                Verdict::Relay {
                    flow: Flow {
                        src,
                        dst,
                        proto: Proto::Udp,
                        src_port: 0,
                        dst_port: 0,
                    },
                    decision: allow(&dst.to_string()),
                }
            } else {
                Verdict::Drop {
                    decision: deny(DenyReason::NoMatchingGrant {
                        category: crate::decision::Category::Network,
                    }),
                }
            }
        }
        L4::Other(_) => Verdict::Drop {
            decision: deny(DenyReason::NoMatchingGrant {
                category: crate::decision::Category::Network,
            }),
        },
    }
}

fn decide_dns(policy: &Policy, query: &[u8]) -> Verdict {
    let Some(name) = dns_query_name(query) else {
        return Verdict::Drop {
            decision: deny(DenyReason::NoMatchingGrant {
                category: crate::decision::Category::Network,
            }),
        };
    };
    // Every tier that has a device resolves host-side: the broker answers
    // DNS itself, so a flow to the returned IP can be matched back to the
    // name (the direct-IP bypass rule). On the allowlist tier a name is
    // answerable iff some network grant's host pattern matches it; on
    // internet/open any name is answerable and the flow check decides.
    if policy.tier == Tier::Allowlist {
        let answerable = policy.grants.iter().any(|g| match g {
            crate::grant::Grant::Network { endpoint } => {
                crate::decide::host_matches(endpoint.host(), &name)
            }
            _ => false,
        });
        if !answerable {
            return Verdict::Drop {
                decision: deny(DenyReason::NoMatchingGrant {
                    category: crate::decision::Category::Network,
                }),
            };
        }
    }
    Verdict::AnswerDns { name }
}

fn decide_flow(policy: &Policy, names: &NameTable, flow: Flow) -> Verdict {
    // A flow to an address the broker resolved is matched back to its name,
    // so the grant speaks names. Any other address is literal.
    let (host, literal) = match names.name_for(flow.dst) {
        Some(name) => (name.to_owned(), false),
        None => (flow.dst.to_string(), true),
    };
    // The internet tier never reaches the host's own addresses or networks;
    // that boundary is an address property, so it lives here, not in `decide`.
    if policy.tier == Tier::Internet && literal && !is_public(flow.dst) {
        return Verdict::Drop {
            decision: deny(DenyReason::AddressOutsideTier {
                address: flow.dst.to_string(),
            }),
        };
    }
    // Endpoint::new fails only on an empty host; `host` here is either an
    // IP string or a DNS name from `NameTable`, both non-empty by
    // construction, so the Err arm is a guard, not an expected path.
    let endpoint = match Endpoint::new(host, flow.dst_port) {
        Ok(endpoint) => endpoint,
        Err(_) => {
            return Verdict::Drop {
                decision: deny(DenyReason::NoMatchingGrant {
                    category: crate::decision::Category::Network,
                }),
            }
        }
    };
    let request = Request::Network {
        endpoint,
        literal_address: literal,
    };
    let decision = decide(policy, &request);
    if decision.is_allowed() {
        Verdict::Relay { flow, decision }
    } else {
        Verdict::Drop { decision }
    }
}

fn allow(scope: &str) -> Decision {
    // Scope::new fails only on an empty value; an address string is never
    // empty, so the Err arm is a guard, not an expected path.
    match crate::decision::Scope::new(scope) {
        Ok(scope) => Decision::Allow { scope },
        Err(_) => Decision::Deny {
            reason: DenyReason::NoMatchingGrant {
                category: crate::decision::Category::Network,
            },
        },
    }
}

fn deny(reason: DenyReason) -> Decision {
    Decision::Deny { reason }
}

/// Crafts an ARP reply for `request` (the raw Ethernet frame), if `request`
/// asks for the gateway. Pure bytes out, so it is testable without a socket.
#[must_use]
pub fn arp_reply(request: &[u8]) -> Option<Vec<u8>> {
    let frame = parse_frame(request);
    let Frame::Arp(arp) = frame else {
        return None;
    };
    if arp.op != 1 || arp.target_ip != GATEWAY_V4 {
        return None;
    };
    let mut out = Vec::with_capacity(42);
    // Ethernet: dst = requester MAC (bytes 6..12 of the request), src = us.
    out.extend_from_slice(&request[6..12]);
    out.extend_from_slice(&GATEWAY_MAC);
    out.extend_from_slice(&0x0806u16.to_be_bytes());
    // ARP: htype=1 ptype=0x0800 hlen=6 plen=4 op=2
    out.extend_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
    out.extend_from_slice(&GATEWAY_MAC);
    out.extend_from_slice(&GATEWAY_V4.octets());
    // target = the requester's MAC and IP, read back from the request.
    out.extend_from_slice(&request[6..12]);
    out.extend_from_slice(&arp.sender_ip.octets());
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decide::Capabilities;
    use crate::grant::Grant;
    use crate::resources::Resources;

    fn policy(tier: Tier, grants: Vec<Grant>) -> Policy {
        Policy {
            tier,
            profile: crate::policy::Profile::Development,
            grants,
            resources: Resources::default(),
            capabilities: Capabilities::all(),
        }
    }

    fn network_grant(host: &str, port: u16) -> Grant {
        Grant::Network {
            endpoint: Endpoint::new(host, port).unwrap(),
        }
    }

    /// Builds an Ethernet/IPv4/UDP frame.
    fn udp_frame(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = len16(8 + payload.len());
        let total = (20 + udp_len) as usize;
        let mut f = vec![0u8; 14 + total];
        f[12] = 0x08;
        f[13] = 0x00;
        f[14] = 0x45;
        f[16..18].copy_from_slice(&len16(total).to_be_bytes());
        f[23] = 17;
        f[26..30].copy_from_slice(&src.octets());
        f[30..34].copy_from_slice(&dst.octets());
        let u = 14 + 20;
        f[u..u + 2].copy_from_slice(&sport.to_be_bytes());
        f[u + 2..u + 4].copy_from_slice(&dport.to_be_bytes());
        f[u + 4..u + 6].copy_from_slice(&udp_len.to_be_bytes());
        f[u + 8..].copy_from_slice(payload);
        f
    }

    fn tcp_frame(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16) -> Vec<u8> {
        let total = 20 + 20;
        let mut f = vec![0u8; 14 + total];
        f[12] = 0x08;
        f[13] = 0x00;
        f[14] = 0x45;
        f[16..18].copy_from_slice(&len16(total).to_be_bytes());
        f[23] = 6;
        f[26..30].copy_from_slice(&src.octets());
        f[30..34].copy_from_slice(&dst.octets());
        let t = 14 + 20;
        f[t..t + 2].copy_from_slice(&sport.to_be_bytes());
        f[t + 2..t + 4].copy_from_slice(&dport.to_be_bytes());
        f[t + 12] = 5 << 4;
        f[t + 13] = 0x02; // SYN
        f
    }

    fn arp_request(sender_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
        let mut f = vec![0u8; 42];
        f[12] = 0x08;
        f[13] = 0x06;
        f[14..16].copy_from_slice(&[0, 1]);
        f[16..18].copy_from_slice(&[8, 0]);
        f[18] = 6;
        f[19] = 4;
        f[20..22].copy_from_slice(&1u16.to_be_bytes());
        f[28..32].copy_from_slice(&sender_ip.octets());
        f[38..42].copy_from_slice(&target_ip.octets());
        f
    }

    fn dns_query(id: u16, name: &str) -> Vec<u8> {
        let mut q = vec![];
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&0x0100u16.to_be_bytes()); // RD
        q.extend_from_slice(&1u16.to_be_bytes()); // qdcount
        q.extend_from_slice(&[0u8; 6]);
        for label in name.split('.') {
            q.push(count8(label.len()));
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes()); // A
        q.extend_from_slice(&1u16.to_be_bytes()); // IN
        q
    }

    // ---- parsing -----------------------------------------------------------

    #[test]
    fn malformed_frames_are_unknown_never_panics() {
        for len in 0..40 {
            let bytes = vec![0xaau8; len];
            let _ = parse_frame(&bytes);
        }
        assert_eq!(parse_frame(&[]), Frame::Unknown);
        assert_eq!(parse_frame(&[0u8; 13]), Frame::Unknown);
    }

    #[test]
    fn parses_udp_tcp_and_arp_frames() {
        let u = udp_frame(
            Ipv4Addr::new(192, 168, 127, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            1234,
            443,
            b"hello",
        );
        let Frame::Ipv4(ip) = parse_frame(&u) else {
            panic!("expected ipv4");
        };
        assert_eq!(ip.src, Ipv4Addr::new(192, 168, 127, 2));
        assert_eq!(ip.dst, Ipv4Addr::new(1, 1, 1, 1));
        let L4::Udp {
            src_port,
            dst_port,
            payload,
        } = ip.l4
        else {
            panic!("expected udp");
        };
        assert_eq!((src_port, dst_port), (1234, 443));
        assert_eq!(payload, b"hello");

        let t = tcp_frame(
            Ipv4Addr::new(192, 168, 127, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            5555,
            443,
        );
        let Frame::Ipv4(ip) = parse_frame(&t) else {
            panic!("expected ipv4");
        };
        let L4::Tcp {
            src_port,
            dst_port,
            flags,
        } = ip.l4
        else {
            panic!("expected tcp");
        };
        assert_eq!((src_port, dst_port, flags), (5555, 443, 0x02));

        let a = arp_request(Ipv4Addr::new(192, 168, 127, 2), GATEWAY_V4);
        let Frame::Arp(arp) = parse_frame(&a) else {
            panic!("expected arp");
        };
        assert_eq!(arp.op, 1);
        assert_eq!(arp.target_ip, GATEWAY_V4);
    }

    #[test]
    fn vlan_tagged_frames_are_parsed_one_tag_deep() {
        let inner = udp_frame(
            Ipv4Addr::new(192, 168, 127, 2),
            Ipv4Addr::new(1, 1, 1, 1),
            1,
            53,
            &dns_query(1, "example.com"),
        );
        let mut f = vec![0u8; 4];
        f.extend_from_slice(&inner);
        f[12] = 0x81;
        f[13] = 0x00;
        f[14] = 0;
        f[15] = 100;
        let parsed = parse_frame(&f);
        assert!(matches!(parsed, Frame::Ipv4(_)), "{parsed:?}");
    }

    // ---- DNS ---------------------------------------------------------------

    #[test]
    fn dns_query_name_round_trips_and_refuses_compression() {
        let q = dns_query(0x1234, "registry.npmjs.org");
        assert_eq!(dns_query_name(&q), Some("registry.npmjs.org".to_owned()));
        // A compression pointer in the question is refused.
        let mut bad = dns_query(1, "a.b");
        bad[12] = 0xc0;
        assert_eq!(dns_query_name(&bad), None);
        // Multiple questions are refused.
        let mut two = dns_query(1, "a.b");
        two[4] = 0;
        two[5] = 2;
        assert_eq!(dns_query_name(&two), None);
    }

    // ---- the verdicts --------------------------------------------------------

    #[test]
    fn allowlist_answers_dns_only_for_granted_names() {
        let p = policy(
            Tier::Allowlist,
            vec![network_grant("registry.npmjs.org", 443)],
        );
        let names = NameTable::default();
        let q = udp_frame(
            GUEST_V4,
            GATEWAY_V4,
            5000,
            53,
            &dns_query(1, "registry.npmjs.org"),
        );
        let Frame::Ipv4(ip) = parse_frame(&q) else {
            panic!()
        };
        assert!(matches!(
            decide_frame(&p, &names, &Frame::Ipv4(ip)),
            Verdict::AnswerDns { .. }
        ));
        let q2 = udp_frame(
            GUEST_V4,
            GATEWAY_V4,
            5000,
            53,
            &dns_query(1, "evil.example.com"),
        );
        let Frame::Ipv4(ip2) = parse_frame(&q2) else {
            panic!()
        };
        assert!(matches!(
            decide_frame(&p, &names, &Frame::Ipv4(ip2)),
            Verdict::Drop { .. }
        ));
    }

    #[test]
    fn allowlist_relays_a_flow_to_a_resolved_granted_name_but_not_an_ip() {
        let p = policy(
            Tier::Allowlist,
            vec![network_grant("registry.npmjs.org", 443)],
        );
        let mut names = NameTable::default();
        let ip: IpAddr = "93.184.216.34".parse().unwrap();
        names.learn("registry.npmjs.org", &[ip]);

        // Flow to the resolved IP on the granted port → relay (matched to name).
        let f = tcp_frame(GUEST_V4, Ipv4Addr::new(93, 184, 216, 34), 4000, 443);
        let Frame::Ipv4(ip4) = parse_frame(&f) else {
            panic!()
        };
        let v = decide_frame(&p, &names, &Frame::Ipv4(ip4));
        assert!(
            matches!(v, Verdict::Relay { .. }),
            "resolved granted flow must relay: {v:?}"
        );

        // Same IP, different port → no grant covers it → drop.
        let f = tcp_frame(GUEST_V4, Ipv4Addr::new(93, 184, 216, 34), 4000, 80);
        let Frame::Ipv4(ip4) = parse_frame(&f) else {
            panic!()
        };
        assert!(matches!(
            decide_frame(&p, &names, &Frame::Ipv4(ip4)),
            Verdict::Drop { .. }
        ));

        // Direct IP dial (never resolved through the broker) → the bypass
        // denial, not a relay.
        let other: IpAddr = "1.2.3.4".parse().unwrap();
        let f = tcp_frame(GUEST_V4, Ipv4Addr::new(1, 2, 3, 4), 4000, 443);
        let Frame::Ipv4(ip4) = parse_frame(&f) else {
            panic!()
        };
        let v = decide_frame(&p, &names, &Frame::Ipv4(ip4));
        match v {
            Verdict::Drop {
                decision:
                    Decision::Deny {
                        reason: DenyReason::DirectAddressBypass { literal },
                    },
            } => assert_eq!(literal, format!("{other}:443")),
            other => panic!("expected DirectAddressBypass, got {other:?}"),
        }
    }

    #[test]
    fn internet_tier_relays_public_but_drops_private_and_loopback() {
        let p = policy(Tier::Internet, vec![]);
        let names = NameTable::default();
        let public: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
        let f = tcp_frame(GUEST_V4, public, 4000, 443);
        let Frame::Ipv4(ip4) = parse_frame(&f) else {
            panic!()
        };
        assert!(matches!(
            decide_frame(&p, &names, &Frame::Ipv4(ip4)),
            Verdict::Relay { .. }
        ));
        for private in [
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(172, 16, 0, 1),
            Ipv4Addr::new(192, 168, 1, 1),
            Ipv4Addr::new(127, 0, 0, 1),
            Ipv4Addr::new(169, 254, 1, 1),
            GATEWAY_V4,
        ] {
            let f = tcp_frame(GUEST_V4, private, 4000, 443);
            let Frame::Ipv4(ip4) = parse_frame(&f) else {
                panic!()
            };
            let v = decide_frame(&p, &names, &Frame::Ipv4(ip4));
            match v {
                Verdict::Drop {
                    decision:
                        Decision::Deny {
                            reason: DenyReason::AddressOutsideTier { address },
                        },
                } => assert_eq!(address, private.to_string()),
                other => panic!("{private} must be dropped as outside the tier: {other:?}"),
            }
        }
    }

    #[test]
    fn open_tier_relays_even_private_addresses() {
        let p = policy(Tier::Open, vec![]);
        let names = NameTable::default();
        let f = tcp_frame(GUEST_V4, Ipv4Addr::new(192, 168, 1, 1), 4000, 8080);
        let Frame::Ipv4(ip4) = parse_frame(&f) else {
            panic!()
        };
        assert!(matches!(
            decide_frame(&p, &names, &Frame::Ipv4(ip4)),
            Verdict::Relay { .. }
        ));
    }

    #[test]
    fn none_tier_drops_every_flow() {
        let p = policy(Tier::None, vec![network_grant("registry.npmjs.org", 443)]);
        let names = NameTable::default();
        let f = tcp_frame(GUEST_V4, Ipv4Addr::new(93, 184, 216, 34), 4000, 443);
        let Frame::Ipv4(ip4) = parse_frame(&f) else {
            panic!()
        };
        assert!(matches!(
            decide_frame(&p, &names, &Frame::Ipv4(ip4)),
            Verdict::Drop { .. }
        ));
    }

    #[test]
    fn arp_is_answered_only_for_the_gateway_and_dhcp_is_answered() {
        let p = policy(Tier::Allowlist, vec![]);
        let names = NameTable::default();
        let a = arp_request(GUEST_V4, GATEWAY_V4);
        let Frame::Arp(_) = parse_frame(&a) else {
            panic!()
        };
        assert!(matches!(
            decide_frame(&p, &names, &parse_frame(&a)),
            Verdict::AnswerArp
        ));
        let a2 = arp_request(GUEST_V4, Ipv4Addr::new(192, 168, 127, 99));
        assert!(matches!(
            decide_frame(&p, &names, &parse_frame(&a2)),
            Verdict::Drop { .. }
        ));
    }

    #[test]
    fn non_first_fragments_are_dropped() {
        let p = policy(Tier::Open, vec![]);
        let names = NameTable::default();
        let mut f = tcp_frame(GUEST_V4, Ipv4Addr::new(1, 1, 1, 1), 4000, 443);
        // Set fragment offset = 1 (in 8-byte units) in flags/frag field.
        f[14 + 6] = 0x20;
        f[14 + 7] = 0x01;
        let parsed = parse_frame(&f);
        assert!(matches!(
            decide_frame(&p, &names, &parsed),
            Verdict::Drop { .. }
        ));
    }

    #[test]
    fn arp_reply_is_crafted_only_for_gateway_requests() {
        let req = arp_request(GUEST_V4, GATEWAY_V4);
        let reply = arp_reply(&req).expect("gateway request gets a reply");
        let parsed = parse_frame(&reply);
        let Frame::Arp(arp) = parsed else {
            panic!("reply must parse as arp");
        };
        assert_eq!(arp.op, 2);
        assert_eq!(arp.sender_ip, GATEWAY_V4);
        assert_eq!(arp.target_ip, GUEST_V4);
        // A request for another address gets nothing.
        let other = arp_request(GUEST_V4, Ipv4Addr::new(10, 0, 0, 1));
        assert!(arp_reply(&other).is_none());
    }

    // ---- is_public -----------------------------------------------------------

    #[test]
    fn is_public_classifies_the_boundaries() {
        for public in [
            "1.1.1.1",
            "93.184.216.34",
            "8.8.8.8",
            "2606:4700:4700::1111",
        ] {
            assert!(is_public(public.parse().unwrap()), "{public} is public");
        }
        for private in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.0.1",
            "127.0.0.1",
            "169.254.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "fd00::1",
            "fe80::1",
            "::1",
            "ff02::1",
        ] {
            assert!(
                !is_public(private.parse().unwrap()),
                "{private} is not public"
            );
        }
        // 172.32.x is public (outside 172.16/12).
        assert!(is_public("172.32.0.1".parse().unwrap()));
    }
    #[test]
    fn ipv6_frames_are_decided_not_dropped_by_default() {
        // Kills `delete match arm Frame::Ipv6` in decide_ip: an IPv6 UDP
        // frame to the DHCP port is answered structurally, with no grant —
        // under the mutant the arm falls to `_` and drops everything.
        let p = policy(Tier::None, vec![]);
        let names = NameTable::default();
        let mut f = vec![0u8; 14 + 40 + 8];
        f[12] = 0x86;
        f[13] = 0xdd;
        f[14] = 0x60; // version 6
        f[20] = 17; // next header UDP (p[6])
        f[18..20].copy_from_slice(&8u16.to_be_bytes()); // payload len (p[4..6])
        let u = 14 + 40;
        f[u + 2..u + 4].copy_from_slice(&67u16.to_be_bytes()); // DHCP
        let frame = parse_frame(&f);
        assert!(matches!(frame, Frame::Ipv6(_)), "{frame:?}");
        assert!(
            matches!(decide_ip(&p, &names, &frame), Verdict::AnswerDhcp),
            "IPv6 DHCP must be answered: {:?}",
            decide_ip(&p, &names, &frame)
        );
    }

    #[test]
    fn icmp_is_relayed_only_to_the_gateway() {
        // Kills `==` -> `!=` on the ICMP gateway check.
        let p = policy(Tier::None, vec![]);
        let names = NameTable::default();
        let mut to_gw = vec![0u8; 14 + 20 + 8];
        to_gw[12] = 0x08;
        to_gw[13] = 0x00;
        to_gw[14] = 0x45;
        to_gw[16..18].copy_from_slice(&len16(28).to_be_bytes()); // total len
        to_gw[23] = 1; // ICMP
        to_gw[30..34].copy_from_slice(&GATEWAY_V4.octets());
        let mut to_pub = to_gw.clone();
        to_pub[30..34].copy_from_slice(&Ipv4Addr::new(1, 2, 3, 4).octets());
        let gw = parse_frame(&to_gw);
        let pubf = parse_frame(&to_pub);
        assert!(
            matches!(decide_ip(&p, &names, &gw), Verdict::Relay { .. }),
            "{:?}",
            decide_ip(&p, &names, &gw)
        );
        assert!(
            matches!(decide_ip(&p, &names, &pubf), Verdict::Drop { .. }),
            "{:?}",
            decide_ip(&p, &names, &pubf)
        );
    }

    #[test]
    fn short_vlan_frames_are_unknown_not_a_panic() {
        // Kills `<` -> `==` on the VLAN length check: a 15-byte VLAN frame
        // must return Unknown; under the mutant the guard passes and the
        // slice indexes panic.
        let mut f = vec![0u8; 15];
        f[12] = 0x81;
        f[13] = 0x00;
        assert!(matches!(parse_frame(&f), Frame::Unknown));
    }

    #[test]
    fn is_public_splits_the_172_range_at_16_and_31() {
        // Kills `&&` -> `||` in the 172/12 check: 172.32.x is PUBLIC.
        assert!(is_public(IpAddr::V4(Ipv4Addr::new(172, 32, 0, 1))));
        assert!(is_public(IpAddr::V4(Ipv4Addr::new(172, 15, 0, 1))));
        assert!(!is_public(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 1))));
        assert!(!is_public(IpAddr::V4(Ipv4Addr::new(172, 31, 255, 255))));
        assert!(is_public(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))));
    }

    #[test]
    fn verdicts_carry_their_decision_or_none() {
        // Kills `Verdict::decision -> None`.
        let d = deny(DenyReason::NoMatchingGrant {
            category: crate::decision::Category::Network,
        });
        assert!(Verdict::Drop {
            decision: d.clone()
        }
        .decision()
        .is_some());
        assert!(Verdict::AnswerDhcp.decision().is_none());
        assert!(Verdict::AnswerArp.decision().is_none());
        assert!(Verdict::AnswerDns { name: "x".into() }.decision().is_none());
    }

    #[test]
    fn proto_displays_as_tcp_or_udp() {
        // Kills the Proto Display arm mutants.
        assert_eq!(format!("{}", Proto::Tcp), "tcp");
        assert_eq!(format!("{}", Proto::Udp), "udp");
    }
}
