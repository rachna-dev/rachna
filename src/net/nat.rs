//! Userspace NAT for the broker: allowed flows leave with the host's
//! external address and a unique port, and replies are mapped back.
//!
//! Pure byte surgery — incremental checksum updates, no sockets — so the
//! translation tables and the rewrites are exhaustively testable (`01` §4).
//! The only thing this module cannot decide is *whether* a flow may leave;
//! that is [`super::decide_frame`]'s job, and the broker never calls
//! [`Nat::translate_outbound`] without a relay verdict.

#[cfg(test)]
use super::GUEST_V4;
use super::{len16, Frame, Proto, GATEWAY_MAC};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};

/// First external port handed out (the ephemeral range start, RFC 6335).
const FIRST_EPHEMERAL: u16 = 49152;

/// The NAT table: guest flows to external ports, and back.
#[derive(Debug, Clone)]
pub struct Nat {
    /// The host's address on the outside interface.
    pub wan_ip: Ipv4Addr,
    next_port: u16,
    /// Guest flow → external port.
    outbound: HashMap<FlowKey, u16>,
    /// (WAN ip, external port, proto) → guest flow.
    inbound: HashMap<InboundKey, FlowKey>,
}

/// The key a guest flow is NAT-ed by: addresses and ports, plus protocol.
type FlowKey = (IpAddr, u16, Proto, IpAddr, u16);
/// The key an inbound reply is matched by: WAN address, external port, proto.
type InboundKey = (Ipv4Addr, u16, Proto);

impl Nat {
    /// A table that sends everything out as `wan_ip`.
    #[must_use]
    pub fn new(wan_ip: Ipv4Addr) -> Self {
        Self {
            wan_ip,
            next_port: FIRST_EPHEMERAL,
            outbound: HashMap::new(),
            inbound: HashMap::new(),
        }
    }

    /// The external port for a guest flow, allocating one if new.
    #[must_use]
    pub fn external_port(
        &mut self,
        src: IpAddr,
        src_port: u16,
        proto: Proto,
        dst: IpAddr,
        dst_port: u16,
    ) -> u16 {
        let key = (src, src_port, proto, dst, dst_port);
        if let Some(port) = self.outbound.get(&key) {
            return *port;
        }
        // Wrap the ephemeral range; collisions with an in-use port are
        // skipped by advancing until the inbound map has no entry.
        loop {
            let port = self.next_port;
            self.next_port = self.next_port.wrapping_add(1);
            if self.next_port == 0 || self.next_port < FIRST_EPHEMERAL {
                self.next_port = FIRST_EPHEMERAL;
            }
            if !self.inbound.contains_key(&(self.wan_ip, port, proto)) {
                self.outbound.insert(key, port);
                self.inbound.insert(
                    (self.wan_ip, port, proto),
                    (src, src_port, proto, dst, dst_port),
                );
                return port;
            }
        }
    }

    /// Rewrites an outbound IPv4 frame (guest → outside): source becomes the
    /// WAN address and the allocated external port. Returns `None` for
    /// anything that is not a translatable IPv4 TCP/UDP packet.
    #[must_use]
    pub fn translate_outbound(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        let parsed = super::parse_frame(frame);
        let Frame::Ipv4(ip) = &parsed else {
            return None;
        };
        let (src_port, dst_port, l4_off) = match &ip.l4 {
            super::L4::Tcp {
                src_port, dst_port, ..
            } => (*src_port, *dst_port, 14 + 20),
            super::L4::Udp {
                src_port, dst_port, ..
            } => (*src_port, *dst_port, 14 + 20),
            _ => return None,
        };
        let proto = match &ip.l4 {
            super::L4::Tcp { .. } => Proto::Tcp,
            _ => Proto::Udp,
        };
        let ext = self.external_port(
            IpAddr::V4(ip.src),
            src_port,
            proto,
            IpAddr::V4(ip.dst),
            dst_port,
        );
        let mut out = frame.to_vec();
        // Ethernet: src = gateway MAC.
        out[6..12].copy_from_slice(&GATEWAY_MAC);
        // IPv4 src address.
        out[26..30].copy_from_slice(&self.wan_ip.octets());
        // L4 source port.
        out[l4_off..l4_off + 2].copy_from_slice(&ext.to_be_bytes());
        fix_ipv4_checksum(&mut out);
        fix_l4_checksum(&mut out, proto);
        Some(out)
    }

    /// Rewrites an inbound IPv4 frame (outside → guest): destination becomes
    /// the guest address and original port. `None` if no flow matches.
    #[must_use]
    pub fn translate_inbound(&mut self, frame: &[u8]) -> Option<Vec<u8>> {
        let parsed = super::parse_frame(frame);
        let Frame::Ipv4(ip) = &parsed else {
            return None;
        };
        let (dst_port, proto) = match &ip.l4 {
            super::L4::Tcp { dst_port, .. } => (*dst_port, Proto::Tcp),
            super::L4::Udp { dst_port, .. } => (*dst_port, Proto::Udp),
            _ => return None,
        };
        let &(guest_ip, guest_port, _proto, _dst, _dport) =
            self.inbound.get(&(ip.dst, dst_port, proto))?;
        let l4_off = 14 + 20;
        let mut out = frame.to_vec();
        // Ethernet: dst = guest MAC (the requester's, read from the frame's
        // source... we do not track it, so the broker only sends to the one
        // guest: use the guest MAC constant).
        out[0..6].copy_from_slice(&GUEST_MAC);
        // IPv4 dst address.
        let guest_v4 = match guest_ip {
            IpAddr::V4(v4) => v4,
            IpAddr::V6(_) => return None,
        };
        out[30..34].copy_from_slice(&guest_v4.octets());
        // L4 destination port.
        out[l4_off + 2..l4_off + 4].copy_from_slice(&guest_port.to_be_bytes());
        fix_ipv4_checksum(&mut out);
        fix_l4_checksum(&mut out, proto);
        Some(out)
    }
}

/// The guest's MAC, as assigned by the broker.
pub const GUEST_MAC: [u8; 6] = [0x5a, 0x55, 0x5a, 0x00, 0x00, 0x02];

/// [`GUEST_MAC`] as the colon-separated string `VZMACAddress` takes.
pub const GUEST_MAC_STR: &str = "5a:55:5a:00:00:02";

/// Recomputes the IPv4 header checksum in place (offsets 24..26 of the
/// frame: 14 Ethernet + 10 checksum field).
pub fn fix_ipv4_checksum(frame: &mut [u8]) {
    let ihl = usize::from(frame[14] & 0x0f) * 4;
    let end = 14 + ihl;
    // Zero the field, sum the header, write it back.
    frame[14 + 10] = 0;
    frame[14 + 11] = 0;
    let sum = checksum(&frame[14..end]);
    frame[14 + 10..14 + 12].copy_from_slice(&(!sum).to_be_bytes());
}

/// Incrementally fixes the TCP/UDP checksum after the address/port rewrites.
pub fn fix_l4_checksum(frame: &mut [u8], proto: Proto) {
    let ihl = usize::from(frame[14] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
    let l4_start = 14 + ihl;
    let l4_end = 14 + total;
    if l4_end > frame.len() || l4_start + 8 > l4_end {
        return;
    }
    let l4_proto = match proto {
        Proto::Tcp => 6,
        Proto::Udp => 17,
    };
    // Zero the existing checksum field.
    let cksum_off = match proto {
        Proto::Tcp => l4_start + 16,
        Proto::Udp => l4_start + 6,
    };
    frame[cksum_off] = 0;
    frame[cksum_off + 1] = 0;
    // Pseudo-header: src ip, dst ip, zero, proto, l4 length.
    let mut pseudo = Vec::with_capacity(12 + (l4_end - l4_start));
    pseudo.extend_from_slice(&frame[26..30]);
    pseudo.extend_from_slice(&frame[30..34]);
    pseudo.push(0);
    pseudo.push(l4_proto);
    pseudo.extend_from_slice(&len16(l4_end - l4_start).to_be_bytes());
    pseudo.extend_from_slice(&frame[l4_start..l4_end]);
    let sum = checksum(&pseudo);
    let cksum = !sum;
    // UDP allows a zero checksum to mean "none"; never emit that — write the
    // computed value, or 0xffff if it computed to zero.
    let cksum = if proto == Proto::Udp && cksum == 0 {
        0xffff
    } else {
        cksum
    };
    frame[cksum_off..cksum_off + 2].copy_from_slice(&cksum.to_be_bytes());
}

/// The one's-complement checksum over `bytes`.
#[must_use]
pub fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 2 <= bytes.len() {
        sum += u32::from(u16::from_be_bytes([bytes[i], bytes[i + 1]]));
        i += 2;
    }
    if i < bytes.len() {
        // Odd trailing byte counts as the high byte of a final word.
        sum += u32::from(bytes[i]) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    u16::try_from(sum).unwrap_or(u16::MAX)
}

/// Verifies the IPv4 header checksum of a frame. Test-only assertion helper,
/// also used by the broker's self-check.
#[must_use]
pub fn ipv4_checksum_valid(frame: &[u8]) -> bool {
    let ihl = usize::from(frame[14] & 0x0f) * 4;
    // One's complement: a valid header sums to all-ones including the field.
    checksum(&frame[14..14 + ihl]) == 0xffff
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::{parse_frame, Frame, L4};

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
        fix_ipv4_checksum(&mut f);
        fix_l4_checksum(&mut f, Proto::Tcp);
        f
    }

    #[test]
    fn outbound_rewrite_changes_src_ip_and_port_and_keeps_checksums_valid() {
        let mut nat = Nat::new(Ipv4Addr::new(203, 0, 113, 7));
        let f = tcp_frame(GUEST_V4, Ipv4Addr::new(93, 184, 216, 34), 4000, 443);
        let out = nat.translate_outbound(&f).expect("tcp translates");
        let Frame::Ipv4(ip) = parse_frame(&out) else {
            panic!("must still parse as ipv4");
        };
        assert_eq!(ip.src, Ipv4Addr::new(203, 0, 113, 7), "src NAT-ed to WAN");
        assert_eq!(ip.dst, Ipv4Addr::new(93, 184, 216, 34), "dst unchanged");
        let L4::Tcp {
            src_port, dst_port, ..
        } = ip.l4
        else {
            panic!()
        };
        assert_eq!(dst_port, 443);
        assert_eq!(src_port, FIRST_EPHEMERAL, "first flow gets the first port");
        assert!(ipv4_checksum_valid(&out), "ip checksum must be valid");
    }

    #[test]
    fn same_flow_maps_to_same_port_and_distinct_flows_get_distinct_ports() {
        let mut nat = Nat::new(Ipv4Addr::new(203, 0, 113, 7));
        let a = tcp_frame(GUEST_V4, Ipv4Addr::new(1, 1, 1, 1), 4000, 443);
        let b = tcp_frame(GUEST_V4, Ipv4Addr::new(1, 1, 1, 1), 4000, 443);
        let c = tcp_frame(GUEST_V4, Ipv4Addr::new(1, 1, 1, 1), 4001, 443);
        let pa = parse_frame(&nat.translate_outbound(&a).unwrap());
        let pb = parse_frame(&nat.translate_outbound(&b).unwrap());
        let pc = parse_frame(&nat.translate_outbound(&c).unwrap());
        let port = |f: &Frame| match f {
            Frame::Ipv4(ip) => match &ip.l4 {
                L4::Tcp { src_port, .. } => *src_port,
                _ => 0,
            },
            _ => 0,
        };
        assert_eq!(port(&pa), port(&pb), "same flow, same port");
        assert_ne!(port(&pa), port(&pc), "different flow, different port");
    }

    #[test]
    fn inbound_reply_is_mapped_back_to_the_guest_flow() {
        let wan = Ipv4Addr::new(203, 0, 113, 7);
        let dst = Ipv4Addr::new(93, 184, 216, 34);
        let mut nat = Nat::new(wan);
        let out_req = tcp_frame(GUEST_V4, dst, 4000, 443);
        let translated = nat.translate_outbound(&out_req).unwrap();
        let ext_port = match parse_frame(&translated) {
            Frame::Ipv4(ip) => match ip.l4 {
                L4::Tcp { src_port, .. } => src_port,
                _ => panic!(),
            },
            _ => panic!(),
        };
        // Reply: WAN <- dst, dst port = ext_port, src port 443.
        let reply = tcp_frame(dst, wan, 443, ext_port);
        let back = nat
            .translate_inbound(&reply)
            .expect("reply maps back to the flow");
        let Frame::Ipv4(ip) = parse_frame(&back) else {
            panic!()
        };
        assert_eq!(ip.dst, GUEST_V4, "reply goes back to the guest");
        let L4::Tcp { dst_port, .. } = ip.l4 else {
            panic!()
        };
        assert_eq!(dst_port, 4000, "original guest port restored");
        assert!(ipv4_checksum_valid(&back));
    }

    #[test]
    fn inbound_frame_for_an_unknown_flow_is_dropped() {
        let mut nat = Nat::new(Ipv4Addr::new(203, 0, 113, 7));
        let stranger = tcp_frame(
            Ipv4Addr::new(8, 8, 8, 8),
            Ipv4Addr::new(203, 0, 113, 7),
            443,
            50000,
        );
        assert!(nat.translate_inbound(&stranger).is_none());
    }

    #[test]
    fn checksum_handles_odd_lengths() {
        assert_eq!(checksum(&[0x00, 0x01]), 1);
        assert_eq!(checksum(&[0x01]), 0x0100);
        assert_eq!(checksum(&[0xff, 0xff, 0xff, 0xff]), 0xffff);
    }
}
