//! The broker loop: frames from the guest's device in, policy applied, frames
//! out. Generic over the two channels so the whole loop is testable with
//! socketpairs and no VM (`01` §4).
//!
//! Channel shape: both sides carry whole Ethernet frames, one per read.
//! On macOS the guest side is one end of a `socketpair(AF_UNIX, SOCK_DGRAM)`
//! attached with `VZFileHandleNetworkDeviceAttachment` (`02` §7, no
//! privileges needed); the outside side is a BPF fd bound to the external
//! interface. On Linux both are the tap fd. The broker does not care which.

use super::nat::{Nat, GUEST_MAC};
use super::{
    count8, decide_frame, len16, parse_frame, Frame, NameTable, Verdict, GATEWAY_MAC, GATEWAY_V4,
    GUEST_V4,
};
use crate::decide::Policy;
use crate::decision::Decision;
use std::net::{IpAddr, Ipv4Addr};

/// What the broker does with one inbound frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Send these bytes back to the guest.
    ToGuest(Vec<u8>),
    /// Send these bytes to the outside.
    ToWan(Vec<u8>),
}

/// Resolves a name host-side. The broker calls this only for names the
/// policy already permits; in tests it is a fixed table.
pub type Resolver<'a> = dyn FnMut(&str) -> Vec<std::net::IpAddr> + 'a;

/// One step of the broker: an inbound frame, the actions to take, and the
/// decision to record (if any).
#[derive(Debug)]
pub struct Step {
    pub actions: Vec<Action>,
    pub decision: Option<Decision>,
}

/// Applies the policy to one frame from the guest.
///
/// `names` is updated when DNS is answered, so later flows to the resolved
/// address match back to the name (the direct-IP bypass rule).
#[must_use]
pub fn step(
    policy: &Policy,
    names: &mut NameTable,
    nat: &mut Nat,
    resolver: &mut Resolver<'_>,
    frame: &[u8],
) -> Step {
    let parsed = parse_frame(frame);
    let verdict = decide_frame(policy, names, &parsed);
    let decision = verdict.decision().cloned();
    let mut actions = Vec::new();
    match verdict {
        Verdict::AnswerArp => {
            if let Some(reply) = super::arp_reply(frame) {
                actions.push(Action::ToGuest(reply));
            }
        }
        Verdict::AnswerDhcp => {
            if let Some(reply) = dhcp_reply(frame) {
                actions.push(Action::ToGuest(reply));
            }
        }
        Verdict::AnswerDns { name } => {
            let ips = resolver(&name);
            let v4: Vec<Ipv4Addr> = ips
                .iter()
                .filter_map(|ip| match ip {
                    std::net::IpAddr::V4(v4) => Some(*v4),
                    std::net::IpAddr::V6(_) => None,
                })
                .collect();
            names.learn(&name, &ips);
            if let Some(response) = dns_response(frame, &v4) {
                actions.push(Action::ToGuest(response));
            }
        }
        Verdict::Relay { .. } => {
            if let Some(out) = nat.translate_outbound(frame) {
                actions.push(Action::ToWan(out));
            }
        }
        Verdict::Drop { .. } => {}
    }
    Step { actions, decision }
}

/// Applies the NAT to one frame from the outside, if it belongs to a flow.
#[must_use]
pub fn step_inbound(nat: &mut Nat, frame: &[u8]) -> Option<Vec<u8>> {
    nat.translate_inbound(frame)
}

/// The host's primary external IPv4 address, without any ioctl: a UDP
/// "connect" to a public address makes the kernel pick the outbound
/// interface, and `local_addr` then names it. Safe, and correct for the
/// NAT source address.
#[must_use]
pub fn wan_ip() -> Option<Ipv4Addr> {
    let socket = std::net::UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("8.8.8.8:80").ok()?;
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(v4) => Some(v4),
        IpAddr::V6(_) => None,
    }
}

/// The default host-side resolver: the system resolver, via a plain
/// `to_socket_addrs` lookup. Runs in the broker thread, so blocking is fine.
pub fn system_resolver(name: &str) -> Vec<std::net::IpAddr> {
    use std::net::ToSocketAddrs;
    format!("{name}:0")
        .to_socket_addrs()
        .map(|addrs| addrs.map(|a| a.ip()).collect())
        .unwrap_or_default()
}

/// The broker loop: read frames off `vm`, decide, act.
///
/// `vm` is the host end of the guest's network attachment; `wan` is the
/// external-interface fd (BPF on macOS, the tap on Linux) that translated
/// frames are written to. Both carry whole Ethernet frames, one per
/// read/write. Replies from the WAN side are read on their own thread, so
/// both fds stay in blocking mode — no nonblocking dance on raw fds.
pub fn run(
    vm: std::fs::File,
    wan: Option<std::fs::File>,
    policy: Policy,
    wan_ip: Ipv4Addr,
) -> std::io::Result<()> {
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};
    let names = Arc::new(Mutex::new(NameTable::default()));
    let nat = Arc::new(Mutex::new(Nat::new(wan_ip)));

    // WAN → guest: a reader thread on a dup of the WAN fd (dup shares the
    // BPF buffer; reads happen only here, writes from both sides are fine).
    let mut wan = wan;
    if let Some(w) = wan.as_ref() {
        let reader = w.try_clone()?;
        let to_guest = vm.try_clone()?;
        let nat = Arc::clone(&nat);
        std::thread::Builder::new()
            .name("rachna-net-wan".to_owned())
            .spawn(move || {
                let mut wan = reader;
                let mut vm = to_guest;
                let mut buf = vec![0u8; 65536];
                loop {
                    match wan.read(&mut buf) {
                        Ok(0) | Err(_) => break,
                        Ok(m) => {
                            // A poisoned lock means a panicked peer; skipping
                            // one frame is safer than dying with the VM.
                            if let Ok(mut nat) = nat.lock() {
                                if let Some(back) = step_inbound(&mut nat, &buf[..m]) {
                                    let _ = vm.write_all(&back);
                                }
                            }
                        }
                    }
                }
            })
            .map_err(std::io::Error::other)?;
    }

    // Guest → WAN: the main loop. Writes translated frames to the WAN fd.
    let mut vm = vm;
    let mut buf = vec![0u8; 65536];
    loop {
        let n = vm.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        let (mut names, mut nat) = match (names.lock(), nat.lock()) {
            (Ok(n), Ok(t)) => (n, t),
            _ => continue,
        };
        let s = step(
            &policy,
            &mut names,
            &mut nat,
            &mut system_resolver,
            &buf[..n],
        );
        drop(names);
        drop(nat);
        for action in s.actions {
            match action {
                Action::ToGuest(bytes) => {
                    vm.write_all(&bytes)?;
                }
                Action::ToWan(bytes) => {
                    if let Some(wan) = wan.as_mut() {
                        let _ = wan.write_all(&bytes);
                    }
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Response crafters. Pure bytes in, pure bytes out.
// ---------------------------------------------------------------------------

/// Builds a DHCP OFFER/ACK for the BOOTP request in `frame` (a full
/// Ethernet/IPv4/UDP frame with dst port 67). `None` if it is not DHCP.
#[must_use]
pub fn dhcp_reply(frame: &[u8]) -> Option<Vec<u8>> {
    let Frame::Ipv4(ip) = parse_frame(frame) else {
        return None;
    };
    let super::L4::Udp {
        src_port, payload, ..
    } = &ip.l4
    else {
        return None;
    };
    if *src_port != 68 {
        return None;
    }
    let bootp = payload;
    if bootp.len() < 240 || bootp[236..240] != [0x63, 0x82, 0x53, 0x63] {
        return None;
    }
    let msg_type = bootp[240..].windows(3).find(|w| w[0] == 53).map(|w| w[1])?;
    // 1 = DISCOVER → OFFER (2); 3 = REQUEST → ACK (5).
    let reply_type = if msg_type == 1 {
        2
    } else if msg_type == 3 {
        5
    } else {
        return None;
    };

    let mut out = vec![0u8; 14 + 20 + 8 + 300];
    // Ethernet
    out[0..6].copy_from_slice(&GUEST_MAC);
    out[6..12].copy_from_slice(&GATEWAY_MAC);
    out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    // IPv4
    out[14] = 0x45;
    let total = len16(20 + 8 + 300);
    out[16..18].copy_from_slice(&total.to_be_bytes());
    out[23] = 17; // UDP
    out[26..30].copy_from_slice(&GATEWAY_V4.octets());
    out[30..34].copy_from_slice(&Ipv4Addr::BROADCAST.octets());
    // UDP: 67 → 68
    let u = 14 + 20;
    out[u..u + 2].copy_from_slice(&67u16.to_be_bytes());
    out[u + 2..u + 4].copy_from_slice(&68u16.to_be_bytes());
    out[u + 4..u + 6].copy_from_slice(&(8 + 300u16).to_be_bytes());
    // BOOTP reply
    let b = u + 8;
    out[b] = 2; // BOOTREPLY
    out[b + 1] = 1;
    out[b + 2] = 6;
    out[b + 4..b + 8].copy_from_slice(&bootp[4..8]); // xid
    out[b + 16..b + 20].copy_from_slice(&GUEST_V4.octets()); // yiaddr
    out[b + 20..b + 24].copy_from_slice(&GATEWAY_V4.octets()); // siaddr
    out[b + 28..b + 44].copy_from_slice(&bootp[28..44]); // chaddr
    out[b + 236..b + 240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    // Options: msg type, server id, lease, mask, router, dns, end.
    let mut o = b + 240;
    let push = |out: &mut Vec<u8>, o: usize, code: u8, data: &[u8]| -> usize {
        out[o] = code;
        out[o + 1] = count8(data.len());
        out[o + 2..o + 2 + data.len()].copy_from_slice(data);
        o + 2 + data.len()
    };
    o = push(&mut out, o, 53, &[reply_type]);
    o = push(&mut out, o, 54, &GATEWAY_V4.octets());
    o = push(&mut out, o, 51, &3600u32.to_be_bytes());
    o = push(&mut out, o, 1, &[255, 255, 255, 0]);
    o = push(&mut out, o, 3, &GATEWAY_V4.octets());
    o = push(&mut out, o, 6, &GATEWAY_V4.octets());
    out[o] = 255;
    let frame_len = o + 1;
    out.truncate(frame_len);
    // Fix lengths now that options are sized.
    let total = len16(frame_len - 14);
    out[16..18].copy_from_slice(&total.to_be_bytes());
    let u = 14 + 20;
    out[u + 4..u + 6].copy_from_slice(&len16(frame_len - 34).to_be_bytes());
    super::nat::fix_ipv4_checksum(&mut out);
    super::nat::fix_l4_checksum(&mut out, super::Proto::Udp);
    Some(out)
}

/// Builds a DNS response to the query in `frame`, answering with `ips`.
/// `None` if the frame is not a UDP/53 DNS query.
#[must_use]
pub fn dns_response(frame: &[u8], ips: &[Ipv4Addr]) -> Option<Vec<u8>> {
    let Frame::Ipv4(ip) = parse_frame(frame) else {
        return None;
    };
    let (query_src_port, payload) = match &ip.l4 {
        super::L4::Udp {
            src_port, payload, ..
        } => (*src_port, payload),
        _ => return None,
    };
    if payload.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
    if qdcount != 1 {
        return None;
    }
    // Find the end of the question (name + qtype + qclass).
    let mut i = 12;
    loop {
        let len = *payload.get(i)?;
        if len == 0 {
            i += 1;
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        i += 1 + usize::from(len);
    }
    if payload.len() < i + 4 {
        return None;
    }
    let question = &payload[..i + 4];

    // Response payload: header (QR=1, RD copied, RA=1, rcode 0), question,
    // then one A answer per ip, each with a compression pointer to the name.
    let mut resp = Vec::with_capacity(question.len() + 12 + ips.len() * 16);
    resp.extend_from_slice(&payload[0..2]); // id
    let flags = 0x8180u16; // QR=1, RD=1, RA=1, no error
    resp.extend_from_slice(&flags.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes()); // qdcount
    resp.extend_from_slice(&len16(ips.len()).to_be_bytes()); // ancount
    resp.extend_from_slice(&[0u8; 4]); // nscount, arcount
    resp.extend_from_slice(question);
    for ip in ips {
        resp.extend_from_slice(&0xc00cu16.to_be_bytes()); // name = pointer to offset 12
        resp.extend_from_slice(&1u16.to_be_bytes()); // A
        resp.extend_from_slice(&1u16.to_be_bytes()); // IN
        resp.extend_from_slice(&300u32.to_be_bytes()); // TTL
        resp.extend_from_slice(&4u16.to_be_bytes()); // rdlength
        resp.extend_from_slice(&ip.octets());
    }

    // Wrap in UDP/IP/Ethernet back to the guest.
    let mut out = vec![0u8; 14 + 20 + 8 + resp.len()];
    out[0..6].copy_from_slice(&GUEST_MAC);
    out[6..12].copy_from_slice(&GATEWAY_MAC);
    out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    out[14] = 0x45;
    let total = len16(20 + 8 + resp.len());
    out[16..18].copy_from_slice(&total.to_be_bytes());
    out[23] = 17;
    out[26..30].copy_from_slice(&GATEWAY_V4.octets());
    out[30..34].copy_from_slice(&ip.src.octets());
    let u = 14 + 20;
    out[u..u + 2].copy_from_slice(&53u16.to_be_bytes());
    out[u + 2..u + 4].copy_from_slice(&query_src_port.to_be_bytes());
    out[u + 4..u + 6].copy_from_slice(&len16(8 + resp.len()).to_be_bytes());
    out[u + 8..].copy_from_slice(&resp);
    super::nat::fix_ipv4_checksum(&mut out);
    super::nat::fix_l4_checksum(&mut out, super::Proto::Udp);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decide::Capabilities;
    use crate::grant::{Endpoint, Grant};
    use crate::net::{parse_frame, Frame, L4};
    use crate::policy::{Profile, Tier};
    use crate::resources::Resources;
    use std::net::{IpAddr, Ipv4Addr};

    fn policy(tier: Tier, grants: Vec<Grant>) -> Policy {
        Policy {
            tier,
            profile: Profile::Development,
            grants,
            resources: Resources::default(),
            capabilities: Capabilities::all(),
        }
    }

    use super::super::Proto;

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
        f[t + 13] = 0x02;
        f
    }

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

    fn dns_query(id: u16, name: &str) -> Vec<u8> {
        let mut q = vec![];
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&0x0100u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&[0u8; 6]);
        for label in name.split('.') {
            q.push(count8(label.len()));
            q.extend_from_slice(label.as_bytes());
        }
        q.push(0);
        q.extend_from_slice(&1u16.to_be_bytes());
        q.extend_from_slice(&1u16.to_be_bytes());
        q
    }

    #[test]
    fn dns_response_answers_with_the_resolved_ips() {
        let q = udp_frame(
            GUEST_V4,
            GATEWAY_V4,
            5000,
            53,
            &dns_query(0x42, "registry.npmjs.org"),
        );
        let resp = dns_response(&q, &[Ipv4Addr::new(93, 184, 216, 34)]).expect("a response");
        let Frame::Ipv4(ip) = parse_frame(&resp) else {
            panic!("response must parse");
        };
        let L4::Udp {
            dst_port, payload, ..
        } = ip.l4
        else {
            panic!()
        };
        assert_eq!(dst_port, 5000, "reply goes to the querying port");
        assert_eq!(&payload[0..2], &0x42u16.to_be_bytes(), "same id");
        assert_eq!(
            u16::from_be_bytes([payload[2], payload[3]]) & 0x8000,
            0x8000,
            "QR set"
        );
        assert_eq!(
            u16::from_be_bytes([payload[6], payload[7]]),
            1,
            "one answer"
        );
        assert!(
            payload.windows(4).any(|w| w == [93, 184, 216, 34]),
            "the answer carries the resolved ip: {:?}",
            payload
        );
    }

    #[test]
    fn step_answers_dns_and_learns_the_name_for_later_flow_matching() {
        let p = policy(
            Tier::Allowlist,
            vec![Grant::Network {
                endpoint: Endpoint::new("registry.npmjs.org", 443).unwrap(),
            }],
        );
        let mut names = NameTable::default();
        let mut nat = Nat::new(Ipv4Addr::new(203, 0, 113, 7));
        let mut resolver = |name: &str| -> Vec<IpAddr> {
            assert_eq!(name, "registry.npmjs.org");
            vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
        };
        let q = udp_frame(
            GUEST_V4,
            GATEWAY_V4,
            5000,
            53,
            &dns_query(1, "registry.npmjs.org"),
        );
        let s = step(&p, &mut names, &mut nat, &mut resolver, &q);
        assert!(s.actions.iter().any(|a| matches!(a, Action::ToGuest(_))));
        assert_eq!(
            names.name_for(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
            Some("registry.npmjs.org"),
            "the resolution is remembered"
        );
    }

    #[test]
    fn dhcp_discover_gets_an_offer_for_the_guest_address() {
        // Minimal BOOTP DISCOVER inside UDP/68→67.
        let mut bootp = vec![0u8; 240];
        bootp[0] = 1; // BOOTREQUEST
        bootp[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        bootp.extend_from_slice(&[53, 1, 1, 255]); // DHCPDISCOVER, end
        let f = udp_frame(GUEST_V4, Ipv4Addr::BROADCAST, 68, 67, &bootp);
        let reply = dhcp_reply(&f).expect("discover gets a reply");
        let Frame::Ipv4(ip) = parse_frame(&reply) else {
            panic!()
        };
        let L4::Udp {
            dst_port, payload, ..
        } = ip.l4
        else {
            panic!()
        };
        assert_eq!(dst_port, 68);
        assert_eq!(payload[0], 2, "BOOTREPLY");
        assert_eq!(
            &payload[16..20],
            &GUEST_V4.octets(),
            "offered the guest address"
        );
        assert!(
            payload.windows(3).any(|w| w == [53, 1, 2]),
            "OFFER message type"
        );
    }
    #[test]
    fn step_inbound_translates_a_reply_back_to_the_guest() {
        // Kills `step_inbound -> None` / `Some(vec![])` / `Some(vec![…])`:
        // a reply from the external server must be rewritten to the guest's
        // address and original port.
        let wan = Ipv4Addr::new(203, 0, 113, 7);
        let mut nat = Nat::new(wan);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let ext = nat.external_port(GUEST_V4.into(), 12345, Proto::Tcp, server.into(), 443);
        let reply = tcp_frame(server, wan, 443, ext);
        let out = step_inbound(&mut nat, &reply).expect("a translated reply");
        let Frame::Ipv4(ip) = parse_frame(&out) else {
            panic!("not ipv4")
        };
        assert_eq!(ip.dst, GUEST_V4, "rewritten to the guest address");
        let L4::Tcp { dst_port, .. } = ip.l4 else {
            panic!("not tcp")
        };
        assert_eq!(dst_port, 12345, "the guest's original source port");
    }

    #[test]
    fn step_inbound_ignores_frames_for_unknown_flows() {
        let mut nat = Nat::new(Ipv4Addr::new(203, 0, 113, 7));
        let f = tcp_frame(
            Ipv4Addr::new(93, 184, 216, 34),
            Ipv4Addr::new(203, 0, 113, 7),
            443,
            9999,
        );
        assert!(step_inbound(&mut nat, &f).is_none());
    }

    #[test]
    fn dhcp_reply_carries_every_bootp_field_in_place() {
        // Kills the offset-arithmetic mutants in dhcp_reply: xid, yiaddr,
        // siaddr, chaddr, the magic cookie and the exact option sequence
        // must each be where the protocol says.
        let mut bootp = vec![0u8; 240];
        bootp[0] = 1;
        bootp[4..8].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]); // xid
        bootp[28..44].copy_from_slice(&[
            0x5a, 0x55, 0x5a, 0x00, 0x00, 0x02, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
        ]);
        bootp[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
        bootp.extend_from_slice(&[53, 1, 1, 255]);
        let f = udp_frame(GUEST_V4, Ipv4Addr::BROADCAST, 68, 67, &bootp);
        let reply = dhcp_reply(&f).expect("discover gets a reply");
        let Frame::Ipv4(ip) = parse_frame(&reply) else {
            panic!()
        };
        let L4::Udp { payload, .. } = ip.l4 else {
            panic!()
        };
        assert_eq!(&payload[4..8], &[0xde, 0xad, 0xbe, 0xef], "xid echoed");
        assert_eq!(&payload[16..20], &GUEST_V4.octets(), "yiaddr");
        assert_eq!(&payload[20..24], &GATEWAY_V4.octets(), "siaddr");
        assert_eq!(&payload[28..44], &bootp[28..44], "chaddr echoed");
        assert_eq!(
            &payload[236..240],
            &[0x63, 0x82, 0x53, 0x63],
            "magic cookie"
        );
        // Exact option sequence: 53(msg), 54(server), 51(lease), 1(mask), 3(router), 6(dns), 255(end).
        let mut codes = Vec::new();
        let mut o = 240;
        while payload[o] != 255 {
            codes.push(payload[o]);
            o += 2 + payload[o + 1] as usize;
        }
        codes.push(255);
        assert_eq!(codes, [53, 54, 51, 1, 3, 6, 255], "option order and count");
    }

    #[test]
    fn dns_response_refuses_a_truncated_header() {
        // Kills `<` -> `==` on `payload.len() < 12`: an 11-byte DNS payload
        // is not a header and must yield None, not a parse attempt.
        let q = udp_frame(GUEST_V4, GATEWAY_V4, 5353, 53, &[0u8; 11]);
        assert!(dns_response(&q, &[Ipv4Addr::new(93, 184, 216, 34)]).is_none());
    }
}
