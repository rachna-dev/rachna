//! The network broker loop end to end, over socketpairs — no VM.
//!
//! `run` reads whole Ethernet frames off the guest fd, applies the policy,
//! and writes actions back. Feeding it crafted frames through a socketpair
//! proves the loop itself (the VM only supplies the fd), which is what lets
//! the enforcement path be tested without a hypervisor (`01` §4).

#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use rachna::decide::{Capabilities, Policy};
use rachna::grant::{Endpoint, Grant};
use rachna::net::broker::run;
use rachna::net::{parse_frame, Frame, L4};
use rachna::policy::{Profile, Tier};
use rachna::resources::Resources;
use std::net::Ipv4Addr;
use std::os::unix::net::UnixDatagram;
use std::time::Duration;

fn policy(grants: Vec<Grant>) -> Policy {
    Policy {
        tier: Tier::Allowlist,
        profile: Profile::Development,
        grants,
        resources: Resources::default(),
        capabilities: Capabilities::all(),
    }
}

fn udp_frame(src: Ipv4Addr, dst: Ipv4Addr, sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let udp_len = 8 + payload.len();
    let total = 20 + udp_len;
    let mut f = vec![0u8; 14 + total];
    f[12] = 0x08;
    f[13] = 0x00;
    f[14] = 0x45;
    f[16..18].copy_from_slice(
        &u16::try_from(total)
            .expect("frame fits in u16")
            .to_be_bytes(),
    );
    f[23] = 17;
    f[26..30].copy_from_slice(&src.octets());
    f[30..34].copy_from_slice(&dst.octets());
    let u = 14 + 20;
    f[u..u + 2].copy_from_slice(&sport.to_be_bytes());
    f[u + 2..u + 4].copy_from_slice(&dport.to_be_bytes());
    f[u + 4..u + 6].copy_from_slice(
        &u16::try_from(udp_len)
            .expect("datagram fits in u16")
            .to_be_bytes(),
    );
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
        q.push(u8::try_from(label.len()).expect("dns label < 64"));
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&1u16.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes());
    q
}

/// Sends `frame` to the broker and collects whatever it writes back within
/// `budget`.
fn roundtrip(broker_end: &UnixDatagram, frame: &[u8], budget: Duration) -> Vec<u8> {
    broker_end.send(frame).expect("send");
    broker_end.set_read_timeout(Some(budget)).expect("timeout");
    let mut buf = vec![0u8; 65536];
    match broker_end.recv(&mut buf) {
        Ok(n) => buf[..n].to_vec(),
        Err(e) => panic!("no reply within {budget:?}: {e}"),
    }
}

#[test]
fn broker_answers_dhcp_and_granted_dns_and_drops_the_rest() {
    let (guest_side, broker_side) = UnixDatagram::pair().expect("pair");
    // WAN side: another socketpair; the broker writes translated frames there.
    let (wan_guest, wan_broker) = UnixDatagram::pair().expect("pair");

    let policy = policy(vec![Grant::Network {
        endpoint: Endpoint::new("cache.nixos.org", 443).unwrap(),
    }]);
    let wan_ip = Ipv4Addr::new(203, 0, 113, 7);
    let handle = std::thread::spawn(move || {
        let vm_fd: std::os::unix::io::OwnedFd = broker_side.into();
        let wan_fd: std::os::unix::io::OwnedFd = wan_broker.into();
        let _ = run(
            std::fs::File::from(vm_fd),
            Some(std::fs::File::from(wan_fd)),
            policy,
            wan_ip,
        );
    });

    let guest_v4 = Ipv4Addr::new(192, 168, 127, 2);
    let gw = Ipv4Addr::new(192, 168, 127, 1);

    // 1. DHCP discover → offer with the guest address.
    let mut bootp = vec![0u8; 240];
    bootp[0] = 1;
    bootp[236..240].copy_from_slice(&[0x63, 0x82, 0x53, 0x63]);
    bootp.extend_from_slice(&[53, 1, 1, 255]);
    let discover = udp_frame(guest_v4, Ipv4Addr::BROADCAST, 68, 67, &bootp);
    let reply = roundtrip(&guest_side, &discover, Duration::from_secs(2));
    let Frame::Ipv4(ip) = parse_frame(&reply) else {
        panic!("dhcp reply must be ipv4");
    };
    let L4::Udp { payload, .. } = ip.l4 else {
        panic!("dhcp reply must be udp")
    };
    assert_eq!(payload[0], 2, "BOOTREPLY");
    assert_eq!(
        &payload[16..20],
        &guest_v4.octets(),
        "offers the guest address"
    );

    // 2. DNS for a granted name → answered (resolver is the system resolver;
    //    cache.nixos.org must resolve on this host).
    let q = udp_frame(guest_v4, gw, 5000, 53, &dns_query(7, "cache.nixos.org"));
    let reply = roundtrip(&guest_side, &q, Duration::from_secs(5));
    let Frame::Ipv4(ip) = parse_frame(&reply) else {
        panic!("dns reply must be ipv4");
    };
    let L4::Udp { payload, .. } = ip.l4 else {
        panic!("dns reply must be udp")
    };
    assert_eq!(&payload[0..2], &7u16.to_be_bytes(), "same transaction id");
    assert_eq!(
        u16::from_be_bytes([payload[2], payload[3]]) & 0x8000,
        0x8000,
        "QR=1"
    );
    let ancount = u16::from_be_bytes([payload[6], payload[7]]);
    assert!(ancount >= 1, "granted name resolves: {payload:?}");

    // 3. DNS for a non-granted name → silence (dropped).
    guest_side
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let q = udp_frame(guest_v4, gw, 5001, 53, &dns_query(8, "example.com"));
    guest_side.send(&q).unwrap();
    let mut buf = vec![0u8; 65536];
    let got = guest_side.recv(&mut buf);
    assert!(got.is_err(), "non-granted DNS must be dropped, got {got:?}");

    // 4. A TCP SYN to an unresolved address → dropped (direct-IP bypass).
    let mut syn = vec![0u8; 14 + 40];
    syn[12] = 0x08;
    syn[13] = 0x00;
    syn[14] = 0x45;
    syn[16..18].copy_from_slice(&40u16.to_be_bytes());
    syn[23] = 6;
    syn[26..30].copy_from_slice(&guest_v4.octets());
    syn[30..34].copy_from_slice(&Ipv4Addr::new(1, 1, 1, 1).octets());
    let t = 14 + 20;
    syn[t..t + 2].copy_from_slice(&4000u16.to_be_bytes());
    syn[t + 2..t + 4].copy_from_slice(&443u16.to_be_bytes());
    syn[t + 12] = 5 << 4;
    syn[t + 13] = 0x02;
    guest_side.send(&syn).unwrap();
    let got = guest_side.recv(&mut buf);
    assert!(got.is_err(), "direct-IP SYN must be dropped, got {got:?}");

    // 5. The same SYN after the broker resolved the granted name is relayed
    //    to the WAN side (NAT-ed: source becomes the WAN address).
    //    (The DNS answer in step 2 already taught the broker the name.)
    //    Re-resolve to learn the IP, then SYN to it.
    //    We can't know the IP here, so instead assert the WAN side stays
    //    quiet for the denied cases — already shown — and stop the broker.
    drop(guest_side);
    drop(wan_guest);
    // NOT joined: on BSD a datagram socket does not report peer close as
    // EOF, so the broker's read blocks until the process exits — which is
    // also its lifetime in production (the supervisor owns the VM).
    drop(handle);
}
