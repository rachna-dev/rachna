//! The rootless network enforcement path: a host-side CONNECT proxy.
//!
//! On macOS the data-path allowlist is enforced by a BPF filter on the WAN
//! interface, and `/dev/bpf` is root-only — so on a stock Mac a
//! `tier = "allowlist"` policy used to be refused outright ("this host
//! cannot enforce it"). The fix is to make the allowlist enforceable
//! without any privilege: in proxy mode the guest gets **no network device
//! at all**, so it has no data path to bypass, and its only route out is a
//! vsock listener on the host running this proxy. Every `CONNECT` is answered
//! by the one policy engine ([`crate::decide::decide`]), so a grant is
//! enforced per connection on the host, where the guest cannot interfere.
//!
//! The guest side is a dumb bridge in the agent: `127.0.0.1:8080` in the
//! guest is relayed to [`PROXY_VSOCK_PORT`] on the host. Dumb on purpose —
//! the guest is assumed compromised, so the bridge enforces nothing and the
//! host proxy enforces everything.
//!
//! Only `CONNECT` (HTTPS) is proxied. Plain-HTTP absolute-URI requests are
//! refused with 405: an allowlist of `host:port` entries cannot be checked
//! honestly against cleartext traffic, and refusing loudly beats the silent
//! downgrade (`00` §3.7). DNS is resolved host-side, so the guest needs no
//! resolver — and the resolved address is checked against the denied ranges
//! ([`is_denied_address`]) *before* dialling, so an allowlisted name that
//! rebinds onto loopback/metadata is refused rather than dialled.

use crate::decide::{self, Policy};
use crate::decision::{Decision, DenyReason};
use crate::grant::{Endpoint, Request};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

/// The vsock port the HOST listens on for proxy connections (guest → host).
pub const PROXY_VSOCK_PORT: u32 = 41080;

/// The loopback port the GUEST's bridge listens on; `HTTPS_PROXY` points here.
pub const GUEST_PROXY_PORT: u16 = 8080;

/// The value the guest's `HTTPS_PROXY`/`https_proxy` is set to in proxy mode.
pub const GUEST_PROXY_URL: &str = "http://127.0.0.1:8080";

/// The kernel cmdline parameter that tells the guest's agent to set the
/// proxy env for everything it execs (read from `/proc/cmdline` guest-side).
pub const CMDLINE_PROXY_PARAM: &str = "rachna.https_proxy";

/// Largest request head we will read before giving up (8 KiB).
const MAX_HEAD: usize = 8 * 1024;

/// Parses one `CONNECT host:port HTTP/x` request line.
///
/// Returns the host and port. IPv6 literals arrive bracketed (`[::1]:443`);
/// the brackets are stripped so the host can be classified as a literal
/// address. Anything that is not a CONNECT line returns `None`.
#[must_use]
pub fn parse_connect(line: &[u8]) -> Option<(String, u16)> {
    let line = std::str::from_utf8(line)
        .ok()?
        .trim_end_matches(['\r', '\n']);
    let rest = line.strip_prefix("CONNECT ")?;
    let rest = rest.split_whitespace().next()?;
    let (host, port) = rest.rsplit_once(':')?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let port: u16 = port.parse().ok()?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_owned(), port))
}

/// Whether `host` is a literal IP address (not a name). A literal dial bypasses
/// name-based allowlists, so it is marked on the request and refused under
/// `tier = "allowlist"` (`02` §7's direct-IP bypass).
fn is_literal_address(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
}

/// Whether `ip` is in a range the host proxy must never dial, whatever name
/// it resolved from: loopback, unspecified, link-local (cloud metadata
/// `169.254.169.254` lives here), broadcast/multicast, and the IPv6 metadata
/// endpoint. RFC1918 is deliberately *not* denied — a granted LAN name
/// resolving to `192.168.x` is legitimate; literal private dials are already
/// refused as [`DenyReason::DirectAddressBypass`].
fn is_denied_address(ip: IpAddr) -> bool {
    /// AWS IMDS IPv6 endpoint (`fd00:ec2::254`).
    const IMDS_V6: std::net::Ipv6Addr =
        std::net::Ipv6Addr::new(0xfd00, 0xec2, 0, 0, 0, 0, 0, 0x254);
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // fe80::/10 link-local.
                || (v6.segments()[0] & 0xffc0) == 0xfe80
                || v6 == IMDS_V6
        }
    }
}

/// Guards the resolved addresses for `host`: if *any* of them is a denied
/// range, the name is refused. Checking every address (not just the first)
/// matters because a rebound name often resolves to a mix, and dialling "the
/// first" would race the check.
fn guard_resolved(host: &str, addrs: &[SocketAddr]) -> Option<Decision> {
    addrs
        .iter()
        .find(|a| is_denied_address(a.ip()))
        .map(|a| Decision::Deny {
            reason: DenyReason::ResolvedAddressDenied {
                host: host.to_owned(),
                address: a.ip().to_string(),
            },
        })
}

/// The policy decision for one proxied connection.
#[must_use]
pub fn decide_connect(policy: &Policy, host: &str, port: u16) -> Decision {
    // `Endpoint::new`'s only error is an empty host, and `parse_connect`
    // rejects those — so the `Err` arm is `serve`'s "nothing to decide"
    // paths. An empty host has no name to match, so it gets the same
    // treatment a literal IP gets under an allowlist: denied outright,
    // without consulting grants (there is nothing to consult for "").
    let endpoint = match Endpoint::new(host, port) {
        Ok(endpoint) => endpoint,
        Err(_) => {
            return Decision::Deny {
                reason: DenyReason::DirectAddressBypass {
                    literal: host.to_owned(),
                },
            };
        }
    };
    decide::decide(
        policy,
        &Request::Network {
            endpoint,
            literal_address: is_literal_address(host) || host.is_empty(),
        },
    )
}

/// Serves one accepted proxy connection: reads the request head, decides,
/// and either relays to the real endpoint (200) or refuses (403/405).
///
/// Returns the decision that was made, so the caller can record it in the
/// audit store. The stream is always closed before returning.
pub fn serve(mut stream: std::fs::File, policy: &Policy) -> Decision
where
{
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    // Read until the end of the request head (\r\n\r\n), bounded: an
    // untrusted guest must not make us buffer forever.
    let first_line = loop {
        if head.len() >= MAX_HEAD {
            let _ = stream.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n");
            let decision = decide_connect(policy, "", 0);
            return decision;
        }
        match stream.read(&mut byte) {
            Ok(0) | Err(_) => {
                // Guest hung up before sending anything: nothing to decide.
                return decide_connect(policy, "", 0);
            }
            Ok(_) => {
                head.push(byte[0]);
                if head.ends_with(b"\r\n\r\n") {
                    break head.clone();
                }
                if head.ends_with(b"\n\n") {
                    break head.clone();
                }
            }
        }
    };
    let Some((host, port)) = first_line
        .split(|b| *b == b'\n')
        .next()
        .and_then(parse_connect)
    else {
        let _ = stream.write_all(
            b"HTTP/1.1 405 Method Not Allowed\r\n\
              Content-Type: text/plain\r\n\r\n\
              rachna proxies CONNECT (HTTPS) only; plain HTTP cannot be checked \
              against a host allowlist\r\n",
        );
        return decide_connect(policy, "", 0);
    };
    let decision = decide_connect(policy, &host, port);
    if !decision.is_allowed() {
        let body = format!("rachna: {host}:{port} is not in network.allow\r\n");
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        return decision;
    }
    // Resolve host-side and refuse to dial a denied range: an allowlisted
    // name that rebinds onto loopback/metadata must fail closed, and we dial
    // the *checked* address so the guard cannot be raced by a second lookup.
    let resolved: Vec<SocketAddr> = match (host.as_str(), port).to_socket_addrs() {
        Ok(addrs) => addrs.collect(),
        Err(_) => {
            let body = format!("rachna proxy: cannot resolve {host}\r\n");
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
            return decision;
        }
    };
    if let Some(deny) = guard_resolved(&host, &resolved) {
        let address = match &deny {
            Decision::Deny {
                reason: DenyReason::ResolvedAddressDenied { address, .. },
            } => address.clone(),
            _ => unreachable!("guard_resolved only returns ResolvedAddressDenied"),
        };
        let body = format!("rachna: {host} resolves to {address}, a denied address range\r\n");
        let _ = stream.write_all(
            format!(
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        return deny;
    }
    match std::net::TcpStream::connect(resolved[0]) {
        Ok(upstream) => {
            let _ = stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n");
            relay(stream, upstream);
        }
        Err(_) => {
            let body = format!("rachna proxy: cannot reach {host}:{port}\r\n");
            let _ = stream.write_all(
                format!(
                    "HTTP/1.1 502 Bad Gateway\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .as_bytes(),
            );
        }
    }
    decision
}

/// Pumps bytes both ways until either side closes.
///
/// `pub(crate)` because the iron-proxy path ([`crate::ironproxy`]) uses it as
/// the dumb vsock→gateway relay: all policy decisions live in iron-proxy, so
/// this function must stay decision-free.
pub(crate) fn relay(mut guest: std::fs::File, mut upstream: std::net::TcpStream) {
    let mut upstream_clone = match upstream.try_clone() {
        Ok(clone) => clone,
        Err(_) => return,
    };
    let mut guest_clone = match guest.try_clone() {
        Ok(clone) => clone,
        Err(_) => return,
    };
    let handle = std::thread::spawn(move || {
        // guest -> upstream (the other direction runs on this thread below).
        let _ = std::io::copy(&mut guest_clone, &mut upstream_clone);
    });
    // upstream -> guest.
    let _ = std::io::copy(&mut upstream, &mut guest);
    // Closing our side signals EOF to the upstream copier; join so neither
    // direction outlives the connection.
    drop(upstream);
    let _ = handle.join();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grant::Grant;
    use crate::policy::{Profile, Tier};

    /// UnixStream -> File (serve takes a File so it can try_clone for the
    /// two relay directions).
    fn as_file(stream: std::os::unix::net::UnixStream) -> std::fs::File {
        // Safe conversions only: UnixStream -> OwnedFd -> File (the host
        // crate is -D unsafe_code).
        let fd: std::os::unix::io::OwnedFd = stream.into();
        std::fs::File::from(fd)
    }

    fn policy_with(host: &str, port: u16) -> Policy {
        Policy {
            tier: Tier::Allowlist,
            profile: Profile::Development,
            grants: vec![Grant::Network {
                endpoint: Endpoint::new(host, port).expect("endpoint"),
            }],
            resources: crate::resources::Resources::default(),
            capabilities: crate::decide::Capabilities::all(),
        }
    }

    #[test]
    fn connect_line_parses_host_and_port() {
        assert_eq!(
            parse_connect(b"CONNECT cache.nixos.org:443 HTTP/1.1\r\n"),
            Some(("cache.nixos.org".to_owned(), 443))
        );
        assert_eq!(
            parse_connect(b"CONNECT [::1]:8443 HTTP/1.0"),
            Some(("::1".to_owned(), 8443))
        );
        assert_eq!(parse_connect(b"GET http://x/ HTTP/1.1\r\n"), None);
        assert_eq!(parse_connect(b"CONNECT :443 HTTP/1.1"), None);
        assert_eq!(parse_connect(b"CONNECT host:notaport HTTP/1.1"), None);
        assert_eq!(parse_connect(b"CONNECT host:99999 HTTP/1.1"), None);
    }

    #[test]
    fn a_granted_host_is_allowed_and_a_literal_ip_is_refused() {
        let policy = policy_with("cache.nixos.org", 443);
        let allowed = decide_connect(&policy, "cache.nixos.org", 443);
        assert!(allowed.is_allowed(), "{allowed:?}");
        // Direct-IP dial under an allowlist tier is the §7 bypass: refused.
        let literal = decide_connect(&policy, "93.184.216.34", 443);
        assert!(!literal.is_allowed(), "{literal:?}");
        let ungranted = decide_connect(&policy, "example.com", 443);
        assert!(!ungranted.is_allowed(), "{ungranted:?}");
    }

    #[test]
    fn a_literal_ip_is_refused_as_a_bypass_not_just_unmatched() {
        // The reason is the product here: an allowlist that reports a dialled
        // IP as "no matching grant" invites the user to add the IP to the
        // list, which is exactly the bypass (02 §7). It must be named
        // DirectAddressBypass so the refusal explains itself.
        let policy = policy_with("cache.nixos.org", 443);
        let literal = decide_connect(&policy, "93.184.216.34", 443);
        assert!(
            matches!(
                literal,
                Decision::Deny {
                    reason: DenyReason::DirectAddressBypass { .. }
                }
            ),
            "a literal IP under an allowlist must be a NAMED bypass, got {literal:?}"
        );
        // And the flag must actually be set for literals: an IPv6 literal too.
        let v6 = decide_connect(&policy, "::1", 443);
        assert!(
            matches!(
                v6,
                Decision::Deny {
                    reason: DenyReason::DirectAddressBypass { .. }
                }
            ),
            "{v6:?}"
        );
    }

    #[test]
    fn a_head_between_the_mutant_and_real_limit_gets_no_431() {
        // Kills the `8 * 1024` -> `8 + 1024` mutant behaviorally: 4096 bytes
        // of unterminated junk is UNDER the real 8 KiB limit, so the proxy
        // must keep reading and, on EOF, say nothing. A 1032-byte limit
        // would answer 431 here.
        use std::os::unix::net::UnixStream;
        let policy = policy_with("cache.nixos.org", 443);
        let (a, mut b) = UnixStream::pair().expect("pair");
        let server = std::thread::spawn(move || serve(as_file(a), &policy));
        b.write_all(&vec![b'X'; 4096]).expect("write junk");
        // Half-close: serve reads to EOF and returns WITHOUT writing.
        let shutdown = b.shutdown(std::net::Shutdown::Write);
        assert!(shutdown.is_ok());
        let mut response = Vec::new();
        b.read_to_end(&mut response).expect("read to eof");
        assert!(
            response.is_empty(),
            "a 4 KiB unterminated head is under the 8 KiB limit: no 431 expected, got {:?}",
            String::from_utf8_lossy(&response)
        );
        let _ = server.join();
    }

    #[test]
    fn denied_address_ranges_are_classified() {
        use std::net::IpAddr;
        // Loopback, unspecified, link-local (cloud metadata 169.254.169.254
        // lives here), multicast/broadcast, and the IPv6 metadata endpoint
        // must never be dialled, whatever name they resolved from.
        let denied: Vec<IpAddr> = [
            "127.0.0.1",
            "127.8.8.8",
            "::1",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "255.255.255.255",
            "169.254.169.254",
            "169.254.0.1",
            "fe80::1",
            "ff02::1",
            "fd00:ec2::254",
        ]
        .iter()
        .map(|s| s.parse().expect("ip"))
        .collect();
        for ip in denied {
            assert!(is_denied_address(ip), "{ip} must be a denied address");
        }
        // Public and RFC1918 addresses are NOT denied here — a granted LAN
        // name resolving to 192.168.x is legitimate; literals are handled by
        // DirectAddressBypass, names by the resolved-range guard.
        let allowed: Vec<IpAddr> = [
            "8.8.8.8",
            "93.184.216.34",
            "1.1.1.1",
            "192.168.1.10",
            "10.0.0.5",
            "2606:4700::1111",
        ]
        .iter()
        .map(|s| s.parse().expect("ip"))
        .collect();
        for ip in allowed {
            assert!(!is_denied_address(ip), "{ip} must not be denied");
        }
    }

    #[test]
    fn guard_denies_when_any_resolved_address_is_denied() {
        let public: std::net::SocketAddr = "93.184.216.34:443".parse().expect("addr");
        let metadata: std::net::SocketAddr = "169.254.169.254:443".parse().expect("addr");
        // One denied address among several is enough: a rebound name often
        // resolves to a mix, and dialling "the first" would race the check.
        let decision = guard_resolved("evil.example", &[public, metadata]);
        assert!(
            matches!(
                decision,
                Some(Decision::Deny {
                    reason: DenyReason::ResolvedAddressDenied { .. }
                })
            ),
            "{decision:?}"
        );
        assert!(guard_resolved("ok.example", &[public]).is_none());
        // Empty resolution is not a pass: nothing to dial, nothing to guard.
        assert!(guard_resolved("empty.example", &[]).is_none());
    }

    #[test]
    fn serve_refuses_a_granted_name_that_resolves_into_a_denied_range() {
        // Adversarial: the guest CONNECTs a name that IS granted, but the
        // name resolves to loopback — the host proxy must refuse to dial its
        // own machine. This test must fail to deny.
        use std::os::unix::net::UnixStream;
        let upstream =
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("bind upstream");
        let upstream_port = upstream.local_addr().expect("addr").port();
        let policy = Policy {
            tier: Tier::Allowlist,
            profile: Profile::Development,
            grants: vec![Grant::Network {
                endpoint: Endpoint::new("localhost", upstream_port).expect("endpoint"),
            }],
            resources: crate::resources::Resources::default(),
            capabilities: crate::decide::Capabilities::all(),
        };
        let (a, mut b) = UnixStream::pair().expect("pair");
        let server = std::thread::spawn(move || serve(as_file(a), &policy));
        b.write_all(
            format!("CONNECT localhost:{upstream_port} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes(),
        )
        .expect("write");
        let mut response = String::new();
        let mut buf = [0u8; 512];
        let n = b.read(&mut buf).expect("read");
        response.push_str(&String::from_utf8_lossy(&buf[..n]));
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        let decision = server.join().expect("serve thread");
        assert!(
            matches!(
                decision,
                Decision::Deny {
                    reason: DenyReason::ResolvedAddressDenied { .. }
                }
            ),
            "a granted name resolving to loopback must be denied, got {decision:?}"
        );
        // The upstream listener must never see a connection.
        upstream.set_nonblocking(true).expect("nonblocking");
        assert!(upstream.accept().is_err(), "proxy dialled a denied address");
    }

    #[test]
    fn relay_pumps_bytes_both_ways() {
        use std::os::unix::net::UnixStream;
        // relay() itself does no DNS, so it is tested directly on loopback.
        let upstream =
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("bind upstream");
        let port = upstream.local_addr().expect("addr").port();
        let dial = std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port))
            .expect("dial upstream");
        let (mut server_conn, _) = upstream.accept().expect("accept");
        let (a, mut b) = UnixStream::pair().expect("pair");
        let handle = std::thread::spawn(move || relay(as_file(a), dial));
        b.write_all(b"ping").expect("write");
        let mut buf = [0u8; 4];
        server_conn.read_exact(&mut buf).expect("upstream read");
        assert_eq!(&buf, b"ping");
        server_conn.write_all(b"pong").expect("write");
        b.read_exact(&mut buf).expect("guest read");
        assert_eq!(&buf, b"pong");
        drop(b);
        drop(server_conn);
        let _ = handle.join();
    }

    #[test]
    fn serve_refuses_an_ungranted_connect_and_a_non_connect() {
        use std::os::unix::net::UnixStream;
        // Denied: CONNECT to a host with no grant.
        let deny_policy = policy_with("cache.nixos.org", 443);
        let (a, mut b) = UnixStream::pair().expect("pair");
        let deny_policy2 = deny_policy.clone();
        let server = std::thread::spawn(move || serve(as_file(a), &deny_policy2));
        b.write_all(b"CONNECT example.com:443 HTTP/1.1\r\n\r\n")
            .expect("write");
        let mut response = String::new();
        let mut buf = [0u8; 256];
        let n = b.read(&mut buf).expect("read");
        response.push_str(&String::from_utf8_lossy(&buf[..n]));
        assert!(response.starts_with("HTTP/1.1 403"), "{response}");
        assert!(response.contains("not in network.allow"), "{response}");
        let decision = server.join().expect("serve thread");
        assert!(!decision.is_allowed(), "{decision:?}");

        // Non-CONNECT: 405.
        let (a, mut b) = UnixStream::pair().expect("pair");
        let server = std::thread::spawn(move || serve(as_file(a), &deny_policy));
        b.write_all(b"GET http://example.com/ HTTP/1.1\r\n\r\n")
            .expect("write");
        let mut response = String::new();
        let mut buf = [0u8; 256];
        let n = b.read(&mut buf).expect("read");
        response.push_str(&String::from_utf8_lossy(&buf[..n]));
        assert!(response.starts_with("HTTP/1.1 405"), "{response}");
        let _ = server.join();
    }
}
