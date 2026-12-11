//! Host-side virtio-vsock bridge for the Cloud Hypervisor (Linux) backend.
//!
//! CH exposes the guest's vsock on a Unix socket, following Firecracker's
//! model (`docs/vsock.md`):
//!
//! - **host → guest port P**: connect to the socket (`--vsock socket=…`), send `CONNECT P\n` as the
//!   first line, read the `OK` reply; the stream is then a transparent pipe
//!   to the guest's port P. ([`connect`])
//! - **guest → host port P**: the host listens on `<socket>_<port>`; CH dials it
//!   when the guest connects to host port P. ([`guest_listener`])
//!
//! In proxy mode the guest's only route out is its bridge to host port
//! 41080, so the host accepts on `<uds>_41080` and relays each stream to the
//! iron-proxy gateway ([`crate::ironproxy`]). The agent (42424) and shell
//! (42425) channels are host→guest connects used by `supervise::serve_api`.

use std::io::{Read, Write};
use std::os::unix::io::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

/// The vsock CID the host always has (the guest's target when dialling out).
pub const HOST_CID: u32 = 2;

/// The guest's own CID, assigned by `--vsock cid=…` at launch.
pub const GUEST_CID: u32 = 3;

/// Connects host → guest vsock `port` through the `--vsock socket=…` path.
///
/// Performs the `CONNECT <port>\n` / `OK` handshake, so the returned fd is a
/// plain byte stream to the guest — identical in shape to the VZ vsock fds
/// the macOS backend produces, which is what lets `supervise::serve_api` be
/// shared unchanged.
pub fn connect(uds: &Path, port: u32) -> std::io::Result<OwnedFd> {
    let mut stream = UnixStream::connect(uds)?;
    stream.write_all(format!("CONNECT {port}\n").as_bytes())?;
    let mut reply = String::new();
    let mut byte = [0u8; 1];
    // The OK line is short and arrives immediately; bound the read so a
    // broken hypervisor cannot hang the caller forever.
    for _ in 0..64 {
        match stream.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => {
                reply.push(byte[0] as char);
                if byte[0] == b'\n' {
                    break;
                }
            }
            Err(e) => return Err(e),
        }
    }
    if !reply.starts_with("OK") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            format!("vsock CONNECT {port} refused: {reply:?}"),
        ));
    }
    Ok(stream.into())
}

/// The listener for guest → host connections to `port`: CH dials
/// `<uds>_<port>` when the guest connects to host port `port`, so the host
/// binds that path and accepts.
pub fn guest_listener(uds: &Path, port: u32) -> std::io::Result<UnixListener> {
    let path = guest_socket_path(uds, port);
    // A stale socket file from a previous run would make bind fail with
    // EADDRINUSE; the guest never sees it, so removing is safe.
    let _ = std::fs::remove_file(&path);
    UnixListener::bind(path)
}

/// The UDS path CH dials for guest→host connections to `port`.
#[must_use]
pub fn guest_socket_path(uds: &Path, port: u32) -> PathBuf {
    let mut s = uds.as_os_str().to_owned();
    s.push(format!("_{port}"));
    PathBuf::from(s)
}

/// Pumps bytes from `from` to `to` until EOF or error. One per direction.
pub fn pump<F, T>(mut from: F, mut to: T)
where
    F: Read,
    T: Write,
{
    let mut buf = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buf) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
        }
    }
}

/// Relays a guest→host stream (accepted on a [`guest_listener`]) to a
/// host-side TCP address (the iron-proxy gateway in proxy mode).
pub fn relay_to_tcp(stream: UnixStream, addr: std::net::SocketAddr) -> std::io::Result<()> {
    let upstream = std::net::TcpStream::connect(addr)?;
    let (Ok(g), Ok(u)) = (stream.try_clone(), upstream.try_clone()) else {
        return Ok(());
    };
    let handle = std::thread::spawn(move || pump(g, u));
    pump(upstream, stream);
    let _ = handle.join();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    fn temp_uds(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("rachna-vsock-test-{}-{}", std::process::id(), name));
        std::fs::create_dir_all(&dir).expect("mkdir");
        dir.join("v.sock")
    }

    #[test]
    fn connect_does_the_handshake_and_returns_a_working_stream() {
        // Fake CH peer: accept on the uds, read CONNECT line, reply OK, echo.
        let uds = temp_uds("connect");
        // Bind before connecting: the client must not race the server's bind.
        let listener = UnixListener::bind(&uds).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut line = String::new();
            let mut b = [0u8; 1];
            loop {
                stream.read_exact(&mut b).expect("read");
                line.push(b[0] as char);
                if b[0] == b'\n' {
                    break;
                }
            }
            assert_eq!(line, "CONNECT 42424\n");
            stream.write_all(b"OK 2\n").expect("write ok");
            let mut buf = [0u8; 4];
            stream.read_exact(&mut buf).expect("read ping");
            stream.write_all(b"pong").expect("write pong");
        });
        let fd = connect(&uds, 42424).expect("connect");
        let mut file = std::fs::File::from(fd);
        file.write_all(b"ping").expect("write");
        let mut buf = [0u8; 4];
        file.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"pong");
        server.join().expect("server");
    }

    #[test]
    fn connect_reports_a_refusal_as_an_error_not_a_hang() {
        let uds = temp_uds("refuse");
        let listener = UnixListener::bind(&uds).expect("bind");
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut b = [0u8; 64];
            let n = stream.read(&mut b).expect("read");
            let _ = n;
            stream.write_all(b"RST\n").expect("write rst");
        });
        let err = connect(&uds, 1).expect_err("must refuse");
        assert_eq!(err.kind(), std::io::ErrorKind::ConnectionRefused);
        server.join().expect("server");
    }

    #[test]
    fn guest_socket_path_appends_the_port() {
        let p = guest_socket_path(Path::new("/tmp/ch.vsock"), 41080);
        assert_eq!(p, PathBuf::from("/tmp/ch.vsock_41080"));
    }

    #[test]
    fn guest_listener_accepts_what_the_guest_sends() {
        let uds = temp_uds("guest");
        let listener = guest_listener(&uds, 41080).expect("listen");
        assert!(guest_socket_path(&uds, 41080).exists());
        // Fake CH dialling the per-port socket, as it would for a guest
        // connecting to host port 41080.
        let path = guest_socket_path(&uds, 41080);
        let dialer = std::thread::spawn(move || {
            let mut s = UnixStream::connect(&path).expect("dial");
            s.write_all(b"CONNECT host:443").expect("write");
        });
        let (mut stream, _) = listener.accept().expect("accept");
        let mut buf = [0u8; 64];
        let n = stream.read(&mut buf).expect("read");
        assert_eq!(&buf[..n], b"CONNECT host:443");
        dialer.join().expect("dialer");
    }

    #[test]
    fn relay_to_tcp_pumps_both_ways() {
        // A local TCP "gateway" and a fake CH guest stream; the relay must
        // carry bytes guest→gateway and gateway→guest.
        let gateway =
            std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("bind gateway");
        let gateway_addr = gateway.local_addr().expect("addr");
        let gw = std::thread::spawn(move || {
            let (mut conn, _) = gateway.accept().expect("accept");
            let mut buf = [0u8; 4];
            conn.read_exact(&mut buf).expect("gw read");
            assert_eq!(&buf, b"ping");
            conn.write_all(b"pong").expect("gw write");
        });
        let (guest, peer) = UnixStream::pair().expect("pair");
        let relay = std::thread::spawn(move || relay_to_tcp(guest, gateway_addr));
        let mut peer = peer;
        peer.write_all(b"ping").expect("write");
        let mut buf = [0u8; 4];
        peer.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"pong");
        drop(peer);
        let _ = relay.join();
        gw.join().expect("gw");
    }

    #[test]
    fn pump_moves_bytes_until_eof() {
        use std::os::unix::net::UnixStream;
        let (a, mut b) = UnixStream::pair().expect("pair");
        let (c, d) = UnixStream::pair().expect("pair");
        let handle = std::thread::spawn(move || pump(a, d));
        b.write_all(b"hello").expect("write");
        drop(b);
        let mut buf = [0u8; 5];
        (&c).read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"hello");
        let _ = handle.join();
    }
}
