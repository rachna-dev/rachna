//! The in-guest agent: what `rachna exec` and the interactive shell of
//! `rachna start` actually talk to inside the VM.
//!
//! Two listeners on the virtio-vsock device, both host-chosen fixed ports
//! (the guest LISTENS; it never dials out — `01` §2.5's rule that the
//! untrusted side does not pick addresses):
//!
//! - port 42424 (`agent`): the framed protocol from `rachna::transport`,
//!   served by `rachna::agent::serve` — this is `rachna exec`.
//! - port 42425 (`shell`): a pty running the login shell per connection —
//!   this is what `rachna start` attaches your terminal to.
//!
//! # Why this crate allows `unsafe`
//!
//! AGENTS.md's "one crate" rule names the guest-side binary as the one
//! legitimate split, and the host crate denies `unsafe_code` except in the
//! VZ binding (enforced by `tests/unsafe_containment.rs`). AF_VSOCK,
//! `fork`, `TIOCSCTTY` and `execv` are raw syscalls; this crate is where
//! they live. It links the `rachna` lib only for the protocol modules —
//! the host backend (`src/backend`, the broker, the policy engine) is not
//! linked into a guest binary.

#![allow(
    unsafe_code,
    reason = "guest-side crate — the sanctioned exception; vsock/fork/pty/exec are raw syscalls (see module doc)"
)]
// Same convention as the host lib: tests may unwrap/expect/panic.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used, clippy::panic))]

use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::process::ExitCode;

/// vsock port for the framed exec protocol (`rachna exec`).
pub const AGENT_PORT: u32 = 42424;
/// vsock port for the interactive shell (`rachna start` at a terminal).
pub const SHELL_PORT: u32 = 42425;

// The kernel-cmdline parameter that turns proxy mode on, and the ports it
// implies, live in `rachna::proxy` on the host side — one owner, so the
// two sides cannot drift apart.
//
// Proxy mode: the VM has NO network device; the guest reaches the network
// only through a loopback CONNECT proxy bridged to the host's enforcing
// proxy over vsock (`01` §2.5 — the guest never dials out except to the
// host's fixed CID/port).

fn main() -> ExitCode {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "all".to_owned());
    match mode.as_str() {
        "agent" => run_agent(AGENT_PORT),
        "shell" => run_shell(SHELL_PORT),
        "all" => {
            // Bind both listeners BEFORE announcing readiness: the console
            // marker is the host's proof that exec/shell are servable, so it
            // must not appear while a listener is still unbound. A dead
            // listener is a dead feature, so a failed bind aborts the agent.
            let agent_listener = match listen_vsock(AGENT_PORT) {
                Ok(fd) => fd,
                Err(error) => {
                    eprintln!("rachna-guest-agent: cannot listen on vsock {AGENT_PORT}: {error}");
                    return ExitCode::from(1);
                }
            };
            let shell_listener = match listen_vsock(SHELL_PORT) {
                Ok(fd) => fd,
                Err(error) => {
                    eprintln!("rachna-guest-agent: cannot listen on vsock {SHELL_PORT}: {error}");
                    return ExitCode::from(1);
                }
            };
            // The NixOS guest asks for the marker here (RACHNA_ANNOUNCE_READY=1
            // in its unit): nothing in that guest prints to the console
            // itself. The stand-in does NOT set it — its init prints
            // RACHNA-READY after env/package setup, and an earlier marker
            // from the agent would let `start` exec into a guest whose
            // environment is not ready yet.
            if let Some(console) =
                readiness_console(std::env::var_os("RACHNA_ANNOUNCE_READY").is_some())
            {
                announce_ready_to(&console);
            }
            eprintln!("rachna-guest-agent: agent listening on vsock {AGENT_PORT}");
            eprintln!("rachna-guest-agent: shell listening on vsock {SHELL_PORT}");
            let agent = std::thread::spawn(move || serve_agent(agent_listener));
            let shell = std::thread::spawn(move || serve_shell(shell_listener));
            // Port forwarding: one vsock listener per granted guest port
            // (RACHNA_FORWARD_PORTS, set by the init from the
            // `rachna.forward=` kernel parameter), each accepted connection
            // relayed to 127.0.0.1:<port> INSIDE the VM. The guest dials
            // only its own loopback — never the host's network.
            for port in forward_ports() {
                std::thread::spawn(move || run_forwarder(port));
            }
            // PROXY MODE: the kernel cmdline carried `rachna.https_proxy=`
            // because the host cannot attach a filtered network device
            // (stock macOS: /dev/bpf is root-only). Export the proxy so
            // every process this agent spawns (shells, exec'd commands)
            // uses it, and start the loopback bridge to the host's
            // enforcing proxy. The HOST decides what is allowed; this
            // bridge only relays.
            // The baked nixpkgs source, so `nix-env -f`-free invocations
            // (`nix-env -iA nixpkgs.hello`) resolve in every shell the agent
            // starts. Set only when the image actually carries it.
            if std::path::Path::new("/opt/nixpkgs").is_dir() {
                // SAFETY: before any exec'd child exists, as above.
                unsafe { std::env::set_var("NIX_PATH", "nixpkgs=/opt/nixpkgs") };
            }
            if std::path::Path::new("/etc/ssl/certs/ca-certificates.crt").is_file() {
                // SAFETY: as above. TLS root for every tool the agent execs.
                unsafe {
                    std::env::set_var("NIX_SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt");
                    std::env::set_var("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt");
                }
            }
            if let Some(url) = proxy_param(&read_cmdline()) {
                // SAFETY: set before any exec'd child exists; the threads
                // above read their config from already-parsed values, and
                // children forked AFTER this point are exactly the ones
                // that must inherit the proxy variables.
                unsafe {
                    std::env::set_var("HTTPS_PROXY", &url);
                    std::env::set_var("https_proxy", &url);
                    std::env::set_var("NO_PROXY", "127.0.0.1,localhost");
                    std::env::set_var("no_proxy", "127.0.0.1,localhost");
                }
                eprintln!("rachna-guest-agent: proxy mode, HTTPS_PROXY={url}");
                std::thread::spawn(run_proxy_bridge);
            }
            let a = agent.join();
            let s = shell.join();
            let ok = |r: std::thread::Result<ExitCode>| matches!(r, Ok(code) if code == ExitCode::from(0));
            if ok(a) && ok(s) {
                ExitCode::from(0)
            } else {
                ExitCode::from(1)
            }
        }
        other => {
            eprintln!("rachna-guest-agent: unknown mode {other:?} (agent|shell|all)");
            ExitCode::from(2)
        }
    }
}

/// Serves the framed exec protocol on a vsock port.
fn run_agent(port: u32) -> ExitCode {
    match listen_vsock(port) {
        Ok(listener) => serve_agent(listener),
        Err(error) => {
            eprintln!("rachna-guest-agent: cannot listen on vsock {port}: {error}");
            ExitCode::from(1)
        }
    }
}

/// Accept loop for the framed exec protocol on an already-bound listener.
fn serve_agent(listener: std::os::unix::io::OwnedFd) -> ExitCode {
    loop {
        match accept(listener.as_raw_fd()) {
            Ok(fd) => {
                // One thread per connection: `serve` blocks until the host
                // hangs up, and execs must not serialize behind a shell.
                std::thread::spawn(move || {
                    // SAFETY: `fd` is a freshly accepted socket owned by
                    // this thread; File takes ownership so it closes on drop.
                    let stream = unsafe { std::fs::File::from_raw_fd(fd) };
                    let mut conn =
                        rachna::transport::Connection::new(stream, rachna::transport::Side::Agent);
                    let _ = rachna::agent::serve(&mut conn, rachna::agent::run_with_shell);
                });
            }
            Err(error) => {
                eprintln!("rachna-guest-agent: accept failed: {error}");
            }
        }
    }
}

/// The granted guest ports to forward, from `RACHNA_FORWARD_PORTS`
/// (comma- or space-separated, exported by the init from the kernel
/// cmdline). Empty when the policy grants no ports.
fn forward_ports() -> Vec<u16> {
    std::env::var("RACHNA_FORWARD_PORTS")
        .unwrap_or_default()
        .split([',', ' ', '\t', '\n'])
        .filter(|s| !s.is_empty())
        .filter_map(|s| s.parse::<u16>().ok())
        .collect()
}

/// Forwards one granted guest port: listens on vsock
/// `FORWARD_VSOCK_BASE + port` (host-chosen, `01` §2.5) and relays each
/// accepted connection to `127.0.0.1:port` inside the VM.
fn run_forwarder(port: u16) {
    let vsock_port = rachna::agent::FORWARD_VSOCK_BASE + u32::from(port);
    let listener = match listen_vsock(vsock_port) {
        Ok(fd) => fd,
        Err(error) => {
            eprintln!(
                "rachna-guest-agent: cannot forward port {port} (vsock {vsock_port}): {error}"
            );
            return;
        }
    };
    eprintln!("rachna-guest-agent: forwarding vsock {vsock_port} -> 127.0.0.1:{port}");
    loop {
        match accept(listener.as_raw_fd()) {
            Ok(conn_fd) => {
                std::thread::spawn(move || {
                    // Connect to the service on the guest's OWN loopback;
                    // the guest never dials the host's network.
                    match std::net::TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, port)) {
                        Ok(tcp) => {
                            let _ = relay(conn_fd, tcp.as_raw_fd());
                        }
                        Err(error) => {
                            eprintln!("rachna-guest-agent: 127.0.0.1:{port} refused: {error}");
                            // SAFETY: conn_fd is owned by this thread.
                            unsafe { libc::close(conn_fd) };
                        }
                    }
                });
            }
            Err(error) => {
                eprintln!("rachna-guest-agent: forward accept failed: {error}");
            }
        }
    }
}

/// The `rachna.https_proxy=` value from a kernel command line, if any.
///
/// Pure over the string so it is testable on the host; the cmdline itself
/// is read by [`read_cmdline`].
fn proxy_param(cmdline: &str) -> Option<String> {
    let prefix = format!("{}=", rachna::proxy::CMDLINE_PROXY_PARAM);
    cmdline
        .split_whitespace()
        .find_map(|token| token.strip_prefix(&prefix).map(str::to_owned))
}

/// The kernel command line of this boot.
#[cfg(target_os = "linux")]
fn read_cmdline() -> String {
    std::fs::read_to_string("/proc/cmdline").unwrap_or_default()
}

/// Non-Linux hosts have no /proc; the agent is compiled there only so its
/// relay/pty logic is testable.
#[cfg(not(target_os = "linux"))]
fn read_cmdline() -> String {
    String::new()
}

/// Bridges the guest's loopback proxy port to the host's CONNECT proxy
/// over vsock. In proxy mode the VM has no network device, so this is the
/// only path out — and the host answers every CONNECT against the
/// allowlist (`crate::proxy::serve`), so the guest cannot bypass it by
/// talking to anything else: there is nothing else to talk to.
fn run_proxy_bridge() {
    let port = rachna::proxy::GUEST_PROXY_PORT;
    let listener = match std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, port)) {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("rachna-guest-agent: cannot bind proxy bridge on 127.0.0.1:{port}: {error}");
            return;
        }
    };
    eprintln!(
        "rachna-guest-agent: proxy bridge 127.0.0.1:{port} -> vsock {}",
        rachna::proxy::PROXY_VSOCK_PORT
    );
    for conn in listener.incoming() {
        match conn {
            Ok(tcp) => {
                std::thread::spawn(move || {
                    // The host is CID 2 (`VMADDR_CID_HOST`); the guest dials
                    // only this fixed address, never anything it chose.
                    match connect_vsock(libc::VMADDR_CID_HOST, rachna::proxy::PROXY_VSOCK_PORT) {
                        Ok(vsock) => {
                            let _ = relay(tcp.as_raw_fd(), vsock.as_raw_fd());
                        }
                        Err(error) => {
                            eprintln!(
                                "rachna-guest-agent: vsock connect to host proxy failed: {error}"
                            );
                        }
                    }
                });
            }
            Err(error) => {
                eprintln!("rachna-guest-agent: proxy bridge accept failed: {error}");
            }
        }
    }
}

/// Connects to a vsock port on the given CID. The host is
/// `VMADDR_CID_HOST` (2).
#[cfg(target_os = "linux")]
fn connect_vsock(cid: u32, port: u32) -> std::io::Result<std::os::unix::io::OwnedFd> {
    use std::os::unix::io::OwnedFd;
    // SAFETY: plain socket setup; the fd is checked before use below.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: zeroed is valid for sockaddr_vm; the fields that matter are
    // set right after.
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_port = port;
    addr.svm_cid = cid;
    // SAFETY: `addr` is a valid sockaddr_vm of the right size.
    let connected = unsafe {
        libc::connect(
            fd,
            &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if connected < 0 {
        let error = std::io::Error::last_os_error();
        // SAFETY: fd is a live, unconnected socket owned here.
        unsafe { libc::close(fd) };
        return Err(error);
    }
    // SAFETY: fd is a connected vsock socket; ownership moves to the caller.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Non-Linux hosts have no AF_VSOCK; see `listen_vsock`.
#[cfg(not(target_os = "linux"))]
fn connect_vsock(_cid: u32, _port: u32) -> std::io::Result<std::os::unix::io::OwnedFd> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "AF_VSOCK exists only in the Linux guest",
    ))
}

/// Serves an interactive pty shell on a vsock port.
fn run_shell(port: u32) -> ExitCode {
    match listen_vsock(port) {
        Ok(listener) => serve_shell(listener),
        Err(error) => {
            eprintln!("rachna-guest-agent: cannot listen on vsock {port}: {error}");
            ExitCode::from(1)
        }
    }
}

/// Accept loop for the interactive shell on an already-bound listener.
fn serve_shell(listener: std::os::unix::io::OwnedFd) -> ExitCode {
    loop {
        match accept(listener.as_raw_fd()) {
            Ok(conn_fd) => {
                // SAFETY: fork in a single-threaded accept loop is sound;
                // the child never returns (it execs or _exits).
                let pid = unsafe { libc::fork() };
                if pid == 0 {
                    // Child: bridge this connection to a pty shell, then die.
                    unsafe { libc::close(listener.as_raw_fd()) };
                    let code = serve_shell_connection(conn_fd);
                    unsafe { libc::_exit(code) };
                }
                // Parent: hand the connection to the child, reap lazily.
                unsafe { libc::close(conn_fd) };
                reap();
            }
            Err(error) => {
                eprintln!("rachna-guest-agent: accept failed: {error}");
            }
        }
    }
}

/// Bridges one vsock connection to a fresh pty running the login shell,
/// in `/workspace` with the init-exported environment. Returns the exit
/// code for the child process.
fn serve_shell_connection(conn_fd: RawFd) -> i32 {
    // SAFETY: openpty fills both out-params with fresh fds; null termios
    // and winsize mean defaults.
    let mut master: libc::c_int = -1;
    let mut slave: libc::c_int = -1;
    if unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut::<libc::c_char>(),
            std::ptr::null_mut::<libc::termios>(),
            std::ptr::null_mut::<libc::winsize>(),
        )
    } != 0
    {
        return 1;
    }
    // SAFETY: fork; the child becomes the shell, the parent relays.
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        unsafe {
            libc::setsid();
            // Make the pty slave the controlling terminal so job control
            // (Ctrl-C, Ctrl-Z) reaches the shell, not nothing.
            libc::ioctl(slave, tiocsctty(), 0 as libc::c_ulong);
            libc::dup2(slave, 0);
            libc::dup2(slave, 1);
            libc::dup2(slave, 2);
        }
        if std::path::Path::new("/workspace").is_dir() {
            let _ = std::env::set_current_dir("/workspace");
        }
        std::env::set_var("TERM", "xterm");
        // Same per-command PATH rule as exec: the nix profile bin appears
        // only once boot-time installs have run, which is after this shell
        // may have started.
        std::env::set_var("PATH", rachna::agent::guest_path());
        // SAFETY: execv replaces the child; the argv strings outlive the
        // call because execv copies them into the new image on success and
        // we _exit on failure.
        // Login shell by CONVENTION: argv[0] starts with a dash. Passing
        // "-sh" as an argument is an illegal option to busybox sh (measured:
        // "/bin/sh: illegal option -h", and the shell died on first connect).
        let sh = c"/bin/sh";
        let argv = [c"-sh".as_ptr(), std::ptr::null()];
        unsafe { libc::execv(sh.as_ptr(), argv.as_ptr()) };
        unsafe { libc::_exit(127) };
    }
    // Parent of the shell: relay bytes between the vsock connection and the
    // pty master until either side closes.
    let _ = relay(conn_fd, master);
    unsafe { libc::close(master) };
    // Reap the shell so it does not linger as a zombie.
    unsafe {
        libc::waitpid(pid, std::ptr::null_mut(), 0);
    }
    0
}

/// Pumps bytes between two fds until either closes. Generic over the fd
/// kinds so it is testable on the host with socketpairs (the vsock socket
/// and the pty master are both just fds to `poll`).
fn relay(a: RawFd, b: RawFd) -> std::io::Result<()> {
    use rustix::event::{poll, PollFd, PollFlags};
    use std::os::fd::BorrowedFd;
    // SAFETY: both fds are owned by the caller and outlive the loop.
    let borrowed = |fd: RawFd| unsafe { BorrowedFd::borrow_raw(fd) };
    let ba = borrowed(a);
    let bb = borrowed(b);
    let mut fds = [
        PollFd::new(&ba, PollFlags::IN),
        PollFd::new(&bb, PollFlags::IN),
    ];
    let mut buf = [0u8; 4096];
    loop {
        poll(&mut fds, None)?;
        for (i, fd) in [a, b].iter().enumerate() {
            if fds[i].revents().contains(PollFlags::IN) {
                // SAFETY: both fds are live for the whole loop.
                let n = unsafe { libc::read(*fd, buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    return Ok(()); // EOF or error on this side: session over
                }
                let other = if i == 0 { b } else { a };
                // SAFETY: `other` is the peer fd, live for the whole loop.
                let mut written = 0;
                while written < n as usize {
                    let w = unsafe {
                        libc::write(
                            other,
                            buf[written..n as usize].as_ptr().cast(),
                            n as usize - written,
                        )
                    };
                    if w <= 0 {
                        return Ok(());
                    }
                    written += w as usize;
                }
            }
        }
    }
}

/// `TIOCSCTTY` in the type `ioctl` wants. On macOS the constant is a
/// `c_int` and the cast to `c_ulong` is real; on Linux it is already
/// `Ioctl` (`c_ulong` on gnu, `c_int` on musl), so any `.into()` is a
/// useless conversion that clippy denies — the targets genuinely
/// disagree, so the conversion is cfg-split rather than silenced.
#[cfg(target_os = "macos")]
fn tiocsctty() -> libc::c_ulong {
    libc::TIOCSCTTY as libc::c_ulong
}

#[cfg(not(target_os = "macos"))]
fn tiocsctty() -> libc::Ioctl {
    libc::TIOCSCTTY
}

/// Reaps finished children without blocking the accept loop.
fn reap() {
    loop {
        // SAFETY: waitpid with WNOHANG on our own children.
        let done = unsafe { libc::waitpid(-1, std::ptr::null_mut(), libc::WNOHANG) };
        if done <= 0 {
            return;
        }
    }
}

/// Listens on a virtio-vsock port, bound to any local CID.
#[cfg(target_os = "linux")]
fn listen_vsock(port: u32) -> std::io::Result<std::os::unix::io::OwnedFd> {
    use std::os::unix::io::OwnedFd;
    // SAFETY: plain socket setup; the fd is checked before use below.
    let fd = unsafe { libc::socket(libc::AF_VSOCK, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: zeroed is valid for sockaddr_vm (plain integers); the three
    // fields that matter are set right after. (svm_zero's length differs
    // between platforms, which is why the struct is not literal-built.)
    let mut addr: libc::sockaddr_vm = unsafe { std::mem::zeroed() };
    addr.svm_family = libc::AF_VSOCK as libc::sa_family_t;
    addr.svm_port = port;
    addr.svm_cid = libc::VMADDR_CID_ANY;
    // SAFETY: `addr` is a valid sockaddr_vm of the right size.
    let bound = unsafe {
        libc::bind(
            fd,
            &addr as *const libc::sockaddr_vm as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_vm>() as libc::socklen_t,
        )
    };
    if bound < 0 {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(error);
    }
    // SAFETY: fd is a bound vsock socket.
    if unsafe { libc::listen(fd, 8) } < 0 {
        let error = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(error);
    }
    // SAFETY: fd is a live listening socket; ownership moves to the caller.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Non-Linux hosts have no AF_VSOCK; the gate still compiles this crate on
/// macOS so its relay/pty logic is testable there.
#[cfg(not(target_os = "linux"))]
fn listen_vsock(_port: u32) -> std::io::Result<std::os::unix::io::OwnedFd> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "AF_VSOCK exists only in the Linux guest",
    ))
}

/// Where the readiness marker goes when the guest asks the agent to
/// announce on the console: `/dev/console`, which the host reads through
/// the VM's console device. `None` when the guest announces readiness
/// itself — the stand-in init prints the marker after its own setup.
fn readiness_console(announce: bool) -> Option<std::path::PathBuf> {
    announce.then(|| std::path::PathBuf::from("/dev/console"))
}

/// Writes the marker `rachna start` waits for. A failed write is logged,
/// not fatal here — the supervisor's connect probes are the second path.
fn announce_ready_to(console: &std::path::Path) {
    if let Err(error) = std::fs::write(console, "RACHNA-READY\n") {
        eprintln!(
            "rachna-guest-agent: cannot write readiness marker to {}: {error}",
            console.display()
        );
    }
}

/// Accepts one connection, returning the raw fd (caller owns it).
fn accept(listener: RawFd) -> std::io::Result<RawFd> {
    // SAFETY: listener is a live listening socket owned by the caller.
    let fd = unsafe { libc::accept(listener, std::ptr::null_mut(), std::ptr::null_mut()) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    /// The relay moves bytes both ways and ends when one side closes — the
    /// shape of the shell bridge, tested with a socketpair in place of the
    /// vsock socket and the pty master.
    /// The readiness marker the host's `start` waits for on the console:
    /// exactly `RACHNA-READY`, written to whatever console path the guest
    /// gave (a temp file in the test, `/dev/console` in the VM).
    #[test]
    fn announce_ready_writes_the_marker_to_the_console() {
        let dir = std::env::temp_dir();
        let console = dir.join(format!("rachna-agent-console-{}", std::process::id()));
        let _ = std::fs::remove_file(&console);
        announce_ready_to(&console);
        let written = std::fs::read_to_string(&console).expect("marker written");
        assert_eq!(written, "RACHNA-READY\n");
        let _ = std::fs::remove_file(&console);
    }

    /// Proxy mode is recognized from the kernel cmdline and only from that
    /// parameter — a guest that did not get `rachna.https_proxy=` must not
    /// start a bridge (it would have nothing to bridge TO, and the env
    /// would point at a dead proxy).
    #[test]
    fn proxy_param_reads_only_the_https_proxy_parameter() {
        let param = format!("{}=", rachna::proxy::CMDLINE_PROXY_PARAM);
        let cmdline = format!(
            "console=hvc0 root=/dev/vda rw {param}{} rachna.forward=6379",
            rachna::proxy::GUEST_PROXY_URL
        );
        assert_eq!(
            proxy_param(&cmdline),
            Some(rachna::proxy::GUEST_PROXY_URL.to_owned())
        );
        assert_eq!(proxy_param("console=hvc0 root=/dev/vda rw"), None);
        // A lookalike that is not the parameter must not match.
        assert_eq!(
            proxy_param("console=hvc0 rachna.https_proxyx=http://evil:1"),
            None
        );
    }

    /// The agent announces readiness on the console only when the guest
    /// asked for it (`RACHNA_ANNOUNCE_READY=1`, set by the NixOS unit). The
    /// stand-in init prints the marker itself, AFTER its env/package setup
    /// — an unconditional announce from the agent would fire earlier and
    /// `start` could exec into a guest whose environment is not ready yet.
    #[test]
    fn readiness_console_is_gated_on_the_announce_flag() {
        assert_eq!(
            readiness_console(true),
            Some(std::path::PathBuf::from("/dev/console"))
        );
        assert_eq!(readiness_console(false), None);
    }

    #[test]
    fn relay_moves_bytes_both_ways_until_eof() {
        let (a, mut b) = UnixStream::pair().expect("pair");
        let (c, mut d) = UnixStream::pair().expect("pair");
        // a<->c is the relay under test; b and d are the test ends.
        let relay = std::thread::spawn(move || {
            relay(a.as_raw_fd(), c.as_raw_fd()).expect("relay");
        });
        use std::io::{Read, Write};
        b.write_all(b"ping").expect("write");
        let mut buf = [0u8; 4];
        d.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"ping");
        d.write_all(b"pong").expect("write");
        b.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"pong");
        drop(b); // close one end: the relay must return
        relay.join().expect("relay thread");
    }
}
