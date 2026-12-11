//! Spawning and tracking the processes a guest needs.
//!
//! **The seam `01` §7.0b identified.** Every decision layer was built and
//! tested, and `grep 'Command::new'` across `src/` returned three hits — all
//! `codesign`. `Launch::args()` built Cloud Hypervisor's exact argument list,
//! a hand-run copy of that list booted a guest (`24` §7), and no code ever
//! ran it.
//!
//! # Why a supervisor and not a function call
//!
//! A guest is **two or more processes with an ordering constraint**, and
//! `16` §5.2 measured what happens when that is got wrong: restore failed
//! with `vhost-user: can't connect to peer: Connection refused`, because the
//! virtiofsd daemons had exited with the original VM while the snapshot
//! recorded their socket paths. The failure *reads as a networking fault*.
//!
//! So three rules, each from a measurement rather than from tidiness:
//!
//! 1. **virtiofsd before Cloud Hypervisor**, and CH does not start until the
//!    socket exists. `04` §4.1 and `16` §5.2: CH connects to the socket at
//!    launch, so a race here is a boot failure.
//! 2. **Every PID is recorded where `stop` can find it.** `24` §6a cost real
//!    time to a VM that outlived its shell, and the fix is not discipline —
//!    it is that the PID is written down.
//! 3. **Teardown is reverse order and unconditional.** CH first, then
//!    virtiofsd, then the socket files, whether or not each step succeeded.
//!    A half-stopped environment is what leaves the stale socket `24` §6
//!    lost 477 seconds to.
//!
//! # What this module does not do
//!
//! It holds no policy. `decide.rs` decides, `tap.rs` refuses an unenforceable
//! network, `lifecycle.rs` says which transitions are legal — and this
//! executes what they permit. That split is why the whole decision layer was
//! testable without a hypervisor (`01` §7's "no step needs a hypervisor until
//! step 7").

use crate::layout::ProjectPaths;
use core::fmt;
use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Serves the supervisor's api socket for `rachna exec` (`00` §5.1).
///
/// Each connection speaks the framed protocol as [`Side::Agent`]; an `Exec`
/// is run in the guest over a fresh dup of the agent fd, and the output and
/// exit code stream back as frames. The api socket is a host-local unix
/// socket, so both ends are trusted host processes — but the GUEST is still
/// untrusted: everything coming back from it is framed and validated by the
/// transport exactly as on the direct path.
///
/// `agent_fd` produces a fresh dup of the guest-agent connection per call,
/// so concurrent `exec`s each get their own stream. When it returns `None`
/// the CLI is told the agent is not connected, with the reason.
/// Binds the API socket, recovering from a stale socket FILE.
///
/// A stale socket file (left by a supervisor that was killed) makes bind
/// fail with EADDRINUSE even though nobody is listening. Probe: if nothing
/// answers a connect, the file is stale — remove and rebind. If something
/// answers, a live supervisor owns the socket and this call must NOT steal
/// the path: it returns the original error.
///
/// Extracted from `serve_api` so both sides of the guard are testable: the
/// mutation sweep found `AddrInUse && connect.is_err()` replaced with
/// `true`/`false` surviving, because nothing drove the function directly.
#[cfg(unix)]
fn bind_api_listener(socket: &Path) -> std::io::Result<std::os::unix::net::UnixListener> {
    match std::os::unix::net::UnixListener::bind(socket) {
        Ok(listener) => Ok(listener),
        Err(error)
            if error.kind() == std::io::ErrorKind::AddrInUse
                && std::os::unix::net::UnixStream::connect(socket).is_err() =>
        {
            let _ = std::fs::remove_file(socket);
            std::os::unix::net::UnixListener::bind(socket)
        }
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
pub fn serve_api(
    socket: &Path,
    agent_fd: std::sync::Arc<dyn Fn() -> Option<std::os::unix::io::OwnedFd> + Send + Sync>,
    shell_fd: std::sync::Arc<dyn Fn() -> Option<std::os::unix::io::OwnedFd> + Send + Sync>,
) -> std::io::Result<()> {
    use crate::protocol::{Exited, Kind};
    use crate::transport::{Connection, Message, Side};

    let listener = bind_api_listener(socket)?;
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let agent_fd = agent_fd.clone();
        let shell_fd = shell_fd.clone();
        std::thread::spawn(move || {
            let mut conn = Connection::new(stream, Side::Agent);
            loop {
                match conn.receive() {
                    Ok(Message {
                        kind: Kind::Shell, ..
                    }) => {
                        match shell_fd() {
                            // relay_shell sends the Exited frame itself when
                            // the guest side closes.
                            Some(fd) => relay_shell(&mut conn, fd),
                            None => {
                                let _ = conn.send(
                                    Kind::Stderr,
                                    b"rachna: the guest shell is not connected - the \
                                      image may not expose one yet\n",
                                );
                                let _ = conn.send(Kind::Exited, &Exited { code: 125 }.encode());
                            }
                        }
                        // One shell per connection, then the CLI hangs up.
                        break;
                    }
                    Ok(Message {
                        kind: Kind::Exec,
                        body,
                    }) => {
                        let command =
                            String::from_utf8_lossy(body.for_diagnostics_only()).into_owned();
                        let code = match agent_fd() {
                            Some(fd) => {
                                let file = std::fs::File::from(fd);
                                let mut guest = Connection::new(file, Side::Host);
                                // 125 is the shell convention for "the command
                                // could not be run at all" — here: the agent
                                // channel broke mid-exec.
                                crate::remote::exec(&mut guest, &command, &mut |kind, bytes| {
                                    // Relay guest output back to the CLI as frames.
                                    let _ = conn.send(kind, bytes);
                                })
                                .unwrap_or(125)
                            }
                            None => {
                                let _ = conn.send(
                                    Kind::Stderr,
                                    b"rachna: the guest agent is not connected - the \
                                      image may not ship rachna-agent yet\n",
                                );
                                125
                            }
                        };
                        let _ = conn.send(Kind::Exited, &Exited { code }.encode());
                    }
                    Ok(Message {
                        kind: Kind::Ping, ..
                    }) => {
                        let _ = conn.send(Kind::Pong, &[]);
                    }
                    // Anything else from a host-side CLI, or a broken wire:
                    // drop the connection.
                    _ => break,
                }
            }
        });
    }
    Ok(())
}

/// Relays an interactive shell session between the CLI connection and the
/// guest's shell vsock fd: CLI `Stdin` frames are written raw to the guest,
/// guest bytes come back as `Stdout` frames, and an empty `Stdin` frame
/// (end of input) half-closes the guest's write side so its shell sees EOF.
///
/// The guest→CLI direction runs on a reader thread and sends the `Exited`
/// frame itself when the guest closes — the CLI→guest loop cannot learn
/// that from a blocked `receive`, so signalling it from there would
/// deadlock the session at shell exit.
#[cfg(unix)]
fn relay_shell(
    conn: &mut crate::transport::Connection<std::os::unix::net::UnixStream>,
    shell: std::os::unix::io::OwnedFd,
) {
    use crate::protocol::{Exited, Kind};
    use crate::transport::{Connection, Message, Side};
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::sync::{Arc, Mutex};

    // The CLI stream is needed for both directions at once (receive Stdin,
    // send Stdout/Exited), so the writer gets its own dup.
    let Ok(cli_writer) = conn.stream().try_clone() else {
        return;
    };
    let cli_writer = Arc::new(Mutex::new(Connection::new(cli_writer, Side::Agent)));
    // Likewise the guest fd: the reader thread pumps guest -> CLI while the
    // loop below writes CLI -> guest.
    let Ok(reader_fd) = rustix::io::dup(shell.as_fd()) else {
        return;
    };
    let writer = cli_writer.clone();
    let reader = std::thread::spawn(move || {
        let mut guest = std::fs::File::from(reader_fd);
        let mut buf = vec![0u8; crate::agent::CHUNK];
        loop {
            match guest.read(&mut buf) {
                Ok(0) => {
                    // Guest shell exited: this is the session's end, and the
                    // only place that knows it (the CLI->guest loop is
                    // blocked in receive).
                    if let Ok(mut w) = writer.lock() {
                        let _ = w.send(Kind::Exited, &Exited { code: 0 }.encode());
                    }
                    return;
                }
                Ok(n) => {
                    let sent = writer.lock().map(|mut w| w.send(Kind::Stdout, &buf[..n]));
                    if sent.is_err() || matches!(sent, Ok(Err(_))) {
                        return;
                    }
                }
                Err(_) => return,
            }
        }
    });

    let mut guest = std::fs::File::from(shell);
    loop {
        match conn.receive() {
            Ok(Message {
                kind: Kind::Stdin,
                body,
            }) => {
                let bytes = body.for_diagnostics_only();
                if bytes.is_empty() {
                    // EOF marker: half-close so the guest shell sees end of input.
                    let _ = rustix::net::shutdown(guest.as_fd(), rustix::net::Shutdown::Write);
                } else if guest.write_all(bytes).is_err() {
                    break;
                }
            }
            Ok(Message {
                kind: Kind::Ping, ..
            }) => {
                if let Ok(mut w) = cli_writer.lock() {
                    let _ = w.send(Kind::Pong, &[]);
                }
            }
            // CLI hung up, or the wire broke.
            _ => break,
        }
    }
    // Make sure the guest sees end-of-input even if the CLI vanished
    // mid-line, then reap the reader — it ends when the guest closes.
    let _ = rustix::net::shutdown(guest.as_fd(), rustix::net::Shutdown::Write);
    let _ = reader.join();
}

/// The request a forward listener sends the supervisor when a host client
/// connects: which GUEST port to reach, and where to send the resulting
/// vsock fd (or `None` when the guest refused).
pub type ForwardRequest = (
    u32,
    std::sync::mpsc::Sender<Option<std::os::unix::io::OwnedFd>>,
);

/// Listens on `127.0.0.1:host_port` for one granted port and relays every
/// accepted connection to the guest's forwarder for `guest_port`.
///
/// The guest-side vsock connect cannot happen on this thread — every VZ
/// call must run on the VM's queue (`02` §6.2) — so each accept sends a
/// [`ForwardRequest`] to the supervisor's hold loop and blocks on the
/// reply. The guest agent listens on `FORWARD_VSOCK_BASE + guest_port`.
///
/// Binding is host-local loopback only: a forwarded port is reachable
/// from this machine, never from the network, which is the whole point of
/// the grant being a number and not an interface.
pub fn forward_listener(
    host_port: u16,
    guest_port: u16,
    requests: std::sync::mpsc::Sender<ForwardRequest>,
) -> std::io::Result<()> {
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, host_port))?;
    eprintln!("rachna: forwarding 127.0.0.1:{host_port} -> guest :{guest_port}");
    for stream in listener.incoming() {
        let Ok(client) = stream else { continue };
        let requests = requests.clone();
        std::thread::spawn(move || {
            let (reply_tx, reply_rx) = std::sync::mpsc::channel();
            if requests.send((u32::from(guest_port), reply_tx)).is_err() {
                return; // supervisor gone: nothing to connect through
            }
            let Ok(Some(fd)) = reply_rx.recv() else {
                return; // guest refused or the supervisor died mid-reply
            };
            let guest = std::fs::File::from(fd);
            // Two pumps, one per direction, each owning its streams; the
            // first EOF or error on either ends the session.
            let (Ok(client_w), Ok(guest_w)) = (client.try_clone(), guest.try_clone()) else {
                return;
            };
            let pump = std::thread::spawn(move || pump_bytes(client, guest_w));
            pump_bytes(guest, client_w);
            let _ = pump.join();
        });
    }
    Ok(())
}

/// Pumps bytes from `from` to `to` until EOF or error. The two directions
/// of a forwarded connection each run one of these on its own thread.
fn pump_bytes<F, T>(mut from: F, mut to: T)
where
    F: Read + Send + 'static,
    T: Write + Send + 'static,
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

/// How long to wait for a virtiofsd socket before giving up.
///
/// `24` §6 measured a **477-second** timeout caused by a *stale* socket, which
/// is the opposite failure: waiting for something that will never appear. A
/// bounded wait turns that into a message. Ten seconds is generous — the
/// socket appeared in well under one in every measured run — and the cost of
/// being wrong is a retry rather than a hang.
pub const SOCKET_WAIT: Duration = Duration::from_secs(10);

/// How often to look for it.
pub const SOCKET_POLL: Duration = Duration::from_millis(25);

/// One process this guest depends on.
///
/// Named rather than anonymous because `stop` has to report what it could
/// not kill, and "a process" is not something a user can act on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Supervised {
    /// What it is, for messages and for the state file.
    pub role: Role,
    /// The process id.
    pub pid: u32,
}

/// What a supervised process is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Role {
    /// `virtiofsd`, serving one share.
    ///
    /// Ordered **before** the hypervisor deliberately: `Ord` is what gives
    /// start and stop their sequence, so the ordering constraint lives in the
    /// type rather than in each call site remembering it.
    Virtiofsd,
    /// `cloud-hypervisor`.
    Hypervisor,
    /// A Rachna process holding an in-process VM.
    ///
    /// macOS only in practice. A VZ guest lives **inside** the process that
    /// created it (`02` §6), so there is no hypervisor process to record —
    /// what `stop` must signal is a Rachna supervisor that re-executed
    /// itself to hold the guest. Ordered last: it is the thing that owns
    /// the VM, so it is torn down after anything feeding it.
    Supervisor,
}

impl Role {
    /// Every role, in **start** order.
    ///
    /// `Supervisor` is not here: it is not part of a `StartPlan`, because
    /// nothing *spawns* it as a step — `start` re-executes itself. It is a
    /// role only so that `stop` can find and signal it.
    pub const START_ORDER: [Self; 2] = [Self::Virtiofsd, Self::Hypervisor];

    /// The token used in the state file.
    ///
    /// **Must contain no spaces.** [`Running::from_text`] splits each line
    /// on its first space to separate the role from the pid, so a token
    /// with a space in it writes a file that cannot be read back — found by
    /// giving `Supervisor` the display name "rachna (holding the guest)",
    /// after which `status` reported the state file as corrupt.
    ///
    /// Separate from [`Self::describe`] for exactly that reason: the wire
    /// format and the human wording have different constraints, and one
    /// string serving both is how they come into conflict.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Virtiofsd => "virtiofsd",
            Self::Hypervisor => "cloud-hypervisor",
            Self::Supervisor => "rachna-supervisor",
        }
    }

    /// The role a state-file token names, if any.
    ///
    /// The inverse of [`Self::as_str`], and written beside it so the two
    /// cannot drift: `from_text` used to match the token list literally,
    /// and adding a role made it reject files it had just written.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        [Self::Virtiofsd, Self::Hypervisor, Self::Supervisor]
            .into_iter()
            .find(|role| role.as_str() == token)
    }

    /// The wording a user sees, which may contain spaces.
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::Virtiofsd => "virtiofsd",
            Self::Hypervisor => "cloud-hypervisor",
            Self::Supervisor => "rachna, holding the guest",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The file a supervisor watches to know it should shut its guest down.
///
/// # Why a file rather than a signal
///
/// A macOS supervisor holds the VM **inside itself** (`02` §6), so being
/// signalled dead is not the same as stopping cleanly: Apple documents
/// `stopWithCompletionHandler` as destructive, *"without giving the guest a
/// chance to stop cleanly"*. Measured consequence — a `rachna stop` that
/// only signalled left the guest's state volume unflushed, and the next
/// boot mounted a filesystem reporting `EXT4-fs error … deleted inode
/// referenced`. The writes were on the disk; the metadata was not.
///
/// A `SIGTERM` handler could do the same job, and would need `unsafe` in a
/// module that is not permitted it (`tests/unsafe_containment.rs`) — plus
/// async-signal-safety rules that forbid most of what the shutdown path
/// does. A file is checked on the supervisor's own polling turn, where
/// doing real work is allowed.
///
/// `stop` creates it, waits, and then signals as before: the file is the
/// *polite* request, and the signal remains the guarantee.
#[must_use]
pub fn shutdown_request(paths: &ProjectPaths) -> PathBuf {
    paths.runtime_dir().join("shutdown")
}

/// The file a supervisor watches to know it should SUSPEND its guest.
///
/// Separate from [`shutdown_request`] because the two ask for different
/// things and the guest ends up in different states: a shutdown discards
/// the running state, a suspend writes it to disk and can be resumed. One
/// file with a payload would mean parsing it, and a half-written payload
/// would be a guest suspended when it was asked to stop.
#[must_use]
pub fn suspend_request(paths: &ProjectPaths) -> PathBuf {
    paths.runtime_dir().join("suspend")
}

/// The file a suspended supervisor watches to know it should resume.
///
/// The third request file, and the reason there are three rather than one
/// with a payload: a half-written payload would be a guest asked to do the
/// wrong thing, and these three mean "keep your state", "discard it" and
/// "bring it back". Confusing any pair of them loses work.
#[must_use]
pub fn resume_request(paths: &ProjectPaths) -> PathBuf {
    paths.runtime_dir().join("resume")
}

/// The file a suspended supervisor leaves naming what it holds.
///
/// `02` §6.11 makes this necessary rather than convenient: only the
/// process that saved a snapshot can restore it, so `rachna snapshots` has
/// to say which one that is. The supervisor is the only thing that knows,
/// and it is not reachable except through the filesystem.
#[must_use]
pub fn held_marker(paths: &ProjectPaths) -> PathBuf {
    paths.runtime_dir().join("held")
}

/// Whether this project has a live supervisor.
///
/// Reads the state file and checks the pid, so a record left by a crash
/// does not report a project as running.
#[must_use]
pub fn is_running_project(paths: &ProjectPaths) -> bool {
    std::fs::read_to_string(state_file(paths))
        .ok()
        .and_then(|text| Running::from_text(&text).ok())
        .is_some_and(|running| {
            running
                .processes
                .iter()
                .any(|process| is_running(process.pid))
        })
}

/// Whether a pid names a process that still exists.
///
/// `stop` needs this for a different reason than `start`: `stop` must not
/// report success for a process it never signalled, and **`start` must not
/// refuse because of a record left by a process that has since died**. A
/// state file outlives its processes — a crash, a reboot, a `kill -9` — so
/// trusting it without asking is how "already running" becomes permanent.
///
/// Signal 0 semantics: permission to signal, without signalling. A pid we
/// do not own answers `Ok` too, which is the right answer here — something
/// is using that pid, so it is not ours to reuse.
/// The hypervisor's pid in a running record, if the record has one.
///
/// Cross-platform on purpose: the Linux hold loop uses it to notice a dead
/// CH (a zombie supervisor), and the macOS gate compiles it too — which is
/// what lets a Linux-only call site stay type-checked on a Mac.
#[must_use]
pub fn hypervisor_pid(running: &Running) -> Option<u32> {
    running
        .processes
        .iter()
        .find(|process| process.role == Role::Hypervisor)
        .map(|process| process.pid)
}

pub fn is_running(pid: u32) -> bool {
    let Ok(raw) = i32::try_from(pid) else {
        return false;
    };
    rustix::process::Pid::from_raw(raw)
        .is_some_and(|target| rustix::process::test_kill_process(target).is_ok())
}

/// Everything `stop` needs to tear down what `start` began.
///
/// Written to disk, because `start` and `stop` are **different processes**.
/// `01` §7.0b: *"nothing persists state between invocations, so `stop` cannot
/// find what `start` began."*
///
/// Deliberately small and append-only in spirit: a PID, a role, and the paths
/// to unlink. Anything derivable from `rachna.nix` or `layout.rs` is **not**
/// stored, so this file cannot disagree with them — the same reason
/// `layout.rs` derives paths rather than recording them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Running {
    /// The processes, in start order.
    pub processes: Vec<Supervised>,
    /// Sockets and other files to unlink on teardown.
    pub transient: Vec<PathBuf>,
}

impl Running {
    /// An empty record: nothing is running.
    #[must_use]
    pub fn nothing() -> Self {
        Self {
            processes: Vec::new(),
            transient: Vec::new(),
        }
    }

    /// Whether anything is supervised.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.processes.is_empty()
    }

    /// The teardown order: the reverse of start.
    ///
    /// Cloud Hypervisor before virtiofsd, because CH holds the vhost-user
    /// connection and killing its server first leaves it writing into a dead
    /// socket. Derived from `Role`'s `Ord` rather than written out, so the
    /// two orders cannot drift apart.
    #[must_use]
    pub fn stop_order(&self) -> Vec<&Supervised> {
        let mut out: Vec<&Supervised> = self.processes.iter().collect();
        // `Reverse` rather than a flipped comparator, so the intent —
        // reverse of start order — reads directly.
        out.sort_by_key(|process| core::cmp::Reverse(process.role));
        out
    }

    /// Serialises to the state file's one-record-per-line format.
    ///
    /// Plain text rather than JSON, and that is a deliberate trade: this file
    /// is read by `stop` when something has already gone wrong, so a human
    /// reading it with `cat` is worth more than a parser being elegant. The
    /// format is `role pid` and `unlink path`, one per line.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        for process in &self.processes {
            out.push_str(&format!("{} {}\n", process.role.as_str(), process.pid));
        }
        for path in &self.transient {
            out.push_str(&format!("unlink {}\n", path.display()));
        }
        out
    }

    /// Reads the state file back.
    ///
    /// # Errors
    ///
    /// [`StateError`] naming the line that could not be read. **A malformed
    /// line is an error, not a skipped record** — skipping it would mean
    /// `stop` silently leaving a process running, which is `24` §6a's leak
    /// with a mechanism instead of an accident.
    pub fn from_text(text: &str) -> Result<Self, StateError> {
        let mut processes = Vec::new();
        let mut transient = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let number = index + 1;
            let Some((head, rest)) = line.split_once(' ') else {
                return Err(StateError {
                    line: number,
                    text: line.to_owned(),
                });
            };
            match head {
                "unlink" => transient.push(PathBuf::from(rest)),
                // Derived from `Role::from_token` rather than listed here.
                // This used to match `"virtiofsd" | "cloud-hypervisor"`
                // literally, so adding a third role wrote state files the
                // parser rejected as corrupt — `status` exited 74 against
                // a guest it had itself started. The writer and the reader
                // now share one definition of the token set.
                _ if Role::from_token(head).is_some() => {
                    let role = Role::from_token(head).unwrap_or(Role::Hypervisor);
                    let pid: u32 = rest.parse().map_err(|_| StateError {
                        line: number,
                        text: line.to_owned(),
                    })?;
                    processes.push(Supervised { role, pid });
                }
                _ => {
                    return Err(StateError {
                        line: number,
                        text: line.to_owned(),
                    })
                }
            }
        }
        Ok(Self {
            processes,
            transient,
        })
    }
}

/// A line of the state file that could not be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateError {
    /// 1-based, as a reader would count.
    pub line: usize,
    /// The line itself, so the message can show it.
    pub text: String,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "the running-state file is corrupt at line {}: {:?}. \
             `rachna stop` cannot know what to tear down, so it refuses \
             rather than leaving a process running. Check for stray \
             cloud-hypervisor or virtiofsd processes, then delete the file",
            self.line, self.text
        )
    }
}

impl core::error::Error for StateError {}

/// Where the running-state file lives.
///
/// Under the runtime directory, so `layout.rs`'s rule applies: everything
/// there dies with the VM, and `stop` has one place to clear.
#[must_use]
pub fn state_file(paths: &ProjectPaths) -> PathBuf {
    paths.runtime_dir().join("running")
}

/// The ordered plan for starting a guest.
///
/// A value rather than a function that does it, so the *order* is testable
/// without spawning anything — which is the property that made every layer
/// below this one testable without a hypervisor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartPlan {
    /// Each process to launch, in order.
    pub steps: Vec<Step>,
}

/// One process to launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// What it is.
    pub role: Role,
    /// The binary to run.
    pub program: String,
    /// Its arguments.
    pub args: Vec<OsString>,
    /// A path that must exist before the *next* step runs.
    ///
    /// `None` for the last step. This is rule 1 made explicit: CH must not
    /// start until virtiofsd's socket is there, and `16` §5.2 measured the
    /// `Connection refused` that results from getting it wrong.
    pub then_await: Option<PathBuf>,
}

impl StartPlan {
    /// Builds the plan for a launch with these shares.
    ///
    /// Takes the already-built argument lists rather than the `Launch`, so
    /// this module holds no knowledge of Cloud Hypervisor's flags —
    /// `backend/linux.rs` owns those, and duplicating them here is how two
    /// argument lists come to disagree.
    #[must_use]
    pub fn new(hypervisor_args: Vec<OsString>, shares: Vec<(PathBuf, Vec<OsString>)>) -> Self {
        let mut steps = Vec::new();
        for (socket, args) in shares {
            steps.push(Step {
                role: Role::Virtiofsd,
                program: "virtiofsd".to_owned(),
                args,
                // The socket this daemon creates. Nothing after it starts
                // until it exists.
                then_await: Some(socket),
            });
        }
        steps.push(Step {
            role: Role::Hypervisor,
            program: "cloud-hypervisor".to_owned(),
            args: hypervisor_args,
            then_await: None,
        });
        Self { steps }
    }

    /// Whether every virtiofsd precedes the hypervisor.
    ///
    /// The invariant rule 1 states, checked rather than trusted: a plan that
    /// started CH first would fail with `16` §5.2's misleading
    /// `Connection refused`, so it is worth asserting on the plan instead of
    /// debugging it on a boot.
    #[must_use]
    pub fn is_correctly_ordered(&self) -> bool {
        let hypervisor_at = self
            .steps
            .iter()
            .position(|step| step.role == Role::Hypervisor);
        match hypervisor_at {
            None => false,
            Some(at) => {
                self.steps[..at]
                    .iter()
                    .all(|step| step.role == Role::Virtiofsd)
                    && self.steps[at + 1..].is_empty()
            }
        }
    }
}

/// Why starting failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartError {
    /// A binary was not on `PATH`.
    ///
    /// Its own variant because the fix is installation, and `06` §5 makes
    /// `cloud-hypervisor` and `virtiofsd` package dependencies — so this
    /// means the package is broken or the user built from source.
    NotInstalled { program: String },
    /// A process exited before it was useful.
    Exited { role: Role, status: String },
    /// A socket never appeared.
    ///
    /// Carries the path, because `16` §5.2's whole lesson is that a socket
    /// failure does not describe itself.
    SocketTimeout { role: Role, socket: PathBuf },
    /// Spawning failed for another reason.
    Spawn { role: Role, why: String },
}

impl fmt::Display for StartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotInstalled { program } => write!(
                f,
                "{program} is not on PATH. It is a package dependency \
                 (06 §5), so either the rachna package is incomplete or this \
                 is a source build — install it and try again"
            ),
            Self::Exited { role, status } => {
                write!(f, "{role} exited before the guest was ready: {status}")
            }
            Self::SocketTimeout { role, socket } => write!(
                f,
                "{role} did not create {} within {} seconds. Cloud \
                 Hypervisor connects to this socket at launch, so starting \
                 without it fails as `Connection refused`, which reads as a \
                 networking fault rather than a missing daemon (16 §5.2)",
                socket.display(),
                SOCKET_WAIT.as_secs()
            ),
            Self::Spawn { role, why } => write!(f, "could not start {role}: {why}"),
        }
    }
}

impl core::error::Error for StartError {}

/// What `stop` managed to do.
///
/// Reported rather than returned as a bare `Result`, because teardown is
/// **unconditional**: a failure to kill one process must not skip the next,
/// and the user needs to know which ones survived.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StopReport {
    /// Processes signalled successfully.
    pub stopped: Vec<Supervised>,
    /// Processes that could not be signalled, with why.
    pub survived: Vec<(Supervised, String)>,
    /// Files removed.
    pub unlinked: Vec<PathBuf>,
}

impl StopReport {
    /// Whether the environment is fully down.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.survived.is_empty()
    }
}

impl fmt::Display for StopReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_clean() {
            return write!(
                f,
                "stopped {} process(es), removed {} file(s)",
                self.stopped.len(),
                self.unlinked.len()
            );
        }
        writeln!(
            f,
            "✗ {} process(es) could not be stopped:",
            self.survived.len()
        )?;
        for (process, why) in &self.survived {
            writeln!(f, "  {} (pid {}): {why}", process.role, process.pid)?;
        }
        write!(
            f,
            "  these hold the guest's memory and sockets. `kill -9` them, \
             then `rachna stop` again"
        )
    }
}

/// Whether a path looks like a usable virtiofsd socket.
///
/// Checks it is a **socket**, not merely present. A regular file at that path
/// — a leftover, or a typo in a config — would satisfy an existence check and
/// then fail at connect time with `16` §5.2's misleading error.
#[must_use]
pub fn is_socket(metadata: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        metadata.file_type().is_socket()
    }
    #[cfg(not(unix))]
    {
        let _ = metadata;
        false
    }
}

/// Waits for `socket` to exist and be a socket.
///
/// Separated from the spawning so the timeout is testable with a path that
/// will never appear, without waiting the real ten seconds for it.
///
/// # Errors
///
/// [`StartError::SocketTimeout`] after [`SOCKET_WAIT`].
pub fn await_socket(role: Role, socket: &Path, budget: Duration) -> Result<(), StartError> {
    let deadline = std::time::Instant::now() + budget;
    loop {
        if let Ok(metadata) = std::fs::metadata(socket) {
            if is_socket(&metadata) {
                return Ok(());
            }
        }
        if std::time::Instant::now() >= deadline {
            return Err(StartError::SocketTimeout {
                role,
                socket: socket.to_path_buf(),
            });
        }
        std::thread::sleep(SOCKET_POLL);
    }
}

/// The child handles `start` keeps so `stop` can reap them.
///
/// **Measured, and this is why the type exists.** A child we spawned and
/// never `wait()` on becomes a **zombie** when it exits: its pid stays
/// valid, so `test_kill_process` succeeds and the process looks alive. The
/// first version of this module had no handles and its round-trip test
/// failed with *"virtiofsd (pid 95045) survived stop"* — a correct signal
/// reported as a failure.
///
/// So the supervisor holds the handles for as long as it runs. `stop` in a
/// *later* process cannot reap (the child is not its own), but that case is
/// different: a child whose parent exited is re-parented to init, which
/// reaps it. The zombie only appears while the parent is alive, which is
/// exactly the in-process case.
#[derive(Debug, Default)]
pub struct Children {
    handles: Vec<(u32, std::process::Child)>,
}

impl Children {
    /// Reaps any of `pids` this supervisor spawned.
    ///
    /// Called after signalling, so a `wait` does not block on a process that
    /// has not been asked to exit.
    pub fn reap(&mut self, pid: u32) {
        if let Some(at) = self.handles.iter().position(|(known, _)| *known == pid) {
            let (_, mut child) = self.handles.swap_remove(at);
            // The signal has already been sent; this only collects the
            // status so the pid is released.
            let _ = child.wait();
        }
    }

    /// Whether this supervisor spawned `pid`.
    #[must_use]
    pub fn owns(&self, pid: u32) -> bool {
        self.handles.iter().any(|(known, _)| *known == pid)
    }
}

/// Runs a [`StartPlan`], returning what to record for `stop`.
///
/// **This is the function `01` §7.0b said did not exist.** Everything below
/// it was built and tested; nothing called `Command::new`.
///
/// # Errors
///
/// [`StartError`] naming the process and the fix. **Already-started
/// processes are killed before returning**, so a failure halfway leaves
/// nothing behind — `24` §6a measured what the alternative costs.
///
/// # Why the plan is a value and this takes it
///
/// The ordering is testable without spawning ([`StartPlan`]'s tests), and
/// this function is the only part that needs a real system. That split is
/// what let `16` §5.2's ordering rule be checked in CI rather than on a boot.
pub fn start(plan: &StartPlan, runtime_dir: &Path) -> Result<(Running, Children), StartError> {
    // The runtime directory must exist before anything writes a socket into
    // it. `layout.rs` derives the path; nothing creates it.
    if let Err(error) = std::fs::create_dir_all(runtime_dir) {
        return Err(StartError::Spawn {
            role: Role::Virtiofsd,
            why: format!("cannot create {}: {error}", runtime_dir.display()),
        });
    }

    let mut running = Running::nothing();
    let mut children = Children::default();
    for step in &plan.steps {
        // stderr goes to a per-role log in the runtime dir, NOT /dev/null:
        // a hypervisor that fails arg validation prints only there, and a
        // supervisor that swallows it turns every boot failure into a silent
        // 180s timeout (measured on the minipc, Linux boot debugging).
        let stderr_log = runtime_dir.join(format!("{}.err.log", step.role));
        let stderr = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&stderr_log)
            .map(std::process::Stdio::from);
        let spawned = std::process::Command::new(&step.program)
            .args(&step.args)
            // Inherit nothing: a daemon holding the terminal would make
            // `rachna start` unable to return, and CH's own output goes to
            // the serial log (`05` §4.3) rather than stdout.
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(match stderr {
                Ok(stdio) => stdio,
                // If the log cannot be opened, fall back to null rather than
                // fail the spawn — but say so on stderr of the supervisor.
                Err(error) => {
                    eprintln!("rachna: cannot open {}: {error}", stderr_log.display());
                    std::process::Stdio::null()
                }
            })
            .spawn();

        let child = match spawned {
            Ok(child) => child,
            Err(error) => {
                // Clean up what already started, then report. A partial
                // launch left running is `24` §6a's leak.
                let _ = stop_with(&running, &mut children);
                return Err(if error.kind() == std::io::ErrorKind::NotFound {
                    StartError::NotInstalled {
                        program: step.program.clone(),
                    }
                } else {
                    StartError::Spawn {
                        role: step.role,
                        why: error.to_string(),
                    }
                });
            }
        };

        let pid = child.id();
        children.handles.push((pid, child));
        running.processes.push(Supervised {
            role: step.role,
            pid,
        });

        if let Some(socket) = &step.then_await {
            running.transient.push(socket.clone());
            if let Err(error) = await_socket(step.role, socket, SOCKET_WAIT) {
                let _ = stop_with(&running, &mut children);
                return Err(error);
            }
        }
    }
    Ok((running, children))
}

/// Tears down everything in `running`, in reverse start order.
///
/// **Unconditional**: a failure to signal one process does not skip the
/// next, and the report names what survived. `24` §6a's leak was a VM nobody
/// knew about; a stop that gave up halfway would be the same thing with our
/// name on it.
#[must_use]
pub fn stop(running: &Running) -> StopReport {
    stop_with(running, &mut Children::default())
}

/// Tears down `running`, reaping any children this process spawned.
///
/// The variant `start`'s own caller uses. Separate from [`stop`] because a
/// `rachna stop` in a *later* process has no handles to reap — and passing
/// an empty [`Children`] there is correct rather than a shortcut, since a
/// child whose parent has exited is re-parented to init and reaped by it.
#[must_use]
pub fn stop_with(running: &Running, children: &mut Children) -> StopReport {
    let mut report = StopReport::default();

    for process in running.stop_order() {
        match signal_term(process.pid) {
            Ok(()) => {
                // Reap BEFORE reporting success: an unreaped child becomes a
                // zombie whose pid still answers `test_kill_process`, which
                // is how the first version of this reported a correctly
                // signalled process as having survived.
                children.reap(process.pid);
                report.stopped.push(process.clone());
            }
            Err(why) => report.survived.push((process.clone(), why)),
        }
    }

    // Sockets last, and only after the processes holding them are gone —
    // unlinking first would leave a running daemon serving a path nothing
    // can reach, which is how a stale socket becomes `24` §6's 477-second
    // timeout on the NEXT start.
    for path in &running.transient {
        if std::fs::remove_file(path).is_ok() {
            report.unlinked.push(path.clone());
        }
    }
    report
}

/// Signals a process to exit.
///
/// `SIGTERM`, then `SIGKILL` if it is still there — a hypervisor given no
/// chance to flush is how a snapshot ends up two-of-three, which `24` §6
/// measured restoring with no error at all.
fn signal_term(pid: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use rustix::process::{kill_process, test_kill_process, Pid, Signal};

        let raw = i32::try_from(pid).map_err(|_| format!("pid {pid} is out of range"))?;
        let target = Pid::from_raw(raw).ok_or_else(|| format!("pid {pid} is not a process"))?;

        match kill_process(target, Signal::TERM) {
            Ok(()) => {}
            // Already gone is success: the goal is "not running", not "I was
            // the one who stopped it". A stop that failed because the VM had
            // already crashed would leave a user unable to start again.
            Err(rustix::io::Errno::SRCH) => return Ok(()),
            Err(error) => return Err(error.to_string()),
        }

        // Give it a second to exit cleanly before insisting. A hypervisor
        // killed mid-write is how a snapshot ends up two-of-three, which
        // `24` §6 measured restoring with NO ERROR AT ALL.
        for _ in 0..GRACE_POLLS {
            std::thread::sleep(GRACE_POLL);
            if test_kill_process(target).is_err() {
                return Ok(());
            }
        }
        // It ignored SIGTERM. The alternative to SIGKILL is leaving a VM
        // holding the guest's memory, which `24` §6a measured at ~1 GiB for
        // hours.
        let _ = kill_process(target, Signal::KILL);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        Err("process control is Unix-only".to_owned())
    }
}

/// How many times to check whether a `SIGTERM`ed process has gone.
const GRACE_POLLS: u32 = 40;

/// How long between those checks — one second of grace in total.
const GRACE_POLL: Duration = Duration::from_millis(25);

#[cfg(test)]
mod tests {
    use super::*;

    fn args(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    fn plan_with_one_share() -> StartPlan {
        StartPlan::new(
            args(&["--kernel", "/b/vmlinux"]),
            vec![(
                PathBuf::from("/run/vfs-workspace.sock"),
                args(&["--socket-path", "/run/vfs-workspace.sock"]),
            )],
        )
    }

    // ---- the ordering 16 §5.2 measured --------------------------------

    #[test]
    fn child_stderr_lands_in_a_per_role_log_not_dev_null() {
        // Measured on the minipc: stderr was Stdio::null(), so a CH arg
        // error was invisible and every boot failure looked like a bare 180s
        // timeout. The log file must exist and carry the child's stderr.
        let runtime =
            std::env::temp_dir().join(format!("rachna-supervise-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&runtime);
        let plan = StartPlan {
            steps: vec![Step {
                role: Role::Hypervisor,
                program: "/bin/sh".to_owned(),
                args: args(&["-c", "echo hypervisor-boom >&2; exit 0"]),
                then_await: None,
            }],
        };
        let (running, mut children) = start(&plan, &runtime).expect("start");
        // Give the child a moment to write and exit.
        for _ in 0..40 {
            if !is_running(running.processes.first().map(|s| s.pid).unwrap_or(0)) {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let log = std::fs::read_to_string(runtime.join(format!("{}.err.log", Role::Hypervisor)))
            .expect("the err log must exist");
        assert!(log.contains("hypervisor-boom"), "{log}");
        let _ = stop_with(&running, &mut children);
        let _ = std::fs::remove_dir_all(&runtime);
    }

    #[test]
    fn no_role_token_contains_a_space_so_every_state_file_round_trips() {
        // `from_text` splits each line on its FIRST space to separate the
        // role from the pid, so a token containing a space produces a file
        // that cannot be read back. That happened: `Supervisor` was given
        // the name "rachna (holding the guest)", and `status` then reported
        // the state file as corrupt and exited 74.
        //
        // Asserted over every role rather than fixed for one, and the
        // round trip is checked rather than just the spelling — the
        // property that matters is readability, not the absence of a
        // character.
        for role in [Role::Virtiofsd, Role::Hypervisor, Role::Supervisor] {
            assert!(
                !role.as_str().contains(' '),
                "`{}` has a space, so a state file naming it cannot be parsed",
                role.as_str()
            );
            let written = Running {
                processes: vec![Supervised { role, pid: 4242 }],
                transient: Vec::new(),
            };
            let read = Running::from_text(&written.to_text())
                .unwrap_or_else(|error| panic!("{} did not round trip: {error}", role.as_str()));
            assert_eq!(read.processes, written.processes, "{}", role.as_str());
        }
    }

    #[test]
    fn virtiofsd_starts_before_the_hypervisor() {
        // `16` §5.2: CH connects to the socket at launch, so starting it
        // first fails with `vhost-user: can't connect to peer: Connection
        // refused` — which reads as a NETWORKING fault rather than a
        // missing daemon. Asserting on the plan beats debugging a boot.
        let plan = plan_with_one_share();
        assert!(plan.is_correctly_ordered());
        assert_eq!(plan.steps[0].role, Role::Virtiofsd);
        assert_eq!(plan.steps[1].role, Role::Hypervisor);
    }

    #[test]
    fn every_share_precedes_the_hypervisor() {
        // `16` §5.2 "applies four times" for a four-share guest, so the
        // property is about ALL of them rather than the first.
        let shares: Vec<(PathBuf, Vec<OsString>)> = ["workspace", "state", "cache", "secrets"]
            .iter()
            .map(|tag| {
                let socket = PathBuf::from(format!("/run/vfs-{tag}.sock"));
                (socket.clone(), args(&["--socket-path"]))
            })
            .collect();
        let plan = StartPlan::new(args(&["--kernel", "/b/vmlinux"]), shares);
        assert!(plan.is_correctly_ordered());
        assert_eq!(plan.steps.len(), 5);
        assert_eq!(
            plan.steps.last().expect("a last step").role,
            Role::Hypervisor
        );
    }

    #[test]
    fn a_misordered_plan_is_detectable() {
        // First assert the thing under attack exists: the correct plan
        // passes. Otherwise a predicate returning `false` always would
        // satisfy this test.
        assert!(plan_with_one_share().is_correctly_ordered());

        let mut wrong = plan_with_one_share();
        wrong.steps.reverse();
        assert!(
            !wrong.is_correctly_ordered(),
            "the hypervisor was allowed to start before virtiofsd"
        );

        // And a plan with no hypervisor at all is not "correctly ordered"
        // either — it would start a daemon and no guest.
        let no_vm = StartPlan {
            steps: vec![plan_with_one_share().steps[0].clone()],
        };
        assert!(!no_vm.is_correctly_ordered());
    }

    #[test]
    fn each_share_names_the_socket_the_next_step_waits_for() {
        // Rule 1 made explicit: the wait target is carried on the step
        // rather than re-derived, so the thing that is waited for cannot
        // differ from the thing virtiofsd was told to create.
        let plan = plan_with_one_share();
        assert_eq!(
            plan.steps[0].then_await,
            Some(PathBuf::from("/run/vfs-workspace.sock"))
        );
        // The last step waits for nothing.
        assert_eq!(plan.steps[1].then_await, None);
    }

    // ---- teardown is reverse order -----------------------------------

    #[test]
    fn stopping_goes_hypervisor_first_then_virtiofsd() {
        // CH holds the vhost-user connection; killing its server first
        // leaves it writing into a dead socket. Derived from `Role`'s `Ord`
        // so the two orders cannot drift.
        let running = Running {
            processes: vec![
                Supervised {
                    role: Role::Virtiofsd,
                    pid: 100,
                },
                Supervised {
                    role: Role::Hypervisor,
                    pid: 200,
                },
            ],
            transient: vec![],
        };
        let order: Vec<Role> = running.stop_order().iter().map(|p| p.role).collect();
        assert_eq!(order, vec![Role::Hypervisor, Role::Virtiofsd]);
    }

    #[test]
    fn the_stop_order_is_the_reverse_of_the_start_order() {
        // Stated as a property rather than two lists, so adding a role
        // cannot make them disagree.
        let running = Running {
            processes: Role::START_ORDER
                .iter()
                .enumerate()
                .map(|(i, role)| Supervised {
                    role: *role,
                    pid: 100 + u32::try_from(i).expect("a small index"),
                })
                .collect(),
            transient: vec![],
        };
        let stop: Vec<Role> = running.stop_order().iter().map(|p| p.role).collect();
        let mut expected: Vec<Role> = Role::START_ORDER.to_vec();
        expected.reverse();
        assert_eq!(stop, expected);
    }

    // ---- the state file start and stop share -------------------------

    #[test]
    fn the_running_record_round_trips() {
        // `start` and `stop` are different processes, so this file is the
        // only thing connecting them (`01` §7.0b).
        let running = Running {
            processes: vec![
                Supervised {
                    role: Role::Virtiofsd,
                    pid: 4242,
                },
                Supervised {
                    role: Role::Hypervisor,
                    pid: 4243,
                },
            ],
            transient: vec![PathBuf::from("/run/vfs-workspace.sock")],
        };
        let text = running.to_text();
        assert_eq!(Running::from_text(&text).expect("round trips"), running);
    }

    #[test]
    fn hypervisor_pid_finds_the_hypervisor_and_only_it() {
        let running = Running {
            processes: vec![
                Supervised {
                    role: Role::Virtiofsd,
                    pid: 4242,
                },
                Supervised {
                    role: Role::Hypervisor,
                    pid: 4243,
                },
            ],
            transient: Vec::new(),
        };
        assert_eq!(hypervisor_pid(&running), Some(4243));
        // macOS records the supervisor, not a hypervisor process: no pid.
        let macos = Running {
            processes: vec![Supervised {
                role: Role::Supervisor,
                pid: 4244,
            }],
            transient: Vec::new(),
        };
        assert_eq!(hypervisor_pid(&macos), None);
        assert_eq!(hypervisor_pid(&Running::nothing()), None);
    }

    #[test]
    fn the_record_is_readable_with_cat() {
        // Plain text deliberately: this file is read when something has
        // already gone wrong, so a human reading it beats a parser being
        // elegant.
        let text = Running {
            processes: vec![Supervised {
                role: Role::Hypervisor,
                pid: 4243,
            }],
            transient: vec![PathBuf::from("/run/api.sock")],
        }
        .to_text();
        assert_eq!(text, "cloud-hypervisor 4243\nunlink /run/api.sock\n");
    }

    #[test]
    fn a_corrupt_line_is_an_error_not_a_skipped_process() {
        // THE property. Skipping a malformed line means `stop` silently
        // leaving a process running — `24` §6a's leak with a mechanism
        // instead of an accident.
        //
        // First assert the good case parses, so the failures below are not
        // vacuous.
        assert!(Running::from_text("cloud-hypervisor 1\n").is_ok());

        for (text, line) in [
            ("cloud-hypervisor\n", 1),
            ("cloud-hypervisor notanumber\n", 1),
            ("virtiofsd 1\nmystery 2\n", 2),
            ("virtiofsd 1\ncloud-hypervisor -5\n", 2),
        ] {
            let error = Running::from_text(text).expect_err("must refuse");
            assert_eq!(error.line, line, "{text:?} blamed the wrong line");
            // The message has to say what to do, since the user now has
            // possibly-orphaned processes.
            let message = error.to_string();
            assert!(message.contains("corrupt"), "{message}");
            assert!(message.contains("cloud-hypervisor"), "{message}");
        }
    }

    #[test]
    fn blank_lines_are_ignored_rather_than_fatal() {
        // A trailing newline or an editor's extra line must not make an
        // environment unstoppable.
        let running = Running::from_text("\nvirtiofsd 1\n\ncloud-hypervisor 2\n\n")
            .expect("blank lines are fine");
        assert_eq!(running.processes.len(), 2);
    }

    #[test]
    fn an_empty_record_means_nothing_is_running() {
        assert!(Running::nothing().is_empty());
        assert!(Running::from_text("").expect("empty is valid").is_empty());
    }

    #[test]
    fn the_state_file_lives_where_a_stop_clears() {
        // `layout.rs`'s rule: everything in the runtime directory dies with
        // the VM. A state file outside it would survive a stop and describe
        // processes that no longer exist.
        let project = crate::layout::ProjectId::new("app-a3f2").expect("valid");
        let paths = ProjectPaths::new(Path::new("/home/dev/.rachna"), &project);
        let file = state_file(&paths);
        assert!(file.starts_with(paths.runtime_dir()));
        assert!(!file.starts_with(paths.snapshot_dir()));
    }

    #[test]
    fn each_request_file_has_its_own_distinct_name() {
        // THE CROSS-PROCESS CONTRACT. `rachna stop` creates one of these
        // files and a supervisor in a DIFFERENT PROCESS polls for it, so
        // the two agree only by both calling these functions. A wrong or
        // empty path means `stop` writes somewhere nothing watches: the
        // supervisor keeps running, the guest is never asked to stop, and
        // the signal that follows is the destructive path `02` §6 measured
        // as leaving the state volume unflushed.
        //
        // Asserted as LITERAL NAMES, not just `starts_with` the runtime
        // directory. The existing state-file test checks only the prefix,
        // which is why `Default::default()` survived here — an empty path
        // fails no prefix check that an absent file would pass.
        let project = crate::layout::ProjectId::new("app-a3f2").expect("valid");
        let paths = ProjectPaths::new(Path::new("/home/dev/.rachna"), &project);
        let runtime = paths.runtime_dir();

        for (path, name) in [
            (shutdown_request(&paths), "shutdown"),
            (suspend_request(&paths), "suspend"),
            (resume_request(&paths), "resume"),
            (held_marker(&paths), "held"),
        ] {
            assert_eq!(
                path,
                runtime.join(name),
                "the {name} request moved — a supervisor polling the old \
                 name would never see it"
            );
            assert_eq!(path.file_name().expect("a filename"), name);
            // In the runtime directory, because `layout.rs`'s rule is that
            // everything there dies with the VM. A request file surviving a
            // stop would ask the NEXT boot to shut down.
            assert!(path.starts_with(&runtime), "{path:?}");
            assert!(!path.starts_with(paths.snapshot_dir()), "{path:?}");
        }

        // ALL FOUR DISTINCT. The three requests mean "keep your state",
        // "discard it" and "bring it back" — confusing any pair loses
        // work, which is the reason there are three files rather than one
        // with a payload.
        let all = [
            shutdown_request(&paths),
            suspend_request(&paths),
            resume_request(&paths),
            held_marker(&paths),
        ];
        for (i, one) in all.iter().enumerate() {
            for other in all.iter().skip(i + 1) {
                assert_ne!(one, other, "two request files share a path");
            }
        }
    }

    #[test]
    fn every_role_describes_itself_differently_and_readably() {
        // `describe` is what a user reads when a process dies, so an empty
        // string is a failure report naming nothing. Nothing asserted the
        // wording, so returning `""` survived.
        assert_eq!(Role::Virtiofsd.describe(), "virtiofsd");
        assert_eq!(Role::Hypervisor.describe(), "cloud-hypervisor");
        assert_eq!(Role::Supervisor.describe(), "rachna, holding the guest");

        for role in [Role::Virtiofsd, Role::Hypervisor, Role::Supervisor] {
            assert!(!role.describe().is_empty(), "{role} describes nothing");
            // The description may contain spaces where the TOKEN may not —
            // that distinction is the whole reason the two differ, and a
            // `describe` that merely returned `as_str` would make the
            // separate method pointless.
            assert!(
                role.describe().contains(role.as_str()) || role == Role::Supervisor,
                "{role}'s description does not mention it"
            );
        }
        // Distinct, or a user cannot tell which process died.
        assert_ne!(Role::Virtiofsd.describe(), Role::Hypervisor.describe());
        assert_ne!(Role::Hypervisor.describe(), Role::Supervisor.describe());
    }

    #[test]
    fn a_project_with_no_state_file_is_not_running() {
        // `is_running_project` returning a CONSTANT survived both ways,
        // which means nothing distinguished a running project from a
        // stopped one. Both answers are load-bearing: a false positive
        // makes `start` refuse forever after a crash, and a false negative
        // starts a second VM over a live one.
        let dir = scratch("not-running");
        let project = crate::layout::ProjectId::new("app-a3f2").expect("valid");
        let paths = ProjectPaths::new(&dir, &project);
        assert!(
            !is_running_project(&paths),
            "no state file must mean not running"
        );

        // A record naming a pid that cannot be alive. 0x7FFF_FFFF is above
        // every platform's pid_max, so it is reliably absent rather than
        // merely unlikely — picking a plausible pid would make this test
        // flaky on a busy machine.
        std::fs::create_dir_all(paths.runtime_dir()).expect("runtime dir");
        std::fs::write(
            state_file(&paths),
            format!("{} 2147483647\n", Role::Supervisor.as_str()),
        )
        .expect("write a stale record");
        assert!(
            !is_running_project(&paths),
            "a record left by a crash must not report the project as running"
        );

        // THIS process, which is certainly alive.
        std::fs::write(
            state_file(&paths),
            format!("{} {}\n", Role::Supervisor.as_str(), std::process::id()),
        )
        .expect("write a live record");
        assert!(
            is_running_project(&paths),
            "a record naming a live pid must report the project as running"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- waiting for a socket ----------------------------------------

    #[test]
    fn a_socket_that_never_appears_times_out_with_the_path() {
        // `16` §5.2's lesson: the failure does not describe itself. A
        // timeout naming neither the daemon nor the path leaves the user
        // reading CH's `Connection refused` instead.
        let error = await_socket(
            Role::Virtiofsd,
            Path::new("/nonexistent/vfs.sock"),
            Duration::from_millis(60),
        )
        .expect_err("must time out");
        let message = error.to_string();
        assert!(message.contains("/nonexistent/vfs.sock"), "{message}");
        assert!(message.contains("virtiofsd"), "{message}");
        // And it explains why the downstream error is misleading.
        assert!(message.contains("Connection refused"), "{message}");
        assert!(message.contains("networking fault"), "{message}");
    }

    #[test]
    fn a_regular_file_is_not_accepted_as_a_socket() {
        // A leftover file, or a typo, would satisfy an existence check and
        // then fail at connect with `16` §5.2's misleading error. Checked
        // against a real file rather than mocked, because the thing being
        // tested is a filesystem predicate.
        let dir = std::env::temp_dir().join("rachna-socket-test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let not_a_socket = dir.join("vfs.sock");
        std::fs::write(&not_a_socket, b"").expect("write");

        let metadata = std::fs::metadata(&not_a_socket).expect("stat");
        assert!(
            !is_socket(&metadata),
            "a regular file was accepted as a socket"
        );
        let error = await_socket(Role::Virtiofsd, &not_a_socket, Duration::from_millis(60))
            .expect_err("a regular file must not satisfy the wait");
        assert!(matches!(error, StartError::SocketTimeout { .. }));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_real_socket_satisfies_the_wait_immediately() {
        // The positive case, so the two rejections above are not vacuous —
        // a predicate returning false always would pass both.
        let dir = std::env::temp_dir().join("rachna-socket-ok");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("vfs.sock");
        let listener = std::os::unix::net::UnixListener::bind(&path).expect("bind");

        assert!(
            await_socket(Role::Virtiofsd, &path, Duration::from_millis(500)).is_ok(),
            "a real socket was not accepted"
        );

        drop(listener);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn await_socket_accepts_a_socket_that_appears_within_the_budget() {
        // The deadline check must not fire on the FIRST poll: with `>=`
        // flipped to `<` (or the deadline computed in the past) this returns
        // Err immediately even though the socket arrives well within budget.
        let dir = std::env::temp_dir().join(format!("rachna-socket-late-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        let path = dir.join("late.sock");
        let binder = path.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            let _listener = std::os::unix::net::UnixListener::bind(&binder);
            std::thread::sleep(Duration::from_secs(2));
        });
        assert!(
            await_socket(Role::Virtiofsd, &path, Duration::from_secs(10)).is_ok(),
            "a socket that appears within the budget was not accepted"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn owns_and_reap_track_exactly_the_spawned_children() {
        let child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn");
        let pid = child.id();
        let mut children = Children::default();
        children.handles.push((pid, child));
        // Both directions: owns must be true for the spawned pid and false
        // for any other — a constant true or false fails one of these.
        assert!(children.owns(pid));
        assert!(!children.owns(pid.wrapping_add(1000)));
        // `kill(1)`, not `libc::kill`: the crate denies `unsafe` outside the
        // one permitted module, and this is a test.
        let _ = std::process::Command::new("kill")
            .arg("-9")
            .arg(pid.to_string())
            .status();
        children.reap(pid);
        assert!(!children.owns(pid), "reap left the handle in place");
        // Reaping a pid we never spawned is a no-op, not a panic.
        children.reap(424_242);
        assert!(!children.owns(424_242));
    }

    #[test]
    fn is_empty_is_true_only_for_an_empty_record() {
        // Both directions: a constant `true` or `false` fails one of these,
        // and `stop`'s polling loop keys off this predicate.
        let empty = Running {
            processes: vec![],
            transient: vec![],
        };
        let one = Running {
            processes: vec![Supervised {
                role: Role::Hypervisor,
                pid: 42,
            }],
            transient: vec![],
        };
        assert!(empty.is_empty());
        assert!(!one.is_empty());
    }

    #[test]
    fn stop_signals_a_process_it_is_told_about() {
        // `stop` returning a Default (empty) report would claim success while
        // signalling nothing.
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn");
        let pid = child.id();
        let running = Running {
            processes: vec![Supervised {
                role: Role::Hypervisor,
                pid,
            }],
            transient: vec![],
        };
        let report = stop(&running);
        assert!(
            report.stopped.iter().any(|s| s.pid == pid),
            "the signalled process is not in the report"
        );
        let _ = child.wait();
    }

    // ---- actually spawning and killing -------------------------------

    /// A plan that spawns real processes, using tools every host has.
    ///
    /// `sleep` stands in for virtiofsd and the hypervisor: the thing under
    /// test is the supervisor, not what it supervises. A test needing a real
    /// Cloud Hypervisor would not run in CI, and `01` §7's whole structure
    /// is that the layers below the backend are testable without one.
    /// Two stand-in processes, long-lived enough to be observed and short
    /// enough that no test can block on one.
    ///
    /// # Why `5` rather than `30`
    ///
    /// `Children::reap` calls `child.wait()`, which blocks until the
    /// process exits — correct, because the signal has already been sent.
    /// But mutation testing stubs `signal_term` to `Ok(())`, and then
    /// nothing was signalled and every `wait()` blocks for the full sleep.
    /// At 30s that pushed the suite past cargo-mutants' 110s timeout, so
    /// the mutant was reported as a TIMEOUT rather than CAUGHT — which
    /// fails the build while saying nothing about the test's quality.
    ///
    /// 5s is still far longer than any assertion here needs (the processes
    /// are signalled within milliseconds), and bounds the worst case at a
    /// few seconds per test instead of half a minute.
    const SLEEP_SECS: &str = "5";

    fn sleeper_plan(socket: Option<PathBuf>) -> StartPlan {
        StartPlan {
            steps: vec![
                Step {
                    role: Role::Virtiofsd,
                    program: "sleep".to_owned(),
                    args: args(&[SLEEP_SECS]),
                    then_await: socket,
                },
                Step {
                    role: Role::Hypervisor,
                    program: "sleep".to_owned(),
                    args: args(&[SLEEP_SECS]),
                    then_await: None,
                },
            ],
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rachna-supervise-{name}"));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn starting_spawns_every_step_and_stopping_kills_them() {
        // THE test this module exists for. `01` §7.0b: everything below was
        // built and tested and nothing called `Command::new`.
        let dir = scratch("roundtrip");
        let (running, mut children) =
            start(&sleeper_plan(None), &dir).expect("both sleepers start");

        assert_eq!(running.processes.len(), 2);
        // Both are genuinely alive — asserted, because a `start` that
        // returned PIDs without spawning would pass a weaker test.
        for process in &running.processes {
            assert!(
                is_alive(process.pid),
                "{} (pid {}) was not running after start",
                process.role,
                process.pid
            );
        }

        let report = stop_with(&running, &mut children);
        assert!(report.is_clean(), "{report}");
        assert_eq!(report.stopped.len(), 2);
        for process in &running.processes {
            assert!(
                !is_alive(process.pid),
                "{} (pid {}) survived stop",
                process.role,
                process.pid
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_missing_binary_is_reported_as_not_installed() {
        // `06` §5 makes cloud-hypervisor and virtiofsd package
        // dependencies, so this means the package is broken or it is a
        // source build — a different fix from any other failure.
        let dir = scratch("missing");
        let plan = StartPlan {
            steps: vec![Step {
                role: Role::Hypervisor,
                program: "rachna-no-such-binary".to_owned(),
                args: vec![],
                then_await: None,
            }],
        };
        let error = start(&plan, &dir).expect_err("must fail");
        assert!(
            matches!(error, StartError::NotInstalled { .. }),
            "{error:?}"
        );
        assert!(error.to_string().contains("not on PATH"), "{error}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn signalling_actually_stops_a_process_and_escalates_if_ignored() {
        // `signal_term` returning `Ok(())` WITHOUT SIGNALLING survived every
        // test: the suite checked what `stop` reported, never whether the
        // process died. A `rachna stop` that reports success and leaves the
        // VM running is `24` §6a's measured leak — a guest holding ~1 GiB
        // for hours — with a mechanism instead of an accident.
        //
        // Two processes, because the function has two paths and only the
        // first is reached in the happy case.

        // 1. A process that takes SIGTERM. `sleep` does.
        let mut polite = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("sleep spawns");
        let polite_pid = polite.id();
        assert!(is_alive(polite_pid), "the child did not start");
        signal_term(polite_pid).expect("signalling a live process succeeds");
        // `try_wait`, NOT `wait`.
        //
        // The first version called `wait()` here and the mutant SURVIVED:
        // `wait` reaps the child unconditionally, a reaped pid stops
        // answering `test_kill_process`, and so `!is_alive` passed even
        // when nothing had been signalled — the assertion was measuring my
        // own reap. `wait()` would also have blocked for the full `sleep 30`
        // under the stub.
        //
        // `try_wait` asks without blocking, so a process that was never
        // signalled is still running and still alive. Polled briefly
        // because exiting is not instantaneous.
        let exited = (0..40).any(|_| {
            std::thread::sleep(GRACE_POLL);
            matches!(polite.try_wait(), Ok(Some(_)))
        });
        assert!(
            exited,
            "signal_term returned Ok and the process never exited"
        );
        assert!(
            !is_alive(polite_pid),
            "signal_term returned Ok and the process is still running"
        );

        // 2. A process that IGNORES SIGTERM, which must still die. The
        // escalation to SIGKILL is not a nicety: without it a hypervisor
        // trapping TERM would hold the guest's memory indefinitely.
        let mut stubborn = std::process::Command::new("sh")
            .args(["-c", "trap '' TERM; sleep 30"])
            .spawn()
            .expect("sh spawns");
        let stubborn_pid = stubborn.id();
        assert!(is_alive(stubborn_pid), "the stubborn child did not start");
        let started = std::time::Instant::now();
        signal_term(stubborn_pid).expect("signalling succeeds");
        let killed = (0..40).any(|_| {
            std::thread::sleep(GRACE_POLL);
            matches!(stubborn.try_wait(), Ok(Some(_)))
        });
        assert!(
            killed,
            "a process ignoring SIGTERM survived signal_term — the SIGKILL \
             escalation did not happen"
        );
        assert!(
            !is_alive(stubborn_pid),
            "the stubborn process is still alive"
        );
        // It waited out the grace period before insisting, rather than
        // reaching for SIGKILL immediately — `24` §6 measured a hypervisor
        // killed mid-write producing a snapshot that restores with NO ERROR
        // AT ALL, so the grace is the point.
        assert!(
            started.elapsed() >= GRACE_POLL,
            "SIGKILL came with no grace at all"
        );

        // 3. A pid that is already gone is SUCCESS, not failure: the goal is
        // "not running", not "I was the one who stopped it". A stop that
        // failed because the VM had already crashed would leave a user
        // unable to start again.
        signal_term(polite_pid).expect("an already-dead process is not an error");
    }

    #[test]
    fn a_failure_halfway_leaves_nothing_running() {
        // `24` §6a measured a VM outliving its shell for hours, holding ~1
        // GiB. A `start` that failed on step two and left step one running
        // would be that leak with a mechanism instead of an accident.
        //
        // PROVEN BY A SIDE EFFECT, not by counting processes. Two earlier
        // versions were flaky:
        //
        //   `pgrep -x sleep` counted sibling tests' sleepers and raced.
        //   A marker file plus `pgrep -f` passed alone and failed under the
        //   full gate's load — a timing-dependent test, which measures the
        //   machine rather than the code.
        //
        // So step one appends a line to a file every half second. If it
        // survived the failed start, the file keeps growing; if it was
        // killed, the line count stops. No timing assumption beyond "a
        // killed process stops writing", which is what is being tested.
        let dir = scratch("partial");
        let log = dir.join("heartbeat");
        // BOUNDED, not `while true`. An endless loop makes
        // `Children::reap`'s `child.wait()` block FOREVER when
        // `signal_term` is stubbed — which mutation testing does — so that
        // mutant was reported as a TIMEOUT rather than CAUGHT, failing the
        // build while saying nothing about test quality. Shortening the
        // SLEEPERS alone did not fix it, because this test has its own
        // process and this is the one that never exits.
        //
        // 20 ticks at 0.5s is 10s of writing: far longer than the 1.5s this
        // test observes, and a hard ceiling on how long any wait can block.
        let script = format!(
            "i=0; while [ $i -lt 20 ]; do echo tick >> {}; sleep 0.5; \
             i=$((i+1)); done",
            log.to_str().expect("utf8 temp path")
        );
        let plan = StartPlan {
            steps: vec![
                Step {
                    role: Role::Virtiofsd,
                    program: "sh".to_owned(),
                    args: args(&["-c", &script]),
                    then_await: None,
                },
                Step {
                    role: Role::Hypervisor,
                    program: "rachna-no-such-binary".to_owned(),
                    args: vec![],
                    then_await: None,
                },
            ],
        };

        let error = start(&plan, &dir).expect_err("the second step must fail");
        assert!(
            matches!(error, StartError::NotInstalled { .. }),
            "{error:?}"
        );

        // Whatever it managed to write before being killed.
        let ticks = |path: &Path| -> usize {
            std::fs::read_to_string(path)
                .map(|t| t.lines().count())
                .unwrap_or(0)
        };
        let after_failure = ticks(&log);
        std::thread::sleep(Duration::from_millis(1500));
        let later = ticks(&log);
        assert_eq!(
            later, after_failure,
            "step one kept writing after a failed start: {after_failure} ticks, \
             then {later} — the cleanup did not kill it"
        );

        // And the control: the same step, with nothing to kill it, DOES
        // keep writing. Without this the assertion above passes when step
        // one never ran at all.
        let control = StartPlan {
            steps: vec![plan.steps[0].clone()],
        };
        let control_log = dir.join("heartbeat");
        let before_control = ticks(&control_log);
        let (running, mut children) = start(&control, &dir).expect("step one alone starts");
        std::thread::sleep(Duration::from_millis(1500));
        let during_control = ticks(&control_log);
        let _ = stop_with(&running, &mut children);
        assert!(
            during_control > before_control,
            "the control run never wrote, so this test proves nothing: \
             {before_control} then {during_control}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_socket_that_never_appears_aborts_the_start_and_cleans_up() {
        // Rule 1 end to end: CH must not start until virtiofsd's socket
        // exists, and a socket that never appears must not leave the daemon
        // running while returning an error.
        let dir = scratch("nosocket");
        let plan = sleeper_plan(Some(dir.join("never-appears.sock")));

        let error = start(&plan, &dir).expect_err("the socket never appears");
        assert!(
            matches!(error, StartError::SocketTimeout { .. }),
            "{error:?}"
        );
        // And the hypervisor was never started: the error is about the
        // socket, not about CH.
        assert!(error.to_string().contains("virtiofsd"), "{error}");

        // The daemon is gone, proven the same way the halfway test does it:
        // a process count under the full gate's load is a timing test, not a
        // behaviour one.
        std::thread::sleep(Duration::from_millis(400));
        assert_eq!(
            count_matching(dir.to_str().expect("utf8")),
            0,
            "the daemon survived a socket timeout"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stopping_an_already_dead_process_is_not_a_failure() {
        // A VM that crashed must not make `rachna stop` fail, or the user
        // cannot start again. The goal is "not running", not "I stopped it".
        let dir = scratch("dead");
        let (running, mut children) = start(&sleeper_plan(None), &dir).expect("starts");
        assert!(stop_with(&running, &mut children).is_clean());
        // Stopping the same record twice: everything is already gone.
        let second = stop(&running);
        assert!(
            second.is_clean(),
            "stopping an already-stopped environment failed: {second}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn stopping_removes_the_sockets_after_the_processes() {
        // Unlinking first would leave a running daemon serving a path
        // nothing can reach — which is how a stale socket becomes `24` §6's
        // 477-second timeout on the NEXT start.
        let dir = scratch("unlink");
        let socket = dir.join("vfs.sock");
        let listener = std::os::unix::net::UnixListener::bind(&socket).expect("bind");
        let plan = sleeper_plan(Some(socket.clone()));
        let (running, mut children) = start(&plan, &dir).expect("the socket already exists");
        drop(listener);

        assert!(socket.exists(), "fixture did not create the socket");
        let report = stop_with(&running, &mut children);
        assert!(report.unlinked.contains(&socket), "{report}");
        assert!(!socket.exists(), "the socket survived stop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_runtime_directory_is_created_rather_than_assumed() {
        // `layout.rs` derives the path and nothing creates it, so `start`
        // must — otherwise virtiofsd fails writing its socket into a
        // directory that does not exist.
        let dir = std::env::temp_dir().join("rachna-supervise-mkdir/nested/deep");
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("rachna-supervise-mkdir"));
        assert!(!dir.exists());

        let (running, mut children) =
            start(&sleeper_plan(None), &dir).expect("creates the directory");
        assert!(dir.exists(), "the runtime directory was not created");
        let _ = stop_with(&running, &mut children);
        let _ = std::fs::remove_dir_all(std::env::temp_dir().join("rachna-supervise-mkdir"));
    }

    /// Whether a pid is still running, via the same safe API `stop` uses.
    fn is_alive(pid: u32) -> bool {
        #[cfg(unix)]
        {
            use rustix::process::{test_kill_process, Pid};
            i32::try_from(pid)
                .ok()
                .and_then(Pid::from_raw)
                .is_some_and(|target| test_kill_process(target).is_ok())
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
            false
        }
    }

    /// How many of this user's processes have `needle` in their command line.
    ///
    /// Scoped to a unique temp path, so sibling tests' processes cannot be
    /// counted — an earlier global `pgrep -x sleep` raced with them.
    ///
    /// Still a *timing* check, which is why the halfway test uses a
    /// heartbeat file instead. It is acceptable here because the failure
    /// being tested is a 10-second socket timeout: by the time `start`
    /// returns, the cleanup has already run.
    fn count_matching(needle: &str) -> usize {
        std::process::Command::new("pgrep")
            .args(["-u", &format!("{}", rustix::process::getuid().as_raw())])
            .arg("-f")
            .arg(needle)
            .output()
            .map(|out| String::from_utf8_lossy(&out.stdout).lines().count())
            .unwrap_or(0)
    }

    // ---- what stop reports -------------------------------------------

    #[test]
    fn a_clean_stop_says_what_it_did() {
        let report = StopReport {
            stopped: vec![Supervised {
                role: Role::Hypervisor,
                pid: 1,
            }],
            survived: vec![],
            unlinked: vec![PathBuf::from("/run/api.sock")],
        };
        assert!(report.is_clean());
        let text = report.to_string();
        assert!(text.contains("stopped 1"), "{text}");
        assert!(text.contains("1 file"), "{text}");
    }

    #[test]
    fn a_surviving_process_is_named_with_what_to_do() {
        // `24` §6a: a VM that outlives its shell holds ~1 GiB and nothing
        // reports it. A stop that failed silently would be that leak with
        // our name on it.
        let report = StopReport {
            stopped: vec![],
            survived: vec![(
                Supervised {
                    role: Role::Hypervisor,
                    pid: 4243,
                },
                "Operation not permitted".to_owned(),
            )],
            unlinked: vec![],
        };
        assert!(!report.is_clean());
        let text = report.to_string();
        assert!(text.contains("4243"), "{text}");
        assert!(text.contains("Operation not permitted"), "{text}");
        assert!(text.contains("kill -9"), "{text}");
        // And it says WHY it matters, not just that it happened.
        assert!(text.contains("memory"), "{text}");
    }

    #[test]
    fn every_start_error_names_a_fix() {
        // `00` §3.3's rule applied to launch failures: a message that only
        // reports cannot be acted on.
        for error in [
            StartError::NotInstalled {
                program: "virtiofsd".to_owned(),
            },
            StartError::Exited {
                role: Role::Hypervisor,
                status: "exit status 1".to_owned(),
            },
            StartError::SocketTimeout {
                role: Role::Virtiofsd,
                socket: PathBuf::from("/run/vfs.sock"),
            },
            StartError::Spawn {
                role: Role::Hypervisor,
                why: "permission denied".to_owned(),
            },
        ] {
            let text = error.to_string();
            assert!(text.len() > 40, "{error:?} is too terse: {text}");
            // Each names the process it is about, which is the minimum for
            // a multi-process launch.
            assert!(
                text.contains("virtiofsd") || text.contains("cloud-hypervisor"),
                "{text} names no process"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_live_listener_owns_the_socket_and_is_not_stolen() {
        // The `connect(socket).is_ok()` side of the guard: someone is
        // listening, so a second bind must fail with AddrInUse and the
        // existing socket must be left alone. (Guard -> true would delete
        // the live socket and rebind; the mutant survived because nothing
        // drove this.)
        let dir = scratch("api-live");
        let socket = dir.join("api.sock");
        let first = bind_api_listener(&socket).expect("first bind");
        let second = bind_api_listener(&socket);
        assert!(
            matches!(&second, Err(e) if e.kind() == std::io::ErrorKind::AddrInUse),
            "a live listener must win: {second:?}"
        );
        assert!(socket.exists(), "the live socket file was removed");
        drop(first);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_stale_socket_file_is_removed_and_rebound() {
        // The `connect(socket).is_err()` side: the file exists but nobody
        // answers, so it is stale — remove and rebind must succeed.
        // (Guard -> false would return AddrInUse forever.)
        let dir = scratch("api-stale");
        let socket = dir.join("api.sock");
        let first = bind_api_listener(&socket).expect("first bind");
        drop(first); // listener gone, socket file remains
        assert!(socket.exists());
        let second = bind_api_listener(&socket).expect("stale socket must be reclaimed");
        drop(second);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn serve_api_actually_serves_on_the_socket() {
        // Drives serve_api end to end. The `-> Ok(())` mutant returns
        // immediately without binding, so the socket never appears and the
        // is_finished assertion below fails — verified: applying that
        // mutation makes this test FAIL.
        use crate::protocol::Kind;
        use crate::transport::{Connection, Side};

        let dir = scratch("api-serve");
        let socket = dir.join("api.sock");
        let no_fd: std::sync::Arc<dyn Fn() -> Option<std::os::unix::io::OwnedFd> + Send + Sync> =
            std::sync::Arc::new(|| None);
        let shell_fd = no_fd.clone();
        let handle = std::thread::spawn({
            let socket = socket.clone();
            move || serve_api(&socket, no_fd, shell_fd)
        });

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !socket.exists() {
            assert!(
                !handle.is_finished(),
                "serve_api returned without ever binding the socket"
            );
            assert!(
                std::time::Instant::now() < deadline,
                "socket never appeared"
            );
            std::thread::sleep(std::time::Duration::from_millis(10));
        }

        let stream = std::os::unix::net::UnixStream::connect(&socket).expect("connect");
        let mut conn = Connection::new(stream, Side::Host);
        conn.send(Kind::Exec, b"true").expect("send exec");
        let stderr = conn.receive().expect("a Stderr frame first");
        assert!(
            matches!(stderr.kind, Kind::Stderr),
            "expected Stderr, got {:?}",
            stderr.kind
        );
        let exited = conn.receive().expect("an Exited frame");
        assert!(
            matches!(exited.kind, Kind::Exited),
            "expected Exited, got {:?}",
            exited.kind
        );
        assert_eq!(
            exited.body.for_diagnostics_only().as_slice(),
            &125i32.to_be_bytes(),
            "no agent fd must yield exit code 125"
        );

        // Ping -> Pong on the same connection (kills the deleted Ping arm).
        conn.send(Kind::Ping, &[]).expect("send ping");
        let pong = conn.receive().expect("a Pong");
        assert!(matches!(pong.kind, Kind::Pong), "got {:?}", pong.kind);
        drop(conn);

        // A Shell request with no shell fd: Stderr + Exited(125), then the
        // server hangs up (kills the deleted Shell arm).
        let stream = std::os::unix::net::UnixStream::connect(&socket).expect("reconnect");
        let mut conn = Connection::new(stream, Side::Host);
        conn.send(Kind::Shell, &[]).expect("send shell");
        let msg = conn.receive().expect("a Stderr frame");
        assert!(matches!(msg.kind, Kind::Stderr), "got {:?}", msg.kind);
        let msg = conn.receive().expect("an Exited frame");
        assert!(matches!(msg.kind, Kind::Exited), "got {:?}", msg.kind);
        assert_eq!(
            msg.body.for_diagnostics_only().as_slice(),
            &125i32.to_be_bytes()
        );
        drop(conn);
        let _ = std::fs::remove_dir_all(&dir);
        // serve_api's accept loop never returns by design, so the thread is
        // left running and dies with the test process.
    }

    #[cfg(unix)]
    #[test]
    fn relay_shell_pumps_stdin_to_the_guest_and_output_back() {
        // Kills `relay_shell -> ()` and the deleted Stdin arm: a Stdin frame
        // must reach the guest fd, guest output must come back as Stdout,
        // and the guest closing must produce Exited(0).
        use crate::protocol::Kind;
        use crate::transport::{Connection, Side};
        use std::io::Read as _;
        use std::io::Write as _;

        let (cli_end, host_end) = std::os::unix::net::UnixStream::pair().expect("cli pair");
        let (guest_end, shell_end) = std::os::unix::net::UnixStream::pair().expect("guest pair");
        let mut conn = Connection::new(cli_end, Side::Agent);
        let handle = std::thread::spawn(move || {
            relay_shell(&mut conn, std::os::unix::io::OwnedFd::from(shell_end))
        });

        let mut host = Connection::new(host_end, Side::Host);
        let mut guest = guest_end;

        host.send(Kind::Stdin, b"echo hi\n").expect("send stdin");
        let mut buf = [0u8; 64];
        let n = guest.read(&mut buf).expect("guest reads stdin");
        assert_eq!(
            &buf[..n],
            b"echo hi\n",
            "the guest receives the CLI's stdin"
        );

        guest.write_all(b"hi\n").expect("guest writes");
        let msg = host.receive().expect("a Stdout frame");
        assert!(matches!(msg.kind, Kind::Stdout), "got {:?}", msg.kind);
        assert_eq!(msg.body.for_diagnostics_only().as_slice(), b"hi\n");

        drop(guest); // the guest shell exits
        let msg = host.receive().expect("an Exited frame on guest close");
        assert!(matches!(msg.kind, Kind::Exited), "got {:?}", msg.kind);
        assert_eq!(
            msg.body.for_diagnostics_only().as_slice(),
            &0i32.to_be_bytes()
        );
        drop(host);
        let _ = handle.join();
    }
}
