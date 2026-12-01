//! The host half of `rachna exec`: drive the in-guest agent over a duplex
//! stream and relay the command's stdio to the caller's.
//!
//! The wire is `transport.rs`'s framed protocol and the peer is
//! `agent.rs`'s `serve` loop, so this module is testable end to end over an
//! in-memory socketpair with no VM — the VM only supplies the fd
//! (`01` §4's rule, one level up from the agent's own tests).
//!
//! # Trust direction
//!
//! Everything received is [`Untrusted`]; only the framing is believed, and
//! `Exited`'s body is validated by `protocol.rs` before the exit code is
//! read. The guest never gets to tell the host to run anything —
//! `Kind::Exec` from the agent is refused by the transport itself.

use crate::protocol::{Exited, Kind};
use crate::transport::{Connection, Message, TransportError};
use std::io::{Read, Write};

/// Why an exec failed before or during the run.
#[derive(Debug)]
pub enum RemoteError {
    /// The wire broke or spoke nonsense.
    Transport(TransportError),
    /// The agent closed without reporting an exit code.
    ClosedWithoutExit,
}

impl From<TransportError> for RemoteError {
    fn from(error: TransportError) -> Self {
        Self::Transport(error)
    }
}

impl core::fmt::Display for RemoteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Transport(error) => write!(f, "the connection to the guest failed: {error}"),
            Self::ClosedWithoutExit => {
                f.write_str("the guest closed the connection without an exit code")
            }
        }
    }
}

impl core::error::Error for RemoteError {}

/// Runs `command` in the guest over `connection`, writing its stdout to `out`
/// and stderr to `err` as they arrive, and returns the guest-side exit code.
///
/// The command runs through the guest's shell (`00` §5.1: the host composes
/// the line, the guest runs it — the VM is the boundary, not the parser).
pub fn exec<S>(
    connection: &mut Connection<S>,
    command: &str,
    on_output: &mut dyn FnMut(Kind, &[u8]),
) -> Result<i32, RemoteError>
where
    S: Read + Write,
{
    connection.send(Kind::Exec, command.as_bytes())?;
    loop {
        let Message { kind, body } = connection.receive()?;
        match kind {
            // Output is DATA, never instruction (`01` §2.5): handed to the
            // callback, not interpreted, so the raw accessor is sound here.
            Kind::Stdout | Kind::Stderr => {
                on_output(kind, body.for_diagnostics_only());
            }
            Kind::Exited => {
                let exited = Exited::validate(&body)
                    .map_err(|error| RemoteError::Transport(TransportError::Protocol(error)))?;
                return Ok(exited.code);
            }
            // The agent may answer a ping; anything else from it is bounded
            // and framed, and anything it must not send is refused by
            // `receive` before it gets here.
            Kind::Pong => {}
            // Unreachable: `receive` refuses an Exec arriving at the host.
            Kind::Exec | Kind::Ping => unreachable!("direction is enforced by the transport"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::agent::{run_with_shell, serve};
    use crate::transport::Side;
    use std::os::unix::net::UnixStream;

    /// A host connection paired with a real agent serving over the other end.
    fn pair() -> (Connection<UnixStream>, std::thread::JoinHandle<()>) {
        let (host_end, agent_end) = UnixStream::pair().expect("pair");
        let agent = std::thread::spawn(move || {
            let mut connection = Connection::new(agent_end, Side::Agent);
            // A test agent that cannot run commands would make every test
            // below vacuous, so use the real runner — `sh` exists on the
            // test host.
            let _ = serve(&mut connection, run_with_shell);
        });
        (Connection::new(host_end, Side::Host), agent)
    }

    #[test]
    fn exec_streams_output_and_returns_the_exit_code() {
        let (mut host, agent) = pair();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = exec(
            &mut host,
            "echo hello-out; echo hello-err >&2; exit 3",
            &mut |kind, bytes| match kind {
                Kind::Stdout => out.extend_from_slice(bytes),
                Kind::Stderr => err.extend_from_slice(bytes),
                _ => {}
            },
        )
        .expect("exec runs");
        assert_eq!(code, 3);
        assert_eq!(String::from_utf8_lossy(&out), "hello-out\n");
        assert_eq!(String::from_utf8_lossy(&err), "hello-err\n");
        drop(host); // close the transport so the agent's serve loop returns
        agent.join().expect("agent thread");
    }

    #[test]
    fn exec_reports_a_failed_command_as_its_exit_code_not_an_error() {
        let (mut host, agent) = pair();
        let code = exec(&mut host, "exit 42", &mut |_, _| {}).expect("runs");
        assert_eq!(
            code, 42,
            "a non-zero exit is a result, not a transport failure"
        );
        drop(host); // close the transport so the agent's serve loop returns
        agent.join().expect("agent thread");
    }

    #[test]
    fn a_closed_connection_without_exit_is_an_error() {
        let (host_end, agent_end) = UnixStream::pair().expect("pair");
        drop(agent_end); // the agent never even starts: clean close
        let mut host = Connection::new(host_end, Side::Host);
        let result = exec(&mut host, "true", &mut |_, _| {});
        // The write of the Exec frame itself can fail with EPIPE before we
        // ever read, so any transport error is the honest outcome — what
        // matters is that it is an error, not a fabricated exit code.
        assert!(
            matches!(result, Err(RemoteError::Transport(_))),
            "{result:?}"
        );
    }
}
