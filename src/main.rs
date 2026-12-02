//! The `rachna` binary.
//!
//! Thin on purpose: it turns `argv` into a [`Command`](rachna::cli::Command)
//! and dispatches. Everything it calls is library code that was already
//! tested without a process, which is what `01-ARCHITECTURE.md` §7's "no step
//! needs a hypervisor until step 7" bought.
//!
//! # Exit codes are an API
//!
//! `21-SPEC-AUDIT.md` §3.3 flagged this: scripts and CI branch on them, so
//! they are defined here as named constants rather than scattered integers.

#![allow(clippy::print_stdout, clippy::print_stderr, reason = "this is the CLI")]

use rachna::cli::{Command, Invocation};
use std::ffi::OsString;
use std::process::ExitCode;

/// Everything worked.
const OK: u8 = 0;
/// The invocation could not be understood.
const USAGE: u8 = 64;
/// Something this build cannot do yet.
///
/// A real exit code rather than a panic: a user on a half-built tool should
/// get a sentence, and `todo!()` would give them a backtrace.
const UNIMPLEMENTED: u8 = 70;

// Reserved, deliberately not defined yet: a `DENIED` code for "the command
// ran and the policy refused something" (`00` §3.3), distinct from USAGE so a
// script can tell "you asked wrongly" from "the policy refused". It arrives
// with the step that can produce a denial — defining it now would be a
// constant nothing sets, which is the mistake `jiff`/`ulid` already taught
// (added ahead of a need, removed by cargo-machete).

fn main() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().collect();

    match Invocation::from_argv(&argv) {
        Err(error) => {
            eprintln!("rachna: {error}");
            eprintln!("run `rachna --help` for the available commands");
            ExitCode::from(USAGE)
        }
        Ok(Invocation::Shim { tool, args }) => commands::shim(&tool, &args),
        Ok(Invocation::Rachna(command)) => run(command),
    }
}

fn run(command: Command) -> ExitCode {
    // Captured before the match, because the arms below move `command`.
    let verb = command.verb();
    match command {
        Command::Version => {
            println!("rachna {}", rachna::version());
            ExitCode::from(OK)
        }
        Command::Help => {
            print!("{}", rachna::cli::help());
            ExitCode::from(OK)
        }
        // The `rachna.nix`-editing verbs. Distinguished from the rest
        // because they need NO backend — `00` §5.3's whole point is that they
        // are a surgical edit to one file — so reporting "needs a backend"
        // would name the wrong missing piece. What they wait on is the CST
        // editor, which `00` §5.3 itself calls "a convenience, not
        // load-bearing": the fallback is to print the snippet to paste, and
        // that is what this message is a placeholder for.
        Command::Edit(edit) => {
            eprintln!(
                "rachna: `{}` would edit rachna.nix, and the comment-preserving \
                 editor is not built yet (00 §5.3). Until it is, add it to \
                 rachna.nix by hand — `rachna config validate` will check it",
                edit.verb()
            );
            ExitCode::from(UNIMPLEMENTED)
        }
        Command::Init { .. } => commands::init(),
        Command::Start { accept, supervise } => commands::start(accept, supervise),
        Command::Stop => commands::stop(),
        Command::Suspend { name } => commands::suspend(name.as_deref()),
        Command::Resume { name } => commands::resume(name.as_deref()),
        Command::Snapshots => commands::snapshots(),
        Command::Status => commands::status(),
        Command::Build => commands::build(),
        Command::Exec { command } => commands::exec(&command),
        Command::Run { name } => commands::run(&name),
        // Everything below still needs work that has not landed. Naming them
        // individually rather than with a catch-all so adding one is a
        // compile error here, not a silently-missing verb.
        //
        // Split by WHAT they wait on, because the Edit arm above exists
        // precisely so a stub does not name the wrong missing piece, and a
        // single message for all four did exactly that: it blamed the
        // backend for `audit` and `explain`, which only read the store.
        Command::Doctor => {
            eprintln!(
                "rachna: `doctor` is not built yet — it reports what this \
                 backend can enforce, and the capability probes it would \
                 read are still being written (01 §2.6)"
            );
            ExitCode::from(UNIMPLEMENTED)
        }
        Command::Config { .. } => {
            eprintln!(
                "rachna: `{verb}` is not built yet — it reads rachna.nix, \
                 which works; what is missing is the rendering (00 §5.2)"
            );
            ExitCode::from(UNIMPLEMENTED)
        }
        Command::Audit { .. } | Command::Explain { .. } => {
            eprintln!(
                "rachna: `{verb}` is not built yet — it reports what a run \
                 was denied, and nothing records denials yet because there \
                 is no broker in the data path (01 §7 step 9)"
            );
            ExitCode::from(UNIMPLEMENTED)
        }
    }
}

/// Puts the terminal in cbreak mode for the duration of a guest shell and
/// restores the original attributes on drop — including on the error paths,
/// because a terminal left in cbreak after `rachna start` returns is a
/// broken shell. rustix's termios is safe Rust, so this needs no `unsafe`
/// (which this crate denies outside the VZ binding).
/// macOS only: its sole user is `attach_shell`, which is macOS-only.
#[cfg(target_os = "macos")]
struct RawMode {
    // A dup of fd 0, owned — holding a BorrowedFd would borrow `stdin`,
    // which the shell relay then needs to move into its forwarder thread.
    fd: std::os::fd::OwnedFd,
    original: rustix::termios::Termios,
}

#[cfg(target_os = "macos")]
impl RawMode {
    fn enter() -> std::io::Result<Self> {
        use rustix::termios::{
            tcgetattr, tcsetattr, InputModes, LocalModes, OptionalActions, SpecialCodeIndex,
        };
        use std::os::fd::AsFd;
        let fd = rustix::io::dup(std::io::stdin().as_fd())?;
        let original = tcgetattr(&fd)?;
        let mut cbreak = original.clone();
        cbreak.local_modes -= LocalModes::ICANON
            | LocalModes::ECHO
            | LocalModes::ECHOE
            | LocalModes::ECHOK
            | LocalModes::IEXTEN;
        cbreak.input_modes -= InputModes::ICRNL | InputModes::IXON | InputModes::ISTRIP;
        cbreak.special_codes[SpecialCodeIndex::VMIN] = 1;
        cbreak.special_codes[SpecialCodeIndex::VTIME] = 0;
        tcsetattr(&fd, OptionalActions::Now, &cbreak)?;
        Ok(Self { fd, original })
    }
}

#[cfg(target_os = "macos")]
impl Drop for RawMode {
    fn drop(&mut self) {
        use rustix::termios::{tcsetattr, OptionalActions};
        let _ = tcsetattr(&self.fd, OptionalActions::Now, &self.original);
    }
}

/// The verbs that do something, kept out of `main`'s dispatch.
///
/// `main.rs` is untested by design (`01` §7: the library is tested without a
/// process), and AGENTS.md records the consequence — *anything with
/// observable behaviour does not belong in it*. So these are thin: each
/// gathers what the host knows, calls `rachna::run`, and prints. The
/// decisions live in `run.rs`, where tests reach them.
mod commands {
    use rachna::layout::{default_root, ProjectId};
    use rachna::run::{self, Context, StartError};
    use rachna::summary::Answer;
    use rachna::supervise;
    use rachna::tap;
    use std::io::IsTerminal;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    /// Everything worked.
    const OK: u8 = 0;
    /// Something this build cannot do yet.
    /// Not built yet.
    ///
    /// `cfg`-gated because on macOS NOTHING in this module returns it any
    /// more — `start` boots a guest rather than refusing — and an unused
    /// constant is how a dead exit code outlives the thing that used it.
    #[cfg(not(target_os = "macos"))]
    const UNIMPLEMENTED: u8 = 70;
    /// The policy could not be enforced, or the config is wrong.
    ///
    /// Distinct from a usage error: `21` §3.3 makes exit codes an API, and a
    /// script needs to tell "you asked wrongly" from "the policy refused".
    const REFUSED: u8 = 77;
    /// Something failed while trying.
    const FAILED: u8 = 74;

    /// Builds the context from this host and this directory.
    ///
    /// # Errors
    ///
    /// A message, when the project directory or the guest cannot be found.
    fn context() -> Result<Context, String> {
        let project_dir = std::env::current_dir().map_err(|error| error.to_string())?;
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .ok_or_else(|| "HOME is not set, so ~/.rachna cannot be located".to_owned())?;

        // `08` §4.3: the id is derived from the project's canonical path, so
        // two checkouts of one repo are different projects — which `08`
        // §4.3's worktree note says is correct rather than incidental.
        let canonical = project_dir
            .canonicalize()
            .unwrap_or_else(|_| project_dir.clone());
        let project = ProjectId::new(project_slug(&canonical)).map_err(|e| e.to_string())?;

        Ok(Context {
            project_dir,
            rachna_root: default_root(&home),
            home,
            project,
            // The pinned guest. Not yet fetched — `21` §2.1a is the
            // supply-chain story — so this is the local checkout.
            nixpkgs: PathBuf::from("<nixpkgs>"),
            // `decide::Capabilities` — which policy categories this
            // backend cannot enforce. Everything is enforceable until a
            // measured gap says otherwise, and `tap` below carries the one
            // gap this host actually has.
            capabilities: rachna::decide::Capabilities::all(),
            tap: detect_tap(),
            interactive: std::io::stdin().is_terminal(),
        })
    }

    /// A readable, path-derived project id.
    ///
    /// `08` §4.3 shows these as `<name>-<hash>`: the name so a user can find
    /// their own directory under `~/.rachna`, and the hash because two
    /// checkouts must not share state. The hash is of the *canonical* path,
    /// so a symlinked route to the same project is the same project.
    fn project_slug(canonical: &Path) -> String {
        let name = canonical
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "project".to_owned());
        // Only characters that are safe in a path component; `ProjectId`
        // refuses the rest, and sanitising here beats refusing a directory
        // the user did not choose the name of.
        let safe: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '-'
                }
            })
            .collect();
        format!("{safe}-{:x}", path_hash(canonical))
    }

    /// A short, stable hash of a path.
    ///
    /// `DefaultHasher` is not stable across Rust releases, which would
    /// orphan a project's state on a toolchain bump — so this is a plain
    /// FNV-1a, written out because `17`'s rule is to avoid a dependency for
    /// something this small.
    fn path_hash(path: &Path) -> u32 {
        let mut hash: u32 = 0x811c_9dc5;
        for byte in path.to_string_lossy().as_bytes() {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
        hash
    }

    /// What the hypervisor on this host supports.
    ///
    /// **Note the name collision**, which cost a compile error here:
    /// `backend::Capabilities` is what the *hypervisor* can do (snapshots,
    /// quotas), while `decide::Capabilities` is which *policy categories*
    /// this backend cannot enforce. Both are legitimate and the shared name
    /// is a trap — `Context` needs both, so each is named by its module.
    fn backend_capabilities() -> rachna::backend::Capabilities {
        if cfg!(target_os = "macos") {
            rachna::backend::Capabilities::measured_macos()
        } else {
            rachna::backend::Capabilities::measured_linux()
        }
    }

    /// Whether the network helper is present and capable.
    ///
    /// Reports [`tap::Capability::Unknown`] rather than guessing, which
    /// `tap.rs` treats as a refusal — the same direction as
    /// `enforcement::Outcome::Inconclusive`.
    // A REAL probe, not a hardcoded answer. The old `Present` was a
    // silent lie: `02` §7 measured VZ networking needing no
    // privileges, but nobody wrote the code, and a project with
    // `tier = "allowlist"` then "worked" with no interface at all.
    //
    // Host-mediated networking needs exactly two things, both
    // probed here: a socketpair for the guest side
    // (`VZFileHandleNetworkDeviceAttachment`) and a /dev/bpf device
    // for the WAN side. Both need no privileges on macOS (`02` §7).
    //
    // `#[cfg]` SPLIT, not `if cfg!(...)`: `cfg!` is a runtime bool, so the
    // macOS arm still has to COMPILE on Linux — and `backend::macos_vm`
    // does not exist there, which is exactly how the Linux CI legs broke
    // while the local (macOS) gate stayed green.
    #[cfg(target_os = "macos")]
    fn detect_tap() -> tap::Capability {
        match rachna::backend::macos_vm::probe_network() {
            Ok(()) => tap::Capability::Present,
            Err(why) => tap::Capability::Unknown { why },
        }
    }

    #[cfg(not(target_os = "macos"))]
    fn detect_tap() -> tap::Capability {
        tap::Capability::Unknown {
            why: "rachna-netd is not built yet (15 §7 item 8)".to_owned(),
        }
    }

    /// `rachna init` — write a starting `rachna.nix`.
    pub(crate) fn init() -> ExitCode {
        let Ok(context) = context() else {
            eprintln!("rachna: cannot determine this project");
            return ExitCode::from(FAILED);
        };
        let file = context.config_file();
        if file.exists() {
            eprintln!("rachna: {} already exists", file.display());
            return ExitCode::from(REFUSED);
        }
        // The default must BOOT on a stock machine. `tier = "allowlist"`
        // cannot be enforced on macOS without root: the network broker's
        // WAN side needs a /dev/bpf device, which is root-only there, and
        // Rachna refuses to start with a policy it cannot enforce — so an
        // allowlist default made the first `rachna start` fail with
        // "this host cannot enforce it" on every non-root Mac (measured).
        // Hence `tier = "none"` out of the box, with the cache grant left
        // COMMENTED and the reason spelled out next to it. Packages are
        // still fetched on the HOST by `rachna build` either way; the grant
        // only covers nix commands run inside the guest.
        //
        // FLAT, not nested under `isolation`, and the difference is a real
        // gap rather than a style choice.
        //
        // `19` §2.2 writes the user-facing shape as `isolation = { tier =
        // …; }`, and `config.rs` parses the EVALUATED JSON, which is flat —
        // because a NixOS-style module emits `config.isolation`'s contents,
        // not the wrapper (`00` §5.3 rule 3: "this works because rachna.nix
        // is a NixOS-style module").
        //
        // **That module does not exist yet.** So `start` evaluates
        // `rachna.nix` raw, with nothing to flatten it — and a template
        // using `19` §2.2's nesting fails with `isolation: no such option`,
        // which is exactly what the first run of this command did.
        //
        // Writing the flat shape makes `init` → `start` work today and is
        // honest about which half is missing. When the module lands, this
        // template moves to the nested form and the module does the
        // flattening.
        let template = concat!(
            "# What this environment may do. Nothing here is implied:\n",
            "# deleting a line makes the environment stricter, not looser.\n",
            "#\n",
            "# NOTE: flat for now. `19` §2.2's `isolation = { … }` nesting\n",
            "# needs the NixOS-style module that does the flattening, which\n",
            "# is not built yet.\n",
            "{\n",
            "  # What is IN the environment. Any nixpkgs name works, and\n",
            "  # Nix checks them against the pinned revision — not Rachna.\n",
            "  # Declaring none gives you the base guest: busybox plus the\n",
            "  # rachna agent, nothing else. Tools come from THIS list —\n",
            "  # e.g. [ \"devenv\" \"git\" \"ripgrep\" \"fzf\" ] — fetched host-side\n",
            "  # into a project image by `rachna build`.\n",
            "  environment.packages = [ ];\n",
            "\n",
            "  # What it is ALLOWED to do. `none` = no network device at all\n",
            "  # (deny-by-default is structural). `allowlist` enforces a list on\n",
            "  # the data path — but on macOS that needs root (/dev/bpf), so a\n",
            "  # stock Mac cannot enforce it and refuses to start with it.\n",
            "  tier = \"none\";\n",
            "  profile = \"development\";\n",
            "  # The Nix binary cache, so `nix` inside the guest can fetch\n",
            "  # packages. Uncomment to allow it — needs root on macOS (see\n",
            "  # above), works unprivileged on Linux.\n",
            "  # network.allow = [ \"cache.nixos.org:443\" ];\n",
            "}\n",
        );
        match std::fs::write(&file, template) {
            Ok(()) => {
                println!("wrote {}", file.display());
                println!("edit it, then: rachna start");
                ExitCode::from(OK)
            }
            Err(error) => {
                eprintln!("rachna: cannot write {}: {error}", file.display());
                ExitCode::from(FAILED)
            }
        }
    }

    /// `rachna exec <command>` — run a command in the RUNNING environment
    /// (`00` §5.1). Talks to the supervisor's api socket, which relays to
    /// the guest agent; stdio is streamed and the exit code propagated.
    pub(crate) fn exec(command: &str) -> ExitCode {
        exec_line(command)
    }

    /// The shim path: invoked under a tool's name (a symlink in the shim
    /// dir), forward `tool args...` to the RUNNING guest, arguments
    /// verbatim (`00` §6.4, `17` §1). Two gates, in order:
    ///
    ///   1. the tool must be DECLARED in `tools.expose` — exposing is a
    ///      permission, and the refusal names the narrowest grant;
    ///   2. the environment must be running (same check as `exec`).
    pub(crate) fn shim(tool: &str, args: &[std::ffi::OsString]) -> ExitCode {
        let context = match context() {
            Ok(context) => context,
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };
        let (_, spec) = match run::evaluate_both(&context) {
            Ok(both) => both,
            Err(error) => return report(&error),
        };
        if !spec.exposed_tools.iter().any(|(name, _)| name == tool) {
            let declared: Vec<&str> = spec
                .exposed_tools
                .iter()
                .map(|(name, _)| name.as_str())
                .collect();
            eprintln!("rachna: `{tool}` is not exposed by this project's rachna.nix");
            eprintln!(
                "rachna: the narrowest grant that would allow it: tools.expose = [ {{ name = \"{tool}\"; kind = \"lsp\"; }} ];"
            );
            if !declared.is_empty() {
                eprintln!("rachna: (declared here: {})", declared.join(", "));
            }
            return ExitCode::from(REFUSED);
        }
        // POSIX-quote every word so the guest shell receives the argv
        // verbatim; the host composes the line, the guest runs it — the VM
        // is the boundary, not the parser (`00` §5.1).
        let mut line = shell_quote(tool);
        for arg in args {
            line.push(' ');
            line.push_str(&shell_quote(&arg.to_string_lossy()));
        }
        exec_line(&line)
    }

    /// `'...'` with embedded quotes as `'\''` — the one quoting form every
    /// POSIX shell reads identically.
    fn shell_quote(word: &str) -> String {
        format!("'{}'", word.replace('\'', "'\\''"))
    }

    /// How long `exec`/attach retry the supervisor's 125 + "not
    /// connected" answer. Must cover the agent-connect budget (30s in
    /// `Guest::connect_port`) plus margin — measured: with a 15s window, an
    /// exec right after a cold boot could give up while the vsock connect
    /// was still retrying, which read as "the image does not ship the
    /// agent" on an image that ships it.
    const RETRY_WINDOW: std::time::Duration = std::time::Duration::from_secs(45);

    /// `now + RETRY_WINDOW`, extracted so a mutation on the `+` is pinned
    /// by a unit test rather than only reachable through real timing.
    fn retry_deadline(now: std::time::Instant) -> std::time::Instant {
        now + RETRY_WINDOW
    }

    fn exec_line(command: &str) -> ExitCode {
        use std::io::Write;

        let context = match context() {
            Ok(context) => context,
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };
        match run::already_running(&context) {
            Ok(running) if running.is_empty() => {
                eprintln!("rachna: nothing is running here — `rachna start` first");
                return ExitCode::from(REFUSED);
            }
            Err(error) => {
                eprintln!("rachna: {error}");
                return ExitCode::from(FAILED);
            }
            Ok(_) => {}
        }
        let socket = context.paths().api_socket();
        // The api socket is bound before the guest's agent is connected, so
        // an exec in the first moments of a `start` gets 125 + "not
        // connected". Retry that specific answer; anything else is final.
        let deadline = retry_deadline(std::time::Instant::now());
        loop {
            let stream = match std::os::unix::net::UnixStream::connect(&socket) {
                Ok(stream) => stream,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    continue;
                }
                Err(_) => {
                    eprintln!(
                        "rachna: the running environment is not listening on {} — it was \
                         started before exec support, or its supervisor is gone",
                        socket.display()
                    );
                    return ExitCode::from(REFUSED);
                }
            };
            let mut conn =
                rachna::transport::Connection::new(stream, rachna::transport::Side::Host);
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut out = stdout.lock();
            let mut err = stderr.lock();
            let mut not_connected = false;
            let result = rachna::remote::exec(&mut conn, command, &mut |kind, bytes| match kind {
                rachna::protocol::Kind::Stdout => {
                    let _ = out.write_all(bytes);
                    let _ = out.flush();
                }
                rachna::protocol::Kind::Stderr => {
                    if bytes.windows(13).any(|w| w == b"not connected") {
                        not_connected = true;
                    }
                    let _ = err.write_all(bytes);
                    let _ = err.flush();
                }
                _ => {}
            });
            if not_connected && matches!(result, Ok(125)) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_secs(1));
                continue;
            }
            return match result {
                Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(FAILED)),
                Err(error) => {
                    eprintln!("rachna: {error}");
                    ExitCode::from(FAILED)
                }
            };
        }
    }

    /// Attaches this terminal to the running guest's shell — the
    /// devenv-shell half of `start` (`00` §5.2: the shell is Ring 0 *inside*
    /// the VM; the boundary is the VM, so this grants nothing on the host).
    ///
    /// Boots nothing itself: the caller has already ensured the environment
    /// is up. `exit`/Ctrl-D ends the shell and returns to the host prompt
    /// with the environment still running; `rachna stop` stops it.
    // macOS only: its only caller is the cfg(macos) block in
    // `launch_or_supervise` (the supervisor holds the VM in-process there).
    // Gating it keeps the Linux mutation sweep from counting mutants in
    // code Linux can never reach as "missed".
    #[cfg(target_os = "macos")]
    pub(crate) fn attach_shell(context: &run::Context) -> ExitCode {
        use std::io::Write;
        use std::os::unix::net::UnixStream;

        let socket = context.paths().api_socket();
        // The api socket is bound before the guest finishes booting, so the
        // first Shell can land while the shell channel is still connecting
        // (the supervisor answers 125 + "not connected" in that window).
        // Retry that specific answer for the shared window (see
        // [`retry_deadline`]); anything else is final.
        let raw = crate::RawMode::enter().ok();
        let deadline = retry_deadline(std::time::Instant::now());
        loop {
            let stream = match UnixStream::connect(&socket) {
                Ok(stream) => stream,
                Err(_) if std::time::Instant::now() < deadline => {
                    std::thread::sleep(std::time::Duration::from_millis(500));
                    continue;
                }
                Err(_) => {
                    // The environment IS running; only the attach failed (it
                    // was started by an older binary). That is not a failure
                    // of `start` as a whole.
                    eprintln!(
                        "rachna: the running environment is not listening on {} — it was \
                         started before shell support, or its supervisor is gone",
                        socket.display()
                    );
                    drop(raw);
                    return ExitCode::from(OK);
                }
            };
            let mut conn =
                rachna::transport::Connection::new(stream, rachna::transport::Side::Host);
            println!(
                "rachna: in the guest shell — `exit` or Ctrl-D leaves the environment \
                 running; `rachna stop` stops it"
            );
            let stdout = std::io::stdout();
            let stderr = std::io::stderr();
            let mut out = stdout.lock();
            let mut err = stderr.lock();
            let mut not_connected = false;
            let result =
                rachna::remote::shell(&mut conn, std::io::stdin(), &mut |kind, bytes| match kind {
                    rachna::protocol::Kind::Stdout => {
                        let _ = out.write_all(bytes);
                        let _ = out.flush();
                    }
                    rachna::protocol::Kind::Stderr => {
                        if bytes.windows(13).any(|w| w == b"not connected") {
                            not_connected = true;
                        }
                        let _ = err.write_all(bytes);
                        let _ = err.flush();
                    }
                    _ => {}
                });
            if not_connected && matches!(result, Ok(125)) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_secs(1));
                continue;
            }
            drop(raw); // restore the terminal before anything else prints
            return match result {
                Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(FAILED)),
                Err(error) => {
                    eprintln!("rachna: {error}");
                    ExitCode::from(FAILED)
                }
            };
        }
    }

    /// `rachna run <name>` — run a declared `entrypoints.<name>` in the
    /// running environment, via the same channel as [`Self::exec`].
    pub(crate) fn run(name: &str) -> ExitCode {
        let context = match context() {
            Ok(context) => context,
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };
        let (_, spec) = match run::evaluate_both(&context) {
            Ok(both) => both,
            Err(error) => return report(&error),
        };
        let Some((_, command)) = spec.entrypoints.iter().find(|(n, _)| n == name) else {
            let declared: Vec<&str> = spec.entrypoints.iter().map(|(n, _)| n.as_str()).collect();
            eprintln!(
                "rachna: no entrypoint `{name}` in rachna.nix (declared: {})",
                if declared.is_empty() {
                    "none".to_owned()
                } else {
                    declared.join(", ")
                }
            );
            return ExitCode::from(FAILED);
        };
        let command = command.clone();
        exec(&command)
    }

    /// `rachna start`.
    pub(crate) fn start(accept: bool, supervise: bool) -> ExitCode {
        let context = match context() {
            Ok(context) => context,
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };

        // A record left by a crashed supervisor is cleared BEFORE the
        // check below, so a crash does not make `start` refuse forever.
        // Separate from the check because `already_running` is a query:
        // deleting inside it made `stop`'s polling loop destroy the record
        // it was about to signal.
        //
        // NOT under `--supervise`. The supervisor is spawned by a `start`
        // that records it and is *about* to — at this instant the record
        // may name a pid that is still starting, so a supervisor clearing
        // "stale" records deletes its own. Measured: `rachna stop` then
        // reported "0 process(es)" against a demonstrably running guest,
        // because there was no record left to read.
        if !supervise {
            run::clear_stale_record(&context);
        }

        // Idempotent: `00` §5.2 makes this the command people type on `cd`.
        //
        // SKIPPED under `--supervise`. The supervisor is spawned BY a
        // `start` that has already recorded it, so it would find its own
        // state file, print "already running" and exit 0 — which is exactly
        // what happened: `start` reported "the supervisor exited with 0"
        // and no guest ran. The parent's record is not evidence about the
        // child.
        match run::already_running(&context) {
            Ok(running) if !running.is_empty() && !supervise => {
                println!("already running ({} process(es))", running.processes.len());
                // devenv-shell UX: `start` is the way IN, so an already
                // running environment still attaches at a terminal.
                // macOS only, like `attach_shell` itself — Linux has no
                // attach path yet, so there it just reports and exits 0.
                #[cfg(target_os = "macos")]
                if context.interactive {
                    return attach_shell(&context);
                }
                return ExitCode::from(OK);
            }
            Ok(_) => {}
            Err(error) => {
                eprintln!("rachna: {error}");
                return ExitCode::from(FAILED);
            }
        }

        // BOTH artifacts (`01` §2.3). The exec half decides which guest
        // image to boot — a project declaring `environment.packages` gets
        // one built for them — and discarding it is why that declaration
        // had no effect for as long as it did.
        let (policy, exec) = match run::evaluate_both(&context) {
            Ok(both) => both,
            Err(error) => return report(&error),
        };

        // `--accept` is the NON-TTY path and nothing else. `00` §3.10c:
        // "at a terminal it is a keypress, not a command to retype" — a flag
        // that worked interactively would let a user accept a cloned
        // config's permissions in the same breath as asking to start it,
        // which is the one thing this gate exists to prevent. So at a TTY
        // the flag is ignored and `a` is the only way through.
        if accept && !context.interactive {
            let now = now_millis();
            if let Err(error) = run::accept(&context, &policy, now) {
                return report(&error);
            }
        }

        let approval = match run::approval_of(&context, &policy) {
            Ok(approval) => approval,
            Err(error) => return report(&error),
        };

        // Resume shares this gate. There is no separate `resume` verb —
        // `start` is both (`cli.rs` help: "start or resume") — so passing
        // the snapshot's verdict here is what gives resume the summary the
        // user asked for, rather than a second code path that could drift.
        let resuming = match run::resume_verdict(&context, &policy) {
            Ok(verdict) => verdict,
            Err(error) => return report(&error),
        };

        // Whether this project ever approved anything here — it decides
        // what the gate SAYS, not whether it asks. Without it a config that
        // merely widened is told it has never run here.
        let history = match run::history_of(&context) {
            Ok(history) => history,
            Err(error) => return report(&error),
        };

        let gate = match run::check(
            &policy,
            &context.tap,
            approval,
            history,
            resuming.as_ref(),
            context.interactive,
        ) {
            Ok(gate) => gate,
            Err(error) => return report(&error),
        };

        // THE SUMMARY IS UNCONDITIONAL. `00` §3.10c, corrected: a user about
        // to hand a directory to a VM should be told what that VM may do,
        // every time — not once in the project's history.
        print!("{}", gate.shown);
        if let Some(why) = &gate.divergence {
            print!("{why}");
        }
        print_env_names(&exec);

        if let Some(prompt) = &gate.prompt {
            // `--accept` in CI covers the SNAPSHOT divergence too, not just
            // an unapproved grant set. Without this a pipeline could never
            // resume at all: `run::accept` records approval of the grant
            // set, the resume gate also asks when a snapshot was taken
            // under different grants, and no flag reached that — so
            // `rachna resume --accept` refused with "not a terminal" on a
            // policy it had just been told to accept.
            if accept && !context.interactive {
                print!("{}", gate.shown);
                if let Some(why) = &gate.divergence {
                    print!("{why}");
                }
                print_env_names(&exec);
                println!("  accepted by --accept");
                return launch_or_supervise(&context, &policy, &exec, supervise, true);
            }
            print!("{prompt}");
            if !context.interactive {
                // A pipeline cannot press a key. `00` §3.10c: CI needs the
                // flag, and blocking forever on input nobody can send is
                // worse than refusing.
                //
                // It SAYS which refusal this is. A mutant flipping this
                // condition survived because a piped `start` then read
                // stdin, hit EOF, aborted, and exited 77 — the same code by
                // a different route, indistinguishable from the outside.
                // The two cases also need different advice: a pipeline
                // cannot press `a`, so telling it to is useless.
                eprintln!(
                    "rachna: not a terminal, so the summary cannot be \
                     acknowledged here. Pass --accept in CI."
                );
                return ExitCode::from(REFUSED);
            }
            match read_answer() {
                Answer::AcceptAll => {
                    if let Err(error) = run::accept(&context, &policy, now_millis()) {
                        return report(&error);
                    }
                }
                Answer::ShowAll => {
                    // The long form rolled up per category; print every
                    // entry, then ask again rather than proceeding — a `l`
                    // that started would mean reading the list accepted it.
                    // Right-aligned numbers, width from the largest. With
                    // `[{}]` the columns step out of line at `[10]`, which
                    // is exactly the size of list this branch exists for.
                    let items = gate.summary.reviewable();
                    let width = items.len().to_string().len();
                    for item in &items {
                        println!(
                            "  [{:>width$}] {:<8} {}",
                            item.number,
                            item.category.as_str(),
                            item.entry
                        );
                    }
                    // The prompt's own leading text follows a blank line
                    // everywhere else; without one here the list runs
                    // straight into "this config has not run here before".
                    println!();
                    print!("{prompt}");
                    if !matches!(read_answer(), Answer::AcceptAll) {
                        println!("not started");
                        return ExitCode::from(REFUSED);
                    }
                    if let Err(error) = run::accept(&context, &policy, now_millis()) {
                        return report(&error);
                    }
                }
                Answer::Abort => {
                    println!("not started");
                    return ExitCode::from(REFUSED);
                }
            }
        }

        // Approved, enforceable, and the user has just read what it
        // permits. Boot it.
        //
        // No second summary print: `gate.shown` above is the one place it
        // appears, so the two cannot disagree.
        // `--supervise` means "I am the held-open process"; a plain
        // `start` spawns one and returns. The gate above runs either way,
        // so a supervisor cannot be a way around it.
        // `true`: the gate is behind us, by keypress or by flag.
        launch_or_supervise(&context, &policy, &exec, supervise, true)
    }

    /// Either holds the guest or spawns something that does.
    ///
    /// One function rather than the same three lines at each exit from the
    /// gate: `start` leaves the gate by two paths now (a keypress and
    /// `--accept` in CI), and duplicating the routing is how one of them
    /// comes to skip the supervisor.
    fn launch_or_supervise(
        context: &run::Context,
        policy: &rachna::decide::Policy,
        exec: &rachna::exec::ExecSpec,
        supervise: bool,
        accepted: bool,
    ) -> ExitCode {
        // WARNED HERE, ON THE USER'S TERMINAL, before anything forks —
        // and ONLY when this process is about to fork.
        //
        // `launch_approved` warns too, from inside the supervisor, whose
        // stderr is `supervisor.log`. On a plain `rachna start` that file is
        // the only place it would appear, so this line exists. But on
        // `--supervise` the supervisor IS this process, and warning in both
        // places printed the message TWICE — which reads as two separate
        // problems rather than one. Measured on a real start.
        //
        // A `Provenance` lookup is a filesystem check and nothing more, so
        // asking twice is cheaper than plumbing the answer into the child.
        #[cfg(target_os = "macos")]
        if !supervise {
            if let Ok((_, provenance)) = rachna::boot::Image::find_for(&context.rachna_root, exec) {
                if let Some(warning) = provenance.warning() {
                    eprintln!("rachna: {warning}");
                }
            }
        }

        // On Linux there is nothing to detach from — `supervise.rs` spawns
        // `cloud-hypervisor` as its own process, which already outlives the
        // CLI — so the flag only matters on macOS.
        #[cfg(target_os = "macos")]
        if !supervise {
            let code = spawn_supervisor(context, accepted);
            // Boot-then-attach: at a terminal, `start` ends inside the guest
            // shell, not back at the host prompt.
            if code == ExitCode::from(OK) && context.interactive {
                return attach_shell(context);
            }
            return code;
        }
        // Both discarded on Linux, for the same reason: there is no
        // supervisor to spawn, so neither the flag nor the approval that
        // would be forwarded to it has a consumer. Named rather than
        // `_`-prefixed in the signature, because they ARE used on the
        // platform the function exists for.
        #[cfg(not(target_os = "macos"))]
        let _ = (supervise, accepted);
        launch_approved(context, policy, exec)
    }

    /// The declared `environment.variables` NAMES, as one line of the gate.
    ///
    /// Names only: which variables the guest sees is part of what the user
    /// is approving at the gate, but the values live in `rachna.nix` — the
    /// file the guest never gets to read (`00` §3.11) — and printing them
    /// here would put them in scrollback and CI logs.
    fn print_env_names(exec: &rachna::exec::ExecSpec) {
        let names = exec.variable_names();
        if !names.is_empty() {
            println!("  env       {}  (names only)", names.join(", "));
        }
    }

    /// The `.git` tamper check, run at every start and every stop.
    ///
    /// The workspace is shared read-write, so the guest can write
    /// `.git/hooks/*` and `.git/config` — which execute on the HOST at the
    /// next `git` command. VZ shares whole directories with no per-file
    /// knobs, so this is manifest-based (devvm's model): report every
    /// protected file that changed since the last start, then re-base.
    /// The manifest lives under `~/.rachna`, which the guest cannot read.
    fn lock_check(context: &run::Context) {
        let paths = context.paths();
        let changes = rachna::lock::verify(paths.root(), &context.project_dir);
        if !changes.is_empty() {
            eprintln!(
                "rachna: note — the workspace is shared read-write, and these \
                 files under .git changed since the last start. If you did \
                 not change them, the guest did — and .git/hooks and \
                 .git/config execute on the host at the next git command:"
            );
            for change in &changes {
                eprintln!("  {}", change.describe());
            }
        }
        if let Err(error) = rachna::lock::record(paths.root(), &context.project_dir) {
            eprintln!("rachna: could not record the .git manifest: {error}");
        }
    }

    /// Boots the guest for an approved policy.
    ///
    /// Separate from [`start`] because that function's job is the **gate** —
    /// and a gate whose function also owns the launch is one where a future
    /// edit can reach the launch without passing the gate.
    #[cfg(target_os = "macos")]
    fn launch_approved(
        context: &run::Context,
        policy: &rachna::decide::Policy,
        exec: &rachna::exec::ExecSpec,
    ) -> ExitCode {
        use rachna::backend::macos_vm::Guest;
        use rachna::boot::{launch_for, provision_root, provision_state, Image};

        // `find_for`, not `find`: a project declaring `environment.packages`
        // boots the image built for them. A bare spec gets the shared base,
        // which is the common case and must not need a build.
        let image = match Image::find_for(&context.rachna_root, exec) {
            Ok((image, provenance)) => {
                // RECORDED, not printed. `launch_or_supervise` already
                // warned on the user's own terminal before forking, and
                // printing again here put the message out TWICE on a
                // plain `rachna start` — once to the terminal and once
                // into `supervisor.log`, which reads as two separate
                // problems.
                //
                // `idea.md` §16.2's no-silent-downgrade rule is satisfied
                // by the pre-fork warning; this line keeps the fact in the
                // supervisor's own log, where someone reading only that
                // file can still see which image was booted.
                if let Some(warning) = provenance.warning() {
                    eprintln!("rachna: {warning}");
                }
                image
            }
            Err(error) => {
                eprintln!("rachna: {error}");
                return ExitCode::from(FAILED);
            }
        };

        let paths = context.paths();
        let root = match provision_root(&image, &paths) {
            Ok(root) => root,
            Err(error) => {
                eprintln!("rachna: {error}");
                return ExitCode::from(FAILED);
            }
        };
        // The persistent volume, separate from the root. Without it the
        // guest falls back to a tmpfs `/data` and every start is a fresh
        // database — which is what happened before this existed.
        let state = match provision_state(policy, &paths) {
            Ok(state) => state,
            Err(error) => {
                eprintln!("rachna: {error}");
                return ExitCode::from(FAILED);
            }
        };

        let mut plan = launch_for(
            policy,
            &image,
            &paths,
            &context.project_dir,
            &context.home,
            root,
            state,
        );
        // THE EXCLUSION CHECK, before anything is mounted.
        //
        // `00` §3.11: the guest never sees `rachna.nix`, because a guest
        // that can write its own policy can grant itself permissions —
        // concretely an `npm` postinstall appending an `allow` rule
        // (`15` §104). And `08` §4 calls the shim directory WORSE than the
        // policy file: a guest that replaces `.rachna/bin/rustfmt` gets
        // code execution on the HOST, because the editor is configured to
        // run it.
        //
        // `exclusion.rs` had the whole mechanism — inode comparison, the
        // `nlink > 1` pre-filter, a vacuity guard — and nothing called it.
        // Measured on a real guest before this landed, from its own
        // console:
        //
        //   RACHNA-WORKSPACE-FILES: AGENTS.md Cargo.lock … rachna.nix src
        //
        // REFUSES rather than warns. `00` §3.7's rule is that a missing
        // enforcement is stated, not worked around, and a share this check
        // could not verify is one it cannot vouch for.
        // THE SHIM DIRECTORY IS CREATED FIRST, because it must exist to
        // have an inode and an inode is what the check compares.
        //
        // Measured: without this, every `start` refused with
        //
        //   rachna: cannot stat …/excl-f7c2d857/bin to exclude it from the
        //   guest's view. Starting would mount a share this check never
        //   verified
        //
        // which is `resolve_with` behaving exactly as documented — it
        // treats an unresolvable exclusion as a refusal, because `14` §3's
        // protection is per-inode and a missing inode is an unprotected
        // file. `exclusion.rs` anticipated this and said the CALLER must
        // distinguish the cases: "a path that does not exist is not an
        // error for the shim directory, which Rachna creates on first
        // start". Creating it is the honest way to distinguish them — the
        // alternative, skipping an exclusion that cannot be resolved, is
        // the silent half-protection that function refuses to do.
        if let Err(error) = std::fs::create_dir_all(paths.shim_dir()) {
            eprintln!(
                "rachna: cannot create {}: {error}",
                paths.shim_dir().display()
            );
            return ExitCode::from(FAILED);
        }
        // THE .git TAMPER CHECK, alongside the exclusion check: same reason
        // — the share is read-write, so before vouching for it, verify the
        // protected files under .git against the last recorded manifest.
        lock_check(context);

        let exclusions = paths.exclusions(&context.project_dir);
        for share in &plan.shares {
            match rachna::exclusion::verify(&exclusions, &share.host_path) {
                Ok(verdict) => {
                    // ADVISORIES FIRST, and printed whether or not the
                    // start continues: `idea.md` §16.2 forbids a silent
                    // downgrade, and "the guest can read your policy file"
                    // is exactly the fact a user should know even though
                    // it is not fatal.
                    for advisory in verdict.advisories() {
                        eprintln!("rachna: note — {advisory}");
                    }
                    let fatal = verdict.fatal_refusals();
                    if !fatal.is_empty() {
                        eprintln!(
                            "rachna: refusing to share {} — the guest would \
                             reach something no gate can make safe:",
                            share.host_path.display()
                        );
                        for refusal in fatal {
                            eprintln!("  {refusal}");
                        }
                        return ExitCode::from(REFUSED);
                    }
                }
                Err(error) => {
                    eprintln!("rachna: {error}");
                    return ExitCode::from(REFUSED);
                }
            }
        }

        // Logged because a share that silently fails to attach is invisible
        // otherwise: the guest just reports no workspace, which looks
        // guest-side and is not.
        for share in &plan.shares {
            // Recorded because a share that attaches and serves nothing is
            // invisible otherwise — the guest just reports no workspace,
            // which reads as host-side and is not (02 §6.12).
            eprintln!(
                "rachna: sharing {} as `{}`",
                share.host_path.display(),
                share.tag
            );
        }

        // NO RESTORE HERE, and that is measured rather than chosen. `02`
        // §6.11: only the process that SAVED a snapshot can restore it, so
        // a freshly spawned supervisor cannot — it would fail with Apple's
        // "invalid argument" and cold-boot, silently discarding the
        // session. `rachna resume` talks to the supervisor that is still
        // holding it instead.
        //
        // A snapshot present here therefore means its supervisor has gone,
        // which `resume` reports and clears. Starting fresh is correct;
        // pretending to restore is not.
        // Any snapshot here is ORPHANED: this is a fresh supervisor, and
        // `02` §6.11 measured that only the process which saved a snapshot
        // can restore it. Cleared rather than left, so `rachna snapshots`
        // does not list something no process can bring back.
        for orphan in rachna::snapshots::list(&paths) {
            eprintln!(
                "rachna: snapshot `{}` cannot be restored — the process that \
                 saved it is gone (02 §6.11). Clearing it; the state volume is \
                 intact.",
                orphan.name
            );
            let _ = std::fs::remove_file(orphan.name.path(&paths));
        }
        let _ = std::fs::remove_file(rachna::supervise::held_marker(&paths));
        // A fresh start clears any stale "config changed" marker from a
        // previous run — the stamp below is what matters now.
        let _ = std::fs::remove_file(paths.config_changed());

        let mut guest = match Guest::new(&plan) {
            Ok(guest) => guest,
            Err(error) => {
                eprintln!("rachna: {error}");
                return ExitCode::from(REFUSED);
            }
        };

        // THE NETWORK BROKER, before the guest starts: when the tier permits
        // network, `plan` carries the host end of the socketpair the guest's
        // device is attached to, and the broker enforces the policy on every
        // frame — answering ARP/DHCP/DNS itself and NAT-ing only relayed
        // flows. `tier = "none"` carries no attachment and spawns nothing.
        #[cfg(target_os = "macos")]
        if let Some(net) = plan.network.take() {
            let host = match net.host_fd.try_clone() {
                Ok(fd) => std::fs::File::from(fd),
                Err(_) => {
                    eprintln!("rachna: cannot dup the network fd; starting without the broker");
                    return ExitCode::from(FAILED);
                }
            };
            let wan = rachna::backend::macos_vm::bpf_wan("en0").ok();
            let ip = rachna::net::broker::wan_ip().unwrap_or(std::net::Ipv4Addr::LOCALHOST);
            let policy = policy.clone();
            let _ = std::thread::Builder::new()
                .name("rachna-net-broker".to_owned())
                .spawn(move || {
                    let _ = rachna::net::broker::run(host, wan, policy, ip);
                });
        }

        if let Err(error) = guest.start() {
            eprintln!("rachna: {error}");
            return ExitCode::from(FAILED);
        }

        // THE API SOCKET for `rachna exec`: connect to the guest agent once,
        // then serve the project-local unix socket. A missing agent is a
        // NOTE, not a refusal — an image that does not ship rachna-agent
        // still boots and runs; only exec is unavailable.
        // THE API SOCKET is bound BEFORE the vsock connects below: the
        // parent reports "started" as soon as the guest's console marker
        // appears, and a `start` at a terminal attaches immediately after —
        // if the socket were bound only after the (up-to-30s) vsock
        // connects, the attach would race them and fail with "not
        // listening". The connectors read slots the connects fill in
        // afterwards, so an early exec gets "not connected", not a missing
        // socket.
        let api_socket = paths.api_socket();
        let agent_connector = guest.agent_connector();
        let shell_connector = guest.shell_connector();
        let _ = std::thread::Builder::new()
            .name("rachna-api".to_owned())
            .spawn(move || {
                if let Err(error) =
                    rachna::supervise::serve_api(&api_socket, agent_connector, shell_connector)
                {
                    eprintln!(
                        "rachna: the api socket on {} failed: {error}",
                        api_socket.display()
                    );
                }
            });
        // PORT FORWARDING: one loopback listener per `ports` grant, each
        // accepted connection relayed to the guest forwarder on vsock
        // FORWARD_VSOCK_BASE + guest_port. The guest got the port list on
        // the kernel cmdline (`rachna.forward=`, see `boot::forward_parameters`);
        // the LISTEN port stays host-side and never crosses into the guest.
        // The vsock connects themselves are serviced by the hold loop below,
        // because every VZ call must run on the VM's queue (`02` §6.2).
        let (forward_tx, forward_rx) =
            std::sync::mpsc::channel::<rachna::supervise::ForwardRequest>();
        for grant in &policy.grants {
            if let rachna::grant::Grant::Port { guest: g, host: h } = grant {
                let (g, h) = (*g, *h);
                let tx = forward_tx.clone();
                std::thread::spawn(move || {
                    if let Err(error) = rachna::supervise::forward_listener(h, g, tx) {
                        eprintln!(
                            "rachna: cannot listen on 127.0.0.1:{h} for guest port {g}: {error}"
                        );
                    }
                });
            }
        }
        drop(forward_tx);

        // Ready markers: `start` waits for these before reporting success,
        // so the first `exec`/attach after "started" does not race the
        // connects (which can each take up to 30s on a slow boot).
        match guest.connect_agent() {
            Ok(()) => {
                let _ = std::fs::write(paths.agent_ready(), b"");
            }
            Err(error) => {
                let _ = std::fs::remove_file(paths.agent_ready());
                eprintln!("rachna: note — {error}");
            }
        }
        // Same for the interactive shell port: `rachna start` at a terminal
        // attaches through it, and a missing listener is a per-request note,
        // not a missing socket.
        match guest.connect_shell() {
            Ok(()) => {
                let _ = std::fs::write(paths.shell_ready(), b"");
            }
            Err(error) => {
                let _ = std::fs::remove_file(paths.shell_ready());
                eprintln!("rachna: note — {error}");
            }
        }

        // Waits for the guest to say it is up, rather than printing
        // "started" the moment the hypervisor returns. `02` §6.3 measured a
        // VM reporting Running with a guest that had produced nothing, so
        // the console is the only honest evidence.
        //
        // A RESUMED guest is skipped: its services came back with its
        // memory and it will never print the boot marker again, so waiting
        // for one would time out on a working environment.
        let up = guest.wait_for_console(
            &plan.console_log,
            GUEST_READY_MARKER,
            std::time::Duration::from_secs(GUEST_BOOT_BUDGET_SECS),
        );
        if !up {
            eprintln!(
                "rachna: the guest did not finish starting within {GUEST_BOOT_BUDGET_SECS}s. \
                 Its console is at {}",
                plan.console_log.display()
            );
            let _ = guest.stop();
            return ExitCode::from(FAILED);
        }

        println!("started");
        println!("  console: {}", plan.console_log.display());
        if !guest.can_snapshot() {
            // `00` §3.7: a capability that is absent must be SAID so, not
            // discovered at the first `rachna suspend`.
            println!("  note: this configuration cannot be suspended");
        }

        // Holds the guest until asked to stop. This process IS the VM
        // (`02` §6), so returning would kill it — which is why `start`
        // spawns this rather than doing it inline.
        let request = rachna::supervise::shutdown_request(&paths);
        let suspend = rachna::supervise::suspend_request(&paths);
        let resume = rachna::supervise::resume_request(&paths);

        // TERMINAL CLOSE = VM SHUTS DOWN, gracefully. The supervisor is in
        // the starting terminal's process group, so closing that terminal
        // sends SIGHUP to it; `stop`'s escalation sends SIGTERM. Both are
        // turned into the same shutdown request `stop` writes, which the
        // hold loop below honours within HOLD_TURN — the guest's init
        // unmounts and syncs instead of the process dying mid-write.
        // (Default SIGHUP would terminate this process instantly: the VM
        // lives inside it, so that is a power cut.)
        {
            use signal_hook::{
                consts::{SIGHUP, SIGTERM},
                iterator::Signals,
            };
            let mut signals = match Signals::new([SIGHUP, SIGTERM]) {
                Ok(signals) => signals,
                Err(error) => {
                    eprintln!("rachna: cannot watch for hangup: {error}");
                    return ExitCode::from(FAILED);
                }
            };
            let request_for_signal = request.clone();
            std::thread::spawn(move || {
                for signal in signals.forever() {
                    let _ = std::fs::write(
                        &request_for_signal,
                        format!("signal {signal}\n").as_bytes(),
                    );
                }
            });
        }

        // THE SUPERVISOR OUTLIVES A SUSPEND, and that is the whole design
        // rather than a refinement. `02` §6.11 measured that a REBUILT
        // configuration cannot restore — only the object that saved can —
        // so a `suspend` that exited would make the snapshot unusable by
        // anything. Staying alive is what makes `resume` possible at all.
        //
        // Holding costs no vCPU: the guest is stopped, and this process is
        // a sleeping loop plus one Objective-C object.
        let mut suspended = false;
        // What this process is holding, if anything. `02` §6.11: only this
        // process can restore what it saved, so the name lives here rather
        // than being re-read from a request.
        let mut held: Option<rachna::snapshots::SnapshotName> = None;
        // HOT-RELOAD DETECTION (`00` §3.5): the stamp of the rachna.nix this
        // environment was started with. When it changes while running, the
        // change is classified and RECORDED for `status` — never applied
        // live, because a widening change needs a human's approval (§3.10c)
        // and even a narrowing one swaps nothing until a restart.
        let mut config_stamp = file_stamp(&context.config_file());

        loop {
            if suspended {
                // SUSPENDED. The guest is stopped and the snapshot is on
                // disk; this process exists only to be the thing that can
                // restore it.
                if resume.exists() {
                    let _ = std::fs::remove_file(&resume);
                    // Whatever this process is holding. `resume` validated
                    // the name and checked the file, and only this process
                    // can restore it anyway — so the held one is the only
                    // answer, and taking the request's name instead would
                    // invite a restore of a snapshot we did not save.
                    let Some(chosen) = held.clone() else {
                        eprintln!("rachna: nothing is held, so there is nothing to resume");
                        continue;
                    };
                    let snapshot = chosen.path(&paths);
                    // restore -> resume (`02` §4: restore lands Paused).
                    match guest.restore(&snapshot).and_then(|()| guest.resume()) {
                        Ok(()) => {
                            suspended = false;
                            // The snapshot is spent: leaving it would make
                            // `snapshots` list a session that is running.
                            let _ = std::fs::remove_file(&snapshot);
                            let _ = std::fs::remove_file(rachna::supervise::held_marker(&paths));
                            // A fresh start clears any stale "config changed" marker from a
                            // previous run — the stamp below is what matters now.
                            let _ = std::fs::remove_file(paths.config_changed());
                            held = None;
                            eprintln!("rachna: resumed `{chosen}`");
                        }
                        Err(error) => {
                            // `02` §4: a macOS update can invalidate saved
                            // state, and the requirement is to fall back
                            // LOUDLY rather than fail silently. There is no
                            // cold boot to fall back to here — the guest is
                            // stopped and its memory is what was lost — so
                            // the honest move is to say so and exit, which
                            // leaves `rachna start` as the way forward
                            // with the state volume intact.
                            eprintln!(
                                "rachna: could not resume from the snapshot ({error}). \
                                 The suspended session is lost; `rachna start` boots \
                                 fresh and the state volume is intact."
                            );
                            let _ = std::fs::remove_file(&snapshot);
                            return ExitCode::from(FAILED);
                        }
                    }
                } else if request.exists() {
                    // Stopped while suspended: nothing to shut down, but
                    // the snapshot goes, because `stop` means the session
                    // is over — and a snapshot no live process can restore
                    // is one `snapshots` would list and `resume` could not
                    // honour.
                    //
                    // SAID OUT LOUD, which it was not. Measured:
                    //
                    //   $ rachna suspend keepme
                    //   suspended as `keepme` (140 MiB)
                    //   $ rachna stop
                    //   stopped 1 process(es), removed 0 file(s)
                    //   $ rachna snapshots
                    //   no snapshots. `rachna suspend` takes one
                    //
                    // The file was gone and the report said "removed 0
                    // file(s)" — so a user who parked work under a name
                    // and then stopped the environment lost it with no
                    // message at all. The DELETION is right (`02` §6.11:
                    // only the saving process can restore it, and that
                    // process is exiting); the silence is not.
                    if let Some(name) = held.take() {
                        eprintln!(
                            "rachna: discarding snapshot `{name}` — `stop` ends \
                             the session, and `02` §6.11 means no other process \
                             could have restored it. Use `rachna suspend` alone \
                             to keep it parked."
                        );
                        let _ = std::fs::remove_file(name.path(&paths));
                    }
                    let _ = std::fs::remove_file(rachna::supervise::held_marker(&paths));
                    // A fresh start clears any stale "config changed" marker from a
                    // previous run — the stamp below is what matters now.
                    let _ = std::fs::remove_file(paths.config_changed());
                    return ExitCode::from(OK);
                } else {
                    std::thread::sleep(HOLD_TURN);
                }
                continue;
            }

            let state = guest.state();
            if state != rachna::backend::macos_vm::VmState::Running {
                // SAYS WHY. A supervisor that exits silently is
                // indistinguishable from one that crashed, and `stop` then
                // reports "0 process(es)" for a guest that stopped on its
                // own — which is what sent me looking at `stop` when the
                // supervisor was the problem.
                eprintln!("rachna: the guest is {state:?}, so the supervisor is exiting");
                return ExitCode::from(OK);
            }

            // `rachna suspend` asks here. Checked BEFORE the shutdown
            // request: the two are different files precisely so a suspend
            // cannot be mistaken for a stop, and a guest asked to do both
            // should keep its state rather than discard it.
            if suspend.exists() {
                // The NAME comes from the request: `suspend` wrote it there
                // because this process does the saving and would otherwise
                // have to guess which file to write.
                let requested = std::fs::read_to_string(&suspend).unwrap_or_default();
                let _ = std::fs::remove_file(&suspend);
                let Ok(chosen) = rachna::snapshots::SnapshotName::new(requested.trim()) else {
                    // Refused rather than defaulted: saving under a name the
                    // user did not ask for is how a snapshot gets lost.
                    eprintln!(
                        "rachna: `{}` is not a usable snapshot name, so nothing \
                         was saved",
                        requested.trim()
                    );
                    continue;
                };
                let snapshot = chosen.path(&paths);
                if let Some(parent) = snapshot.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                // pause -> save -> stop (`02` §4's compound suspend). The
                // guest stops; THIS PROCESS DOES NOT.
                let outcome = guest
                    .pause()
                    .and_then(|()| guest.save(&snapshot))
                    .and_then(|()| guest.stop());
                if let Err(error) = outcome {
                    eprintln!("rachna: could not suspend: {error}");
                    // The snapshot may be partial, and `24` §6 measured a
                    // two-of-three snapshot restoring with no error at all
                    // — so a failed save must not leave a file `resume`
                    // would trust.
                    let _ = std::fs::remove_file(&snapshot);
                    return ExitCode::from(FAILED);
                }
                // Recorded so `rachna snapshots` can say which one is
                // resumable — it has no other way to know.
                let _ = std::fs::write(
                    rachna::supervise::held_marker(&paths),
                    format!("{chosen}\n"),
                );
                eprintln!("rachna: suspended as `{chosen}`, holding the configuration");
                held = Some(chosen);
                suspended = true;
                continue;
            }

            // `rachna stop` asks here before it signals. Honouring the
            // request means the guest's init unmounts and syncs; being
            // killed instead left the state volume corrupt (`02` §6.10).
            if request.exists() {
                if let Err(error) = guest.shutdown(GRACEFUL_SHUTDOWN) {
                    // Nothing to recover: `shutdown` already fell back to a
                    // destructive stop. Recorded on the console, which is
                    // where a supervisor's output goes.
                    eprintln!("rachna: shutting the guest down: {error}");
                }
                return ExitCode::from(OK);
            }

            // Config changed while running? Record the verdict; do not
            // apply. A broken file keeps the last-good policy and the
            // marker says so — §3.5's negative acceptance test.
            let stamp = file_stamp(&context.config_file());
            if stamp != config_stamp {
                config_stamp = stamp;
                record_config_change(context, policy, &paths);
            }

            // Port-forward requests from the listener threads: connect to
            // the guest's forwarder for that port ON THE VM'S QUEUE (the
            // reason these arrive as messages rather than being connected
            // on the listener thread itself) and hand back the fd.
            while let Ok((port, reply)) = forward_rx.try_recv() {
                let fd = guest
                    .connect_vsock(rachna::agent::FORWARD_VSOCK_BASE + port)
                    .ok();
                let _ = reply.send(fd);
            }
            std::thread::sleep(HOLD_TURN);
        }
    }

    /// How often a supervisor checks for a request.
    ///
    /// Short enough that `rachna stop` feels immediate, long enough that a
    /// suspended project costs no measurable CPU — which it must, since
    /// `02` §6.11 makes a held supervisor the price of resume.
    #[cfg(target_os = "macos")]
    const HOLD_TURN: std::time::Duration = std::time::Duration::from_millis(200);

    /// How long the supervisor gives its guest to shut itself down.
    ///
    /// Shorter than `run::GRACEFUL_STOP`, deliberately: `stop` waits for
    /// the supervisor, so the inner budget must fit inside the outer one or
    /// `stop` gives up and signals while the guest is still flushing.
    #[cfg(target_os = "macos")]
    const GRACEFUL_SHUTDOWN: std::time::Duration = std::time::Duration::from_secs(15);

    /// Spawns a supervisor to hold the guest, and returns.
    ///
    /// # Why `start` cannot just boot the VM itself
    ///
    /// A VZ guest lives **inside** the process that created it (`02` §6), so
    /// a `start` that booted it directly would have to block forever — and
    /// that is not a design choice, it is a broken command: it never
    /// returns, so nothing can script it, and `tests/cli_binary.rs`'s
    /// `no_invocation_panics` hung the entire gate the first time this was
    /// wired that way. **A command that cannot return cannot be tested.**
    ///
    /// So `start` re-executes itself with `--supervise`, records that pid
    /// where `stop` looks, and returns. The hidden flag is the mechanism
    /// `supervise.rs` already assumes: a pid in a state file that `stop`
    /// signals.
    #[cfg(target_os = "macos")]
    /// mtime+len as the change detector. Cheap, and the only thing it
    /// misses is a rewrite with identical size inside mtime resolution —
    /// acceptable because the marker is advisory, never applied.
    ///
    /// macOS only because its only caller is the supervisor hold loop,
    /// which exists only where the VM lives in-process (`02` §6).
    #[cfg(target_os = "macos")]
    fn file_stamp(path: &std::path::Path) -> Option<(std::time::SystemTime, u64)> {
        std::fs::metadata(path)
            .ok()
            .and_then(|m| m.modified().ok().map(|t| (t, m.len())))
    }

    /// Re-evaluates `rachna.nix` and writes the `config.changed` marker
    /// that `status` prints. DETECTION ONLY — the running policy is never
    /// swapped here.
    #[cfg(target_os = "macos")]
    fn record_config_change(
        context: &run::Context,
        running: &rachna::decide::Policy,
        paths: &rachna::layout::ProjectPaths,
    ) {
        let marker = paths.config_changed();
        let invalid = |first: String| {
            let _ = std::fs::write(
                &marker,
                format!(
                    "rachna.nix no longer evaluates — the running environment keeps \
                     the last good policy ({first})"
                ),
            );
        };
        match run::evaluate(context) {
            Err(error) => invalid(
                format!("{error}")
                    .lines()
                    .next()
                    .unwrap_or("invalid")
                    .to_owned(),
            ),
            Ok(proposed) => match rachna::reload::classify(running, &proposed) {
                rachna::reload::Reload::Rejected { errors } => invalid(
                    errors
                        .all()
                        .first()
                        .map(|e| format!("{e}"))
                        .unwrap_or_else(|| "invalid".to_owned()),
                ),
                rachna::reload::Reload::Accepted {
                    disruption,
                    needs_acknowledgement,
                    ..
                } => {
                    if disruption == rachna::reload::Disruption::None {
                        let _ = std::fs::remove_file(&marker);
                    } else {
                        let mut text = format!(
                            "rachna.nix changed since start ({}) — restart to apply",
                            disruption.as_str()
                        );
                        if needs_acknowledgement {
                            text.push_str(
                                "; the change widens access, so the restart will ask again",
                            );
                        }
                        let _ = std::fs::write(&marker, text);
                    }
                }
            },
        }
    }

    // macOS only: it re-executes `start --supervise` and the supervisor
    // holds the VZ guest in-process (`02` §6). The constants it uses are
    // cfg-gated too, so the function must be as well — otherwise the
    // Linux build fails on names that do not exist there.
    #[cfg(target_os = "macos")]
    fn spawn_supervisor(context: &run::Context, accepted: bool) -> ExitCode {
        use rachna::supervise::{self, Role, Running, Supervised};

        let paths = context.paths();
        let runtime = paths.runtime_dir();
        if let Err(error) = std::fs::create_dir_all(&runtime) {
            eprintln!("rachna: cannot create {}: {error}", runtime.display());
            return ExitCode::from(FAILED);
        }

        let binary = match std::env::current_exe() {
            Ok(path) => path,
            Err(error) => {
                eprintln!("rachna: cannot find my own binary: {error}");
                return ExitCode::from(FAILED);
            }
        };

        // Its output goes to a FILE, not to /dev/null. Discarding it threw
        // away the only diagnostic the supervisor has: a failed restore
        // falls back to a cold boot and says so loudly — and that message
        // went nowhere, so a resume that silently rebooted looked like the
        // restore path never ran at all.
        //
        // Not inherited from this terminal either: a stdout tied to the
        // parent's pipe would keep it open after `start` returns, so the
        // shell would appear to hang.
        let log_path = runtime.join("supervisor.log");
        let supervisor_log = std::fs::File::create(&log_path);
        let (out, err) = match supervisor_log {
            Ok(file) => match file.try_clone() {
                Ok(second) => (
                    std::process::Stdio::from(file),
                    std::process::Stdio::from(second),
                ),
                Err(_) => (std::process::Stdio::null(), std::process::Stdio::null()),
            },
            Err(_) => (std::process::Stdio::null(), std::process::Stdio::null()),
        };

        // `--accept` IS FORWARDED. The supervisor runs the same gate (that
        // is the point — a supervisor must not be a way around it), so
        // without the flag it reached the resume gate with no way through
        // and refused with "not a terminal" after the parent had already
        // accepted. The guest then cold-booted instead of resuming, which
        // looked like the restore path was never taken at all.
        //
        // Safe to forward: at this point the parent has either recorded a
        // human's keypress or been given the flag itself, so the
        // supervisor is re-checking a decision already made rather than
        // making a new one.
        let mut spawn = std::process::Command::new(&binary);
        spawn.arg("start").arg(SUPERVISE_FLAG);
        if accepted {
            spawn.arg("--accept");
        }
        let child = spawn
            .current_dir(&context.project_dir)
            .stdin(std::process::Stdio::null())
            .stdout(out)
            .stderr(err)
            .spawn();
        let mut child = match child {
            Ok(child) => child,
            Err(error) => {
                eprintln!("rachna: cannot start the supervisor: {error}");
                return ExitCode::from(FAILED);
            }
        };

        let running = Running {
            processes: vec![Supervised {
                role: Role::Supervisor,
                pid: child.id(),
            }],
            transient: Vec::new(),
        };
        let state = supervise::state_file(&paths);
        if let Err(error) = std::fs::write(&state, running.to_text()) {
            // Nothing could stop it, so stop it now — the same rule
            // `run::launch` applies: a guest nobody can stop is worse than
            // no guest.
            let _ = rustix::process::kill_process(
                rustix::process::Pid::from_raw(i32::try_from(child.id()).unwrap_or(i32::MAX))
                    .unwrap_or(rustix::process::Pid::INIT),
                rustix::process::Signal::TERM,
            );
            eprintln!(
                "rachna: started, but could not record it in {}: {error}. \
                 The guest has been stopped.",
                state.display()
            );
            return ExitCode::from(FAILED);
        }

        // Waits for the guest to say it is up before reporting success.
        // `02` §6.3: a VM reports Running with a guest that has produced
        // nothing, so the console is the only honest evidence — and a
        // `start` that returns before the database is ready is a `start`
        // whose next command fails.
        let console = paths.console_log();
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(GUEST_BOOT_BUDGET_SECS);
        while std::time::Instant::now() < deadline {
            if std::fs::read_to_string(&console)
                .unwrap_or_default()
                .contains(GUEST_READY_MARKER)
            {
                // The console marker proves the GUEST booted; the api socket
                // proves the SUPERVISOR got far enough to serve exec/shell.
                // "started" must mean both — otherwise an attach right after
                // `start` races the supervisor's bind and fails "not
                // listening".
                // The console marker proves the GUEST booted; the api socket
                // and ready markers prove the SUPERVISOR got far enough to
                // serve exec/shell. "started" must mean all of it — otherwise
                // an attach right after `start` races the supervisor's bind
                // and fails "not listening". Bounded: on an image without the
                // guest agent the markers never appear, and "started" must
                // still print.
                let api = paths.api_socket();
                let ready_deadline = std::time::Instant::now() + std::time::Duration::from_secs(35);
                while std::time::Instant::now() < ready_deadline {
                    if api.exists() && paths.agent_ready().exists() && paths.shell_ready().exists()
                    {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(200));
                }
                println!("started");
                println!("  console: {}", console.display());
                println!("  stop it with: rachna stop");
                return ExitCode::from(OK);
            }
            // THE SUPERVISOR'S OWN EXIT, checked every turn. Without this
            // a supervisor that died immediately — no guest image, a
            // refused configuration — still cost the FULL boot budget
            // before `start` said anything, because the loop only watched
            // for success. Found by the test that asserts `start` returns:
            // it took 180s.
            //
            // `try_wait` rather than `wait`: the supervisor normally
            // outlives us, so blocking on it would be the bug this whole
            // function exists to avoid.
            match child.try_wait() {
                Ok(Some(status)) => {
                    let _ = std::fs::remove_file(&state);
                    eprintln!(
                        "rachna: the environment did not start. The \
                         supervisor exited with {}.",
                        status.code().map_or_else(
                            || "no code (signalled)".to_owned(),
                            |code| code.to_string()
                        )
                    );
                    // Its own stderr went nowhere by design (a stderr tied
                    // to this terminal would keep the pipe open), so point
                    // at the console, which is where a guest's own
                    // complaints land (`05` §4.3).
                    if console.exists() {
                        eprintln!("  console: {}", console.display());
                    }
                    if log_path.exists() {
                        eprintln!("  supervisor: {}", log_path.display());
                    }
                    // The supervisor's exit code, so a script sees the
                    // real reason rather than a generic failure.
                    return ExitCode::from(
                        u8::try_from(status.code().unwrap_or(i32::from(FAILED))).unwrap_or(FAILED),
                    );
                }
                // Still running, which is the normal case.
                Ok(None) => {}
                Err(error) => {
                    eprintln!("rachna: cannot check on the supervisor: {error}");
                    return ExitCode::from(FAILED);
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }

        eprintln!(
            "rachna: the guest did not finish starting within \
             {GUEST_BOOT_BUDGET_SECS}s. Its console is at {}, and `rachna \
             stop` will tear it down",
            console.display()
        );
        ExitCode::from(FAILED)
    }

    /// The hidden flag that makes a `rachna start` hold the guest.
    ///
    /// Not in `--help`: it is not for users, it is how `start` re-executes
    /// itself. `cli.rs` rejects unknown flags, so this is parsed there
    /// rather than sniffed from `argv` in two places.
    // macOS ONLY. These three are used solely by the supervisor path, which
    // exists because a VZ guest lives inside its creating process; Linux
    // spawns `cloud-hypervisor` as its own process and needs none of it. On
    // Linux they are dead code, and clippy denies warnings — so CI failed
    // on a target my local gate cannot see.
    #[cfg(target_os = "macos")]
    pub(crate) const SUPERVISE_FLAG: &str = "--supervise";

    /// Boots the guest for an approved policy.
    ///
    /// The Linux path goes through `supervise.rs`, which spawns
    /// `cloud-hypervisor` as a separate process — a different shape from
    /// macOS entirely (`02` §6), which is why these are separate functions
    /// rather than one with a `cfg` inside it.
    #[cfg(not(target_os = "macos"))]
    fn launch_approved(
        _context: &run::Context,
        _policy: &rachna::decide::Policy,
        _exec: &rachna::exec::ExecSpec,
    ) -> ExitCode {
        eprintln!(
            "rachna: the Linux launch path needs the guest bundle from \
             `guest/flake.nix` (01 §7.0c). On macOS this works today; see \
             ci/build-guest.sh for how the image is assembled."
        );
        ExitCode::from(UNIMPLEMENTED)
    }

    /// What the guest prints when it is ready.
    ///
    /// Matched against the console rather than inferred from the VM's
    /// state, per `02` §6.3: a VM reports Running with a guest that has
    /// produced nothing, so the console is the only honest evidence.
    ///
    /// `RACHNA-READY`, not `RACHNA-SERVICES-UP`. The latter is printed by
    /// the SHIPPED DEMO, so once the demo became opt-in a project without
    /// it booted correctly and `start` waited the full 180 s before
    /// reporting a failure — on a guest whose own console showed its
    /// packages working. Readiness cannot depend on whether a bundled demo
    /// was included.
    #[cfg(target_os = "macos")]
    const GUEST_READY_MARKER: &str = "RACHNA-READY";

    /// How long to wait for that marker.
    ///
    /// Generous because a first boot runs `initdb`: `05` §5 measured 6.97 s
    /// to a bare NixOS userspace, and a database adds to that.
    #[cfg(target_os = "macos")]
    const GUEST_BOOT_BUDGET_SECS: u64 = 180;

    /// `rachna suspend`.
    ///
    /// Asks the running supervisor to write its guest's memory to disk and
    /// stop. The supervisor does the work because it **holds the VM** — a
    /// VZ guest lives inside its creating process (`02` §6), so no other
    /// process can save it.
    pub(crate) fn suspend(name: Option<&str>) -> ExitCode {
        let context = match context() {
            Ok(context) => context,
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };

        let running = match run::already_running(&context) {
            Ok(running) => running,
            Err(error) => {
                eprintln!("rachna: {error}");
                return ExitCode::from(FAILED);
            }
        };
        if running.is_empty() {
            // Not an error: `00` §5.2's spirit is that these commands are
            // safe to type when you are unsure what is going on.
            println!("nothing to suspend");
            return ExitCode::from(OK);
        }

        let paths = context.paths();
        let chosen = match resolve_name(name) {
            Ok(chosen) => chosen,
            Err(code) => return code,
        };
        let request = rachna::supervise::suspend_request(&paths);
        let snapshot = chosen.path(&paths);
        // Any previous snapshot goes first, so "the file appeared" below is
        // about THIS suspend. Without that, a stale snapshot would make
        // `suspend` report success instantly having done nothing.
        let _ = std::fs::remove_file(&snapshot);

        // The request carries the NAME. The supervisor holds the VM and so
        // does the saving; without the name in the file it would have to
        // guess, and a guess here writes the wrong snapshot.
        if let Err(error) = std::fs::write(&request, format!("{chosen}\n")) {
            eprintln!("rachna: cannot ask the supervisor to suspend: {error}");
            return ExitCode::from(FAILED);
        }

        // WAITS FOR THE SNAPSHOT, not for the supervisor to exit. The
        // supervisor deliberately stays alive while suspended — `02` §6.11
        // measured that only the object which saved can restore — so
        // waiting for it to die would time out on a successful suspend.
        let deadline = std::time::Instant::now() + SUSPEND_BUDGET;
        while std::time::Instant::now() < deadline {
            if snapshot.exists() {
                // The file exists; wait for it to stop growing, or a
                // report could name half a snapshot. `24` §6 measured a
                // two-of-three snapshot restoring with no error at all,
                // which is why "it appeared" is not enough.
                let mut last = 0_u64;
                for _ in 0..SUSPEND_SETTLE_TURNS {
                    let size = std::fs::metadata(&snapshot).map_or(0, |m| m.len());
                    if size > 0 && size == last {
                        println!("suspended as `{chosen}` ({} MiB)", size / 1024 / 1024);
                        println!("  resume it with: rachna resume {chosen}");
                        return ExitCode::from(OK);
                    }
                    last = size;
                    std::thread::sleep(std::time::Duration::from_millis(250));
                }
            }
            // The supervisor may have died trying. Checked so a failed
            // suspend is reported rather than waited out.
            match run::already_running(&context) {
                Ok(now) if now.is_empty() => {
                    let _ = std::fs::remove_file(&request);
                    run::clear_stale_record(&context);
                    eprintln!(
                        "rachna: the supervisor exited without writing a snapshot. \
                         Its log is at {}",
                        paths.runtime_dir().join("supervisor.log").display()
                    );
                    return ExitCode::from(FAILED);
                }
                Ok(_) => {}
                Err(error) => {
                    eprintln!("rachna: {error}");
                    return ExitCode::from(FAILED);
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(250));
        }

        let _ = std::fs::remove_file(&request);
        eprintln!(
            "rachna: the environment did not suspend within {}s. It is still \
             running; `rachna stop` will tear it down, losing its state",
            SUSPEND_BUDGET.as_secs()
        );
        ExitCode::from(FAILED)
    }

    /// How many quarter-seconds a snapshot's size must hold steady.
    ///
    /// Two consecutive equal readings, because the write is sequential and
    /// a single reading cannot distinguish "finished" from "paused between
    /// chunks".
    const SUSPEND_SETTLE_TURNS: u32 = 40;

    /// `rachna resume`.
    ///
    /// Boots from a snapshot rather than cold. **Goes through the policy
    /// gate**, like `start`: `00` §3.10c's correction makes the summary
    /// unconditional on every resume, and a snapshot taken under grants
    /// `rachna.nix` no longer declares needs a keypress.
    pub(crate) fn resume(name: Option<&str>) -> ExitCode {
        let context = match context() {
            Ok(context) => context,
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };

        let paths = context.paths();
        let chosen = match resolve_name(name) {
            Ok(chosen) => chosen,
            Err(code) => return code,
        };
        let snapshot = chosen.path(&paths);
        if !snapshot.exists() {
            // Shows WHAT IS there, not just that this one is not. A user who
            // misremembered a name wants the list, and `00` §3.3's rule is
            // that a message naming no action is not actionable.
            let available = rachna::snapshots::list(&paths);
            if available.is_empty() {
                eprintln!(
                    "rachna: nothing to resume. `rachna start` boots a fresh \
                     environment, and `rachna suspend` parks one"
                );
            } else {
                eprintln!("rachna: no snapshot called `{chosen}`. These exist:");
                eprint!("{}", rachna::snapshots::render(&available, None));
            }
            return ExitCode::from(FAILED);
        }

        // THE SUPERVISOR MUST STILL BE HOLDING IT. `02` §6.11 measured
        // that a rebuilt configuration cannot restore — only the object
        // that saved can — so a snapshot whose supervisor has gone is not
        // resumable by anything, and saying so beats a restore that fails
        // with Apple's "invalid argument".
        let running = match run::already_running(&context) {
            Ok(running) => running,
            Err(error) => {
                eprintln!("rachna: {error}");
                return ExitCode::from(FAILED);
            }
        };
        if running.is_empty() {
            run::clear_stale_record(&context);
            eprintln!(
                "rachna: the suspended session is gone. Virtualization.framework \
                 can only restore a snapshot through the process that wrote it \
                 (02 §6.11), and that process is no longer running."
            );
            eprintln!(
                "  your data is safe: it lives on the state volume, not in the \
                 snapshot. `rachna start` boots fresh and the database comes back."
            );
            let _ = std::fs::remove_file(&snapshot);
            return ExitCode::from(FAILED);
        }

        let request = rachna::supervise::resume_request(&paths);
        if let Err(error) = std::fs::write(&request, format!("{chosen}\n")) {
            eprintln!("rachna: cannot ask the supervisor to resume: {error}");
            return ExitCode::from(FAILED);
        }

        // The supervisor deletes the snapshot once it has restored, so its
        // disappearance is the signal — and it is the supervisor's OWN
        // verdict rather than a side effect that merely correlates with
        // success, which is the mistake `02` §6.11 records.
        let deadline = std::time::Instant::now() + RESUME_BUDGET;
        while std::time::Instant::now() < deadline {
            if !snapshot.exists() {
                println!("resumed `{chosen}`");
                println!("  console: {}", paths.console_log().display());
                println!("  stop it with: rachna stop");
                return ExitCode::from(OK);
            }
            match run::already_running(&context) {
                Ok(now) if now.is_empty() => {
                    run::clear_stale_record(&context);
                    eprintln!(
                        "rachna: the supervisor exited while resuming. Its log is at {}",
                        paths.runtime_dir().join("supervisor.log").display()
                    );
                    return ExitCode::from(FAILED);
                }
                Ok(_) => {}
                Err(error) => {
                    eprintln!("rachna: {error}");
                    return ExitCode::from(FAILED);
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(200));
        }

        let _ = std::fs::remove_file(&request);
        eprintln!(
            "rachna: the environment did not resume within {}s. Its console is \
             at {}",
            RESUME_BUDGET.as_secs(),
            paths.console_log().display()
        );
        ExitCode::from(FAILED)
    }

    /// How long `resume` waits for the supervisor to restore.
    ///
    /// `24` §4 measured 152-329 ms to snapshot a real guest; a restore is
    /// the same order, so this is generous rather than tuned.
    const RESUME_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);

    /// `rachna snapshots`.
    /// `rachna build` — build this project's package closure, host-side.
    ///
    /// # Why this is a command and not part of `start`
    ///
    /// A first build is a several-hundred-megabyte download. `00` §3.10c's
    /// principle is that a user is told what is about to happen rather than
    /// discovering it mid-launch, and the same reasoning applies: `start`
    /// warns that packages are missing and names this command, rather than
    /// quietly spending ten minutes on the network.
    ///
    /// # Why the host builds and not the guest
    ///
    /// `26` §6b measured `devenv shell` inside the real guest: devenv 2.4.0
    /// and nix 2.34.8 are both present and working, and it fails at its
    /// first step — locking `github:cachix/devenv` — because
    /// `substituters = mkForce []` and deny-by-default networking mean the
    /// guest can fetch nothing. That is `19` §3's rule working: a guest
    /// able to fetch its own packages escapes both the reproducibility
    /// contract and the network policy.
    pub(crate) fn build() -> ExitCode {
        let context = match context() {
            Ok(context) => context,
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };

        let (policy, exec) = match run::evaluate_both(&context) {
            Ok(both) => both,
            Err(error) => return report(&error),
        };

        // THE PIN, RESOLVED TO A STORE PATH.
        //
        // `context.nixpkgs` is the placeholder `<nixpkgs>` — honest about
        // being unfinished, and useless as a `-I` value: measured, the
        // build failed with
        //
        //   error: file 'nixpkgs' was not found in the Nix search path
        //
        // because `-I nixpkgs=<nixpkgs>` names nothing. `layout` owns the
        // full revision, and this fetches it. The fetch is itself a
        // download rather than a build, so it is subject to the same
        // "never compile" promise as everything else here.
        let pin = match nix(
            &[
                "eval".into(),
                "--raw".into(),
                format!("{}#path", rachna::layout::nixpkgs_flake_ref()).into(),
            ],
            &["NIX_PATH"],
        ) {
            Ok(output) if rachna::closure::usable_output(output.ok, &output.stdout) => {
                PathBuf::from(output.stdout.trim())
            }
            Ok(output) => {
                eprintln!(
                    "rachna: cannot resolve the pinned nixpkgs ({}):\n{}",
                    rachna::layout::nixpkgs_flake_ref(),
                    output.stderr.trim()
                );
                return ExitCode::from(FAILED);
            }
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };

        let plan = match rachna::closure::BuildPlan::for_spec(&exec, &pin) {
            Ok(plan) => plan,
            // `PlanError::Bare` is not a failure: it means the shared base
            // image is the right one, which is the common case.
            Err(why) => {
                println!("{why}");
                return ExitCode::from(OK);
            }
        };

        // ASKED FIRST, because `06` §27 promises "a download, never a
        // compile" and no flag can enforce it: `--max-jobs 0` refuses the
        // `buildEnv` wrapper, which is never cached because it is unique
        // to one package list (`26`, and the measured error is recorded in
        // `closure.rs`). So a dry run says what WOULD be compiled, and a
        // package that is not prebuilt is reported rather than silently
        // becoming a long wait.
        let dry = match nix(&plan.dry_run_args(), plan.cleared_env()) {
            Ok(output) => output,
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };
        let would_compile = rachna::closure::would_compile(&dry.stderr, plan.closure_key());
        if !would_compile.is_empty() {
            // Separate `eprintln!`s, not one continued string. A `\`
            // continuation in Rust keeps the NEXT line's indentation, so
            // the measured output was
            //
            //   …no prebuilt binary for this                  system…
            //
            // with eighteen spaces mid-sentence. However this is spelled,
            // the user reads the result.
            eprintln!("rachna: these packages have no prebuilt binary for this system,");
            eprintln!("so building them here would compile from source:");
            for name in &would_compile {
                eprintln!("  {name}");
            }
            eprintln!();
            eprintln!("Rachna fetches, it does not compile. Pick a package that is");
            eprintln!("cached for this system, or add a prebuilt one to your store.");
            return ExitCode::from(FAILED);
        }

        println!("building {} package(s)", exec.packages.len());
        let built = match nix(plan.args(), plan.cleared_env()) {
            Ok(output) if output.ok => output,
            Ok(output) => {
                eprintln!("rachna: the build failed:\n{}", output.stderr.trim());
                return ExitCode::from(FAILED);
            }
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };

        // SEVERAL paths, one per line, because the expression evaluates to
        // a LIST rather than a single `buildEnv` — which it has to, since a
        // Mac cannot build a Linux `buildEnv` (see `closure.rs`). The
        // merging happens inside the image, where it is just files.
        //
        // `-man` and `-doc` outputs are dropped here as well as in the
        // shell script: `nix build` prints every output of a multi-output
        // package, and a `-man` path on the guest's PATH would shadow
        // nothing but still bloat the image.
        let store_paths: Vec<&str> = built
            .stdout
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .filter(|line| !line.ends_with("-man") && !line.ends_with("-doc"))
            .collect();
        if store_paths.is_empty() {
            eprintln!("rachna: the build reported success but printed no store path");
            return ExitCode::from(FAILED);
        }
        let store_path = store_paths.join("\n");

        // RECORDED beside the image, because `nix build --print-out-paths`
        // is the only thing that knows this path and re-running the build
        // to ask again would defeat the caching this exists for.
        let dir = rachna::layout::project_guest_dir(
            &context.rachna_root,
            rachna::layout::GUEST_VERSION,
            rachna::boot::host_arch(),
            plan.closure_key(),
        );
        if let Err(error) = std::fs::create_dir_all(&dir) {
            eprintln!("rachna: cannot create {}: {error}", dir.display());
            return ExitCode::from(FAILED);
        }
        let record = rachna::closure::closure_record(&dir);
        if let Err(error) = std::fs::write(&record, format!("{store_path}\n")) {
            eprintln!("rachna: cannot write {}: {error}", record.display());
            return ExitCode::from(FAILED);
        }

        for path in &store_paths {
            println!("  package: {path}");
        }
        println!("  recorded: {}", record.display());
        // AND THEN THE IMAGE, because a closure on disk is not something a
        // project can run. `ci/build-guest.sh` assembles a bootable root
        // and now takes `RACHNA_CLOSURE` — so this hands it the path it
        // just built and the entrypoint to start.
        //
        // Shelling out to the script rather than reimplementing it: it
        // already carries every measured finding about what a bootable
        // image needs — the arch-specific kernel filename, ext4 rather
        // than busybox's ext2, the two virtiofs modules, the check that
        // every command the init calls exists. A second assembler would
        // be a second place for those to be forgotten.
        println!("assembling the guest image");
        let entrypoint = exec
            .entrypoints
            .iter()
            .find(|(name, _)| name == "dev")
            .or_else(|| exec.entrypoints.first())
            .map(|(_, command)| command.clone())
            .unwrap_or_default();

        // The script comes from `boot::builder_script`: the repo copy in a
        // source checkout, the EMBEDDED copy (materialised to a temp dir)
        // in an installed binary — whose CARGO_MANIFEST_DIR is a CI runner
        // path that does not exist on the user's machine, which is why this
        // used to fail with "a release binary cannot do this step yet".
        let script = match rachna::boot::builder_script() {
            Ok(script) => script,
            Err(error) => {
                eprintln!("rachna: cannot prepare the image builder: {error}");
                return ExitCode::from(FAILED);
            }
        };

        let mut builder = std::process::Command::new("bash");
        builder
            .arg(script.path())
            .arg(&dir)
            .arg(rachna::boot::host_arch());
        // The prebuilt agent the installer dropped in ~/.rachna/libexec, so
        // an installed binary does not have to cross-compile the agent from
        // a checkout it does not have.
        if let Some(agent) = script.prebuilt_agent(&context.rachna_root) {
            builder.env("RACHNA_GUEST_AGENT", agent);
        }
        let assembled = builder
            // Space-separated for the shell, which iterates them.
            .env("RACHNA_CLOSURE", store_paths.join(" "))
            .env("RACHNA_ENTRYPOINT", &entrypoint)
            // `environment.variables`, as `NAME=value` lines, PLUS one
            // placeholder line per declared `secrets` entry — the guest
            // gets `<NAME>=rachna-placeholder-<NAME>` (the env var keeps
            // the app's own name) and never the value (`00` §3.6; the
            // host-side substitution proxy is not built yet).
            //
            // Parsed and discarded until now, exactly as `entrypoints`
            // was: a project could declare `NODE_ENV = "development"` and
            // the guest never saw it. Measured — an entrypoint echoing
            // `$GREETING` printed an empty line.
            //
            // One string with newlines, which the shell writes to a file
            // the init sources. Not the process environment, because that
            // would mean a variable named like one of `build-guest.sh`'s
            // own (`ARCH`, `OUT`, `ROOT`) silently changing how the image
            // is assembled. The format itself is owned by `ExecSpec`.
            .env("RACHNA_VARIABLES", {
                let mut text = exec.variables_file_text();
                for line in rachna::credential::placeholder_env_lines(&policy) {
                    text.push_str(&line);
                    text.push('\n');
                }
                text
            })
            .env("RACHNA_CLOSURE_KEY", plan.closure_key())
            .status();
        match assembled {
            Ok(status) if status.success() => {}
            Ok(status) => {
                eprintln!("rachna: the image build failed ({status})");
                return ExitCode::from(FAILED);
            }
            Err(error) => {
                eprintln!("rachna: cannot run {}: {error}", script.path().display());
                return ExitCode::from(FAILED);
            }
        }

        println!();
        println!("  image: {}", dir.display());
        if entrypoint.is_empty() {
            println!("  no entrypoint declared — `rachna start` boots a shell");
        } else {
            println!("  entrypoint: {entrypoint}");
        }
        println!();
        println!("`rachna start` now boots THIS image, with your packages.");
        ExitCode::from(OK)
    }

    /// Runs `nix` with the given arguments and cleared environment.
    ///
    /// One helper rather than two call sites spawning it, because the
    /// cleared environment is security-relevant: `23` §2 found `NIX_PATH`
    /// load-bearing, and a second spawn site is how one of them comes to
    /// forget.
    fn nix(args: &[std::ffi::OsString], cleared: &[&str]) -> Result<NixOutput, String> {
        let mut command = std::process::Command::new("nix");
        command.args(args);
        for name in cleared {
            command.env_remove(name);
        }
        let output = command
            .output()
            .map_err(|error| format!("could not run `nix`: {error}"))?;
        Ok(NixOutput {
            ok: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    /// What a `nix` invocation produced.
    struct NixOutput {
        ok: bool,
        stdout: String,
        stderr: String,
    }

    pub(crate) fn snapshots() -> ExitCode {
        let context = match context() {
            Ok(context) => context,
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };
        let paths = context.paths();
        let found = rachna::snapshots::list(&paths);

        // WHICH ONE IS RESUMABLE. `02` §6.11: only the process that saved a
        // snapshot can restore it, so a listing that did not say which is
        // held would offer resumes that cannot work. A running supervisor
        // holds whatever it last saved — read from the suspend marker it
        // leaves beside the snapshot.
        let held = if rachna::supervise::is_running_project(&paths) {
            rachna::snapshots::held_by_supervisor(&paths)
        } else {
            None
        };

        print!("{}", rachna::snapshots::render(&found, held.as_ref()));
        ExitCode::from(OK)
    }

    /// Validates a snapshot name, or explains why it cannot be one.
    ///
    /// Returns the exit code to use on failure, so a caller can `return` it
    /// — the alternative is every call site repeating the same eprintln.
    fn resolve_name(name: Option<&str>) -> Result<rachna::snapshots::SnapshotName, ExitCode> {
        match name {
            None => Ok(rachna::snapshots::SnapshotName::default_name()),
            Some(typed) => rachna::snapshots::SnapshotName::new(typed).map_err(|error| {
                eprintln!("rachna: {error}");
                ExitCode::from(REFUSED)
            }),
        }
    }

    /// How long `suspend` waits for the memory to be written.
    ///
    /// `24` §4 measured 152-329 ms to snapshot a real guest and `16` §4
    /// measured 2735 ms with Postgres and Node running, so this is that
    /// with room for a guest that has touched much more memory.
    const SUSPEND_BUDGET: std::time::Duration = std::time::Duration::from_secs(120);

    /// `rachna stop`.
    pub(crate) fn stop() -> ExitCode {
        let context = match context() {
            Ok(context) => context,
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };
        // Same tamper check as start: stopping is the other moment the
        // guest's writes to `.git` become visible to the host.
        lock_check(&context);
        match run::stop(&context) {
            Ok(report) if report.is_clean() => {
                println!("{report}");
                ExitCode::from(OK)
            }
            Ok(report) => {
                eprintln!("{report}");
                ExitCode::from(FAILED)
            }
            Err(error) => {
                eprintln!("rachna: {error}");
                ExitCode::from(FAILED)
            }
        }
    }

    /// `rachna status`.
    pub(crate) fn status() -> ExitCode {
        let context = match context() {
            Ok(context) => context,
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };

        let running = match run::already_running(&context) {
            Ok(running) => running,
            Err(error) => {
                eprintln!("rachna: {error}");
                return ExitCode::from(FAILED);
            }
        };
        let paths = context.paths();
        let held = rachna::snapshots::held_by_supervisor(&paths);

        if running.is_empty() {
            println!("stopped");
        } else if let Some(name) = &held {
            // SUSPENDED is not STOPPED, and saying "stopped" for a project
            // whose memory is parked on disk is the misleading half: the
            // user types `status` to find out what is going on (`00` §5.2),
            // and a suspended environment is the state most likely to have
            // been forgotten about.
            println!("suspended as `{name}`");
            println!("  resume it with: rachna resume {name}");
        } else {
            println!("running:");
            for process in &running.processes {
                println!("  {} (pid {})", process.role, process.pid);
            }
        }

        // Snapshots on disk, whether or not anything is running. A parked
        // environment nobody can see is one that costs disk and surprises
        // the user later.
        let snapshots = rachna::snapshots::list(&paths);
        if !snapshots.is_empty() {
            println!(
                "snapshots: {} ({})",
                snapshots.len(),
                snapshots
                    .iter()
                    .map(|s| s.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }

        // A rachna.nix edited while the environment was running: the
        // supervisor detected it and recorded the verdict here. DETECTION
        // only — nothing was applied without a restart.
        if !running.is_empty() {
            if let Ok(note) = std::fs::read_to_string(paths.config_changed()) {
                println!("  ⚠ {note}");
            }
        }

        println!("project:  {}", context.project.as_str());
        println!("state:    {}", paths.root().display());

        // What this host can enforce, which `01` §2.6 says must be reported
        // rather than assumed — and `resources.rs` says must be stated when
        // a declared limit is advisory.
        if let Ok(policy) = run::evaluate(&context) {
            print!(
                "{}",
                rachna::summary::AccessSummary::new(policy.tier, policy.profile, &policy.grants)
            );
            for advisory in rachna::resources::Resources::advisory_on(backend_capabilities()) {
                println!("  ⚠ {advisory}");
            }
        }
        if !context.tap.can_create_tap() {
            println!("  ⚠ host-mediated networking is unavailable on this host");
        }
        ExitCode::from(OK)
    }

    /// One keypress, with no Enter.
    ///
    /// **Anything unrecognised aborts** — `summary::Answer::from_key`
    /// decides, and a stray byte must never accept a cloned config's
    /// permissions.
    ///
    /// # Why raw mode rather than `read_line`
    ///
    /// `00` §3.10c promises **a keypress**: *"pressing `a` is the same
    /// decision"* as running the command again, and that is only true if
    /// `a` alone decides. With `read_line` the user types `a` and then
    /// waits — found by driving the real binary under a pty, where a lone
    /// `a` produced no response at all. A gate that appears to hang is a
    /// gate people kill and work around.
    ///
    /// The terminal settings are restored on **every** path, including the
    /// error ones. A process that exits leaving a terminal in raw mode
    /// leaves the user's shell with no echo and no line editing, which
    /// looks like it broke their terminal rather than refused a start.
    ///
    /// Not a TTY, or the attributes cannot be read? Fall back to a line.
    /// `start` already refuses before prompting when stdin is not
    /// interactive, so this covers the odd case of a TTY that will not go
    /// raw rather than the pipeline.
    fn read_answer() -> Answer {
        use std::io::{Read, Write};
        // Flush, or the prompt sits in a buffer while we wait for input the
        // user does not know we want.
        let _ = std::io::stdout().flush();

        let stdin = std::io::stdin();
        let Ok(saved) = rustix::termios::tcgetattr(&stdin) else {
            return read_answer_line();
        };
        let mut raw = saved.clone();
        raw.make_raw();
        if rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &raw).is_err()
        {
            return read_answer_line();
        }

        let mut byte = [0_u8; 1];
        let read = std::io::stdin().read(&mut byte);
        // BEFORE interpreting the key: the restore must not depend on what
        // was typed, or an unexpected byte leaves the terminal raw.
        let _ = rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &saved);
        // Raw mode suppresses the echo of the newline the user's keypress
        // would normally produce, so the next line we print would start in
        // the prompt's column.
        println!();

        // The DECISION is `summary::answer_from_read`, which is pure and
        // tested. It used to be this `match`, and a mutant deleting its
        // `Ok(1)` arm — making every keypress abort — survived the whole
        // suite: a gate that always refuses looks safe while blocking every
        // start, with nothing in the output to explain it.
        rachna::summary::answer_from_read(read.ok(), byte[0])
    }

    /// A whole line, for a terminal that will not go raw.
    fn read_answer_line() -> Answer {
        use std::io::BufRead;
        let mut line = String::new();
        if std::io::stdin().lock().read_line(&mut line).is_err() {
            return Answer::Abort;
        }
        line.trim()
            .chars()
            .next()
            .map_or(Answer::Abort, Answer::from_key)
    }

    /// Prints a start failure and picks its exit code.
    fn report(error: &StartError) -> ExitCode {
        eprintln!("rachna: {error}");
        match error {
            // The config says something this host cannot do, or says
            // something wrong. Both are refusals rather than crashes.
            StartError::Unenforceable(_) | StartError::Config { .. } => ExitCode::from(REFUSED),
            StartError::NoConfig { .. }
            | StartError::Evaluation { .. }
            | StartError::Store { .. }
            | StartError::Supervise(_) => ExitCode::from(FAILED),
        }
    }

    /// Now, in epoch milliseconds.
    fn now_millis() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
            .unwrap_or(0)
    }

    /// Re-exported so `start` can name the type in its own error path.
    #[allow(unused_imports, reason = "used by the match above")]
    use supervise as _;

    #[cfg(test)]
    mod tests {
        #[test]
        fn the_retry_window_covers_the_agent_connect_budget() {
            // `Guest::connect_port` retries for 30s, so a shorter exec
            // window would give up while the connect is still in flight
            // (measured on a cold boot). The `+` mutant flips the deadline
            // into the past; this pins both.
            let now = std::time::Instant::now();
            assert!(retry_deadline(now) > now, "deadline must be in the future");
            assert!(
                RETRY_WINDOW >= std::time::Duration::from_secs(30),
                "retry window {RETRY_WINDOW:?} must cover the 30s connect budget"
            );
        }

        use super::*;

        // `main.rs` HAD NO UNIT TESTS, and mutation testing found ~68
        // survivors here as a result — every one a condition the suite
        // cannot distinguish when flipped.
        //
        // Most of this module does I/O: it spawns VMs, prints, and returns
        // `ExitCode`. But not all of it. `project_slug`, `path_hash` and
        // `now_millis` are pure, and the only reason their mutants survived
        // is that nothing called them from a test. "Hard to test" was doing
        // the work of "impossible", and these three were neither.

        #[test]
        fn a_project_slug_is_a_safe_single_path_component() {
            // It names a directory under `~/.rachna`, so anything that is
            // not alphanumeric, `-` or `_` must not survive into it —
            // `ProjectId` refuses the rest, and refusing a directory whose
            // name the user did not choose would be a poor trade.
            // The shape is `<safe-name>-<hash>`, so the name is a PREFIX
            // rather than the whole string — the hash suffix is what keeps
            // two checkouts of the same project apart.
            assert!(project_slug(Path::new("/x/todo-api")).starts_with("todo-api-"));
            assert!(project_slug(Path::new("/x/my project")).starts_with("my-project-"));
            assert!(project_slug(Path::new("/x/a.b/")).starts_with("a-b-"));
            assert!(project_slug(Path::new("/x/wörk")).starts_with("w-rk-"));

            // A path with no final component still yields something usable,
            // because the alternative is a directory called "".
            assert!(project_slug(Path::new("/")).starts_with("project-"));

            // UNDERSCORE SURVIVES AS UNDERSCORE, and hyphen as hyphen.
            // Both are in the safe set, and a mutant turning the `||`
            // between them into `&&` is invisible for `-` (not `_`, so it
            // maps to `-` either way) while mapping `_` to `-`. Only an
            // input containing `_` tells the two apart — which is why
            // every other case above left that mutant alive.
            assert!(project_slug(Path::new("/x/my_app")).starts_with("my_app-"));
            assert!(project_slug(Path::new("/x/a-b_c")).starts_with("a-b_c-"));

            // SAME NAME, DIFFERENT PATH, DIFFERENT SLUG. This is the
            // property the hash exists for: `08` §4.1 wants two checkouts
            // of one project to keep separate state.
            assert_ne!(
                project_slug(Path::new("/Users/one/todo-api")),
                project_slug(Path::new("/Users/two/todo-api")),
                "two checkouts share a state directory"
            );

            // And every character of every result is in the safe set —
            // asserted as a PROPERTY, so a future change to the mapping
            // cannot quietly widen it.
            for raw in ["/x/a b", "/x/../y", "/x/!@#", "/x/tab\there"] {
                let slug = project_slug(Path::new(raw));
                assert!(
                    slug.chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
                    "{raw:?} produced {slug:?}, which is not a safe component"
                );
            }
        }

        #[test]
        fn the_path_hash_distinguishes_paths_and_is_stable() {
            // THE property that matters: two checkouts of the same project
            // must not share state, so different paths must hash
            // differently. A hash returning a constant would collapse them
            // into one directory — which is what the surviving mutants did.
            let a = path_hash(Path::new("/Users/one/todo-api"));
            let b = path_hash(Path::new("/Users/two/todo-api"));
            assert_ne!(a, b, "two checkouts hashed the same");

            // Stable across calls, because the directory name must not move
            // between runs.
            assert_eq!(a, path_hash(Path::new("/Users/one/todo-api")));

            // FNV-1a's offset basis, so an empty input is not zero — a
            // mutant replacing the loop body would give 0x811c9dc5 for
            // everything, and this pins the distinction.
            assert_eq!(path_hash(Path::new("")), 0x811c_9dc5);
            assert_ne!(path_hash(Path::new("a")), 0x811c_9dc5);

            // One byte apart must not collide, which is the weakest thing a
            // hash has to do and the thing an arithmetic mutant breaks.
            assert_ne!(path_hash(Path::new("/a/b")), path_hash(Path::new("/a/c")));
        }

        #[test]
        fn now_millis_is_a_plausible_wall_clock() {
            // Three mutants replaced this with 0, 1 and -1. Each is caught
            // by a bound rather than by a literal: the audit trail orders
            // events by this value, so a constant makes every entry
            // simultaneous.
            let now = now_millis();
            // 2020-01-01 in millis — any real clock is past it.
            assert!(now > 1_577_836_800_000, "now_millis returned {now}");
            // And monotonic across two calls, allowing equality because a
            // fast machine can read the same millisecond twice.
            assert!(now_millis() >= now, "time went backwards");
        }
    }
}
