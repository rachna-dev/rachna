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
    match command {
        Command::Version => {
            println!("rachna {}", rachna::version());
            ExitCode::from(OK)
        }
        Command::Help => {
            print!("{}", rachna::cli::help());
            ExitCode::from(OK)
        }
        Command::Init { template } => commands::init(template.as_deref()),
        Command::Start { supervise } => commands::start(supervise),
        Command::Stop => commands::stop(),
        Command::Suspend { name } => commands::suspend(name.as_deref()),
        Command::Resume { name } => commands::resume(name.as_deref()),
        Command::Snapshots => commands::snapshots(),
        Command::Status { all } => commands::status(all),
        Command::Exec { command } => commands::exec(&command),
        Command::Run { name } => commands::run(&name),
        Command::Completions { shell } => commands::completions(&shell),
        Command::Logs { follow } => commands::logs(follow),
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
    /// The policy could not be enforced, or the config is wrong.
    ///
    /// Distinct from a usage error: `21` §3.3 makes exit codes an API, and a
    /// script needs to tell "you asked wrongly" from "the policy refused".
    const REFUSED: u8 = 77;
    /// Something failed while trying.
    const FAILED: u8 = 74;
    /// A usage error — the top-level `USAGE`, re-exported here so the
    /// commands module shares the one definition with `main`.
    const USAGE: u8 = super::USAGE;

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
    pub(crate) fn init(template: Option<&str>) -> ExitCode {
        let Ok(context) = context() else {
            eprintln!("rachna: cannot determine this project");
            return ExitCode::from(FAILED);
        };
        let file = context.config_file();
        if file.exists() {
            eprintln!("rachna: {} already exists", file.display());
            return ExitCode::from(REFUSED);
        }
        // `--template <name>` copies a bundled example (examples/ in the repo,
        // embedded at compile time) into the project directory — the whole
        // directory, so `--template node-postgres` also lands server.js and
        // start.sh, not just rachna.nix.
        if let Some(name) = template {
            let Some(files) = rachna::cli::bundled_example(name) else {
                eprintln!(
                    "rachna: unknown template {name:?} — bundled examples: {}",
                    rachna::cli::EXAMPLE_NAMES.join(", ")
                );
                return ExitCode::from(USAGE);
            };
            for (name, _) in files {
                if context.project_dir.join(name).exists() {
                    eprintln!(
                        "rachna: {} already exists — refusing to overwrite it",
                        context.project_dir.join(name).display()
                    );
                    return ExitCode::from(REFUSED);
                }
            }
            for (name, contents) in files {
                if let Err(error) = std::fs::write(context.project_dir.join(name), contents) {
                    eprintln!("rachna: cannot write {}: {error}", name);
                    return ExitCode::from(FAILED);
                }
            }
            println!(
                "wrote the `{name}` example: {} files in {}",
                files.len(),
                context.project_dir.display()
            );
            println!("edit rachna.nix, then: rachna start");
            return ExitCode::from(OK);
        }
        // The default must BOOT on a stock machine, no root. `allowlist`
        // used to be unenforceable on a stock Mac (the data-path broker
        // needs /dev/bpf, root-only) and Rachna refused to start with a
        // policy it cannot enforce. Proxy mode fixed that: the guest gets
        // no network device and only the enforcing CONNECT proxy, on macOS
        // AND Linux — so the default ships `tier = "allowlist"` with just
        // the nix cache, which is exactly what package installs need.
        // There is no `rachna build`: declared packages install INSIDE the
        // guest at boot, via the guest's own nix through that proxy.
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
            "  # e.g. [ \"devenv\" \"git\" \"ripgrep\" \"fzf\" ] — installed INSIDE\n",
            "  # the guest at boot by its own nix (via the proxy below).\n",
            "  environment.packages = [ ];\n",
            "\n",
            "  # What it is ALLOWED to do. `none` = no network device at all\n",
            "  # (deny-by-default is structural). `allowlist` enforces the list\n",
            "  # below per connection, host-side, on macOS AND Linux: the guest\n",
            "  # gets no network device at all and reaches the network only\n",
            "  # through a CONNECT proxy rachna runs — no root needed.\n",
            "  tier = \"allowlist\";\n",
            "  profile = \"development\";\n",
            "  # The Nix binary cache, so `nix` inside the guest can fetch\n",
            "  # packages. Delete or extend this list to change what is allowed.\n",
            "  network.allow = [ \"cache.nixos.org:443\" ];\n",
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
        let socket = context.paths().supervisor_socket();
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
            // Stderr is BUFFERED until the attempt is known final: the
            // supervisor's "not connected" note arrives as a stderr frame
            // immediately before the 125 the loop retries, and printing it
            // eagerly made a successful retry look like a failure (measured
            // on the real guest: note printed, then the exec succeeded).
            // Pending stderr flushes before any stdout so real streams keep
            // their ordering, and at the end unless the attempt is retried.
            let mut pending: Vec<u8> = Vec::new();
            let mut not_connected = false;
            let result = rachna::remote::exec(&mut conn, command, &mut |kind, bytes| match kind {
                rachna::protocol::Kind::Stdout => {
                    if !pending.is_empty() {
                        let _ = err.write_all(&pending);
                        pending.clear();
                    }
                    let _ = out.write_all(bytes);
                    let _ = out.flush();
                }
                rachna::protocol::Kind::Stderr => {
                    if bytes.windows(13).any(|w| w == b"not connected") {
                        not_connected = true;
                    }
                    pending.extend_from_slice(bytes);
                }
                _ => {}
            });
            if not_connected && matches!(result, Ok(125)) && std::time::Instant::now() < deadline {
                // Retried: the buffered note is dropped, not printed.
                std::thread::sleep(std::time::Duration::from_secs(1));
                continue;
            }
            if !pending.is_empty() {
                let _ = err.write_all(&pending);
                let _ = err.flush();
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

        let socket = context.paths().supervisor_socket();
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
            // Same buffered-stderr rule as `exec_line`: the retry note must
            // not print when the retry succeeds, but must print on a final
            // failure. Flushed before any stdout to keep stream ordering.
            let mut pending: Vec<u8> = Vec::new();
            let mut not_connected = false;
            let result =
                rachna::remote::shell(&mut conn, std::io::stdin(), &mut |kind, bytes| match kind {
                    rachna::protocol::Kind::Stdout => {
                        if !pending.is_empty() {
                            let _ = err.write_all(&pending);
                            pending.clear();
                        }
                        let _ = out.write_all(bytes);
                        let _ = out.flush();
                    }
                    rachna::protocol::Kind::Stderr => {
                        if bytes.windows(13).any(|w| w == b"not connected") {
                            not_connected = true;
                        }
                        pending.extend_from_slice(bytes);
                    }
                    _ => {}
                });
            if not_connected && matches!(result, Ok(125)) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_secs(1));
                continue;
            }
            if !pending.is_empty() {
                let _ = err.write_all(&pending);
                let _ = err.flush();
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
    pub(crate) fn start(supervise: bool) -> ExitCode {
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
        // Recorded so `status --all` can name the project behind a state
        // directory — the state file itself stores only role+pid by design.
        // Best-effort: a failure here must not block a start.
        let canonical = context
            .project_dir
            .canonicalize()
            .unwrap_or_else(|_| context.project_dir.clone());
        let source_file = context.paths().source_file();
        if let Some(parent) = source_file.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(error) = std::fs::write(&source_file, format!("{}\n", canonical.display())) {
            eprintln!("rachna: note — cannot record the project path for `status --all`: {error}");
        }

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
            if !context.interactive {
                // No terminal, so no keypress to wait for: a pipeline or CI
                // run accepts AFTER the summary printed above (it is
                // unconditional), and says that it did. At a terminal this
                // branch is unreachable — the keypress is the only way
                // through there (`00` §3.10c: no flag that works
                // interactively), so a cloned repo's permissions can never
                // be accepted in the same breath as starting it.
                //
                // This also covers the SNAPSHOT divergence on resume:
                // `run::accept` records approval of the grant set, and the
                // resume gate asks when a snapshot was taken under
                // different grants — a non-TTY run answers both here.
                println!(
                    "  not a terminal — accepting (CI/pipeline); at a terminal this waits for `a`"
                );
                if let Err(error) = run::accept(&context, &policy, now_millis()) {
                    return report(&error);
                }
                return launch_or_supervise(&context, &policy, &exec, supervise, gate.proxy);
            }
            print!("{prompt}");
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
        launch_or_supervise(&context, &policy, &exec, supervise, gate.proxy)
    }

    /// Either holds the guest or spawns something that does.
    ///
    /// One function rather than the same three lines at each exit from the
    /// gate: `start` leaves the gate by two paths now (a keypress at a
    /// terminal, auto-accept without one), and duplicating the routing is
    /// how one of them comes to skip the supervisor.
    fn launch_or_supervise(
        context: &run::Context,
        policy: &rachna::decide::Policy,
        exec: &rachna::exec::ExecSpec,
        supervise: bool,
        proxy: bool,
    ) -> ExitCode {
        // The image check runs in the parent before any fork so a missing
        // image is reported on the terminal, not buried in supervisor.log.
        #[cfg(target_os = "macos")]
        if !supervise {
            if let Err(error) = run::ensure_image(context, policy, exec) {
                return report(&error);
            }
        }

        // On Linux there is nothing to detach from — `supervise.rs` spawns
        // `cloud-hypervisor` as its own process, which already outlives the
        // CLI — so the flag only matters on macOS.
        #[cfg(target_os = "macos")]
        if !supervise {
            let code = spawn_supervisor(context);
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
        let _ = supervise;
        launch_approved(context, policy, exec, proxy)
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
        proxy: bool,
    ) -> ExitCode {
        use rachna::backend::macos_vm::Guest;
        use rachna::boot::{launch_for, provision_root, provision_state};

        // `ensure_image` is now just `Image::find`: there is ONE guest image,
        // and `environment.packages` are installed INSIDE the guest at boot
        // (cmdline `rachna.packages=…`), so no host-side build ever happens
        // and no nix is needed on the host.
        let image = match run::ensure_image(context, policy, exec) {
            Ok(image) => image,
            Err(error) => return report(&error),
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

        let env_file_text = exec.variables_file_text();
        let mut plan = launch_for(
            policy,
            &image,
            &paths,
            &context.project_dir,
            &context.home,
            rachna::boot::Volumes { root, state },
            &rachna::boot::Boot {
                proxy,
                packages: &exec.packages,
                env_file: Some(&env_file_text),
            },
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

        // THE PROXY LISTENER, before the guest starts. Proxy mode has NO
        // network device, so this vsock listener is the guest's only route
        // to the outside — every connection lands in `proxy::serve`, which
        // enforces the allowlist per CONNECT. Set before start so a guest
        // that connects during boot is never refused for a missing listener.
        if plan.proxy {
            if let Err(error) = guest.attach_proxy_listener(policy) {
                eprintln!("rachna: cannot attach the proxy listener: {error}");
                return ExitCode::from(FAILED);
            }
        }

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
        let api_socket = paths.supervisor_socket();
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
        // Waits for the guest to say it is up, rather than printing
        // "started" the moment the hypervisor returns. `02` §6.3 measured a
        // VM reporting Running with a guest that had produced nothing, so
        // the console is the only honest evidence.
        //
        // A RESUMED guest is skipped: its services came back with its
        // memory and it will never print the boot marker again, so waiting
        // for one would time out on a working environment.
        //
        // THIS COMES BEFORE the agent/shell connects below: each connect
        // retries for 30s from when it is CALLED, and on an image whose boot
        // does real work first (the in-guest nix walk measured the vsock
        // modules loading at 58s), the agent binds only around
        // RACHNA-READY — a connect started at VM-start gives up at t=30s
        // and `exec` then reports "agent not connected" on a healthy guest
        // (measured on the Mac with the rebuilt image).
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

        // Ready markers: `start` reports success only once these are up, so
        // the first `exec`/attach after "started" does not race the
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
                            // The pre-suspend vsock connections died with the
                            // pause: the fds in the agent/shell slots are
                            // stale, and exec through them exits 125 (measured
                            // on the Mac: suspend → resume → exec). Reconnect
                            // both channels now the guest is running again.
                            if let Err(error) =
                                guest.connect_agent().and_then(|()| guest.connect_shell())
                            {
                                eprintln!(
                                    "rachna: resumed, but the guest channels did not \
                                     reconnect: {error} — `exec` may not work until the \
                                     next restart"
                                );
                            }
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
            // Only a TERMINAL state exits the supervisor. Paused/Transitioning
            // must NOT: right after `resume`, VZ's start() is asynchronous and
            // the state still reads Paused/Transitioning for a moment — exiting
            // there killed the supervisor, and the next `exec` said "nothing is
            // running" for a VM that was in fact coming back (measured on the
            // Mac with a CLI-level suspend→resume→exec).
            if matches!(
                state,
                rachna::backend::macos_vm::VmState::Stopped
                    | rachna::backend::macos_vm::VmState::Failed
            ) {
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
    /// `02` §6.11 makes a held supervisor the price of resume. Used by both
    /// hold loops (macOS in-process, Linux supervising CH).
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
    fn spawn_supervisor(context: &run::Context) -> ExitCode {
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

        // The supervisor runs the same gate (a supervisor must not be a way
        // around it). Its stdin is null, so it takes the non-TTY path and
        // re-accepts after printing the summary — re-checking a decision
        // the parent already recorded, not making a new one. (The old
        // `--accept` forwarding existed because the non-TTY path USED to
        // refuse; it auto-accepts now.)
        let mut spawn = std::process::Command::new(&binary);
        spawn.arg("start").arg(SUPERVISE_FLAG);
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
                let api = paths.supervisor_socket();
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
        context: &run::Context,
        policy: &rachna::decide::Policy,
        exec: &rachna::exec::ExecSpec,
        proxy: bool,
    ) -> ExitCode {
        use rachna::boot::{launch_for, provision_root, provision_state};

        let image = match run::ensure_image(context, policy, exec) {
            Ok(image) => image,
            Err(error) => return report(&error),
        };
        let paths = context.paths();
        let root = match provision_root(&image, &paths) {
            Ok(root) => root,
            Err(error) => {
                eprintln!("rachna: {error}");
                return ExitCode::from(FAILED);
            }
        };
        let state = match provision_state(policy, &paths) {
            Ok(state) => state,
            Err(error) => {
                eprintln!("rachna: {error}");
                return ExitCode::from(FAILED);
            }
        };
        let env_file_text = exec.variables_file_text();
        let mut plan = launch_for(
            policy,
            &image,
            &paths,
            &context.project_dir,
            &context.home,
            rachna::boot::Volumes { root, state },
            &rachna::boot::Boot {
                proxy,
                packages: &exec.packages,
                env_file: Some(&env_file_text),
            },
        );
        // `launch_for` writes `console=hvc0` because that is what VZ needs; on
        // CH the measured-working combination is `--serial file=` with
        // `console=ttyS0` (`04` §4.2, `05` §4.3 — the hvc0 variant produces
        // zero output), so the Linux path rewrites the console device.
        plan.cmdline = plan.cmdline.replace("console=hvc0", "console=ttyS0");

        // Same pre-mount checks as macOS: the shim dir must exist to have an
        // inode, the .git manifest is verified, and every share is checked
        // against the exclusion set — refuse rather than half-protect.
        if let Err(error) = std::fs::create_dir_all(paths.shim_dir()) {
            eprintln!(
                "rachna: cannot create {}: {error}",
                paths.shim_dir().display()
            );
            return ExitCode::from(FAILED);
        }
        lock_check(context);
        let exclusions = paths.exclusions(&context.project_dir);
        for share in &plan.shares {
            match rachna::exclusion::verify(&exclusions, &share.host_path) {
                Ok(verdict) => {
                    for advisory in verdict.advisories() {
                        eprintln!("rachna: note — {advisory}");
                    }
                    let fatal = verdict.fatal_refusals();
                    if !fatal.is_empty() {
                        eprintln!(
                            "rachna: refusing to share {} — the guest would reach \
                             something no gate can make safe:",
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
        for share in &plan.shares {
            eprintln!(
                "rachna: sharing {} as `{}`",
                share.host_path.display(),
                share.tag
            );
        }

        // THE VSOCK BRIDGE (Linux/CH): the plan always carries a vsock UDS.
        // In proxy mode the guest's only route out is its bridge to host
        // port 41080, which CH dials onto `<uds>_41080` — accept there and
        // relay to the iron-proxy gateway, which owns the allowlist decision.
        // The runtime dir must exist BEFORE the listener binds into it:
        // `supervise::start` creates it later, and measured on the minipc,
        // binding `<runtime>/vsock.sock_41080` first failed with ENOENT and
        // the whole start aborted after the gateway had already spawned.
        if let Err(error) = std::fs::create_dir_all(paths.runtime_dir()) {
            eprintln!(
                "rachna: cannot create {}: {error}",
                paths.runtime_dir().display()
            );
            return ExitCode::from(FAILED);
        }
        // So must the snapshots dir: it is in CH's LANDLOCK rules (vm.snapshot
        // writes there while paused), and CH validates every rule path at
        // startup — a missing one is a fatal LandlockPathDoesNotExist and the
        // guest never boots (measured on the minipc).
        if let Err(error) = std::fs::create_dir_all(paths.snapshot_dir()) {
            eprintln!(
                "rachna: cannot create {}: {error}",
                paths.snapshot_dir().display()
            );
            return ExitCode::from(FAILED);
        }
        let uds = match plan.vsock_uds.clone() {
            Some(uds) => uds,
            // `launch_for` always sets it; if that invariant ever breaks,
            // refuse rather than run a guest with no vsock bridge.
            None => {
                eprintln!("rachna: launch plan has no vsock socket; refusing to start unbridged");
                return ExitCode::from(FAILED);
            }
        };
        if plan.proxy {
            let gateway = match rachna::ironproxy::spawn_gateway(policy) {
                Ok(gateway) => gateway,
                Err(error) => {
                    eprintln!("rachna: {error}; refusing to start unenforced");
                    return ExitCode::from(REFUSED);
                }
            };
            let listener =
                match rachna::vsock::guest_listener(&uds, rachna::proxy::PROXY_VSOCK_PORT) {
                    Ok(listener) => listener,
                    Err(error) => {
                        eprintln!("rachna: cannot listen for the guest proxy: {error}");
                        return ExitCode::from(FAILED);
                    }
                };
            let _ = std::thread::Builder::new()
                .name("rachna-vsock-proxy".to_owned())
                .spawn(move || {
                    for stream in listener.incoming() {
                        let Ok(stream) = stream else { continue };
                        let addr = gateway.addr();
                        std::thread::spawn(move || {
                            let _ = rachna::vsock::relay_to_tcp(stream, addr);
                        });
                    }
                });
        }

        // THE NETWORK BROKER: when the tier permits network, the plan carries
        // the host end of the tap fd pair; the broker enforces per frame.
        if let Some(net) = &plan.network {
            let host = match net.host_fd.try_clone() {
                Ok(fd) => std::fs::File::from(fd),
                Err(_) => {
                    eprintln!("rachna: cannot dup the network fd; refusing to start unenforced");
                    return ExitCode::from(FAILED);
                }
            };
            let ip = rachna::net::broker::wan_ip().unwrap_or(std::net::Ipv4Addr::LOCALHOST);
            let policy = policy.clone();
            let _ = std::thread::Builder::new()
                .name("rachna-net-broker".to_owned())
                .spawn(move || {
                    let _ = rachna::net::broker::run(host, None, policy, ip);
                });
        }

        // virtiofsd per share, then CH — the plan's ordering invariant is
        // asserted in `StartPlan::is_correctly_ordered`. `shares_for` leaves
        // `Share.socket` empty ("the socket is Linux's business"), so the
        // Linux path fills it here: CH's `--fs socket=` and virtiofsd's
        // `--socket` must name the SAME path, or CH dies with
        // `ParseFsSockMissing` (measured on the minipc).
        for share in &mut plan.shares {
            share.socket = paths.share_socket(&share.tag);
        }
        let share_specs: Vec<(std::path::PathBuf, Vec<std::ffi::OsString>)> = plan
            .shares
            .iter()
            .map(|share| {
                let args = rachna::backend::linux::virtiofsd_args(&share.socket, &share.host_path);
                (share.socket.clone(), args)
            })
            .collect();
        let start_plan = rachna::supervise::StartPlan::new(plan.args(), share_specs);
        assert!(start_plan.is_correctly_ordered());
        let (running, mut children) =
            match rachna::supervise::start(&start_plan, &paths.runtime_dir()) {
                Ok(started) => started,
                Err(error) => {
                    eprintln!("rachna: cannot start the guest: {error}");
                    return ExitCode::from(FAILED);
                }
            };
        let _ = std::fs::write(rachna::supervise::state_file(&paths), running.to_text());

        // THE API SOCKET on Linux: agent (42424) and shell (42425) channels
        // are host→guest vsock connects through the CH UDS, wrapped in the
        // same lazy-fd closures `serve_api` takes on macOS.
        let api_socket = paths.supervisor_socket();
        let agent_uds = uds.clone();
        let agent_fd: std::sync::Arc<dyn Fn() -> Option<std::os::unix::io::OwnedFd> + Send + Sync> =
            std::sync::Arc::new(move || {
                rachna::vsock::connect(&agent_uds, rachna::agent::AGENT_VSOCK_PORT).ok()
            });
        let shell_uds = uds.clone();
        let shell_fd: std::sync::Arc<dyn Fn() -> Option<std::os::unix::io::OwnedFd> + Send + Sync> =
            std::sync::Arc::new(move || {
                rachna::vsock::connect(&shell_uds, rachna::agent::SHELL_VSOCK_PORT).ok()
            });
        let _ = std::thread::Builder::new()
            .name("rachna-api".to_owned())
            .spawn(move || {
                if let Err(error) = rachna::supervise::serve_api(&api_socket, agent_fd, shell_fd) {
                    eprintln!(
                        "rachna: the api socket on {} failed: {error}",
                        api_socket.display()
                    );
                }
            });

        // PORT FORWARDING: same as macOS, but the guest side is a vsock
        // connect to FORWARD_VSOCK_BASE + guest_port instead of a VZ call.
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
        {
            let uds = uds.clone();
            std::thread::spawn(move || {
                while let Ok((port, reply)) = forward_rx.recv() {
                    let fd =
                        rachna::vsock::connect(&uds, rachna::agent::FORWARD_VSOCK_BASE + port).ok();
                    let _ = reply.send(fd);
                }
            });
        }

        // Wait for the guest's own ready marker on the serial console — a VM
        // reporting "running" has produced nothing yet (`02` §6.3).
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(180);
        let up = loop {
            if let Ok(log) = std::fs::read_to_string(paths.console_log()) {
                if log.contains("RACHNA-READY") {
                    break true;
                }
            }
            if std::time::Instant::now() >= deadline {
                break false;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        };
        if !up {
            eprintln!(
                "rachna: the guest did not finish starting within 180s. Its console is at {}",
                paths.console_log().display()
            );
            let _ = rachna::supervise::stop_with(&running, &mut children);
            return ExitCode::from(FAILED);
        }
        println!("started");
        println!("  console: {}", paths.console_log().display());

        // Hold until `stop` (or terminal close) asks for shutdown, then stop
        // the children so the guest unmounts and syncs instead of dying.
        //
        // Suspend and resume are handled here too. On Linux the VM is the CH
        // process this supervisor spawned, and CH's own API socket
        // (`run/api.sock`) is how it is paused, snapshotted, restored and
        // resumed (`04` §3 measured the flow with `ch-remote`; `chapi.rs`
        // speaks the same protocol). The supervisor STAYS ALIVE while
        // suspended, holding the snapshot, exactly as the macOS path does
        // (`02` §6.11).
        let request = rachna::supervise::shutdown_request(&paths);
        let suspend = rachna::supervise::suspend_request(&paths);
        let resume = rachna::supervise::resume_request(&paths);
        let held_marker = rachna::supervise::held_marker(&paths);
        let api = paths.api_socket();
        let mut held: Option<rachna::snapshots::SnapshotName> = None;
        {
            use signal_hook::{
                consts::{SIGHUP, SIGTERM},
                iterator::Signals,
            };
            let mut signals = match Signals::new([SIGHUP, SIGTERM]) {
                Ok(signals) => signals,
                Err(error) => {
                    eprintln!("rachna: cannot watch for hangup: {error}");
                    let _ = rachna::supervise::stop_with(&running, &mut children);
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
        loop {
            // Cloned so the `held = None` assignments below do not fight the
            // borrow — the name is a short String, so this is not a hot path.
            if let Some(chosen) = held.clone() {
                // SUSPENDED: the guest is paused with its state on disk; this
                // process exists only to be the thing that can restore it.
                if resume.exists() {
                    let _ = std::fs::remove_file(&resume);
                    let snapshot = chosen.backend_path(&paths);
                    // Resume is just UNPAUSE here: the CH process was never
                    // stopped, so the VM is still in memory, paused. (CH's
                    // `vm.restore` API refuses a live process — "VM is already
                    // created", measured on the minipc — restore is for a NEW
                    // process, which this design does not do: the supervisor
                    // outlives the suspend, `02` §6.11.)
                    match rachna::chapi::resume(&api) {
                        Ok(()) => {
                            // The parked copy is spent: leaving it would make
                            // `snapshots` list a session that is running.
                            let _ = std::fs::remove_dir_all(&snapshot);
                            let _ = std::fs::remove_file(&held_marker);
                            held = None;
                            eprintln!("rachna: resumed `{chosen}`");
                        }
                        Err(error) => {
                            eprintln!(
                                "rachna: could not resume the paused VM ({error}). \
                                 The suspended session is lost; `rachna start` boots \
                                 fresh and the state volume is intact."
                            );
                            let _ = std::fs::remove_dir_all(&snapshot);
                            // The held marker STAYS: it is what tells the `resume`
                            // CLI this was a failure (the supervisor exits) rather
                            // than a success (snapshot and marker both gone).
                            let _ = rachna::supervise::stop_with(&running, &mut children);
                            return ExitCode::from(FAILED);
                        }
                    }
                    continue;
                }
                if request.exists() {
                    // Stopped while suspended: the snapshot goes, because
                    // `stop` means the session is over — and a snapshot no
                    // live process can restore is one `snapshots` would list
                    // and `resume` could not honour. SAID OUT LOUD.
                    if let Some(name) = held.take() {
                        eprintln!(
                            "rachna: discarding snapshot `{name}` — `stop` ends \
                             the session. Use `rachna suspend` alone to keep it parked."
                        );
                        let _ = std::fs::remove_dir_all(name.backend_path(&paths));
                    }
                    let _ = std::fs::remove_file(&held_marker);
                    let _ = rachna::supervise::stop_with(&running, &mut children);
                    return ExitCode::from(OK);
                }
                std::thread::sleep(HOLD_TURN);
                continue;
            }

            // `rachna suspend` asks here. Checked BEFORE the shutdown
            // request: the two are different files precisely so a suspend
            // cannot be mistaken for a stop.
            if suspend.exists() {
                // The NAME comes from the request: this process does the
                // saving and would otherwise have to guess which one to write.
                let requested = std::fs::read_to_string(&suspend).unwrap_or_default();
                let _ = std::fs::remove_file(&suspend);
                let Ok(chosen) = rachna::snapshots::SnapshotName::new(requested.trim()) else {
                    eprintln!(
                        "rachna: `{}` is not a usable snapshot name, so nothing was saved",
                        requested.trim()
                    );
                    continue;
                };
                let snapshot = chosen.backend_path(&paths);
                // CH requires the destination to be an EXISTING EMPTY
                // directory — measured on the minipc: a missing one fails
                // with HTTP 500 "Destination is not a directory". So a stale
                // snapshot is removed and a fresh empty one created.
                let _ = std::fs::remove_dir_all(&snapshot);
                if let Err(error) = std::fs::create_dir_all(&snapshot) {
                    eprintln!("rachna: cannot prepare {}: {error}", snapshot.display());
                    continue;
                }
                // pause -> snapshot (`04` §3: snapshot requires pause first).
                // The guest STAYS paused; this process does NOT exit.
                let destination = rachna::chapi::file_url(&snapshot);
                let outcome = rachna::chapi::pause(&api)
                    .and_then(|()| rachna::chapi::snapshot(&api, &destination));
                if let Err(error) = outcome {
                    eprintln!("rachna: could not suspend: {error}");
                    // The snapshot may be partial, and `24` §6 measured a
                    // partial snapshot restoring with no error at all — so a
                    // failed save must not leave a directory `resume` would
                    // trust. The guest is unfrozen so the session keeps running.
                    let _ = std::fs::remove_dir_all(&snapshot);
                    let _ = rachna::chapi::resume(&api);
                    continue;
                }
                // Recorded beside the snapshot so the next resume can ask
                // whether the grants widened (`run.rs` owns the verdict).
                if let Err(error) = run::record_snapshot_grants(context, policy) {
                    eprintln!("rachna: could not record the snapshot's grants: {error}");
                }
                let _ = std::fs::write(&held_marker, format!("{chosen}\n"));
                eprintln!("rachna: suspended as `{chosen}`, holding the configuration");
                held = Some(chosen);
                continue;
            }

            // A supervisor whose hypervisor died is a ZOMBIE: the VM is
            // gone, so holding a record forever is exactly the stale state
            // `status --all` then has to sweep (measured on the minipc: a
            // SIGKILLed CH left `rachna start` alive and looking running).
            if let Some(pid) = rachna::supervise::hypervisor_pid(&running) {
                if !rachna::supervise::is_running(pid) {
                    eprintln!(
                        "rachna: the hypervisor (pid {pid}) is gone, so the supervisor is exiting"
                    );
                    let _ = rachna::supervise::stop_with(&running, &mut children);
                    return ExitCode::from(OK);
                }
            }

            if request.exists() {
                break;
            }
            std::thread::sleep(HOLD_TURN);
        }
        let _ = rachna::supervise::stop_with(&running, &mut children);
        ExitCode::from(OK)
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
    /// was included. The stand-in init prints it after its own setup; the
    /// real NixOS guest's agent prints it (RACHNA_ANNOUNCE_READY=1 in the
    /// unit) once both vsock listeners are bound.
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

        // Refuse FAST when the hypervisor cannot snapshot at all, rather
        // than writing the request and waiting out the whole budget — a
        // hang that looks like a slow disk. `Capabilities` describes the
        // backend as configured, so this is the honest answer, not a
        // downgrade.
        if !backend_capabilities().memory_snapshot {
            eprintln!(
                "rachna: this host's hypervisor cannot snapshot memory; \
                 the VM keeps running — `rachna stop` tears it down"
            );
            return ExitCode::from(REFUSED);
        }

        let paths = context.paths();
        let chosen = match resolve_name(name) {
            Ok(chosen) => chosen,
            Err(code) => return code,
        };
        let request = rachna::supervise::suspend_request(&paths);
        let snapshot = chosen.backend_path(&paths);
        // Any previous snapshot goes first, so "the file appeared" below is
        // about THIS suspend. Without that, a stale snapshot would make
        // `suspend` report success instantly having done nothing. The
        // snapshot is a file on macOS but a DIRECTORY on Linux/CH, so both
        // removal forms are tried.
        let _ = std::fs::remove_file(&snapshot);
        let _ = std::fs::remove_dir_all(&snapshot);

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
        //
        // Completion is "the snapshot exists AND the supervisor wrote its
        // held marker". On Linux/CH the snapshot is a directory whose size
        // never grows, so the file-settle below cannot see completion there;
        // the held marker is written only after CH's snapshot call returned
        // success, which is the stronger signal on both platforms.
        let held = rachna::supervise::held_marker(&paths);
        let deadline = std::time::Instant::now() + SUSPEND_BUDGET;
        while std::time::Instant::now() < deadline {
            if snapshot.exists() && held.exists() {
                // The snapshot exists; on macOS also wait for it to stop
                // growing, or a report could name half a snapshot. `24` §6
                // measured a two-of-three snapshot restoring with no error
                // at all, which is why "it appeared" is not enough.
                let mut last = 0_u64;
                for _ in 0..SUSPEND_SETTLE_TURNS {
                    let size = rachna::snapshots::size_on_disk(&snapshot);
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
        let snapshot = chosen.backend_path(&paths);
        // Same fast refusal as suspend: restoring a memory snapshot needs the
        // same hypervisor capability that wrote it.
        if !backend_capabilities().memory_snapshot {
            eprintln!("rachna: this host's hypervisor cannot restore memory snapshots");
            return ExitCode::from(REFUSED);
        }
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
                "rachna: the suspended session is gone — the supervisor that \
                 held the snapshot is no longer running (02 §6.11: only the \
                 process that saved can restore)."
            );
            eprintln!(
                "  your data is safe: it lives on the state volume, not in the \
                 snapshot. `rachna start` boots fresh and the database comes back."
            );
            let _ = std::fs::remove_file(&snapshot);
            let _ = std::fs::remove_dir_all(&snapshot);
            return ExitCode::from(FAILED);
        }

        let request = rachna::supervise::resume_request(&paths);
        if let Err(error) = std::fs::write(&request, format!("{chosen}\n")) {
            eprintln!("rachna: cannot ask the supervisor to resume: {error}");
            return ExitCode::from(FAILED);
        }

        // Success is "the snapshot AND the held marker are both gone while
        // the supervisor is still alive". A FAILED resume also deletes the
        // snapshot — so liveness is checked FIRST: the supervisor exits on
        // failure and stays alive on success, and "the file disappeared"
        // alone cannot tell those apart (measured on the minipc: a failed
        // CH restore was reported as `resumed`).
        let held = rachna::supervise::held_marker(&paths);
        let deadline = std::time::Instant::now() + RESUME_BUDGET;
        while std::time::Instant::now() < deadline {
            match run::already_running(&context) {
                Ok(now) if now.is_empty() => {
                    run::clear_stale_record(&context);
                    eprintln!(
                        "rachna: the supervisor exited while resuming — the resume FAILED. \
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
            if !snapshot.exists() && !held.exists() {
                println!("resumed `{chosen}`");
                println!("  console: {}", paths.console_log().display());
                println!("  stop it with: rachna stop");
                return ExitCode::from(OK);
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

    /// `rachna completions <shell>` — print the script to stdout, so
    /// `source <(rachna completions bash)` works without a temp file.
    ///
    /// An unknown shell is a USAGE error (64) naming the shells we ship,
    /// not a silent empty script a user would source into nothing.
    pub(crate) fn completions(shell: &str) -> ExitCode {
        match rachna::cli::completions_script(shell) {
            Some(script) => {
                print!("{script}");
                ExitCode::from(OK)
            }
            None => {
                eprintln!(
                    "rachna: unknown shell {shell:?} — scripts for: {}",
                    rachna::cli::COMPLETION_SHELLS.join(", ")
                );
                ExitCode::from(USAGE)
            }
        }
    }

    /// `rachna logs [-f]` — print the guest's serial console log; `-f` keeps
    /// following it, like `tail -f` on the file `start` prints.
    ///
    /// Nothing here has booted yet is a REFUSAL (77), not a failure: the log
    /// is evidence of a boot, and there being none is an answer, not an error.
    pub(crate) fn logs(follow: bool) -> ExitCode {
        let context = match context() {
            Ok(context) => context,
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };
        match rachna::run::read_console_log(&context) {
            Err(why) => {
                eprintln!("rachna: {why}");
                ExitCode::from(REFUSED)
            }
            Ok(contents) => {
                print!("{contents}");
                if follow {
                    follow_console(&context.paths().console_log());
                }
                ExitCode::from(OK)
            }
        }
    }

    /// Tails the console log until killed. Lives here rather than in the
    /// library because nothing about a follow loop is testable without a
    /// process; what IS tested is [`rachna::run::read_console_log`], which
    /// decides whether there is anything to follow.
    fn follow_console(path: &std::path::Path) -> ! {
        use std::io::{Read, Seek, SeekFrom, Write};
        let mut file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(error) => {
                eprintln!("rachna: cannot follow {}: {error}", path.display());
                std::process::exit(i32::from(FAILED));
            }
        };
        let mut offset = file.metadata().map_or(0, |meta| meta.len());
        loop {
            // A new boot truncates and reuses the file: if it shrank under
            // us, start over rather than sitting at a stale offset forever.
            if let Ok(meta) = std::fs::metadata(path) {
                if meta.len() < offset {
                    offset = 0;
                }
            }
            if file.seek(SeekFrom::Start(offset)).is_ok() {
                let mut buf = Vec::new();
                if file.read_to_end(&mut buf).is_ok() && !buf.is_empty() {
                    let mut out = std::io::stdout().lock();
                    let _ = out.write_all(&buf);
                    let _ = out.flush();
                    offset += buf.len() as u64;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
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
    /// `status --all`: every project with a live VM, across the whole
    /// rachna root — the answer to "what did I leave running".
    fn status_all(context: &run::Context) -> ExitCode {
        // SELF-CLEANING: a record whose pids are all dead is a crashed or
        // killed supervisor, not a running VM — delete it (and its ephemeral
        // runtime files) rather than listing it forever. Said on stderr so
        // stdout stays machine-readable.
        let swept = run::sweep_stale(&context.rachna_root);
        if swept > 0 {
            eprintln!("rachna: cleaned {swept} stale project record(s) whose processes are gone");
        }
        let list = match run::all_running(&context.rachna_root) {
            Ok(list) => list,
            Err(error) => {
                eprintln!("rachna: cannot list projects: {error}");
                return ExitCode::from(FAILED);
            }
        };
        if list.is_empty() {
            println!("nothing is running in any project");
            return ExitCode::from(OK);
        }
        println!("{} running:", list.len());
        for project in &list {
            let pids: Vec<String> = project
                .running
                .processes
                .iter()
                .map(|process| format!("{} pid {}", process.role.as_str(), process.pid))
                .collect();
            let source = project
                .source
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "source unknown (started before rachna recorded it)".to_owned());
            println!(
                "  {}  [{}]  {}",
                project.id.as_str(),
                pids.join(", "),
                source
            );
        }
        println!("stop one with: cd <its directory> && rachna stop");
        ExitCode::from(OK)
    }

    pub(crate) fn status(all: bool) -> ExitCode {
        let context = match context() {
            Ok(context) => context,
            Err(why) => {
                eprintln!("rachna: {why}");
                return ExitCode::from(FAILED);
            }
        };

        if all {
            return status_all(&context);
        }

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
            // SELF-CLEANING: if a record exists here it names no live
            // process, so remove it and its ephemeral runtime files now
            // rather than leaving a dead project's state on disk.
            run::clear_stale_record(&context);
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
            StartError::Unenforceable(_)
            | StartError::Config { .. }
            | StartError::PortReserved { .. } => ExitCode::from(REFUSED),
            StartError::NoConfig { .. }
            | StartError::Evaluation { .. }
            | StartError::Store { .. }
            | StartError::Supervise(_)
            | StartError::Boot(_) => ExitCode::from(FAILED),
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
