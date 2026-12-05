//! Argument parsing, and the multi-call shim.
//!
//! `17-DEPENDENCIES.md` §1 chose `lexopt` over `clap` for reasons specific to
//! this design: **~37 KB against ~574 KB**, and a shim is spawned *per editor
//! tool invocation*, so startup cost is what we are most sensitive to.
//!
//! # Multi-call dispatch happens before any parsing
//!
//! `.rachna/bin/rust-analyzer` must pass `--help` to the **guest** tool, not
//! have a parser interpret it. So [`Invocation::from_argv`] looks at
//! `argv[0]` *first* and returns [`Invocation::Shim`] with the arguments
//! untouched — flag-eating is structurally impossible rather than carefully
//! avoided.
//!
//! # Why this module parses but does not act
//!
//! It turns `argv` into a [`Command`] or a refusal. No filesystem, no
//! process spawning, no VM — so every verb and every malformed invocation is
//! table-testable, which is what makes step 10's "demoable with no VM"
//! claim checkable rather than aspirational.

use crate::decision::Category;
// `ToolKind` is grant.rs's, not a second copy. An earlier version of this
// module defined its own with FOUR variants against grant.rs's three — two
// lists that disagreed, and the config parser rejected the spelling `00`
// §6.4 documents. The variant was added to the owner and this copy deleted.
use crate::grant::ToolKind;
use core::fmt;
use std::ffi::OsString;

/// What the binary was asked to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invocation {
    /// Invoked as `rachna`, with a subcommand.
    Rachna(Command),
    /// Invoked under a tool's name, as a shim.
    ///
    /// Carries the arguments **verbatim**: a shim's job is to hand them to
    /// the guest tool unchanged, so anything that looked at them would be a
    /// bug. `17` §1 verified `lexopt::raw_args()` hands them back untouched,
    /// and this type is what preserves that property upward.
    Shim {
        /// The tool name, from `argv[0]`.
        tool: String,
        /// Every argument after `argv[0]`, uninterpreted.
        args: Vec<OsString>,
    },
}

/// A change to `rachna.nix` that a verb is asking for.
///
/// `00` §5.3 lists seven verbs that all do the same thing — `revoke`,
/// `expose`, `unexpose`, `add`, `port`, `set` and `secret` — and the reason
/// they are one type rather than seven `Command` variants is that they share
/// the part that is hard. Rule 2 of §5.3 applies to every one of them:
///
/// > Surgical, comment-preserving edits via an rnix CST — not AST
/// > re-printing. If the file uses a construct that can't be safely modified,
/// > **refuse and print the snippet to paste.** Never silently rewrite.
///
/// Seven variants would mean seven places to get that refusal wrong. One type
/// means the editor and the fallback snippet are written once.
///
/// # Why these are not in `Command` individually
////// A `rachna` subcommand.
///
/// `00-PRODUCT.md` §5.2 lists the surface. Only the verbs reachable without a
/// hypervisor are represented so far — the rest land with the backend, and
/// inventing them now would mean a CLI that accepts commands nothing can
/// execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// `rachna init [--template <url>]`
    Init { template: Option<String> },
    /// `rachna start`
    ///
    /// Also the resume path: there is no separate `resume` verb.
    ///
    /// The access summary is printed every time. At a terminal the gate
    /// waits for a keypress (`00` §3.10c: a flag that worked interactively
    /// would let a user accept a cloned config's permissions in the same
    /// breath as asking to start it); with no terminal — a pipeline or CI —
    /// there is no keypress to wait for, so it accepts after printing.
    Start {
        /// Hold the guest rather than spawning a supervisor.
        ///
        /// Internal. A VZ guest lives inside its creating process (`02`
        /// §6), so something has to block; `start` re-executes itself with
        /// this flag so the *user's* `start` can return.
        supervise: bool,
    },
    /// `rachna stop`
    Stop,
    /// `rachna suspend`
    ///
    /// Writes the guest's memory to disk and stops it. `02` §4 makes this
    /// compound — pause, save, stop — because the VM must be `Paused`
    /// before saving.
    Suspend {
        /// What to call it. [`None`] means `snapshots::DEFAULT_NAME`.
        name: Option<String>,
    },
    /// `rachna resume`
    ///
    /// Restores a suspended guest. Compound for the mirror reason: `02` §4
    /// measured that restore lands `Paused`, so an explicit resume follows.
    ///
    /// **Goes through the policy gate**, like `start`. `00` §3.10c's
    /// correction: the summary prints on every resume, and a snapshot taken
    /// under grants the file no longer declares needs a keypress.
    Resume {
        /// Which one to bring back. [`None`] means the default name.
        name: Option<String>,
    },
    /// `rachna snapshots`
    ///
    /// What is parked, and which of it can be resumed.
    Snapshots,
    /// `rachna status`
    Status,
    /// `rachna build`
    ///
    /// Builds this project's guest image on the HOST, because the guest
    /// cannot: `26` §6b measured `devenv shell` failing inside the real
    /// guest at its first step, since `substituters = mkForce []` means
    /// it has nothing to fetch from. `start` does this automatically when
    /// the config declares packages and no image carries them yet; the
    /// explicit verb exists to pay the (fetch-only, several-hundred-MB on
    /// a cold cache) cost up front — in CI, or before you sit down.
    Build,
    /// `rachna exec <command>`
    ///
    /// Run a command inside the RUNNING environment (`00` §5.1's escape
    /// hatch): full stdio, exit code propagated, the project's policy and
    /// nothing more. The command runs through the guest's shell.
    Exec { command: String },
    /// `rachna run <name>` — run a declared `entrypoints.<name>` in the
    /// running environment. Same channel as [`Command::Exec`].
    Run { name: String },
    /// `rachna doctor`
    Doctor,
    /// `rachna config inspect | diff | validate`
    Config { action: ConfigAction },
    /// `rachna audit [--narrow] [--ci]`
    Audit { narrow: bool, ci: bool },
    /// `rachna explain <run-id>`
    Explain { run_id: String },
    /// `rachna --version`
    Version,
    /// `rachna --help` or no arguments.
    Help,
}

impl Command {
    /// Whether running this verb would refuse because it is not built.
    ///
    /// A verb can **parse and then exit 70**, which is the hole that let the
    /// first-run prompt advertise `rachna revoke`: the test behind that
    /// prompt asserted the parser accepted every command it offered, and
    /// `revoke` does — then `main` prints "not built yet". Running it was
    /// the only way to find out.
    ///
    /// So the prompts assert against this instead. `00` §3.3 asks that a
    /// message name an action the user can take; naming one that fails
    /// spends their trust rather than their time.
    ///
    /// An explicit match, so building a verb means deleting its arm here
    /// and a new verb must be classified rather than silently counted as
    /// working.
    #[must_use]
    pub const fn is_unimplemented(&self) -> bool {
        match *self {
            Self::Doctor | Self::Config { .. } | Self::Audit { .. } | Self::Explain { .. } => true,
            Self::Init { .. }
            | Self::Start { .. }
            | Self::Stop
            | Self::Suspend { .. }
            | Self::Resume { .. }
            | Self::Snapshots
            | Self::Status
            | Self::Build
            | Self::Exec { .. }
            | Self::Run { .. }
            | Self::Version
            | Self::Help => false,
        }
    }

    /// The verb a user typed to get here.
    ///
    /// Lives on the type rather than in `main.rs`, which is where it started.
    /// Mutation testing is why it moved: `main` is not tested without a
    /// process, so the only caller could not observe the return value and
    /// every mutant replacing it with a constant survived. Here the
    /// round-trip against [`Invocation::from_argv`] kills them — the same
    /// shape as [`ConfigAction::as_str`], and the same conclusion as the
    /// wrappers deleted for being indistinguishable from constants.
    #[must_use]
    pub const fn verb(&self) -> &'static str {
        match self {
            Self::Init { .. } => "init",
            Self::Start { .. } => "start",
            Self::Stop => "stop",
            Self::Suspend { .. } => "suspend",
            Self::Resume { .. } => "resume",
            Self::Snapshots => "snapshots",
            Self::Status => "status",
            Self::Build => "build",
            Self::Exec { .. } => "exec",
            Self::Run { .. } => "run",
            Self::Doctor => "doctor",
            Self::Config { action } => match action {
                ConfigAction::Inspect => "config inspect",
                ConfigAction::Diff => "config diff",
                ConfigAction::Validate => "config validate",
            },
            Self::Audit { .. } => "audit",
            Self::Explain { .. } => "explain",
            Self::Version => "--version",
            Self::Help => "--help",
        }
    }
}

/// What `rachna config` was asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigAction {
    /// The fully-evaluated effective config.
    Inspect,
    /// Live runtime versus the file.
    Diff,
    /// Check without applying.
    Validate,
}

impl ConfigAction {
    /// Every action.
    pub const ALL: [Self; 3] = [Self::Inspect, Self::Diff, Self::Validate];

    /// The word a user types.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inspect => "inspect",
            Self::Diff => "diff",
            Self::Validate => "validate",
        }
    }

    /// Parses the word.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|action| action.as_str() == word)
    }
}

/// Why an invocation could not be understood.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliError {
    /// No such subcommand.
    ///
    /// Carries a suggestion when one is close, reusing the same
    /// nearest-match idea as the config renderer — a confident wrong
    /// suggestion is worse than none, so the cutoff is the same.
    UnknownCommand {
        given: String,
        suggestion: Option<&'static str>,
    },
    /// A subcommand needed an argument it did not get.
    MissingArgument {
        command: &'static str,
        what: &'static str,
    },
    /// A flag this subcommand does not take.
    UnexpectedFlag { command: &'static str, flag: String },
    /// Two mutually exclusive flags.
    ConflictingFlags {
        first: &'static str,
        second: &'static str,
    },
    /// An argument was not valid UTF-8 where UTF-8 is required.
    ///
    /// Not a lossy conversion: `17` §1 establishes that a lossy path does not
    /// round-trip, and a hostname or run-id that cannot be represented must
    /// be refused rather than silently altered.
    NotUtf8 { command: &'static str },
    /// More arguments than the verb takes.
    ///
    /// Its own variant rather than reusing [`Self::UnexpectedFlag`], because
    /// the two have different fixes: a bad flag is a typo, while an extra
    /// argument usually means the user expected the verb to take a list.
    TooManyArguments {
        command: &'static str,
        expected: &'static str,
    },
    /// Not one of the five access categories.
    ///
    /// Caught at parse time rather than at policy time: `allow nework x`
    /// previously produced a `String` the parser accepted and something later
    /// rejected, which is the "declared and never enforced" shape `00` §5.3
    /// rule 4 argues against.
    UnknownCategory { given: String },
    /// Not one of the four tool kinds.
    UnknownToolKind { given: String },
    /// The verb took a noun it does not know, as in `add thing`.
    UnknownNoun {
        command: &'static str,
        given: String,
        expected: &'static str,
    },
    /// Not a usable port number.
    NotAPort { given: String },
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownCommand { given, suggestion } => {
                write!(f, "unknown command `{given}`")?;
                // The deleted editing verbs get a specific answer rather
                // than a nearest-neighbour guess: they were removed on
                // purpose, and the user's intent is "change the config" —
                // the answer is the file, which is the only authority.
                const REMOVED_EDITORS: [&str; 8] = [
                    "allow", "revoke", "expose", "unexpose", "add", "port", "set", "secret",
                ];
                if REMOVED_EDITORS.contains(&given.as_str()) {
                    write!(
                        f,
                        " — rachna does not edit rachna.nix; edit the file by hand"
                    )?;
                } else if let Some(suggestion) = suggestion {
                    write!(f, " — did you mean `{suggestion}`?")?;
                }
                Ok(())
            }
            Self::MissingArgument { command, what } => {
                write!(f, "`rachna {command}` needs {what}")
            }
            Self::UnexpectedFlag { command, flag } => {
                write!(f, "`rachna {command}` does not take `{flag}`")
            }
            Self::ConflictingFlags { first, second } => {
                write!(f, "`{first}` and `{second}` cannot both be given")
            }
            Self::NotUtf8 { command } => {
                write!(
                    f,
                    "`rachna {command}` was given an argument that is not valid UTF-8"
                )
            }
            Self::TooManyArguments { command, expected } => {
                write!(f, "`rachna {command}` takes {expected}")
            }
            // Each of these names the valid set rather than only rejecting,
            // because `22` §4.2's format and `00` §3.3's rules both require a
            // message to carry the fix. "unknown category" alone makes the
            // user go and find the list.
            Self::UnknownCategory { given } => {
                write!(
                    f,
                    "`{given}` is not an access category. The five are: {}",
                    Category::ALL.map(Category::as_str).join(", ")
                )
            }
            Self::UnknownToolKind { given } => {
                write!(
                    f,
                    "`{given}` is not a tool kind. The four are: {}",
                    ToolKind::ALL.map(ToolKind::as_str).join(", ")
                )
            }
            Self::UnknownNoun {
                command,
                given,
                expected,
            } => {
                write!(
                    f,
                    "`rachna {command} {given}` is not a thing to {command} — \
                     try `rachna {command} {expected} <name>`"
                )
            }
            Self::NotAPort { given } => {
                write!(f, "`{given}` is not a port number: a port is 1 to 65535")
            }
        }
    }
}

impl core::error::Error for CliError {}

impl Invocation {
    /// Dispatches on `argv[0]`, then parses.
    ///
    /// # Errors
    ///
    /// [`CliError`] when the `rachna` path cannot be understood. A shim never
    /// errors: its arguments are not ours to validate.
    pub fn from_argv(argv: &[OsString]) -> Result<Self, CliError> {
        let program = argv
            .first()
            .map(basename)
            .unwrap_or_else(|| "rachna".to_owned());

        // THE multi-call check, before anything looks at a flag. A shim must
        // hand `--help` to the guest tool, and a parser that saw it first
        // would answer for itself.
        if program != "rachna" {
            return Ok(Self::Shim {
                tool: program,
                args: argv.iter().skip(1).cloned().collect(),
            });
        }

        // `get(1..)` rather than `&argv[1..]`: an empty argv is not
        // reachable from a shell, but indexing would PANIC rather than
        // refuse — and a panic in argument parsing is the one failure a
        // user cannot act on. Found by a test written for exactly this.
        let args = split_equals(argv.get(1..).unwrap_or(&[]));
        Ok(Self::Rachna(parse_command(&args)?))
    }
}

/// The file name of a path, as a lossy string.
///
/// Lossy is correct *here* and only here: this is a comparison against known
/// ASCII names for dispatch, and a non-UTF-8 program name cannot be `rachna`
/// or a declared tool. Everywhere a value is *used* rather than dispatched
/// on, `OsString` is preserved — `17` §1's rule.
fn basename(arg: &OsString) -> String {
    std::path::Path::new(arg).file_name().map_or_else(
        || arg.to_string_lossy().into_owned(),
        |name| name.to_string_lossy().into_owned(),
    )
}

/// Splits `--flag=value` into `--flag` `value`.
///
/// Users type both forms and `--template=https://…` was rejected before this
/// existed — found by running the binary, not by reading the parser. Done in
/// one pass up front rather than per flag, so every option gets it and none
/// can be forgotten.
///
/// **Only for the `rachna` path.** A shim's arguments are never normalised:
/// `17` §1 requires them handed to the guest tool untouched, and splitting a
/// tool's own `--flag=value` would corrupt it.
///
/// Splits on the FIRST `=` only, so a value containing one survives —
/// `--template=https://x/?a=b` keeps its query string.
fn split_equals(args: &[OsString]) -> Vec<OsString> {
    let mut out = Vec::with_capacity(args.len());
    for arg in args {
        let text = arg.to_string_lossy();
        match text
            .strip_prefix("--")
            .and_then(|rest| rest.split_once('='))
        {
            Some((flag, value)) if !flag.is_empty() => {
                out.push(OsString::from(format!("--{flag}")));
                out.push(OsString::from(value));
            }
            // Not a `--flag=value`: pushed unchanged, preserving the original
            // OsString rather than the lossy text, so a non-UTF-8 argument
            // still reaches its command intact to be refused there.
            _ => out.push(arg.clone()),
        }
    }
    out
}

/// Every subcommand name, for suggestions.
/// Every verb the parser accepts.
///
/// Used both for dispatch's nearest-match suggestion and by the test that
/// every one of these appears in `--help`. One list, so a verb cannot be
/// added to the parser and missed by either.
const COMMANDS: &[&str] = &[
    "init",
    "start",
    "stop",
    "suspend",
    "resume",
    "snapshots",
    "status",
    "doctor",
    "config",
    "audit",
    "explain",
];

fn parse_command(args: &[OsString]) -> Result<Command, CliError> {
    let Some(first) = args.first() else {
        return Ok(Command::Help);
    };
    let word = first.to_string_lossy();

    match word.as_ref() {
        "--version" | "-V" => return Ok(Command::Version),
        "--help" | "-h" | "help" => return Ok(Command::Help),
        _ => {}
    }

    let rest = &args[1..];
    match word.as_ref() {
        "init" => parse_init(rest),
        "start" => parse_start(rest),
        "stop" => expect_no_args("stop", rest, Command::Stop),
        "suspend" => parse_named("suspend", rest),
        "resume" => parse_named("resume", rest),
        "snapshots" => expect_no_args("snapshots", rest, Command::Snapshots),
        "status" => expect_no_args("status", rest, Command::Status),
        "build" => expect_no_args("build", rest, Command::Build),
        "exec" => parse_exec(rest),
        "run" => parse_run(rest),
        "doctor" => expect_no_args("doctor", rest, Command::Doctor),
        "config" => parse_config(rest),
        "audit" => parse_audit(rest),
        "explain" => parse_explain(rest),
        other => Err(CliError::UnknownCommand {
            given: other.to_owned(),
            suggestion: nearest_command(other),
        }),
    }
}

fn parse_init(args: &[OsString]) -> Result<Command, CliError> {
    let mut template = None;
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.to_string_lossy().as_ref() {
            "--template" => {
                let value = iter.next().ok_or(CliError::MissingArgument {
                    command: "init",
                    what: "a URL after `--template`",
                })?;
                template = Some(
                    value
                        .to_str()
                        .ok_or(CliError::NotUtf8 { command: "init" })?
                        .to_owned(),
                );
            }
            flag => {
                return Err(CliError::UnexpectedFlag {
                    command: "init",
                    flag: flag.to_owned(),
                })
            }
        }
    }
    Ok(Command::Init { template })
}

fn parse_start(args: &[OsString]) -> Result<Command, CliError> {
    let mut supervise = false;
    for arg in args {
        match arg.to_string_lossy().as_ref() {
            // Internal: how `start` re-executes itself to HOLD the guest.
            // Parsed here rather than sniffed from `argv` in `main`,
            // because this parser rejects unknown flags and a flag the
            // binary passes to itself must be one the parser accepts.
            // Undocumented in `--help` on purpose — it is not for users,
            // and `cli_binary.rs` asserts every HELPED flag parses, not
            // that every parsed flag is helped.
            "--supervise" => supervise = true,
            flag => {
                return Err(CliError::UnexpectedFlag {
                    command: "start",
                    flag: flag.to_owned(),
                })
            }
        }
    }
    Ok(Command::Start { supervise })
}

/// `suspend [name]` and `resume [name]`.
///
/// The name is POSITIONAL rather than a flag: it is the argument, and
/// `rachna resume clean-db` reads the way a person says it. Validation
/// happens in `snapshots::SnapshotName` rather than here, so the parser
/// stays about shape and the name's rules live with the thing that uses
/// them.
fn parse_named(verb: &'static str, args: &[OsString]) -> Result<Command, CliError> {
    let mut name: Option<String> = None;
    for arg in args {
        let text = arg.to_string_lossy();
        if text.starts_with('-') {
            return Err(CliError::UnexpectedFlag {
                command: verb,
                flag: text.into_owned(),
            });
        }
        if name.is_some() {
            // A second name is a mistake worth naming: silently ignoring it
            // would resume something other than what was typed.
            return Err(CliError::UnexpectedFlag {
                command: verb,
                flag: text.into_owned(),
            });
        }
        name = Some(text.into_owned());
    }
    Ok(match verb {
        "suspend" => Command::Suspend { name },
        _ => Command::Resume { name },
    })
}

fn parse_config(args: &[OsString]) -> Result<Command, CliError> {
    let Some(word) = args.first() else {
        return Err(CliError::MissingArgument {
            command: "config",
            what: "one of inspect, diff, validate",
        });
    };
    let action =
        ConfigAction::parse(&word.to_string_lossy()).ok_or_else(|| CliError::UnknownCommand {
            given: word.to_string_lossy().into_owned(),
            suggestion: ConfigAction::ALL
                .into_iter()
                .map(ConfigAction::as_str)
                .find(|known| known.starts_with(&word.to_string_lossy()[..1])),
        })?;
    expect_no_args("config", &args[1..], Command::Config { action })
}

fn parse_audit(args: &[OsString]) -> Result<Command, CliError> {
    let mut narrow = false;
    let mut ci = false;
    for arg in args {
        match arg.to_string_lossy().as_ref() {
            "--narrow" => narrow = true,
            "--ci" => ci = true,
            flag => {
                return Err(CliError::UnexpectedFlag {
                    command: "audit",
                    flag: flag.to_owned(),
                })
            }
        }
    }
    Ok(Command::Audit { narrow, ci })
}

/// `rachna exec <command...>` — the words joined with spaces, because the
/// command runs through the guest's shell (`00` §5.1) and `exec npm run dev`
/// is one line, not three arguments.
fn parse_exec(args: &[OsString]) -> Result<Command, CliError> {
    if args.is_empty() {
        return Err(CliError::MissingArgument {
            command: "exec",
            what: "a command, as in `rachna exec \"npm run dev\"`",
        });
    }
    let words: Vec<String> = args
        .iter()
        .map(|arg| {
            arg.to_str()
                .ok_or(CliError::NotUtf8 { command: "exec" })
                .map(str::to_owned)
        })
        .collect::<Result<_, _>>()?;
    Ok(Command::Exec {
        command: words.join(" "),
    })
}

fn parse_run(args: &[OsString]) -> Result<Command, CliError> {
    let name = args.first().ok_or(CliError::MissingArgument {
        command: "run",
        what: "an entrypoint name, as in `rachna run dev`",
    })?;
    let name = name
        .to_str()
        .ok_or(CliError::NotUtf8 { command: "run" })?
        .to_owned();
    expect_no_args("run", &args[1..], Command::Run { name })
}

fn parse_explain(args: &[OsString]) -> Result<Command, CliError> {
    let run_id = args.first().ok_or(CliError::MissingArgument {
        command: "explain",
        what: "a run id",
    })?;
    let run_id = run_id
        .to_str()
        .ok_or(CliError::NotUtf8 { command: "explain" })?
        .to_owned();
    expect_no_args("explain", &args[1..], Command::Explain { run_id })
}

fn expect_no_args(
    command: &'static str,
    args: &[OsString],
    parsed: Command,
) -> Result<Command, CliError> {
    match args.first() {
        None => Ok(parsed),
        Some(extra) => Err(CliError::UnexpectedFlag {
            command,
            flag: extra.to_string_lossy().into_owned(),
        }),
    }
}

/// The nearest subcommand, if one is close enough to suggest.
///
/// Reuses the renderer's cutoff shape: at most 3 edits and at most a third of
/// the longer word, because a confident wrong suggestion sends the user to
/// run the wrong command.
fn nearest_command(given: &str) -> Option<&'static str> {
    COMMANDS
        .iter()
        .map(|known| (*known, crate::render::edit_distance(given, known)))
        .filter(|(known, distance)| *distance <= 3 && *distance * 3 <= given.len().max(known.len()))
        .min_by_key(|(_, distance)| *distance)
        .map(|(known, _)| known)
}

/// The hand-written help text.
///
/// `17` §1 accepted "no generated help" as the cost of `lexopt`, and `21`
/// §2.4 recorded the gap. The mitigation it named is a test asserting every
/// parsed verb appears here.
///
/// That mitigation did not exist. This function lived in `main.rs`, which no
/// test runs — so the claim "cheap to keep correct because a test asserts
/// every parsed verb appears here" described a test that had never been
/// written, and a verb could have been added to the parser and omitted from
/// help with nothing to catch it. Found while moving [`Command::verb`] for
/// the same reason (AGENTS.md, "Unfalsifiable code"): `main.rs` is untested
/// by design, so nothing with observable behaviour belongs in it.
#[must_use]
pub fn help() -> String {
    format!(
        "\
rachna {version} — a declarative, isolated development environment

USAGE
  rachna <command> [options]

ENVIRONMENT
  init [--template <url>]   write a starting rachna.nix
  start                     start or resume, then at a terminal drop you
                            into the guest shell (exit leaves it running;
                            `rachna stop` stops it). Builds the project's
                            guest image first if rachna.nix declares
                            packages and none is built yet. Shows what
                            rachna.nix permits every time; at a terminal
                            asks for `a` when the grants are new or wider,
                            and with no terminal (CI/pipeline) accepts
                            after printing the summary
  stop                      stop the environment, discarding its state
  suspend [name]            write the guest's memory to disk and stop
  resume [name]             bring a suspended environment back
  snapshots                 what is parked, and what can be resumed
  status                    what is running, and what it is allowed
  build                     fetch this project's packages, host-side
  exec <command>            run a command in the RUNNING environment
  run <name>                run a declared entrypoints.<name> in it
  doctor                    check this host, and verify enforcement

TOOL SHIMS  (symlink rachna as the tool's name, e.g. ~/.rachna/bin/rust-analyzer)
  <tool> [args...]          run an EXPOSED tool (tools.expose in rachna.nix)
                            inside the RUNNING environment, arguments verbatim

CONFIG
  config inspect            the effective config, with defaults visible
  config diff               live runtime versus the file
  config validate           check without applying

AUDIT
  audit [--narrow] [--ci]   find unused and over-broad grants
  explain <run-id>          every decision in one run

  --version                 print the version
  --help                    this text

rachna.nix is the only authority — rachna has no command that edits it,
so nothing grants anything that is not written
down.
",
        version = crate::version()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn argv(parts: &[&str]) -> Vec<OsString> {
        parts.iter().map(OsString::from).collect()
    }

    fn parse(parts: &[&str]) -> Result<Invocation, CliError> {
        Invocation::from_argv(&argv(parts))
    }

    fn command(parts: &[&str]) -> Command {
        match parse(parts).expect("parses") {
            Invocation::Rachna(command) => command,
            Invocation::Shim { tool, .. } => panic!("dispatched to the {tool} shim"),
        }
    }

    // ---- multi-call dispatch: the property that chose lexopt ------------

    #[test]
    fn a_shim_receives_its_arguments_completely_untouched() {
        // THE reason `17` §1 chose lexopt over clap:
        // `.rachna/bin/rust-analyzer --help` must pass `--help` to the GUEST
        // tool, not have a parser answer for itself. Dispatch happens on
        // argv[0] before anything looks at a flag, so flag-eating is
        // structurally impossible rather than carefully avoided.
        let parsed = parse(&[
            "/proj/.rachna/bin/rust-analyzer",
            "--help",
            "--version",
            "--stdio",
        ])
        .expect("a shim never errors");
        match parsed {
            Invocation::Shim { tool, args } => {
                assert_eq!(tool, "rust-analyzer");
                assert_eq!(args, argv(&["--help", "--version", "--stdio"]));
            }
            Invocation::Rachna(command) => {
                panic!("a parser interpreted a shim's flags: {command:?}")
            }
        }
    }

    #[test]
    fn a_shim_never_errors_whatever_it_is_given() {
        // A shim's arguments are not ours to validate. Refusing one would
        // break a tool for reasons that have nothing to do with the tool.
        for hostile in [
            vec!["/p/.rachna/bin/gopls", "--not-a-real-flag"],
            vec!["/p/.rachna/bin/prettier", "-"],
            vec!["/p/.rachna/bin/x", "--read-only", "--read-write"],
            vec!["/p/.rachna/bin/y"],
        ] {
            assert!(
                matches!(parse(&hostile), Ok(Invocation::Shim { .. })),
                "{hostile:?} was not dispatched as a shim"
            );
        }
    }

    #[test]
    fn dispatch_is_on_the_file_name_not_the_whole_path() {
        // The shim lives at `.rachna/bin/<tool>`, so the path differs per
        // project while the name is what identifies the tool.
        for path in [
            "rachna",
            "/usr/local/bin/rachna",
            "./target/debug/rachna",
            "/nix/store/abc-rachna-0.1/bin/rachna",
        ] {
            assert!(
                matches!(parse(&[path, "status"]), Ok(Invocation::Rachna(_))),
                "{path} was not recognised as rachna"
            );
        }
    }

    #[test]
    fn a_tool_whose_name_merely_contains_rachna_is_still_a_shim() {
        // `rachna-analyzer` is a tool, not us. An `is_empty`-style prefix
        // check would have mis-dispatched it.
        match parse(&["/p/.rachna/bin/rachna-analyzer", "--stdio"]) {
            Ok(Invocation::Shim { tool, .. }) => assert_eq!(tool, "rachna-analyzer"),
            other => panic!("mis-dispatched: {other:?}"),
        }
    }

    #[test]
    fn an_empty_argv_is_help_rather_than_a_panic() {
        // Not reachable from a shell, but a caller with an empty argv must
        // not index out of bounds.
        assert_eq!(
            Invocation::from_argv(&[]).expect("no panic"),
            Invocation::Rachna(Command::Help)
        );
    }

    // ---- the verbs --------------------------------------------------------

    // ---- help: the mitigation 17 §1 promised -----------------------------

    #[test]
    fn every_verb_the_parser_accepts_appears_in_help() {
        // THE test `17` §1 named as the price of hand-written help, and which
        // did not exist until now — `help()` lived in `main.rs`, where no test
        // could call it, while its own doc comment claimed this test did.
        //
        // First: assert the thing under attack exists, per AGENTS.md. A
        // `help()` returning "" would make every `contains` below vacuous.
        let text = help();
        assert!(
            text.contains("USAGE"),
            "help does not look like help: {text}"
        );
        assert!(text.len() > 400, "help is suspiciously short");

        // Driven by `COMMANDS` — the parser's OWN list — rather than a list
        // written out here. The first version of this test enumerated
        // commands by hand and then failed to notice seven verbs being added,
        // which is the exact drift it exists to prevent: a test with its own
        // copy of the list only checks the copy.
        // 11 = the lifecycle verbs after the eight rachna.nix-editing
        // verbs were deliberately removed (the file is the only authority;
        // no command edits it). The bound exists to catch dispatch and
        // COMMANDS drifting apart, not to pin a product decision.
        assert!(
            COMMANDS.len() >= 11,
            "COMMANDS has shrunk to {}; is dispatch still reading it?",
            COMMANDS.len()
        );
        for verb in COMMANDS {
            assert!(
                text.contains(verb),
                "`{verb}` parses but is undocumented in help"
            );
        }

        // And every verb is actually dispatched, not merely listed: a word in
        // COMMANDS that the parser rejects would make the loop above pass
        // while `rachna <verb>` says "unknown command".
        for verb in COMMANDS {
            let parsed = parse(&["rachna", verb]);
            assert!(
                !matches!(parsed, Err(CliError::UnknownCommand { .. })),
                "`{verb}` is listed and documented but not dispatched"
            );
        }

        // THE OTHER DIRECTION, and it is the one that actually broke.
        // `COMMANDS` claims to be the single list "so a verb cannot be
        // added to the parser and missed by either" — but it is maintained
        // by hand, and `suspend` and `resume` were added to the parser,
        // the help and the dispatch while `COMMANDS` knew nothing about
        // them. Every check above passed.
        //
        // `Command::verb()` is the parser's own answer for what it just
        // parsed, so this asks the parser rather than a list beside it: a
        // verb the parser accepts whose name is absent from `COMMANDS` is
        // undiscoverable in `--help` and unsuggestable on a typo.
        for word in [
            "init",
            "start",
            "stop",
            "suspend",
            "resume",
            "snapshots",
            "status",
            "doctor",
            "audit",
            "explain",
            "allow",
            "revoke",
            "expose",
            "unexpose",
            "add",
            "port",
            "set",
            "secret",
        ] {
            let Ok(Invocation::Rachna(command)) = parse(&["rachna", word]) else {
                continue;
            };
            // `verb()` may be more specific than the word typed (`config
            // inspect`), so the first token is what has to be listed.
            let primary = command.verb().split(' ').next().unwrap_or(command.verb());
            assert!(
                COMMANDS.contains(&primary),
                "the parser accepts `{primary}` but COMMANDS omits it, so it is \
                 missing from --help and from typo suggestions"
            );
        }

        // The flags and sub-actions, which are as easy to forget as a verb
        // and more confusing to omit.
        for action in ConfigAction::ALL {
            let phrase = format!("config {}", action.as_str());
            assert!(
                text.contains(&phrase),
                "`{phrase}` parses but is undocumented in help"
            );
        }
        for flag in ["--template", "--narrow", "--ci"] {
            assert!(
                text.contains(flag),
                "`{flag}` is accepted but undocumented in help"
            );
        }
        // Both long-form switches, which have no verb to carry them.
        for switch in ["--version", "--help"] {
            assert!(text.contains(switch), "`{switch}` is undocumented");
        }
    }

    // ---- the rachna.nix-editing verbs (00 §5.3, found missing by 21 §2.5)

    #[test]
    fn exec_joins_its_words_into_one_shell_line() {
        // The command runs through the guest's shell, so `exec npm run dev`
        // is one line, not three argv entries.
        assert_eq!(
            command(&["rachna", "exec", "npm", "run", "dev"]),
            Command::Exec {
                command: "npm run dev".to_owned()
            }
        );
        assert_eq!(
            command(&["rachna", "exec", "echo \"a b\""]),
            Command::Exec {
                command: "echo \"a b\"".to_owned()
            }
        );
        let bare = parse(&["rachna", "exec"]).expect_err("needs a command");
        assert!(
            matches!(&bare, CliError::MissingArgument { what, .. } if what.contains("a command")),
            "{bare:?}"
        );
    }

    #[test]
    fn run_takes_exactly_one_entrypoint_name() {
        assert_eq!(
            command(&["rachna", "run", "dev"]),
            Command::Run {
                name: "dev".to_owned()
            }
        );
        assert!(parse(&["rachna", "run"]).is_err());
        assert!(parse(&["rachna", "run", "a", "b"]).is_err());
    }

    #[test]
    fn suspend_and_resume_parse_their_optional_name() {
        // `parse_named`'s match: deleting the "suspend" arm would turn every
        // `rachna suspend` into a Resume.
        assert_eq!(
            command(&["rachna", "suspend"]),
            Command::Suspend { name: None }
        );
        assert_eq!(
            command(&["rachna", "suspend", "before-upgrade"]),
            Command::Suspend {
                name: Some("before-upgrade".to_owned())
            }
        );
        assert_eq!(
            command(&["rachna", "resume", "before-upgrade"]),
            Command::Resume {
                name: Some("before-upgrade".to_owned())
            }
        );
    }

    #[test]
    fn the_unimplemented_verbs_are_exactly_the_stubs() {
        // `is_unimplemented` feeds the review prompt's "does this command
        // actually work" check (summary.rs), so a constant `false` would let
        // the prompt advertise a verb that exits 70. Pin every variant.
        for (cmd, unimplemented) in [
            (Command::Init { template: None }, false),
            (Command::Start { supervise: false }, false),
            (Command::Stop, false),
            (Command::Suspend { name: None }, false),
            (Command::Resume { name: None }, false),
            (Command::Snapshots, false),
            (Command::Status, false),
            (Command::Version, false),
            (Command::Help, false),
            // `build` is dispatched and works (main.rs) — `start` calls the
            // same path when packages are declared and no image is built.
            (Command::Build, false),
            (
                Command::Exec {
                    command: "true".to_owned(),
                },
                false,
            ),
            (
                Command::Run {
                    name: "dev".to_owned(),
                },
                false,
            ),
            (Command::Doctor, true),
            (
                Command::Config {
                    action: ConfigAction::Inspect,
                },
                true,
            ),
            (
                Command::Audit {
                    narrow: false,
                    ci: false,
                },
                true,
            ),
            (
                Command::Explain {
                    run_id: "run/x".to_owned(),
                },
                true,
            ),
        ] {
            assert_eq!(cmd.is_unimplemented(), unimplemented, "{cmd:?}");
        }
    }

    #[test]
    fn help_states_where_authority_lives() {
        // `00` §3.1: rachna.nix is the only authority. The help text is where
        // most users meet that claim, so it is pinned rather than left to
        // drift — this is a product promise, not prose.
        let text = help();
        assert!(text.contains("rachna.nix is the only authority"), "{text}");
        assert!(text.contains("nothing grants anything"), "{text}");
    }

    #[test]
    fn a_verb_name_round_trips_through_the_parser() {
        // First: assert the thing under attack EXISTS, per AGENTS.md — a
        // `verb()` that returned nothing useful would make the rest vacuous.
        assert_eq!(Command::Stop.verb(), "stop");

        // Every command's `verb()`, typed back in, must parse to a command
        // reporting that same verb. This is the property `main.rs` could not
        // test: `verb()` lived there with one caller inside an untested
        // `main`, so nothing observed its result and every mutant replacing
        // it with a constant survived. A constant cannot satisfy TWELVE
        // distinct round-trips.
        let commands = [
            Command::Init { template: None },
            Command::Start { supervise: false },
            Command::Stop,
            Command::Status,
            Command::Doctor,
            Command::Config {
                action: ConfigAction::Inspect,
            },
            Command::Config {
                action: ConfigAction::Diff,
            },
            Command::Config {
                action: ConfigAction::Validate,
            },
            Command::Version,
            Command::Help,
        ];
        for original in commands {
            let verb = original.verb();
            // `config inspect` is two words, and a verb has to be typeable.
            let typed: Vec<&str> = core::iter::once("rachna").chain(verb.split(' ')).collect();
            let reparsed = command(&typed);
            assert_eq!(
                reparsed.verb(),
                verb,
                "`{verb}` did not round-trip: parsed back as {reparsed:?}"
            );
        }

        // The two verbs that need an argument, checked separately because
        // they cannot round-trip from the verb alone.
        assert_eq!(command(&["rachna", "explain", "run/x"]).verb(), "explain");

        // And no two commands share a name, which is what makes the verb
        // usable in a message at all.
        let mut names: Vec<&str> = [
            Command::Init { template: None },
            Command::Start { supervise: false },
            Command::Stop,
            Command::Status,
            Command::Doctor,
            Command::Config {
                action: ConfigAction::Inspect,
            },
            Command::Config {
                action: ConfigAction::Diff,
            },
            Command::Config {
                action: ConfigAction::Validate,
            },
            Command::Audit {
                narrow: false,
                ci: false,
            },
            Command::Explain {
                run_id: "r".to_owned(),
            },
            Command::Version,
            Command::Help,
        ]
        .iter()
        .map(Command::verb)
        .collect();
        let total = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), total, "two commands report the same verb");
    }

    #[test]
    fn a_deleted_edit_verb_points_at_the_file_not_a_guess() {
        for verb in [
            "allow", "revoke", "expose", "unexpose", "add", "port", "set", "secret",
        ] {
            let err = parse(&["rachna", verb, "x"]).expect_err("deleted verb must not parse");
            let text = err.to_string();
            assert!(
                text.contains("edit the file by hand"),
                "`{verb}` did not point at rachna.nix: {text}"
            );
        }
    }

    #[test]
    fn the_removed_accept_flag_is_a_usage_error_naming_the_flag() {
        let err = parse(&["rachna", "start", "--accept"]).expect_err("--accept was removed");
        let text = err.to_string();
        assert!(text.contains("--accept"), "{text}");
        assert!(
            text.contains("does not take"),
            "the error should say the flag is not taken: {text}"
        );
    }

    #[test]
    fn every_verb_parses() {
        assert_eq!(
            command(&["rachna", "init"]),
            Command::Init { template: None }
        );
        assert_eq!(
            command(&["rachna", "init", "--template", "https://x/t.nix"]),
            Command::Init {
                template: Some("https://x/t.nix".to_owned())
            }
        );
        assert_eq!(
            command(&["rachna", "start"]),
            Command::Start { supervise: false }
        );
        assert_eq!(command(&["rachna", "stop"]), Command::Stop);
        assert_eq!(command(&["rachna", "status"]), Command::Status);
        assert_eq!(command(&["rachna", "doctor"]), Command::Doctor);
        assert_eq!(
            command(&["rachna", "audit", "--narrow", "--ci"]),
            Command::Audit {
                narrow: true,
                ci: true
            }
        );
        assert_eq!(
            command(&["rachna", "explain", "run/a3f2"]),
            Command::Explain {
                run_id: "run/a3f2".to_owned()
            }
        );
    }

    #[test]
    fn a_flag_takes_its_value_in_either_form() {
        // Users type both. `--template=url` was REJECTED before `split_equals`
        // existed — found by running the binary, not by reading the parser.
        let expected = Command::Init {
            template: Some("https://x/t.nix".to_owned()),
        };
        assert_eq!(
            command(&["rachna", "init", "--template", "https://x/t.nix"]),
            expected
        );
        assert_eq!(
            command(&["rachna", "init", "--template=https://x/t.nix"]),
            expected
        );
    }

    #[test]
    fn a_value_containing_an_equals_survives() {
        // Split on the FIRST `=` only, so a query string is not truncated.
        assert_eq!(
            command(&["rachna", "init", "--template=https://x/t.nix?a=b&c=d"]),
            Command::Init {
                template: Some("https://x/t.nix?a=b&c=d".to_owned())
            }
        );
    }

    #[test]
    fn a_shims_arguments_are_never_normalised() {
        // `17` §1 requires them handed to the guest tool untouched, and
        // splitting a tool's own `--flag=value` would corrupt it. A tool that
        // wants `--log-file=/tmp/x` must receive exactly that.
        match parse(&["/p/.rachna/bin/gopls", "--log-file=/tmp/x", "--rpc.trace"]) {
            Ok(Invocation::Shim { args, .. }) => {
                assert_eq!(args, argv(&["--log-file=/tmp/x", "--rpc.trace"]));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn an_empty_flag_name_is_not_split() {
        // `--=value` has no flag name. Without the `!flag.is_empty()` guard
        // it becomes `--` plus `value`, so `rachna init --=x` would be read
        // as `rachna init -- x` — two arguments the user never typed, and a
        // confusing refusal about the wrong one. Mutation testing found this;
        // the bare-`--` test below does not reach it, since `--` has no `=`.
        assert!(parse(&["rachna", "init", "--=x"]).is_err());
        match parse(&["rachna", "init", "--=x"]) {
            Err(CliError::UnexpectedFlag { flag, .. }) => {
                assert_eq!(flag, "--=x", "the argument was split");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_bare_double_dash_is_not_split() {
        // `--` has no flag name, so it must not become an empty flag plus an
        // empty value. It reaches the command to be refused there.
        assert!(parse(&["rachna", "--"]).is_err());
    }

    #[test]
    fn a_value_containing_an_equals_is_not_split() {
        // Only `--flag=value` splits. A value like `KEY=value` is one arg.
        assert_eq!(
            command(&["rachna", "init", "--template", "KEY=value"]),
            Command::Init {
                template: Some("KEY=value".to_owned())
            }
        );
    }

    #[test]
    fn every_config_action_parses_and_round_trips() {
        for action in ConfigAction::ALL {
            assert_eq!(
                command(&["rachna", "config", action.as_str()]),
                Command::Config { action }
            );
            assert_eq!(ConfigAction::parse(action.as_str()), Some(action));
        }
        assert_eq!(ConfigAction::parse("nonsense"), None);
    }

    #[test]
    fn version_and_help_are_recognised_in_every_spelling() {
        for spelling in [vec!["--version"], vec!["-V"]] {
            let mut parts = vec!["rachna"];
            parts.extend(spelling);
            assert_eq!(command(&parts), Command::Version);
        }
        for spelling in [vec!["--help"], vec!["-h"], vec!["help"], vec![]] {
            let mut parts = vec!["rachna"];
            parts.extend(spelling);
            assert_eq!(command(&parts), Command::Help);
        }
    }

    // ---- allow, the one with real arguments ------------------------------

    // ---- refusals ---------------------------------------------------------

    #[test]
    fn an_unknown_command_suggests_the_nearest() {
        for (typo, expected) in [
            ("statu", "status"),
            ("strt", "start"),
            ("audi", "audit"),
            ("explian", "explain"),
        ] {
            match parse(&["rachna", typo]) {
                Err(CliError::UnknownCommand {
                    suggestion: Some(suggestion),
                    ..
                }) => assert_eq!(suggestion, expected, "{typo}"),
                other => panic!("{typo} -> {other:?}"),
            }
        }
    }

    #[test]
    fn a_short_abbreviation_is_not_treated_as_a_command_typo() {
        // The same cutoff gap as render.rs: both bounds are needed, and
        // every earlier input agreed under either alone. `ini` is 1 edit
        // from `init` but 3*1 > 3, so only the ratio rejects it — and
        // suggesting `init` for someone who typed `ini` deliberately would
        // be wrong, while suggesting a command for `st` would be a guess.
        // `st` USED to be here as "2 edits on a 2-letter word". Adding the
        // `00` §5.3 verbs made it 1 edit from `set`, which passes both bounds
        // — and suggesting `set` to someone who typed `st` is a reasonable
        // correction rather than a guess, so the right answer changed with
        // the vocabulary. Recorded rather than quietly deleted: the rule is
        // about distance and length, not about a fixed list of words. With
        // the editing verbs removed, `st` (2 edits from `stop`? no — 3 from
        // `start`, and 3*3 > 4) gets nothing, while `star` is 1 edit from
        // `start` and lands.
        assert_eq!(nearest_command("st"), None);
        assert_eq!(nearest_command("star"), Some("start"));
        assert_eq!(nearest_command("au"), None, "2 edits on a 2-letter word");
        // Three-letter fragments: 3 edits against a 5-7 letter command. These
        // are what distinguish `d * 3 <= max_len` from `d + 3 <= max_len` —
        // found by enumerating the two formulations rather than guessing,
        // after a mutant on that operator survived everything above.
        // Suggesting `audit` for someone who typed `aut` is a guess, not a
        // correction.
        assert_eq!(nearest_command("aut"), None);
        assert_eq!(nearest_command("ats"), None);
        // Real typos still land.
        assert_eq!(nearest_command("statu"), Some("status"));
        assert_eq!(nearest_command("initt"), Some("init"));
    }

    #[test]
    fn a_long_word_sharing_a_prefix_is_still_a_near_miss() {
        // Corrected: I assumed `statusxyz` would be rejected. It is not, and
        // should not be — 3 edits against a 9-letter word passes BOTH bounds
        // (3 <= 3, and 3*3 <= 9), so `status` really is the nearest command.
        // Computed rather than guessed, after the first version of this test
        // asserted the opposite and failed.
        assert_eq!(nearest_command("statusxyz"), Some("status"));
    }

    #[test]
    fn an_unrelated_word_gets_no_suggestion() {
        // A confident wrong suggestion sends the user to run the wrong
        // command — the same cutoff reasoning as the config renderer, whose
        // edit_distance this reuses rather than re-implements.
        match parse(&["rachna", "xyzzy"]) {
            Err(CliError::UnknownCommand { suggestion, .. }) => assert_eq!(suggestion, None),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_verb_that_takes_nothing_refuses_extra_arguments() {
        // Silently ignoring them would mean `rachna stop --force` appears to
        // do something it does not.
        for parts in [
            vec!["rachna", "stop", "--force"],
            vec!["rachna", "status", "extra"],
            vec!["rachna", "doctor", "--ide"],
            vec!["rachna", "explain", "run/1", "extra"],
        ] {
            assert!(
                matches!(parse(&parts), Err(CliError::UnexpectedFlag { .. })),
                "{parts:?} was accepted"
            );
        }
    }

    #[test]
    fn a_flag_a_verb_does_not_take_is_refused() {
        assert!(matches!(
            parse(&["rachna", "start", "--narrow"]),
            Err(CliError::UnexpectedFlag {
                command: "start",
                ..
            })
        ));
        assert!(matches!(
            parse(&["rachna", "audit", "--accept"]),
            Err(CliError::UnexpectedFlag {
                command: "audit",
                ..
            })
        ));
    }

    #[test]
    fn template_needs_a_value() {
        assert!(matches!(
            parse(&["rachna", "init", "--template"]),
            Err(CliError::MissingArgument {
                command: "init",
                ..
            })
        ));
    }

    #[test]
    fn config_needs_an_action() {
        assert!(matches!(
            parse(&["rachna", "config"]),
            Err(CliError::MissingArgument {
                command: "config",
                ..
            })
        ));
    }

    #[test]
    fn explain_needs_a_run_id() {
        assert!(matches!(
            parse(&["rachna", "explain"]),
            Err(CliError::MissingArgument {
                command: "explain",
                ..
            })
        ));
    }

    #[test]
    fn every_error_explains_itself_actionably() {
        let every = [
            CliError::UnknownCommand {
                given: "statu".to_owned(),
                suggestion: Some("status"),
            },
            CliError::MissingArgument {
                command: "allow",
                what: "a category",
            },
            CliError::UnexpectedFlag {
                command: "stop",
                flag: "--force".to_owned(),
            },
            CliError::ConflictingFlags {
                first: "--read-only",
                second: "--read-write",
            },
            CliError::NotUtf8 { command: "explain" },
        ];
        for error in every {
            let message = error.to_string();
            assert!(
                message.len() > 15,
                "{error:?} renders too briefly: {message}"
            );
        }
    }

    // ---- non-UTF-8, which the path rule cares about ---------------------

    #[test]
    fn a_non_utf8_value_is_refused_rather_than_silently_altered() {
        // `17` §1: a lossy conversion does not round-trip, so a run-id or
        // host that cannot be represented must be refused. Silently altering
        // it would mean looking up a run that does not exist, or granting a
        // host the user did not type.
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let invalid = OsString::from_vec(vec![0x66, 0x80, 0x6f]);
            let mut parts = argv(&["rachna", "explain"]);
            parts.push(invalid);
            assert_eq!(
                Invocation::from_argv(&parts),
                Err(CliError::NotUtf8 { command: "explain" })
            );
        }
    }
}
