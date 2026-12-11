//! The binary, end to end.
//!
//! `21-SPEC-AUDIT.md` §2.4 recorded "no `--help` text" as a gap, and `17` §1
//! accepted hand-written help as the cost of choosing `lexopt`. These tests
//! are what keeps that hand-written text honest: a verb the parser accepts
//! but the help omits is undiscoverable, and a verb the help advertises but
//! the parser rejects is a lie.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

fn rachna(args: &[&str]) -> (String, String, i32) {
    let binary = env!("CARGO_BIN_EXE_rachna");
    let output = Command::new(binary)
        .args(args)
        .output()
        .expect("the binary runs");
    (
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
        output.status.code().unwrap_or(-1),
    )
}

#[test]
fn every_verb_the_parser_accepts_appears_in_the_help() {
    // A verb that parses but is not documented is undiscoverable, which for
    // a tool with no generated help is the failure mode to guard against.
    let (help, _, code) = rachna(&["--help"]);
    assert_eq!(code, 0);
    for verb in [
        "init",
        "start",
        "stop",
        "suspend",
        "resume",
        "snapshots",
        "status",
        "exec",
        "run",
        "completions",
        "logs",
    ] {
        assert!(help.contains(verb), "`{verb}` is undocumented:\n{help}");
    }
    let flag = "--template";
    assert!(help.contains(flag), "`{flag}` is undocumented:\n{help}");
}

#[test]
fn the_help_states_the_product_invariant() {
    // The one thing a user must understand: the file is the only authority.
    let (help, _, _) = rachna(&["--help"]);
    assert!(help.contains("rachna.nix is the only authority"), "{help}");
}

#[test]
fn version_prints_the_version_and_exits_zero() {
    let (stdout, _, code) = rachna(&["--version"]);
    assert_eq!(code, 0);
    assert!(stdout.starts_with("rachna "), "{stdout}");
}

#[test]
fn completions_prints_a_script_for_a_known_shell_and_refuses_the_rest() {
    // The script goes to STDOUT so `source <(rachna completions bash)` works;
    // an unknown shell is a usage error naming the shells we ship.
    for shell in ["bash", "zsh", "fish"] {
        let (stdout, _, code) = rachna(&["completions", shell]);
        assert_eq!(code, 0, "{shell}");
        assert!(stdout.contains("rachna"), "{shell}: {stdout}");
        assert!(stdout.contains("status"), "{shell}: {stdout}");
    }
    let (_, stderr, code) = rachna(&["completions", "powershell"]);
    assert_eq!(code, 64, "stderr: {stderr}");
    assert!(
        stderr.contains("bash"),
        "names the shipped shells: {stderr}"
    );
    let (_, stderr, code) = rachna(&["completions"]);
    assert_eq!(code, 64, "stderr: {stderr}");
}

#[test]
fn logs_without_a_boot_refuses_and_says_why() {
    // HERMETIC, via HOME: the test runs in the repo, which has a rachna.nix,
    // so this IS a project — but with a fresh HOME nothing has ever booted
    // there, and the refusal must say that rather than print nothing.
    let home = std::env::temp_dir().join(format!("rachna-logs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).expect("scratch home");
    let binary = env!("CARGO_BIN_EXE_rachna");
    let output = Command::new(binary)
        .args(["logs"])
        .env("HOME", &home)
        .output()
        .expect("the binary runs");
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(77), "stderr: {stderr}");
    assert!(stderr.contains("no console log yet"), "stderr: {stderr}");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn an_unknown_command_exits_with_a_usage_code_and_a_suggestion() {
    // 64 is the conventional EX_USAGE. Exit codes are an API (`21` §3.3):
    // a script must be able to tell a usage error from a policy denial.
    let (_, stderr, code) = rachna(&["statu"]);
    assert_eq!(code, 64, "stderr: {stderr}");
    assert!(stderr.contains("did you mean `status`"), "{stderr}");
}

#[test]
fn the_removed_stub_verbs_are_usage_errors_not_silent_noops() {
    // `doctor`/`config`/`audit`/`explain` were deleted rather than left as
    // exit-70 stubs: a removed verb must say so (64, EX_USAGE, with a
    // suggestion), never exit 0 or panic.
    for verb in ["doctor", "config", "audit", "explain"] {
        let (_, stderr, code) = rachna(&[verb]);
        assert_eq!(code, 64, "{verb}: stderr: {stderr}");
        assert!(stderr.contains("unknown command"), "{verb}: {stderr}");
        assert!(!stderr.contains("panicked"), "{verb}: {stderr}");
    }
}

#[test]
fn status_all_on_an_empty_home_lists_nothing_and_exits_zero() {
    // HERMETIC, via HOME, like the status test below.
    let home = std::env::temp_dir().join(format!("rachna-allbin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).expect("scratch home");
    let binary = env!("CARGO_BIN_EXE_rachna");
    let output = Command::new(binary)
        .args(["status", "--all"])
        .env("HOME", &home)
        .output()
        .expect("the binary runs");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        stdout.contains("nothing is running in any project"),
        "stdout: {stdout}"
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn status_reports_rather_than_refusing() {
    // HERMETIC, via HOME. This test read the developer's real `~/.rachna`
    // and failed on a state file left by an earlier buggy build: a dead pid
    // in a format the parser no longer accepted. The assertion was right
    // and the environment was shared, which is the worse kind of flake —
    // it fails for reasons that have nothing to do with the change under
    // test, and it can also PASS because of leftovers.
    let home = std::env::temp_dir().join(format!("rachna-status-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).expect("scratch home");

    // The first verb that does real work. It runs in any directory — a
    // project with no `rachna.nix` is "stopped", not an error, because
    // `00` §5.2 makes `status` the thing you type when you are not sure
    // what is going on.
    let binary = env!("CARGO_BIN_EXE_rachna");
    let output = Command::new(binary)
        .arg("status")
        .env("HOME", &home)
        .output()
        .expect("the binary runs");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let code = output.status.code().unwrap_or(-1);
    assert_eq!(code, 0, "stderr: {stderr}");
    assert!(
        stdout.contains("stopped") || stdout.contains("running"),
        "stdout: {stdout}"
    );
    // And it names where the state lives, so a user can find or delete it.
    assert!(stdout.contains("state:"), "stdout: {stdout}");
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn status_all_sweeps_a_stale_record_instead_of_listing_it() {
    // HERMETIC, via HOME. A record naming only dead pids (pid 0 is never a
    // user process) is a killed supervisor: `status --all` must DELETE it
    // and its ephemeral runtime files, not list it — "always clean it".
    let home = std::env::temp_dir().join(format!("rachna-sweep-bin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let run = home.join(".rachna/projects/dead-aaaa/run");
    std::fs::create_dir_all(&run).expect("scratch home");
    std::fs::write(run.join("running"), "rachna-supervisor 0\n").expect("write record");
    std::fs::write(run.join("api.sock"), b"x").expect("write socket");
    std::fs::write(run.join("console.log"), b"RACHNA-READY\n").expect("write log");

    let binary = env!("CARGO_BIN_EXE_rachna");
    let output = Command::new(binary)
        .args(["status", "--all"])
        .env("HOME", &home)
        .output()
        .expect("the binary runs");
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(0), "stderr: {stderr}");
    assert!(
        stdout.contains("nothing is running in any project"),
        "stdout: {stdout}"
    );
    assert!(
        stderr.contains("cleaned 1 stale"),
        "the sweep must say what it cleaned: {stderr}"
    );
    assert!(
        !run.join("running").exists(),
        "the stale record was removed"
    );
    assert!(
        !run.join("api.sock").exists(),
        "the ephemeral socket was removed"
    );
    assert!(
        run.join("console.log").exists(),
        "the console log is evidence and must survive the sweep"
    );
    let _ = std::fs::remove_dir_all(&home);
}

#[test]
fn no_invocation_panics() {
    // Over every verb and several malformed forms: a panic in argument
    // handling is the one failure a user cannot act on.
    let invocations: &[&[&str]] = &[
        &[],
        &["--help"],
        &["--version"],
        &["init"],
        &["init", "--template"],
        &["start", "--accept"],
        &["stop", "--force"],
        &["doctor"],
        &["config"],
        &["audit", "--narrow", "--ci"],
        &["explain"],
        &["allow"],
        &["allow", "fs", "/w", "--read-only", "--read-write"],
        &["completions", "zsh"],
        &["completions", "nonesuch"],
        &["logs"],
        &["logs", "--bogus"],
        &["xyzzy"],
        &["-"],
        &["--"],
    ];
    for args in invocations {
        let (_, stderr, code) = rachna(args);
        assert!(!stderr.contains("panicked"), "{args:?} panicked:\n{stderr}");
        // The defined set, per `21` §3.3's "exit codes are an API". It grew
        // when `start` and `stop` began doing work, and this assertion is
        // what caught that — a verb returning an undefined code is a script
        // that cannot branch on it.
        //
        //   0   worked
        //   64  EX_USAGE — the invocation was not understood
        //   70  not built yet
        //   74  tried and failed
        //   77  refused: the policy is wrong, or cannot be enforced
        assert!(
            matches!(code, 0 | 64 | 70 | 74 | 77),
            "{args:?} exited {code}, which is not a defined code"
        );
    }
}

#[test]
fn a_command_that_cannot_work_exits_non_zero() {
    // THE gap mutation testing found. `every_defined_exit_code_is_one_of_the_set`
    // asserts the code is in `{0, 64, 70, 74, 77}` — and **0 is in that
    // set**, so a mutant replacing any command's body with
    // `Default::default()` (which is `ExitCode::SUCCESS`) satisfies it.
    // Roughly a dozen survivors were exactly that shape.
    //
    // So this asserts the code is NOT zero where it must not be. Each case
    // is a situation a user reaches by accident, and a script branching on
    // success would do the wrong thing for every one of them.
    let dir = std::env::temp_dir().join(format!("rachna-nonzero-{}", std::process::id()));
    let home = dir.join("home");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&home).expect("scratch dirs");

    let binary = env!("CARGO_BIN_EXE_rachna");
    let run = |args: &[&str]| -> (String, i32) {
        let out = Command::new(binary)
            .args(args)
            .current_dir(&dir)
            .env("HOME", &home)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("the binary runs");
        (
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
            out.status.code().unwrap_or(-1),
        )
    };

    // No `rachna.nix` at all. `start` must refuse — it has nothing to
    // evaluate — and so must `resume`, which is asked to restore something
    // that does not exist.
    //
    // `suspend` is NOT in this list, and that is the contract rather than
    // an oversight: with nothing running it prints "nothing to suspend" and
    // exits 0, because `00` §5.2 makes these commands safe to type when you
    // are unsure what is going on. Asserting non-zero there failed, which
    // is the test learning the contract rather than the contract being
    // wrong.
    for args in [vec!["start"], vec!["resume"], vec!["resume", "a-name"]] {
        let (text, code) = run(&args);
        assert_ne!(
            code, 0,
            "`{args:?}` succeeded with no rachna.nix, which it cannot have \
             done:\n{text}"
        );
    }

    // And `suspend` with nothing running SUCCEEDS, saying so. Asserted
    // rather than merely excluded above, so the distinction is pinned: a
    // future change making it refuse would be a behaviour change, not a
    // silent one.
    let (text, code) = run(&["suspend"]);
    assert_eq!(
        code, 0,
        "`suspend` with nothing running should succeed:\n{text}"
    );
    assert!(
        text.contains("nothing to suspend"),
        "`suspend` succeeded without saying there was nothing to do:\n{text}"
    );

    // An unusable snapshot name is refused specifically, not merely
    // non-zero: 77 is "the policy or the request is wrong".
    let (text, code) = run(&["resume", "../escape"]);
    assert_eq!(
        code, 77,
        "a path-shaped snapshot name was not refused:\n{text}"
    );

    // And the two that DO work without a config still work — otherwise this
    // test would pass against a binary that refuses everything.
    for args in [vec!["--version"], vec!["--help"], vec!["status"]] {
        let (text, code) = run(&args);
        assert_eq!(code, 0, "`{args:?}` should succeed anywhere:\n{text}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Whether `nix` is on PATH, and therefore whether the policy gate is
/// reachable at all.
///
/// The gate EVALUATES `rachna.nix` before showing it, so without `nix` the
/// binary exits 74 ("could not run `nix`") long before any gate behaviour
/// happens. Two tests asserted gate exit codes and both failed that way in
/// the `mutants` job, whose container has no nix — and the second only
/// surfaced after the first was fixed, which is why this is one helper
/// rather than two copies of the same check.
///
/// The property is still covered in CI: the `devenv` job runs the full gate
/// inside a shell that has nix. "Skips in some jobs" and "unchecked in CI"
/// are different claims.
fn nix_is_available() -> bool {
    std::process::Command::new("nix")
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[test]
fn init_writes_a_config_that_is_valid_and_denies_by_default() {
    // `init` RETURNING SUCCESS IS NOT THE PROPERTY. `ExitCode::default()`
    // is success, so a mutant that wrote no file at all exited 0 and
    // survived every test — the suite only checked the exit code, and
    // `rachna init` printing "wrote rachna.nix" without writing one is the
    // first thing a new user hits.
    //
    // So this asserts the FILE: that it exists, that it parses, and that
    // what it grants is nothing.
    let dir = std::env::temp_dir().join(format!("rachna-init-{}", std::process::id()));
    let home = dir.join("home");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&home).expect("scratch dirs");

    let binary = env!("CARGO_BIN_EXE_rachna");
    let output = Command::new(binary)
        .arg("init")
        .current_dir(&dir)
        .env("HOME", &home)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("the binary runs");
    assert_eq!(output.status.code(), Some(0), "init must succeed");

    let config = dir.join("rachna.nix");
    assert!(
        config.is_file(),
        "init exited zero and wrote no rachna.nix — the exact mutant that \
         survived"
    );
    let text = std::fs::read_to_string(&config).expect("rachna.nix is readable");
    assert!(!text.trim().is_empty(), "rachna.nix is empty");

    // DENY BY DEFAULT, which is the product's central claim (`00` §1): the
    // starter config's only active network grant is the Nix binary cache.
    // The default tier is `allowlist` because it is now enforceable WITHOUT
    // root on macOS: the guest gets no network device at all and reaches
    // the network only through a host-side CONNECT proxy that applies the
    // list per connection (`crate::proxy`). The old default `none` existed
    // only because an enforced allowlist then needed /dev/bpf (root-only)
    // and Rachna correctly refused to start with a policy it could not
    // enforce — but "cannot fetch packages" is a confusing first-run
    // failure, so the cache grant ships ACTIVE under the rootless proxy.
    assert!(
        text.contains("tier = \"allowlist\";"),
        "the starter config must default to an enforced allowlist: {text}"
    );
    assert!(
        text.lines().any(|l| l
            .trim_start()
            .starts_with("network.allow = [ \"cache.nixos.org:443\" ];")),
        "the starter config must ACTIVELY allow only the binary cache: {text}"
    );
    assert!(
        !text.contains("network.allow = [ \"*\"") && !text.contains("tier = \"open\""),
        "the starter config must not be permissive: {text}"
    );
    assert!(
        text.contains("environment.packages = [ ]"),
        "the starter config must declare no packages: {text}"
    );

    // It must also be REAL NIX. A template that parses as text and fails
    // to evaluate turns `init` straight into an error on the next command.
    if nix_is_available() {
        let evaluated = Command::new("nix")
            .args(["eval", "--json", "-f"])
            .arg(&config)
            .current_dir(&dir)
            .env("HOME", &home)
            .output()
            .expect("nix runs");
        assert!(
            evaluated.status.success(),
            "the starter rachna.nix does not evaluate: {}",
            String::from_utf8_lossy(&evaluated.stderr)
        );
        let json = String::from_utf8_lossy(&evaluated.stdout);
        // The keys the parser reads, in the shape it expects. A template
        // that evaluates to the wrong SHAPE fails at `start` instead, where
        // the message is about a config the user did not write.
        // The starter config's only network grant is the binary cache, and
        // that is the whole active network block — enforceable rootlessly
        // via the CONNECT proxy, so it ships active.
        for key in ["tier", "profile", "environment"] {
            assert!(json.contains(key), "{key} missing from {json}");
        }
        assert!(
            json.contains("\"network\":{\"allow\":[\"cache.nixos.org:443\"]}"),
            "the starter config must allow only the cache: {json}"
        );
    } else {
        println!("SKIP: no `nix`, so the template is checked as text only");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn every_start_prints_the_access_summary_even_when_approved() {
    // THE user-reported defect, at the binary. `00` §3.10c once said
    // "thereafter start is silent", the implementation followed it, and a
    // second `start` printed nothing and launched. The correction: the
    // summary prints every time; only the keypress is conditional.
    //
    // Driven through the real binary because the defect was in `main.rs`'s
    // wiring — `run::check` can be right while nothing prints it.
    let dir = std::env::temp_dir().join(format!("rachna-gate-{}", std::process::id()));
    let home = dir.join("home");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&home).expect("scratch dirs");

    let binary = env!("CARGO_BIN_EXE_rachna");
    let run = |args: &[&str]| -> (String, i32) {
        let output = Command::new(binary)
            .args(args)
            .current_dir(&dir)
            .env("HOME", &home)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("the binary runs");
        (
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
            output.status.code().unwrap_or(-1),
        )
    };

    if !nix_is_available() {
        println!("SKIP: no `nix` on PATH, so the gate is never reached");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }

    let (_, code) = run(&["init"]);
    assert_eq!(code, 0, "init failed");
    let config = dir.join("rachna.nix");
    let text = std::fs::read_to_string(&config).expect("rachna.nix");
    // `tier = "none"` AND a mount. Two separate things are needed and I
    // only fixed one before:
    //
    //   the grant set must be NON-EMPTY, or `needs_input` is false and the
    //   gate never asks — hence the mount
    //
    //   the tier must be `none` on LINUX, because there the broker path
    //   needs the tap helper (`rachna-netd`, not built) and `start`
    //   refuses before the gate; on macOS an allowlist is enforced
    //   rootlessly by the CONNECT proxy, but the test must behave the same
    //   on both, so it pins `none` and swaps the active cache grant for a
    //   mount grant (enforceable on every platform).
    //
    // The init template now ships `tier = "allowlist"` with the cache grant
    // ACTIVE — enforceable without root via the proxy — so both lines are
    // replaced here.
    std::fs::write(
        &config,
        text.replace("tier = \"allowlist\";", "tier = \"none\";")
            .replace(
                "network.allow = [ \"cache.nixos.org:443\" ];",
                "filesystem.mounts = [ { source = \"/tmp\"; } ];",
            ),
    )
    .expect("widen");
    // the auto-accept is announced rather than silent, so a pipeline's log
    // shows what was permitted.
    let (first, code) = run(&["start"]);
    assert_ne!(code, 77, "a piped start was refused by the gate:\n{first}");
    assert!(first.contains("/tmp"), "{first}");
    assert!(
        first.contains("not a terminal — accepting"),
        "a piped start did not announce the auto-accept:\n{first}"
    );

    // THE ASSERTION. The second start must still say what it permits.
    let (second, _) = run(&["start"]);
    assert!(
        second.contains("/tmp"),
        "an approved start was SILENT about what it permits:\n{second}"
    );
    // And it must not claim this is the first run, which would be a lie the
    // user can detect — and a gate they stop believing.
    assert!(
        !second.contains("has not run here before"),
        "an approved start claimed it had never run here:\n{second}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn exec_without_a_running_environment_refuses_with_a_defined_code() {
    // Kills the `exec_line -> Default::default()` mutant: Default would
    // exit 0 silently, which is the one answer `exec` must never give when
    // nothing is running — a script reading rc 0 would believe the command
    // ran.
    let dir = std::env::temp_dir().join(format!("rachna-exec-refuse-{}", std::process::id()));
    let home = dir.join("home");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&home).expect("scratch dirs");

    let binary = env!("CARGO_BIN_EXE_rachna");
    let output = Command::new(binary)
        .args(["exec", "true"])
        .current_dir(&dir)
        .env("HOME", &home)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("the binary runs");
    assert_eq!(
        output.status.code(),
        Some(77),
        "exec with nothing running must refuse with 77, got {:?}: {}",
        output.status.code(),
        String::from_utf8_lossy(&output.stderr)
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("nothing is running here"),
        "the refusal must say why: {stderr}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn start_returns_rather_than_blocking_forever() {
    // THE property, and it is not obvious. A VZ guest lives inside the
    // process that created it (`02` §6), so the first wiring of `start`
    // booted the VM inline and blocked forever to keep it alive. That hung
    // `no_invocation_panics` and with it the whole gate — the suite simply
    // stopped, with no failure to read.
    //
    // A command that cannot return cannot be scripted and cannot be
    // tested, so `start` spawns a supervisor and returns. This asserts the
    // RETURNING, not the booting: it runs with no guest image installed,
    // which is a fast refusal on any host.
    let dir = std::env::temp_dir().join(format!("rachna-returns-{}", std::process::id()));
    let home = dir.join("home");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&home).expect("scratch dirs");

    let binary = env!("CARGO_BIN_EXE_rachna");
    let run = |args: &[&str]| -> i32 {
        Command::new(binary)
            .args(args)
            .current_dir(&dir)
            .env("HOME", &home)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("the binary runs")
            .status
            .code()
            .unwrap_or(-1)
    };
    assert_eq!(run(&["init"]), 0, "init failed");

    // No flag needed: piped (stdin null), so the gate auto-accepts. The
    // point is what happens AFTER that, which is where the block was.
    let started = std::time::Instant::now();
    let code = run(&["start"]);
    let took = started.elapsed();

    assert!(
        took < std::time::Duration::from_secs(60),
        "`start` took {took:?} — it is blocking rather than returning"
    );
    // Any defined code is fine; hanging is not. With no image installed
    // this refuses, which is the fast path.
    assert!(
        matches!(code, 0 | 64 | 70 | 74 | 77),
        "`start` exited {code}, which is not a defined code"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_pipeline_auto_accepts_and_a_terminal_still_waits_for_the_keypress() {
    // `00` §3.10c, updated: at a TTY the gate is a keypress and NOTHING
    // else — there is no flag anymore, so no shortcut past it can exist.
    // With no TTY (a pipeline or CI) there is no keypress to wait for, so
    // `start` accepts after printing the summary and says so in the log.
    // A cloned config's permissions can never be accepted in the same
    // breath as asking to start it, because accepting requires either a
    // human at a terminal or no terminal at all — never a flag.
    //
    // BOTH halves are tested, and the TTY half needs a real pty, because a
    // pipe exercises the auto-accept branch, not the keypress one.
    let dir = std::env::temp_dir().join(format!("rachna-accept-{}", std::process::id()));
    let home = dir.join("home");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&home).expect("scratch dirs");
    // A config with a REAL grant: an empty grant set needs no
    // acknowledgement (there is nothing to accept), so testing against one
    // would pass whatever the flag did. That is exactly the weak test that
    // first made me think the gate had been defeated.
    std::fs::write(
        dir.join("rachna.nix"),
        // A FILESYSTEM mount, not a network grant. A network allowlist is
        // refused BEFORE the gate on a host that cannot enforce it — Linux
        // says "this host cannot enforce it: rachna-netd is not built yet"
        // — so the gate never runs and "not a terminal" never prints. The
        // test passed on macOS and failed in the `devenv` job for exactly
        // that reason.
        //
        // The grant only has to be non-empty: `needs_input` requires a
        // non-empty summary, and a mount is enforceable on every platform.
        "{\n  tier = \"none\";\n  profile = \"development\";\n  \
         filesystem.mounts = [ { source = \"/tmp\"; } ];\n}\n",
    )
    .expect("config");

    let binary = env!("CARGO_BIN_EXE_rachna");
    let run = |args: &[&str]| -> (String, i32) {
        let out = Command::new(binary)
            .args(args)
            .current_dir(&dir)
            .env("HOME", &home)
            // The pipe IS the condition under test: no terminal.
            .stdin(std::process::Stdio::null())
            .output()
            .expect("the binary runs");
        (
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
            out.status.code().unwrap_or(-1),
        )
    };

    // THE GATE NEEDS `nix`, because the policy is evaluated before it is
    // shown. Without `nix` on PATH `rachna` exits 74 (cannot evaluate)
    // long before reaching the gate, which is correct behaviour and not
    // what this test is about — it failed exactly that way in the
    // `mutants` job, whose container has no nix.
    //
    // Said out loud rather than passing quietly: a green run that silently
    // checked nothing is the failure mode this whole test exists to
    // prevent.
    //
    // The property is still checked in CI — the `devenv` job runs the full
    // gate inside a shell that HAS nix, so this skips only in the jobs
    // that could never reach the gate. Worth stating, because "it skips in
    // CI" and "it is unchecked in CI" are different claims.
    if !nix_is_available() {
        println!("SKIP: no `nix` on PATH, so the gate is never reached");
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }

    // WITHOUT any flag, piped: no keypress exists to wait for, so the gate
    // accepts AFTER printing the summary — and says so. The summary is
    // still shown first: `00` §3.10c wants the grants visible every time,
    // not only when they are accepted.
    let (text, code) = run(&["start"]);
    assert_ne!(code, 77, "a piped start was refused by the gate: {text}");
    assert!(
        text.contains("not a terminal — accepting"),
        "a piped start did not announce the auto-accept: {text}"
    );
    assert!(text.contains("/tmp"), "the grants were not shown: {text}");

    // The `--accept` flag is GONE. "Is this CI?" has exactly one honest
    // answer — stdin is not a terminal — so there is no flag to define,
    // and a flag nobody can define precisely gets aliased into muscle
    // memory. It is now a usage error that names the flag.
    let (flagged, code) = run(&["start", "--accept"]);
    assert_eq!(
        code, 64,
        "the removed --accept flag was not a usage error: {flagged}"
    );
    assert!(flagged.contains("--accept"), "{flagged}");

    // AT A TERMINAL the flag must do nothing, and this is the half that
    // matters: `interactive` comes from `stdin().is_terminal()`, so only a
    // real pty reaches the branch `00` §3.10c cares about.
    //
    // Driven from RUST, via `rustix::pty`. The first version shelled out to
    // `python3`, which does not exist in the devenv shell where tests run —
    // so it captured nothing and skipped silently, forever. A test that
    // cannot run in the project's own test environment is not a test.
    // A SEPARATE HOME. The piped `--accept` above RECORDED an approval, so
    // by this point the grant set is approved and there is nothing left to
    // gate — the first version of this test asserted against "running
    // under these grants" and failed for its own earlier side effect.
    // Approval is per-project-per-machine state, and a test that shares it
    // between cases is testing the order it happens to run them in.
    let fresh_home = dir.join("home-tty");
    std::fs::create_dir_all(&fresh_home).expect("a fresh home");

    let pty =
        rustix::pty::openpt(rustix::pty::OpenptFlags::RDWR | rustix::pty::OpenptFlags::NOCTTY)
            .expect("a pty");
    rustix::pty::grantpt(&pty).expect("grantpt");
    rustix::pty::unlockpt(&pty).expect("unlockpt");
    let name = rustix::pty::ptsname(&pty, Vec::new()).expect("ptsname");
    let slave_path =
        std::path::PathBuf::from(String::from_utf8(name.into_bytes()).expect("a utf-8 tty name"));

    // The child's stdin IS the pty slave, which is what makes
    // `is_terminal()` true for it.
    let slave_in = std::fs::File::open(&slave_path).expect("open the slave");
    let slave_out = std::fs::OpenOptions::new()
        .write(true)
        .open(&slave_path)
        .expect("open the slave for writing");
    let mut child = Command::new(binary)
        .args(["start"])
        .current_dir(&dir)
        .env("HOME", &fresh_home)
        .stdin(std::process::Stdio::from(slave_in))
        .stdout(std::process::Stdio::from(
            slave_out.try_clone().expect("clone"),
        ))
        .stderr(std::process::Stdio::from(slave_out))
        .spawn()
        .expect("spawn under a pty");

    // Read until the question appears, it starts anyway, or time runs out.
    // No key is ever sent: the point is that it must WAIT.
    let mut seen = String::new();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut buffer = [0_u8; 4096];
    while std::time::Instant::now() < deadline {
        match rustix::io::read(&pty, &mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                seen.push_str(&String::from_utf8_lossy(&buffer[..n]));
                if seen.contains("[a] accept") || seen.contains("started") {
                    break;
                }
            }
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => break,
        }
    }
    let _ = child.kill();
    let _ = child.wait();

    assert!(
        !seen.trim().is_empty(),
        "the pty captured nothing, so this asserted on no evidence"
    );
    assert!(
        seen.contains("[a] accept"),
        "`start` at a TTY did not ask for the keypress — the gate must never \
         start on its own at a terminal (`00` §3.10c). Got:\n{seen}"
    );
    assert!(
        !seen.contains("started"),
        "`start` STARTED at a TTY with no keypress:\n{seen}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn snapshot_names_are_validated_before_anything_is_written() {
    // A snapshot name becomes a FILENAME, so `../escape` is an attempt to
    // write outside the project whether or not anyone meant it that way —
    // the same reasoning `layout::ProjectId` applies to project
    // directories.
    //
    // Checked at the binary because that is where a name arrives: the
    // module's own tests prove the rule, and this proves the rule is
    // reached before any work happens.
    let dir = std::env::temp_dir().join(format!("rachna-snapname-{}", std::process::id()));
    let home = dir.join("home");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&home).expect("scratch dirs");

    let binary = env!("CARGO_BIN_EXE_rachna");
    let run = |args: &[&str]| -> (String, i32) {
        let out = Command::new(binary)
            .args(args)
            .current_dir(&dir)
            .env("HOME", &home)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("the binary runs");
        (
            format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ),
            out.status.code().unwrap_or(-1),
        )
    };
    assert_eq!(run(&["init"]).1, 0, "init failed");

    // First assert a GOOD name gets past validation, or the refusals below
    // would pass against a verb that refuses everything.
    let (good, _) = run(&["resume", "a-fine-name"]);
    assert!(
        !good.contains("not a path") && !good.contains("typeable"),
        "a valid name was refused as invalid: {good}"
    );

    for attempt in ["../escape", "a/b", ".."] {
        let (text, code) = run(&["resume", attempt]);
        assert_eq!(code, 77, "`{attempt}` was not refused: {text}");
        assert!(
            text.contains("not a path"),
            "`{attempt}` was refused without saying why: {text}"
        );
    }

    // `snapshots` runs anywhere and reports rather than failing — the same
    // rule `status` follows (`00` §5.2).
    let (listing, code) = run(&["snapshots"]);
    assert_eq!(code, 0, "snapshots failed: {listing}");
    assert!(
        listing.contains("rachna suspend"),
        "an empty listing should say how to make one: {listing}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(target_os = "macos")]
#[test]
fn the_binary_carries_the_virtualization_entitlement() {
    // 02 §4, measured: without `com.apple.security.virtualization`,
    // VZVirtualMachine.init THROWS NSInvalidArgumentException — a crash
    // rather than an error return. So an unsigned binary does not degrade,
    // it dies, and `ci/gate.sh` signs as part of the gate.
    //
    // Asserted on the built artefact rather than trusting the script, since
    // `codesign` exits 0 whether or not the entitlement took.
    //
    // THE SIGNATURE IS SIGNED HERE, not assumed. Any `cargo build` or `cargo
    // test` relinks the binary and DISCARDS its signature — found by this
    // test failing against a binary the gate had just signed. So "the gate
    // signs it" is not a property that survives the next build, and a
    // release process must sign after its final link, never before.
    let binary = env!("CARGO_BIN_EXE_rachna");
    let signed = Command::new("./ci/sign-macos.sh")
        .arg(binary)
        .output()
        .expect("the signing script runs");
    assert!(
        signed.status.success(),
        "signing failed: {}",
        String::from_utf8_lossy(&signed.stderr)
    );

    let output = Command::new("codesign")
        .args(["-d", "--entitlements", "-", binary])
        .output()
        .expect("codesign runs on macOS");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        combined.contains("com.apple.security.virtualization"),
        "this binary would crash on first VM use. Run ci/sign-macos.sh.\n{combined}"
    );
}

/// `exec` in the first moments of a `start` gets 125 + "not connected" from
/// the supervisor and retries within the window. That retry note must NOT
/// leak to the user's stderr when a retry succeeds (measured on the real
/// guest: the note printed, then the exec succeeded — the note looked like
/// a failure), and it MUST appear when every attempt fails, so the buffered
/// stderr is provably flushed on the final answer.
#[test]
fn exec_retries_not_connected_silently_but_reports_it_when_it_never_connects() {
    use rachna::layout::{ProjectId, ProjectPaths};
    use rachna::protocol::{Exited, Kind};
    use rachna::transport::{Connection, Side};
    use std::os::unix::net::UnixListener;

    // Short base: the api socket path must fit in SUN_LEN (~104 chars on
    // macOS), and `std::env::temp_dir()` on macOS is already ~50.
    let dir = std::path::PathBuf::from(format!("/tmp/rx-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let home = dir.join("home");
    std::fs::create_dir_all(&home).expect("home");
    let binary = env!("CARGO_BIN_EXE_rachna");
    let refuse: &[u8] =
        b"rachna: the guest agent is not connected - the image may not ship rachna-agent yet\n";

    // The binary derives the project dir from cwd + HOME exactly like
    // `main.rs`'s `project_slug`: `<name>-<fnv1a(canonical path)>`. Replicated
    // here so the test can pre-create the state file and api socket.
    let paths_for = |proj: &std::path::Path| -> ProjectPaths {
        let canonical = proj.canonicalize().expect("canonical");
        let name = canonical
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "project".to_owned());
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
        let mut hash: u32 = 0x811c_9dc5;
        for byte in canonical.to_string_lossy().as_bytes() {
            hash ^= u32::from(*byte);
            hash = hash.wrapping_mul(0x0100_0193);
        }
        ProjectPaths::new(
            &home.join(".rachna"),
            &ProjectId::new(format!("{safe}-{hash:x}")).expect("id"),
        )
    };
    let fake_running = |paths: &ProjectPaths| {
        std::fs::create_dir_all(paths.runtime_dir()).expect("runtime dir");
        // Our own pid: alive, so `already_running` sees a running environment.
        std::fs::write(
            rachna::supervise::state_file(paths),
            format!("rachna-supervisor {}\n", std::process::id()),
        )
        .expect("state file");
        UnixListener::bind(paths.supervisor_socket()).expect("bind supervisor socket")
    };
    let run_exec = |proj: &std::path::Path| -> (String, String, i32) {
        let output = Command::new(binary)
            .args(["exec", "true"])
            .current_dir(proj)
            .env("HOME", &home)
            .stdin(std::process::Stdio::null())
            .output()
            .expect("the binary runs");
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
            output.status.code().unwrap_or(-1),
        )
    };
    // One framed answer per accepted connection: read the Exec frame, then
    // send the scripted Stderr/Exited (or Stdout/Exited) frames.
    let answer = |listener: &UnixListener, script: &[u8]| {
        let (stream, _) = listener.accept().expect("accept");
        let mut conn = Connection::new(stream, Side::Agent);
        let _ = conn.receive().expect("the Exec frame");
        if script == b"refuse" {
            conn.send(Kind::Stderr, refuse).expect("send");
            conn.send(Kind::Exited, &Exited { code: 125 }.encode())
                .expect("send");
        } else {
            conn.send(Kind::Stdout, b"ok\n").expect("send");
            conn.send(Kind::Exited, &Exited { code: 0 }.encode())
                .expect("send");
        }
    };

    // Scenario A: first attempt refused, retry succeeds. The note must not
    // leak; the command's output must come through with rc 0.
    let proj_a = dir.join("proj-a");
    std::fs::create_dir_all(&proj_a).expect("proj");
    let listener_a = fake_running(&paths_for(&proj_a));
    let server_a = std::thread::spawn(move || {
        answer(&listener_a, b"refuse");
        answer(&listener_a, b"ok");
    });
    let (stdout, stderr, code) = run_exec(&proj_a);
    // Not joined: if the binary under test never connects, the server
    // thread would block the join forever instead of letting the test fail.
    drop(server_a);
    assert_eq!(code, 0, "the retry must succeed, got {code}: {stderr}");
    assert!(
        stdout.contains("ok\n"),
        "stdout must carry the command's output: {stdout:?}"
    );
    assert!(
        !stderr.contains("not connected"),
        "a succeeded retry must not print the not-connected note: {stderr}"
    );

    // Scenario B: every attempt refused. After the window the exec reports
    // the failure WITH the note — the buffered stderr is flushed on the
    // final answer, not swallowed.
    let proj_b = dir.join("proj-b");
    std::fs::create_dir_all(&proj_b).expect("proj");
    let listener_b = fake_running(&paths_for(&proj_b));
    let server_b = std::thread::spawn(move || loop {
        answer(&listener_b, b"refuse");
    });
    let (_, stderr, code) = run_exec(&proj_b);
    assert_eq!(
        code, 125,
        "a permanently unconnected agent must surface 125, got {code}"
    );
    assert!(
        stderr.contains("not connected"),
        "the final failure must still say why: {stderr}"
    );
    drop(server_b);

    let _ = std::fs::remove_dir_all(&dir);
}
