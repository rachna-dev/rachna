//! Smoke tests written as a USER'S JOURNEY, not as internals: each test walks
//! the CLI exactly the way someone trying rachna out would, in a fresh HOME
//! and a fresh project directory, and asserts on what a user would see.
//!
//! These run on every platform (macOS and Linux) because nothing here needs
//! a hypervisor — the boot-level journey lives in `ci/smoke.sh`, which runs
//! against a real machine, and in `tests/macos_full_stack.rs`.
//!
//! Rule from AGENTS.md: assert on observable outcomes a user sees, never on
//! internals — every assertion here is on stdout/stderr/exit-code/files.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Command;

/// A fresh HOME and a fresh empty project directory, cleaned up on drop.
struct User {
    home: PathBuf,
    project: PathBuf,
}

impl User {
    fn new(test: &str) -> Self {
        let root = std::env::temp_dir().join(format!("rachna-smoke-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = root.join("home");
        let project = root.join("my-app");
        std::fs::create_dir_all(&home).expect("home");
        std::fs::create_dir_all(&project).expect("project");
        Self { home, project }
    }

    /// Run the rachna binary as this user, in their project directory.
    fn rachna(&self, args: &[&str]) -> (String, String, i32) {
        let binary = env!("CARGO_BIN_EXE_rachna");
        let output = Command::new(binary)
            .args(args)
            .current_dir(&self.project)
            .env("HOME", &self.home)
            .env_remove("RACHNA_IRON_PROXY_BIN")
            .stdin(std::process::Stdio::null())
            .output()
            .expect("the binary runs");
        (
            String::from_utf8_lossy(&output.stdout).into_owned(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
            output.status.code().unwrap_or(-1),
        )
    }

    fn read_config(&self) -> String {
        std::fs::read_to_string(self.project.join("rachna.nix")).expect("rachna.nix exists")
    }
}

impl Drop for User {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.home.parent().expect("root"));
    }
}

#[test]
fn journey_a_new_user_init_start_refusal_exec_stop() {
    let user = User::new("journey");

    // 1. `rachna init` writes a config and says what to do next.
    let (out, err, code) = user.rachna(&["init"]);
    assert_eq!(code, 0, "init failed: {err}");
    assert!(out.contains("wrote"), "{out}");
    assert!(out.contains("rachna start"), "{out}");
    let config = user.read_config();
    assert!(
        config.contains("tier"),
        "the template names the tier:\n{config}"
    );

    // 2. Running init again refuses rather than overwriting — the file is
    //    the authority, so clobbering it silently would be wrong.
    let (_, err, code) = user.rachna(&["init"]);
    assert_eq!(code, 77, "second init must refuse: {err}");
    assert!(err.contains("already exists"), "{err}");

    // 3. With nothing running, status says so plainly, and exec/run refuse
    //    with the actionable message and exit 77 — a user must be told
    //    `rachna start first`, not shown a stack trace.
    let (out, _, code) = user.rachna(&["status"]);
    assert_eq!(code, 0);
    assert!(out.contains("stopped") || out.contains("nothing"), "{out}");
    let (_, err, code) = user.rachna(&["exec", "echo", "hi"]);
    assert_eq!(code, 77, "{err}");
    assert!(
        err.contains("rachna start") && err.contains("first"),
        "{err}"
    );
    // `run` checks the config first: with no `dev` entrypoint declared it
    // says so (exit 74), not "nothing running".
    let (_, err, code) = user.rachna(&["run", "dev"]);
    assert_eq!(code, 74, "{err}");
    assert!(err.contains("no entrypoint"), "{err}");
    // With the entrypoint declared but nothing running: exit 77, start first.
    std::fs::write(
        user.project.join("rachna.nix"),
        "{ tier = \"none\"; profile = \"development\"; entrypoints = { dev = \"true\"; }; }\n",
    )
    .expect("write");
    let (_, err, code) = user.rachna(&["run", "dev"]);
    assert_eq!(code, 77, "{err}");
    assert!(
        err.contains("rachna start") && err.contains("first"),
        "{err}"
    );

    // 4. stop with nothing running is a clean answer, not a crash (101 is a
    //    panic; anything else with a message is a refusal or a no-op note).
    let (out, err, code) = user.rachna(&["stop"]);
    assert_ne!(code, 101, "stop must never panic: {err}");
    assert!(
        code == 0 || code == 77 || code == 74,
        "unexpected exit {code}: {out}{err}"
    );

    // 5. snapshots with nothing parked is empty, exit 0.
    let (out, _, code) = user.rachna(&["snapshots"]);
    assert_eq!(code, 0);
    assert!(!out.contains("resume"), "no snapshots yet: {out}");

    // 6. status --all works from a fresh HOME (the global list is empty).
    let (out, _, code) = user.rachna(&["status", "--all"]);
    assert_eq!(code, 0, "{out}");
}

#[test]
fn journey_templates_write_runnable_examples() {
    for (name, expected_files) in [
        ("minimal", vec!["rachna.nix", "README.md"]),
        (
            "node-postgres",
            vec!["rachna.nix", "server.js", "start.sh", "README.md"],
        ),
        ("devenv", vec!["rachna.nix", "devenv.nix", "README.md"]),
    ] {
        let user = User::new(&format!("tpl-{name}"));
        let (out, err, code) = user.rachna(&["init", "--template", name]);
        assert_eq!(code, 0, "template {name} failed: {err}");
        assert!(out.contains(name), "{out}");
        for file in expected_files {
            assert!(
                user.project.join(file).is_file(),
                "template {name} must write {file}"
            );
        }
        // The written rachna.nix must be real nix the product parses.
        let config = user.read_config();
        rachna::nixparse::parse(&config)
            .unwrap_or_else(|e| panic!("template {name} wrote unparseable nix: {e}"));
    }

    // A typo'd template name is a usage error that names the valid choices.
    let user = User::new("tpl-bogus");
    let (_, err, code) = user.rachna(&["init", "--template", "node-postegres"]);
    assert_eq!(code, 64, "{err}");
    assert!(
        err.contains("node-postgres"),
        "the error must list valid names: {err}"
    );
}

#[test]
fn journey_unknown_verb_suggests_the_nearest_real_one() {
    let user = User::new("unknown");
    let (_, err, code) = user.rachna(&["statsu"]);
    assert_eq!(code, 64, "{err}");
    assert!(err.contains("status"), "a suggestion helps: {err}");
}

#[test]
fn journey_logs_before_any_boot_refuses_with_a_hint() {
    // The console log is evidence of a boot; none existing is an answer
    // ("has this project booted?"), not a crash and not empty output.
    let user = User::new("logs");
    user.rachna(&["init"]);
    let (out, err, code) = user.rachna(&["logs"]);
    assert_eq!(code, 77, "{err}");
    assert!(err.contains("no console log yet"), "{err}");
    assert!(out.is_empty(), "nothing to print yet: {out}");
    // A bad flag is a usage error, not a silent ignore.
    let (_, err, code) = user.rachna(&["logs", "--bogus"]);
    assert_eq!(code, 64, "{err}");
}

#[test]
fn journey_editing_the_config_makes_it_stricter_not_looser() {
    // A user deletes the network.allow line: the policy must not grow.
    let user = User::new("edit");
    user.rachna(&["init"]);
    let before = user.read_config();
    let after = before.replace(
        "network.allow = [ \"cache.nixos.org:443\" ];",
        "network.allow = [ ];",
    );
    assert_ne!(
        before, after,
        "the default template must carry the cache grant"
    );
    std::fs::write(user.project.join("rachna.nix"), &after).expect("write");

    // The product reads the edited file without complaint (config parses),
    // and the empty allowlist means deny-all — checked through the same
    // code path `start` uses: nixparse → JSON → config::parse_both.
    let text = user.read_config();
    let value = rachna::nixparse::parse(&text).expect("edited config must still parse");
    let json = serde_json::to_string(&value).expect("value serializes");
    let (policy, _) = rachna::config::parse_both(&json, rachna::decide::Capabilities::all())
        .unwrap_or_else(|e| panic!("edited config must evaluate: {e:?}"));
    assert!(
        !policy
            .grants
            .iter()
            .any(|g| matches!(g, rachna::grant::Grant::Network { .. })),
        "deleting the grant must remove it, not default to allow: {policy:?}"
    );
}

#[test]
fn journey_a_tool_shim_refuses_and_names_the_grant() {
    // The user symlinks rachna as their editor's LSP and runs it, without
    // exposing the tool: the refusal must name the exact grant that would
    // allow it.
    let user = User::new("shim");
    user.rachna(&["init"]);
    let shim = user.home.join("bin").join("rust-analyzer");
    std::fs::create_dir_all(shim.parent().expect("bin dir")).expect("bin");
    #[cfg(unix)]
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_rachna"), &shim).expect("symlink");
    let output = Command::new(&shim)
        .args(["--version"])
        .current_dir(&user.project)
        .env("HOME", &user.home)
        .env(
            "PATH",
            format!("{}:/usr/bin:/bin", shim.parent().expect("bin").display()),
        )
        .stdin(std::process::Stdio::null())
        .output()
        .expect("the shim runs");
    let err = String::from_utf8_lossy(&output.stderr).into_owned();
    assert_eq!(output.status.code(), Some(77), "{err}");
    assert!(
        err.contains("rust-analyzer") && err.contains("tools"),
        "the refusal names the tool and the grant shape: {err}"
    );
}
