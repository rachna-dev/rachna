//! What to build and run: the second artifact `rachna.nix` evaluates into.
//!
//! `01-ARCHITECTURE.md` §2.3 specifies exactly two artifacts, and nothing
//! downstream reads the Nix file again:
//!
//! - **[`ExecSpec`]** — what to build and run: packages, services,
//!   entrypoints, environment, volumes.
//! - **`Policy`** (`decide.rs`) — what is permitted.
//!
//! That split is not tidiness. `reload.rs` classifies a config change by
//! diffing these two, so "packages changed, therefore rebuild" is a
//! consequence of the type split rather than a special case someone
//! remembered to write.
//!
//! # Why this module existed only as a comment until now
//!
//! `decide.rs:88` referred to `ExecSpec` and no definition followed. The
//! visible cost was that the demo guest had Node and Postgres **baked into
//! the image**, with their store paths substituted into the init script as
//! `@NODE@` and `@POSTGRES@` — because there was no struct to carry a
//! project's packages and no build step keyed on them. That is the stand-in
//! this module removes.
//!
//! # Packages are strings, deliberately
//!
//! A package is a nixpkgs attribute path (`nodejs_22`, `postgresql_16`) and
//! Rachna does **not** check that it exists. Nix does, when it evaluates —
//! and it gives a better answer than we could, because it knows the pinned
//! nixpkgs. Validating here would mean either shipping an attribute list
//! that rots, or evaluating twice.
//!
//! What we *do* check is the shape: a list of strings, non-empty strings, no
//! duplicates. Those are errors Nix would report confusingly or not at all.
//!
//! # The guest is a NixOS VM and this is the user's half of it
//!
//! `00-PRODUCT.md` §1: you get an isolated Linux computer, and `rachna.nix`
//! is how you say what is in it. Rachna owns the base system — which NixOS
//! release, the kernel, the init, the agent (`19` §3, enforced with
//! `lib.mkForce`) — and the project owns what runs on top. This struct is
//! the project's half.

use crate::config::{type_of as json_type, ConfigError};

/// A package set, services, and how to run the project.
///
/// Everything defaults, because `19` §4.5's property is that an **empty**
/// `rachna.nix` is valid: you get the base guest with no extra packages and
/// no services, which is a useful environment rather than an error.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExecSpec {
    /// nixpkgs attribute paths, in the order written.
    ///
    /// Order is preserved rather than sorted, so the user sees their own
    /// list back in the start summary.
    pub packages: Vec<String>,
    /// Environment variables for the project's processes.
    ///
    /// Sorted by name, so two configs differing only in writing order
    /// produce one image rather than two.
    pub variables: Vec<(String, String)>,
    /// Services to start, in the order written.
    pub services: Vec<Service>,
    /// Named commands: `rachna run dev`.
    pub entrypoints: Vec<(String, String)>,
    /// Tools the host may proxy into the guest: `tools.expose`.
    ///
    /// (name, kind). `00` §6.4: exposing a tool is a DECLARED permission,
    /// not a PATH entry — a shim proxies only names on this list, and the
    /// refusal names the grant that would have allowed it. Kept out of the
    /// closure key on purpose: exposing a tool changes no image, it is a
    /// run-time decision read from rachna.nix.
    pub exposed_tools: Vec<(String, String)>,
}

/// A service the guest should start.
///
/// # Why a narrow shape rather than NixOS's own options
///
/// This is the one place `19` §4's "re-expose" rule has a mechanical reason
/// behind it rather than a preference. `services.postgresql` has hundreds of
/// options and several name paths — `dataDir` above all. A project pointing
/// `dataDir` at `/workspace` would put the database on the virtiofs share,
/// where a snapshot would **not** capture it: the whole suspend-and-resume
/// promise (`00` §2.3, "come back to a warm Postgres") depends on service
/// state living on the snapshot-participating volume.
///
/// So Rachna owns the data directory and the project chooses the rest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// The service name, as the project wrote it.
    pub name: String,
    /// Whether to start it.
    pub enable: bool,
    /// The port it listens on, when it takes one.
    pub port: Option<u16>,
}

impl ExecSpec {
    /// The declared variables as `NAME=value` lines, the exact text the
    /// guest's init writes to `/etc/rachna-variables` and sources.
    ///
    /// One format, owned here, because the guest's parser and this writer
    /// must agree byte for byte: a value containing a newline would become
    /// two assignments, so the names are validated at parse time (no `=`,
    /// no NUL) and values likewise reject NUL — but a newline in a VALUE is
    /// legal in `execve` and dangerous here, so it is rejected too.
    #[must_use]
    pub fn variables_file_text(&self) -> String {
        // EVERY line is newline-TERMINATED, including the last: the guest's
        // `while IFS= read -r pair` loop skips an unterminated final line,
        // which meant a config with ONE variable exported nothing (measured:
        // /etc/rachna-variables held the value, the export loop never ran).
        let mut out = String::new();
        for (name, value) in &self.variables {
            out.push_str(name);
            out.push('=');
            out.push_str(value);
            out.push('\n');
        }
        out
    }

    /// The declared variable NAMES, for display where values must not go.
    ///
    /// The start gate shows names only: which variables the guest sees is
    /// part of what the user is approving, but the values live in
    /// `rachna.nix` — the file the guest never sees (`00` §3.11) — and
    /// printing them would put them in scrollback and CI logs.
    #[must_use]
    pub fn variable_names(&self) -> Vec<&str> {
        self.variables
            .iter()
            .map(|(name, _)| name.as_str())
            .collect()
    }
}

/// The keys an [`ExecSpec`] is built from.
///
/// Separate from `config.rs`'s policy keys so each list stays readable, and
/// so a key moving between the two is one edit rather than a merge.
pub const EXEC_KEYS: &[&str] = &["environment", "services", "entrypoints", "tools"];

/// Parses the exec half of an evaluated config.
///
/// Errors accumulate into `errors` rather than returning early, because
/// `config.rs`'s contract is that a user fixing one typo should not have to
/// re-run to find the second (`00` §3.3's batch principle).
pub(crate) fn exec_spec(
    root: &serde_json::Map<String, serde_json::Value>,
    errors: &mut Vec<ConfigError>,
) -> ExecSpec {
    let environment = root.get("environment").and_then(|v| v.as_object());
    ExecSpec {
        packages: packages(environment, errors),
        variables: variables(environment, errors),
        services: services(root, errors),
        entrypoints: entrypoints(root, errors),
        exposed_tools: exposed_tools(root, errors),
    }
}

/// `environment.packages = with pkgs; [ nodejs_22 postgresql_16 ];`
///
/// # Why a duplicate is an error rather than deduplicated
///
/// Nix would accept `[ nodejs_22 nodejs_22 ]` silently — a list, two
/// elements, one closure. But a user who wrote a package twice either meant
/// two different versions and mistyped one, or is reading a merged config
/// they do not realise is merged. Both are worth saying out loud, and
/// neither is visible once we dedupe for the closure key.
fn packages(
    environment: Option<&serde_json::Map<String, serde_json::Value>>,
    errors: &mut Vec<ConfigError>,
) -> Vec<String> {
    let Some(value) = environment.and_then(|table| table.get("packages")) else {
        return Vec::new();
    };
    let Some(list) = value.as_array() else {
        errors.push(ConfigError::WrongType {
            at: "environment.packages".to_owned(),
            expected: "a list of package names",
            found: json_type(value),
        });
        return Vec::new();
    };
    let mut packages: Vec<String> = Vec::new();
    for (index, element) in list.iter().enumerate() {
        let at = format!("environment.packages[{index}]");
        // A derivation evaluates to an attribute set, so `--json` emits an
        // object here unless the module coerces it to its attribute name.
        // Saying "a package name" rather than "a string" is the difference
        // between a user reading the message and a user guessing.
        let Some(name) = element.as_str() else {
            errors.push(ConfigError::WrongType {
                at,
                expected: "a package name",
                found: json_type(element),
            });
            continue;
        };
        if name.trim().is_empty() {
            errors.push(ConfigError::WrongType {
                at,
                expected: "a package name",
                found: "an empty string",
            });
            continue;
        }
        if packages.iter().any(|existing| existing == name) {
            errors.push(ConfigError::Duplicate {
                at,
                found: name.to_owned(),
            });
            continue;
        }
        packages.push(name.to_owned());
    }
    packages
}

/// `environment.variables = { NODE_ENV = "development"; };`
///
/// Sorted by name so declaration order does not fork anything downstream,
/// and the start summary has a stable order to print.
fn variables(
    environment: Option<&serde_json::Map<String, serde_json::Value>>,
    errors: &mut Vec<ConfigError>,
) -> Vec<(String, String)> {
    let Some(value) = environment.and_then(|table| table.get("variables")) else {
        return Vec::new();
    };
    let Some(table) = value.as_object() else {
        errors.push(ConfigError::WrongType {
            at: "environment.variables".to_owned(),
            expected: "a set of name/value pairs",
            found: json_type(value),
        });
        return Vec::new();
    };
    let mut variables = Vec::new();
    for (name, value) in table {
        let at = format!("environment.variables.{name}");
        // NUL cannot pass through `execve`'s environment, and `=` in a name
        // makes the pair unparseable at the other end. Caught here because
        // the guest would otherwise fail with something unrelated-looking.
        if name.is_empty() || name.contains('=') || name.contains('\0') {
            errors.push(ConfigError::WrongType {
                at,
                expected: "a variable name without `=` or NUL",
                found: "an unusable name",
            });
            continue;
        }
        match value.as_str() {
            // NUL cannot pass through `execve`, and a NEWLINE would split
            // the `NAME=value` line format `variables_file_text` writes —
            // one declared variable would become two assignments in the
            // guest. Both are caught here rather than surfacing guest-side.
            Some(text) if text.contains('\0') || text.contains('\n') => {
                errors.push(ConfigError::WrongType {
                    at,
                    expected: "a value without NUL or newline",
                    found: "a string containing NUL or a newline",
                })
            }
            Some(text) => variables.push((name.clone(), text.to_owned())),
            // Numbers and booleans are rejected rather than stringified: Nix
            // writes `PORT = 3000` happily, and silently turning that into
            // `"3000"` would mean the config says one thing and the guest
            // sees another. `PORT = "3000"` is one character away.
            None => errors.push(ConfigError::WrongType {
                at,
                expected: "a string (quote it: `\"3000\"`)",
                found: json_type(value),
            }),
        }
    }
    variables.sort();
    // The variables travel to the guest base64-encoded on the kernel
    // command line (boot.rs's `env_parameters`), which has a hard ceiling;
    // reject at parse time, where the message can name the option, rather
    // than dropping the overflow silently at boot.
    let bytes = variables
        .iter()
        .map(|(name, value)| name.len() + 1 + value.len() + 1)
        .sum::<usize>();
    if bytes > MAX_VARIABLES_FILE_BYTES {
        errors.push(ConfigError::TooLarge {
            at: "environment.variables".to_owned(),
            bytes,
            max: MAX_VARIABLES_FILE_BYTES,
        });
    }
    variables
}

/// The ceiling on the serialized `environment.variables`, which rides the
/// kernel command line base64-encoded (boot.rs) — 4096 bytes raw is ~5.5 KB
/// encoded, comfortably inside what VZ passes to the guest kernel.
pub const MAX_VARIABLES_FILE_BYTES: usize = 4096;

/// `services.postgres = { enable = true; port = 5432; };`
fn services(
    root: &serde_json::Map<String, serde_json::Value>,
    errors: &mut Vec<ConfigError>,
) -> Vec<Service> {
    let Some(value) = root.get("services") else {
        return Vec::new();
    };
    let Some(table) = value.as_object() else {
        errors.push(ConfigError::WrongType {
            at: "services".to_owned(),
            expected: "a set of services",
            found: json_type(value),
        });
        return Vec::new();
    };
    let mut services = Vec::new();
    for (name, body) in table {
        let at = format!("services.{name}");
        let Some(body) = body.as_object() else {
            errors.push(ConfigError::WrongType {
                at,
                expected: "a set with `enable`",
                found: json_type(body),
            });
            continue;
        };
        for key in body.keys() {
            if !["enable", "port"].contains(&key.as_str()) {
                errors.push(ConfigError::UnknownKey {
                    at: format!("{at}.{key}"),
                });
            }
        }
        // `services.postgres = {}` means enabled: writing the service at all
        // is the request. `enable = false` is how you keep the declaration
        // and turn it off, which is what a commented-out block is for
        // otherwise.
        let enable = match body.get("enable") {
            None => true,
            Some(serde_json::Value::Bool(flag)) => *flag,
            Some(other) => {
                errors.push(ConfigError::WrongType {
                    at: format!("{at}.enable"),
                    expected: "true or false",
                    found: json_type(other),
                });
                continue;
            }
        };
        let port = match body.get("port") {
            None => None,
            Some(value) => match value.as_u64().and_then(|n| u16::try_from(n).ok()) {
                Some(port) => Some(port),
                None => {
                    errors.push(ConfigError::WrongType {
                        at: format!("{at}.port"),
                        expected: "a port number from 0 to 65535",
                        found: json_type(value),
                    });
                    continue;
                }
            },
        };
        services.push(Service {
            name: name.clone(),
            enable,
            port,
        });
    }
    services
}

/// `entrypoints = { dev = "npm run dev"; };`
fn entrypoints(
    root: &serde_json::Map<String, serde_json::Value>,
    errors: &mut Vec<ConfigError>,
) -> Vec<(String, String)> {
    let Some(value) = root.get("entrypoints") else {
        return Vec::new();
    };
    let Some(table) = value.as_object() else {
        errors.push(ConfigError::WrongType {
            at: "entrypoints".to_owned(),
            expected: "a set of name/command pairs",
            found: json_type(value),
        });
        return Vec::new();
    };
    let mut entrypoints = Vec::new();
    for (name, command) in table {
        let at = format!("entrypoints.{name}");
        match command.as_str() {
            Some(text) if text.trim().is_empty() => errors.push(ConfigError::WrongType {
                at,
                expected: "a command",
                found: "an empty string",
            }),
            Some(text) => entrypoints.push((name.clone(), text.to_owned())),
            None => errors.push(ConfigError::WrongType {
                at,
                expected: "a command string",
                found: json_type(command),
            }),
        }
    }
    entrypoints.sort();
    entrypoints
}

/// `tools.expose = [ { name = "rust-analyzer"; kind = "lsp"; } ];`
///
/// (name, kind) pairs, sorted by name like `entrypoints`. The kind is
/// validated in `config.rs` through `ToolKind::parse`; here it is carried
/// as text so `exec.rs` does not depend on the CLI's type.
fn exposed_tools(
    root: &serde_json::Map<String, serde_json::Value>,
    errors: &mut Vec<ConfigError>,
) -> Vec<(String, String)> {
    let Some(value) = root.get("tools").and_then(|t| t.get("expose")) else {
        return Vec::new();
    };
    let Some(list) = value.as_array() else {
        errors.push(ConfigError::WrongType {
            at: "tools.expose".to_owned(),
            expected: "a list of attribute sets",
            found: json_type(value),
        });
        return Vec::new();
    };
    let mut tools = Vec::new();
    for (index, element) in list.iter().enumerate() {
        let at = format!("tools.expose[{index}]");
        let Some(tool) = element.as_object() else {
            errors.push(ConfigError::WrongType {
                at,
                expected: "an attribute set",
                found: json_type(element),
            });
            continue;
        };
        let name = tool.get("name").and_then(|v| v.as_str());
        let kind = tool.get("kind").and_then(|v| v.as_str());
        match (name, kind) {
            (Some(name), Some(kind)) if !name.trim().is_empty() => {
                tools.push((name.to_owned(), kind.to_owned()))
            }
            _ => errors.push(ConfigError::WrongType {
                at,
                expected: "an attribute set with `name` and `kind` strings",
                found: json_type(element),
            }),
        }
    }
    tools.sort();
    tools
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decide::Capabilities;

    /// Parses the exec half, asserting the config was valid.
    fn spec(json: &str) -> ExecSpec {
        let (_, exec) = crate::config::parse_both(json, Capabilities::all())
            .unwrap_or_else(|errors| panic!("{json} should parse: {errors}"));
        exec
    }

    /// The errors a config produces, as rendered strings.
    fn errors(json: &str) -> Vec<String> {
        crate::config::parse_both(json, Capabilities::all())
            .expect_err("should not parse")
            .all()
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    const BASE: &str = r#""tier": "none", "profile": "sealed""#;

    fn with(body: &str) -> String {
        format!("{{ {BASE}, {body} }}")
    }

    // ---- the thing this module exists for -------------------------------

    #[test]
    fn a_project_declares_node_and_postgres_and_gets_both() {
        // THE case. Before this module these two packages were baked into
        // the guest image with their store paths substituted into the init
        // script as `@NODE@` and `@POSTGRES@` — because no struct carried a
        // project's packages. `00` §1 promises an isolated Linux computer
        // that `rachna.nix` configures, so this is the product working.
        let exec = spec(&with(
            r#""environment": { "packages": ["nodejs_22", "postgresql_16"],
                                "variables": { "NODE_ENV": "development" } },
               "services": { "postgres": { "enable": true, "port": 5432 } },
               "entrypoints": { "dev": "npm run dev" }"#,
        ));
        assert_eq!(exec.packages, ["nodejs_22", "postgresql_16"]);
        assert_eq!(
            exec.variables,
            [("NODE_ENV".to_owned(), "development".to_owned())]
        );
        assert_eq!(
            exec.services,
            [Service {
                name: "postgres".to_owned(),
                enable: true,
                port: Some(5432),
            }]
        );
        assert_eq!(
            exec.entrypoints,
            [("dev".to_owned(), "npm run dev".to_owned())]
        );
    }

    #[test]
    fn exposed_tools_are_parsed_as_name_kind_pairs() {
        // `00` §6.4: a tool is proxied only when DECLARED here, so the
        // shim's allow-list is this list and nothing else (not PATH, not
        // the shim directory).
        let exec = spec(&with(
            r#""tools": { "expose": [ { "name": "rust-analyzer", "kind": "lsp" },
                                     { "name": "cargo", "kind": "command" } ] }"#,
        ));
        assert_eq!(
            exec.exposed_tools,
            [
                ("cargo".to_owned(), "command".to_owned()),
                ("rust-analyzer".to_owned(), "lsp".to_owned())
            ]
        );
    }

    #[test]
    fn a_tool_entry_without_a_kind_is_an_error_not_a_silent_skip() {
        let errs = errors(&with(r#""tools": { "expose": [ { "name": "x" } ] }"#));
        // config.rs validates the kind through ToolKind::parse, so the
        // error comes from there; what matters here is that it is AN
        // error, not a tool silently exposed with an empty kind.
        assert!(!errs.is_empty(), "a kindless expose must not parse");
    }

    #[test]
    fn declaring_packages_is_not_an_unknown_option() {
        // The `resources` defect, which `19` §2.1 documented and the parser
        // rejected: a rachna.nix copied out of the document failed with
        // `no such option`. The key list is split in two now, so this
        // asserts the unknown-key check sees BOTH halves.
        for key in EXEC_KEYS {
            let json = match *key {
                "environment" => with(r#""environment": { "packages": ["jq"] }"#),
                "services" => with(r#""services": { "redis": { "enable": true } }"#),
                "entrypoints" => with(r#""entrypoints": { "dev": "true" }"#),
                "tools" => {
                    with(r#""tools": { "expose": [ { "name": "rust-analyzer", "kind": "lsp" } ] }"#)
                }
                other => panic!("no fixture for {other}"),
            };
            crate::config::parse_both(&json, Capabilities::all())
                .unwrap_or_else(|e| panic!("{key} must be a known option: {e}"));
        }
    }

    #[test]
    fn a_misspelled_exec_key_still_fails_loudly() {
        // Opening the surface must not open it to typos: `19` §3's property
        // is that every key either does something or fails.
        let found = errors(&with(r#""enviroment": { "packages": ["jq"] }"#));
        assert!(
            found.iter().any(|e| e.contains("enviroment")),
            "a misspelled key must be reported: {found:?}"
        );
    }

    // ---- packages -------------------------------------------------------

    #[test]
    fn packages_keep_the_order_they_were_written_in() {
        // So the start summary shows the user their own list back.
        let exec = spec(&with(
            r#""environment": { "packages": ["zlib", "nodejs_22", "atuin"] }"#,
        ));
        assert_eq!(exec.packages, ["zlib", "nodejs_22", "atuin"]);
    }

    #[test]
    fn a_package_declared_twice_is_an_error_not_a_silent_dedupe() {
        let found = errors(&with(
            r#""environment": { "packages": ["nodejs_22", "nodejs_22"] }"#,
        ));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("more than once"), "{found:?}");
        assert!(found[0].contains("nodejs_22"), "{found:?}");
    }

    #[test]
    fn a_package_that_is_not_a_name_says_so_in_those_words() {
        // A derivation evaluates to an attribute set, so `--json` emits an
        // object unless the module coerced it. "expected a package name"
        // is the difference between reading the message and guessing.
        let found = errors(&with(r#""environment": { "packages": [{ "drv": 1 }] }"#));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("a package name"), "{found:?}");
        assert!(found[0].contains("environment.packages[0]"), "{found:?}");
    }

    #[test]
    fn an_empty_package_name_is_rejected() {
        let found = errors(&with(r#""environment": { "packages": ["", "jq"] }"#));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("an empty string"), "{found:?}");
    }

    #[test]
    fn packages_must_be_a_list() {
        let found = errors(&with(r#""environment": { "packages": "nodejs_22" }"#));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("a list of package names"), "{found:?}");
    }

    #[test]
    fn a_bad_element_does_not_discard_the_good_ones() {
        // Errors accumulate (`00` §3.3): both problems are reported, and
        // the valid packages still parse so the summary can show what it
        // understood.
        let found = errors(&with(
            r#""environment": { "packages": ["jq", 7, "ripgrep", 8] }"#,
        ));
        assert_eq!(
            found.len(),
            2,
            "both bad elements, not just the first: {found:?}"
        );
    }

    // ---- variables ------------------------------------------------------

    #[test]
    fn the_variables_size_ceiling_is_exact_at_the_boundary() {
        // The byte count is name + `=` + value + newline per pair, and the
        // ceiling is `>`: at exactly MAX the config parses, at MAX+1 it is
        // TooLarge. Both sides pinned, so `>`->`>=`/`==` and any change to
        // the arithmetic are caught.
        let json = |value_len: usize| {
            let value = "v".repeat(value_len);
            with(&format!(
                r#""environment": {{ "variables": {{ "A": "{value}" }} }}"#
            ))
        };
        // name(1) + =(1) + value + newline(1) = value + 3 bytes total.
        let at_max = json(MAX_VARIABLES_FILE_BYTES - 3);
        let _ = spec(&at_max); // exactly MAX bytes must parse
        let over = json(MAX_VARIABLES_FILE_BYTES - 2);
        let errs = errors(&over);
        assert!(
            errs.iter().any(|e| e.contains("does not fit")),
            "MAX+1 bytes must be refused as too large: {errs:?}"
        );
    }

    #[test]
    fn variables_are_sorted_so_writing_order_does_not_fork_the_cache() {
        let one = spec(&with(
            r#""environment": { "variables": { "B": "2", "A": "1" } }"#,
        ));
        let other = spec(&with(
            r#""environment": { "variables": { "A": "1", "B": "2" } }"#,
        ));
        assert_eq!(one.variables, other.variables);
        assert_eq!(
            one.variables,
            [
                ("A".to_owned(), "1".to_owned()),
                ("B".to_owned(), "2".to_owned())
            ]
        );
    }

    #[test]
    fn a_number_is_not_silently_stringified() {
        // Nix writes `PORT = 3000` happily. Turning that into `"3000"` would
        // mean the config says one thing and the guest sees another, and
        // `PORT = "3000"` is one character away — so the error says that.
        let found = errors(&with(r#""environment": { "variables": { "PORT": 3000 } }"#));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("quote it"), "{found:?}");
        assert!(found[0].contains("environment.variables.PORT"), "{found:?}");
    }

    #[test]
    fn a_variable_name_with_an_equals_sign_is_refused() {
        // `=` makes the pair unparseable at the other end, and NUL cannot
        // pass through execve's environment at all. Caught here because the
        // guest would otherwise fail with something unrelated-looking.
        let found = errors(&with(r#""environment": { "variables": { "A=B": "x" } }"#));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("without `=` or NUL"), "{found:?}");
    }

    #[test]
    fn a_nul_in_a_value_is_refused() {
        let found = errors(&with(
            "\"environment\": { \"variables\": { \"A\": \"x\\u0000y\" } }",
        ));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("NUL"), "{found:?}");
    }

    #[test]
    fn a_newline_in_a_value_is_refused() {
        // The guest receives variables as `NAME=value` LINES, so a newline
        // in a value would smuggle a second assignment into the guest —
        // `A = "x\nB=evil"` would set B. `execve` allows newlines; the file
        // format does not, so the parse refuses it.
        let found = errors(&with(
            "\"environment\": { \"variables\": { \"A\": \"x\\nB=evil\" } }",
        ));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("newline"), "{found:?}");
    }

    #[test]
    fn variables_file_text_is_exactly_the_declared_pairs() {
        // The writer and the guest's line parser must agree byte for byte;
        // this is the one format, so a value with a space or `=` in it
        // (legal in execve) round-trips as one line.
        let exec = spec(&with(
            r#""environment": { "variables": { "GREETING": "hello world", "A": "x=y" } }"#,
        ));
        assert_eq!(
            exec.variables_file_text(),
            "A=x=y\nGREETING=hello world\n",
            "sorted by name, one newline-terminated NAME=value per line"
        );
        // Names only for display: values never leave rachna.nix's side.
        assert_eq!(exec.variable_names(), ["A", "GREETING"]);
    }

    #[test]
    fn variables_must_be_a_set() {
        let found = errors(&with(r#""environment": { "variables": ["A=1"] }"#));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("name/value pairs"), "{found:?}");
    }

    // ---- services -------------------------------------------------------

    #[test]
    fn a_disabled_service_is_kept_rather_than_dropped() {
        // Kept so the start summary can show it — dropping it would make
        // `enable = false`
        // indistinguishable from deleting the block, which is not what the
        // user wrote.
        let exec = spec(&with(r#""services": { "redis": { "enable": false } }"#));
        assert_eq!(exec.services.len(), 1);
        assert!(!exec.services[0].enable);
    }

    #[test]
    fn an_unknown_service_option_is_an_error() {
        // The narrow shape is the point (`19` §4): `dataDir` is owned by
        // Rachna because a project pointing it at `/workspace` would put the
        // database on the virtiofs share, where a snapshot would not capture
        // it — breaking "come back to a warm Postgres" (`00` §2.3).
        let found = errors(&with(
            r#""services": { "postgres": { "enable": true, "dataDir": "/workspace/db" } }"#,
        ));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("services.postgres.dataDir"), "{found:?}");
        assert!(found[0].contains("no such option"), "{found:?}");
    }

    #[test]
    fn a_service_port_out_of_range_is_refused() {
        let found = errors(&with(r#""services": { "postgres": { "port": 70000 } }"#));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("0 to 65535"), "{found:?}");
    }

    #[test]
    fn enable_must_be_a_boolean() {
        let found = errors(&with(r#""services": { "postgres": { "enable": "yes" } }"#));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("true or false"), "{found:?}");
    }

    #[test]
    fn a_service_must_be_a_set() {
        let found = errors(&with(r#""services": { "postgres": true }"#));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("a set with `enable`"), "{found:?}");
    }

    // ---- entrypoints ----------------------------------------------------

    #[test]
    fn entrypoints_are_named_commands() {
        let exec = spec(&with(
            r#""entrypoints": { "test": "npm test", "dev": "npm run dev" }"#,
        ));
        assert_eq!(
            exec.entrypoints,
            [
                ("dev".to_owned(), "npm run dev".to_owned()),
                ("test".to_owned(), "npm test".to_owned())
            ],
            "sorted, so the order is stable"
        );
    }

    #[test]
    fn an_empty_entrypoint_command_is_refused() {
        let found = errors(&with(r#""entrypoints": { "dev": "   " }"#));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("an empty string"), "{found:?}");
    }

    #[test]
    fn an_entrypoint_must_be_a_string() {
        let found = errors(&with(r#""entrypoints": { "dev": ["npm", "test"] }"#));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("a command string"), "{found:?}");
    }

    #[test]
    fn entrypoints_must_be_a_set() {
        let found = errors(&with(r#""entrypoints": ["npm test"]"#));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("name/command pairs"), "{found:?}");
    }

    // ---- the closure key: what names a built image ----------------------

    // ---- both halves come back together ---------------------------------

    #[test]
    fn a_config_yields_both_artifacts_or_neither() {
        // `01` §2.3: exactly two artifacts, and `config.rs`'s contract is
        // refuse-never-partially-apply. So a config broken in its POLICY
        // half must not hand back a usable exec half either — otherwise a
        // rebuild could start for a config that was rejected.
        let json = with(r#""environment": { "packages": ["jq"] }, "tier": "nope""#);
        crate::config::parse_both(&json, Capabilities::all())
            .expect_err("a bad tier must reject the whole config");
    }

    #[test]
    fn problems_in_both_halves_are_reported_together() {
        // One run, every problem — the batch principle. A user fixing the
        // tier should not then discover the package error.
        let found = errors(
            r#"{ "tier": "nope", "profile": "sealed",
                  "environment": { "packages": [7] } }"#,
        );
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(found.iter().any(|e| e.contains("nope")), "{found:?}");
        assert!(
            found.iter().any(|e| e.contains("a package name")),
            "{found:?}"
        );
    }
    #[test]
    fn a_blank_tool_name_is_an_error() {
        // Kills the `!name.trim().is_empty()` guard replaced with `true`:
        // a whitespace-only name must be rejected, not exposed.
        let json = with(r#""tools": { "expose": [ { "kind": "lsp", "name": "   " } ] }"#);
        let errs = errors(&json);
        assert!(!errs.is_empty(), "a blank tool name must not parse");
        let ok = spec(&with(
            r#""tools": { "expose": [ { "kind": "lsp", "name": "rust-analyzer" } ] }"#,
        ));
        assert_eq!(ok.exposed_tools.len(), 1);
    }
}
