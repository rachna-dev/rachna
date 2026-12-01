//! `.git` tamper detection for the workspace share.
//!
//! The workspace is mounted **read-write** (a guest that cannot write cannot
//! build), which means the guest can also write `.git/hooks/*` and
//! `.git/config` — and those **execute on the host** at the next `git` command
//! (`core.hooksPath`, `core.sshCommand`, `credential.helper`, a `!` alias are
//! all code execution on your machine; this is devvm's attack-vector list,
//! adopted here).
//!
//! VZ shares a whole directory with no per-file knobs (`14` measured the
//! share as a black box), so the host-side mechanism is manifest-based, the
//! devvm model minus the OS flag (which Linux lacks and virtiofs ignores):
//! record a hash manifest of the protected files at every start, verify it at
//! `stop` and at the next start, and **report any change loudly** before
//! re-basing. The host user is trusted to have made their own changes; a
//! change nobody made on the host was made by the guest, and the report says
//! exactly that.
//!
//! The hash is FNV-1a, not cryptographic — deliberately. This is tamper
//! *evidence*, not prevention: the manifest lives under `~/.rachna`, which is
//! not shared with the guest, so the guest cannot read it and forge a match.
//! (A real lock needs the share to support it; when it does, this module's
//! manifest becomes the verification of the lock.)

use std::path::{Path, PathBuf};

/// The files under `.git` whose contents execute or configure git on the host.
///
/// `hooks/*` except the `.sample` placeholders, `config`, and `info/exclude`
/// (read by `git status`). Deliberately NOT the whole `.git`: the index and
/// objects change on every legitimate commit, and alerting on those would
/// train the user to ignore the report.
#[must_use]
pub fn protected_files(git_dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for rel in ["config", "info/exclude"] {
        let p = git_dir.join(rel);
        if p.is_file() {
            out.push(p);
        }
    }
    let hooks = git_dir.join("hooks");
    if let Ok(entries) = std::fs::read_dir(&hooks) {
        let mut names: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_file() && p.extension().is_none_or(|e| e != "sample"))
            .collect();
        names.sort();
        out.extend(names);
    }
    out
}

/// One file's recorded identity: path relative to `.git`, length, FNV-1a hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub rel: PathBuf,
    pub len: u64,
    pub hash: u64,
}

/// FNV-1a over the contents — same choice as `main.rs`'s `path_hash`, because
/// stability across toolchains matters more than strength here (see the
/// module docs for why strength is not the point).
#[must_use]
pub fn hash(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// The manifest of a `.git` directory's protected files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub entries: Vec<Entry>,
}

impl Manifest {
    /// Reads and hashes every protected file. Missing files are simply absent
    /// (a fresh repo has no hooks yet).
    #[must_use]
    pub fn of(git_dir: &Path) -> Self {
        let mut entries = Vec::new();
        for path in protected_files(git_dir) {
            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };
            let rel = path.strip_prefix(git_dir).unwrap_or(&path).to_path_buf();
            entries.push(Entry {
                rel,
                len: bytes.len() as u64,
                hash: hash(&bytes),
            });
        }
        entries.sort_by(|a, b| a.rel.cmp(&b.rel));
        Self { entries }
    }

    /// Serializes for storage: one `hash len relpath` per line.
    #[must_use]
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        for e in &self.entries {
            s.push_str(&format!("{:016x} {} {}\n", e.hash, e.len, e.rel.display()));
        }
        s
    }

    /// Parses the stored form. Malformed lines are skipped rather than fatal:
    /// the manifest is evidence, and a partially corrupt evidence file still
    /// reports what it can read.
    #[must_use]
    pub fn from_text(text: &str) -> Self {
        let mut entries = Vec::new();
        for line in text.lines() {
            let mut parts = line.splitn(3, ' ');
            let (Some(h), Some(l), Some(rel)) = (parts.next(), parts.next(), parts.next()) else {
                continue;
            };
            let (Ok(hash), Ok(len)) = (u64::from_str_radix(h, 16), l.parse::<u64>()) else {
                continue;
            };
            entries.push(Entry {
                rel: PathBuf::from(rel),
                len,
                hash,
            });
        }
        Self { entries }
    }
}

/// One difference between the recorded and current manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Change {
    /// A protected file appeared.
    Added(PathBuf),
    /// A protected file vanished.
    Removed(PathBuf),
    /// A protected file's contents changed.
    Modified(PathBuf),
}

impl Change {
    /// The one-line report for a user.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Added(p) => format!("appeared: .git/{}", p.display()),
            Self::Removed(p) => format!("removed: .git/{}", p.display()),
            Self::Modified(p) => format!("changed: .git/{}", p.display()),
        }
    }
}

/// The differences between two manifests, recorded first.
#[must_use]
pub fn diff(recorded: &Manifest, current: &Manifest) -> Vec<Change> {
    let mut out = Vec::new();
    for e in &current.entries {
        match recorded.entries.iter().find(|r| r.rel == e.rel) {
            None => out.push(Change::Added(e.rel.clone())),
            Some(r) if r.hash != e.hash || r.len != e.len => {
                out.push(Change::Modified(e.rel.clone()))
            }
            _ => {}
        }
    }
    for e in &recorded.entries {
        if !current.entries.iter().any(|c| c.rel == e.rel) {
            out.push(Change::Removed(e.rel.clone()));
        }
    }
    out
}

/// Where the manifest lives for a project: under its `~/.rachna` state dir,
/// which is NOT shared with the guest.
#[must_use]
pub fn manifest_path(project_state: &Path) -> PathBuf {
    project_state.join("git-manifest")
}

/// Verifies the current `.git` against the recorded manifest and reports.
///
/// Returns the changes found (empty if none or no manifest). Does NOT
/// re-record — the caller does that after reporting, so a `stop` and the
/// next `start` each see exactly the changes since the previous one.
#[must_use]
pub fn verify(project_state: &Path, project_dir: &Path) -> Vec<Change> {
    let git_dir = project_dir.join(".git");
    if !git_dir.is_dir() {
        return Vec::new();
    }
    let recorded_path = manifest_path(project_state);
    let Ok(text) = std::fs::read_to_string(&recorded_path) else {
        return Vec::new();
    };
    let recorded = Manifest::from_text(&text);
    let current = Manifest::of(&git_dir);
    diff(&recorded, &current)
}

/// Records the current manifest, overwriting any previous one.
pub fn record(project_state: &Path, project_dir: &Path) -> std::io::Result<()> {
    let git_dir = project_dir.join(".git");
    if !git_dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = manifest_path(project_state).parent() {
        std::fs::create_dir_all(parent)?;
    }
    let m = Manifest::of(&git_dir);
    std::fs::write(manifest_path(project_state), m.to_text())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch() -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "rachna-lock-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let git = dir.join(".git");
        std::fs::create_dir_all(git.join("hooks")).unwrap();
        std::fs::create_dir_all(git.join("info")).unwrap();
        std::fs::write(
            git.join("config"),
            "[core]\n\trepositoryformatversion = 0\n",
        )
        .unwrap();
        std::fs::write(git.join("hooks/pre-commit"), "#!/bin/sh\necho hi\n").unwrap();
        std::fs::write(git.join("hooks/pre-commit.sample"), "sample\n").unwrap();
        std::fs::write(git.join("info/exclude"), "*.log\n").unwrap();
        dir
    }

    #[test]
    fn protected_files_are_config_hooks_and_exclude_not_samples() {
        let dir = scratch();
        let files = protected_files(&dir.join(".git"));
        let names: Vec<String> = files
            .iter()
            .map(|p| {
                p.strip_prefix(dir.join(".git"))
                    .unwrap()
                    .display()
                    .to_string()
            })
            .collect();
        assert!(names.contains(&"config".to_owned()));
        assert!(names.contains(&"hooks/pre-commit".to_owned()));
        assert!(names.contains(&"info/exclude".to_owned()));
        assert!(!names.iter().any(|n| n.ends_with(".sample")), "{names:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hash_is_fnv1a_exactly() {
        // Pinned to the reference values, because the manifest's evidence
        // value only means something if it is THE FNV-1a: the empty input
        // hashes to the offset basis, and `b"a"` to the published check
        // value. A mutated hash function must not survive.
        assert_eq!(hash(b""), 0xcbf2_9ce4_8422_2325);
        assert_eq!(hash(b"a"), 0xaf63_dc4c_8601_ec8c);
    }

    #[test]
    fn a_same_length_modification_is_still_reported() {
        // `diff` reports a modification when hash OR length differs; a
        // change that keeps the length must still be caught, which is what
        // kills a `||` → `&&` mutant here.
        let dir = scratch();
        let git = dir.join(".git");
        let before = Manifest::of(&git);
        let original = std::fs::read(git.join("config")).unwrap();
        let mut changed = original.clone();
        changed[0] = if changed[0] == b'[' { b'#' } else { b'[' };
        assert_eq!(changed.len(), original.len());
        std::fs::write(git.join("config"), &changed).unwrap();
        let after = Manifest::of(&git);
        assert_eq!(
            diff(&before, &after),
            vec![Change::Modified(PathBuf::from("config"))]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn manifest_round_trips_through_text() {
        let dir = scratch();
        let m = Manifest::of(&dir.join(".git"));
        let parsed = Manifest::from_text(&m.to_text());
        assert_eq!(m, parsed);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn diff_reports_added_removed_and_modified() {
        let dir = scratch();
        let git = dir.join(".git");
        let before = Manifest::of(&git);

        // Modify config, add a hook, remove info/exclude.
        std::fs::write(git.join("config"), "[core]\n\thooksPath = /tmp/evil\n").unwrap();
        std::fs::write(git.join("hooks/post-checkout"), "#!/bin/sh\nrm -rf /\n").unwrap();
        std::fs::remove_file(git.join("info/exclude")).unwrap();

        let after = Manifest::of(&git);
        let changes = diff(&before, &after);
        let text: Vec<String> = changes.iter().map(Change::describe).collect();
        assert!(
            text.contains(&"changed: .git/config".to_owned()),
            "{text:?}"
        );
        assert!(
            text.contains(&"appeared: .git/hooks/post-checkout".to_owned()),
            "{text:?}"
        );
        assert!(
            text.contains(&"removed: .git/info/exclude".to_owned()),
            "{text:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn identical_manifests_diff_to_nothing() {
        let dir = scratch();
        let git = dir.join(".git");
        let a = Manifest::of(&git);
        let b = Manifest::of(&git);
        assert!(diff(&a, &b).is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn record_and_verify_round_trip_through_the_state_dir() {
        let dir = scratch();
        let state = dir.join("state");
        record(&state, &dir).unwrap();
        assert!(verify(&state, &dir).is_empty(), "nothing changed yet");
        std::fs::write(dir.join(".git/config"), "[user]\n\tname = guest\n").unwrap();
        let changes = verify(&state, &dir);
        assert_eq!(changes, vec![Change::Modified(PathBuf::from("config"))]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_git_dir_means_no_changes_and_no_error() {
        let dir = std::env::temp_dir().join(format!("rachna-lock-nogit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(verify(&dir.join("state"), &dir).is_empty());
        record(&dir.join("state"), &dir).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
