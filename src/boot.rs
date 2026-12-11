//! Turning a policy into something a backend can launch.
//!
//! The seam `01` §7.0c named as the last gap: `run::launch` was complete and
//! nothing called it, because nothing produced a [`Launch`]. This is that
//! producer — it finds the guest image on disk and applies the policy's
//! resource limits to it.
//!
//! # Why the image is found rather than built
//!
//! `02` §6.9 measured that `guest/flake.nix`'s bundle needs **240
//! derivations built** for `aarch64-linux`, which an `aarch64-darwin` host
//! cannot do. So `rachna start` must not try: it looks for an image, and
//! says exactly how to produce one when there is none. A command that
//! silently shells out to a 20-minute build is worse than one that tells
//! you what to run.

use crate::backend::linux::{Disk, Launch, Share};
use crate::decide::Policy;
use crate::layout::ProjectPaths;
use std::path::{Path, PathBuf};

/// The three files a guest needs.
///
/// Named individually rather than as a directory, so a *partial* image is a
/// specific complaint rather than "something is wrong". `24` §6 measured a
/// two-of-three snapshot restoring with **no error at all**, which is the
/// precedent this guards against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// The kernel. On aarch64 an uncompressed `Image`; `02` §6.5 recorded
    /// that no `vmlinux` extraction is needed there.
    pub kernel: PathBuf,
    /// The initramfs that finds and switches to the root.
    pub initramfs: PathBuf,
    /// The root filesystem.
    pub root: PathBuf,
    /// The `init=` kernel parameter from the image's `cmdline` file, when
    /// it has one. The real NixOS guest needs it — its initrd's "Find NixOS
    /// closure" step reads `init=` off /proc/cmdline and fails without it
    /// (measured: emergency mode on an otherwise healthy ext4 boot). The
    /// stand-in's busybox init is the kernel default and needs nothing.
    pub init: Option<String>,
}

/// Why a guest could not be prepared.
#[derive(Debug)]
pub enum BootError {
    /// No guest image is installed.
    NoImage {
        /// Where one was looked for.
        looked_in: PathBuf,
    },
    /// An image directory exists but is missing a file.
    Incomplete {
        /// Which file.
        missing: PathBuf,
    },
}

impl std::fmt::Display for BootError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // Names the script, because `00` §3.3 requires a message to name
            // an action — and because the alternative, running a 240-
            // derivation build behind the user's back, is worse.
            Self::NoImage { looked_in } => write!(
                f,
                "no guest image in {}. Build one:\n    \
                 ./ci/build-guest.sh",
                looked_in.display()
            ),
            // Specific, per `24` §6: a partial image must not be treated as
            // either present or absent.
            Self::Incomplete { missing } => write!(
                f,
                "the guest image is incomplete: {} is missing. Rebuild it:\n    \
                 ./ci/build-guest.sh",
                missing.display()
            ),
        }
    }
}

impl std::error::Error for BootError {}

/// The architecture this host runs guests for.
///
/// A guest built for the wrong architecture does not degrade — it fails at
/// boot with nothing useful on the console — so the path carries the arch
/// and this is the single place that names it.
#[must_use]
pub const fn host_arch() -> &'static str {
    if cfg!(target_arch = "aarch64") {
        "aarch64"
    } else {
        "x86_64"
    }
}

/// The `init=` token from an image's `cmdline` file, if it has one. Only
/// `init=` is taken: the host owns the rest of the command line
/// (`console=hvc0` must win — on VZ the `ttyS0` variant produces no output),
/// and the kernel would otherwise see two `console=` values.
fn init_param(cmdline: &Path) -> Option<String> {
    let text = std::fs::read_to_string(cmdline).ok()?;
    text.split_whitespace()
        .find_map(|word| word.strip_prefix("init=").map(str::to_owned))
}

impl Image {
    /// Finds the installed guest image.
    ///
    /// # Errors
    ///
    /// [`BootError::NoImage`] when the directory is absent, or
    /// [`BootError::Incomplete`] naming the first missing file.
    pub fn find(rachna_root: &Path) -> Result<Self, BootError> {
        // THROUGH `layout::guest_dir`, which names the guest VERSION as
        // well as the arch. This used to be `guests/<arch>` with no
        // version — and `08` §4.1.1 is explicit that the versioning is
        // what stops a guest upgrade from overwriting an image existing
        // snapshots still reference. An unversioned path makes that
        // overwrite silent.
        let dir = crate::layout::guest_dir(rachna_root, crate::layout::GUEST_VERSION, host_arch());
        if !dir.is_dir() {
            return Err(BootError::NoImage { looked_in: dir });
        }
        // Every file, not just the first — and reported one at a time so
        // the message names a specific thing to fix.
        Self::in_dir(dir)
    }

    /// The three files, verified, in one directory.
    ///
    /// Factored out of [`Image::find`] so the project path checks the same
    /// three names in the same order — a second copy is how the two would
    /// drift on which file is reported first.
    fn in_dir(dir: PathBuf) -> Result<Self, BootError> {
        let image = Self {
            kernel: dir.join("Image"),
            initramfs: dir.join("initramfs.gz"),
            root: dir.join("root.img"),
            init: init_param(&dir.join("cmdline")),
        };
        for required in [&image.kernel, &image.initramfs, &image.root] {
            if !required.is_file() {
                return Err(BootError::Incomplete {
                    missing: required.clone(),
                });
            }
        }
        Ok(image)
    }
}

/// How the guest is booted: proxy mode (rootless allowlist, no NIC) and the
/// declared `environment.packages` (installed inside the guest at boot).
/// Bundled because they always travel together and `launch_for` already sits
/// at clippy's argument limit.
#[derive(Debug)]
pub struct Boot<'a> {
    /// Rootless allowlist: no network device, CONNECT proxy on vsock instead.
    pub proxy: bool,
    /// `environment.packages`, installed guest-side at boot.
    pub packages: &'a [String],
    /// `environment.variables` as `NAME=value` lines ([`crate::exec::ExecSpec::variables_file_text`]),
    /// base64'd onto the kernel cmdline — the only channel that reaches the
    /// guest before anything is mounted. The guest init decodes it to
    /// /etc/rachna-variables and exports each line before the agent spawns,
    /// so exec'd shells inherit them.
    pub env_file: Option<&'a str>,
}

/// The two disks of a project VM: the per-project copy of the root image
/// and the state volume. Bundled into `launch_for`'s signature because the
/// two always travel together and the function already sits at clippy's
/// argument limit.
#[derive(Debug)]
pub struct Volumes {
    /// The per-project writable copy of the shared image.
    pub root: PathBuf,
    /// The persistent `/data` volume.
    pub state: PathBuf,
}

/// Builds the launch for this policy and image.
///
/// The root disk is **writable** and per-project: `00` §7's layers make the
/// workspace the thing that persists, and a guest that cannot write cannot
/// run `initdb`. The shared image is copied per project by
/// [`provision_root`] rather than attached directly, so two projects cannot
/// corrupt each other.
#[must_use]
pub fn launch_for(
    policy: &Policy,
    image: &Image,
    paths: &ProjectPaths,
    project_dir: &Path,
    home: &Path,
    volumes: Volumes,
    boot: &Boot,
) -> Launch {
    let Volumes { root, state } = volumes;
    let Boot {
        proxy,
        packages,
        env_file,
    } = boot;
    let shares = shares_for(policy, project_dir, home);
    Launch {
        kernel: image.kernel.clone(),
        initrd: image.initramfs.clone(),
        // `root=/dev/vda rw` matches what the initramfs looks for. Not
        // configurable: a mismatch between this and the initramfs is a boot
        // failure with no diagnostic, so the two are written together.
        // The mount map rides on the command line: see
        // `mount_parameters` for why that is the only channel available
        // before the guest has mounted anything.
        cmdline: format!(
            "console=hvc0 root=/dev/vda rw{}{}{}{}{}{}{}",
            mount_parameters(&shares),
            substituter_parameters(policy),
            forward_parameters(policy),
            proxy_parameters(*proxy),
            packages_parameters(packages),
            env_parameters(*env_file),
            image
                .init
                .as_ref()
                .map(|init| format!(" init={init}"))
                .unwrap_or_default()
        ),
        memory_mib: policy.resources.memory_mib,
        cpus: policy.resources.cpus,
        // ORDER IS THE INTERFACE: the guest sees these as /dev/vda and
        // /dev/vdb, and `snapshot.rs` records the order because restoring
        // into a swapped configuration would hand the guest its state disk
        // as its root. The initramfs mounts vda; the guest's init mounts
        // vdb at /data.
        disks: vec![
            Disk {
                path: root,
                read_only: false,
            },
            Disk {
                path: state,
                read_only: false,
            },
        ],
        // THE WORKSPACE. Without this the environment is isolated from
        // the thing it exists to work on — `00` §1's whole premise is a
        // project directory you can edit on the host and build in the
        // guest.
        //
        // The socket is empty because VZ has no virtiofsd; `Share`'s
        // comment records why both fields exist.
        shares,
        console_log: paths.console_log(),
        api_socket: paths.api_socket(),
        snapshot_dir: Some(paths.snapshot_dir()),
        // Proxy mode replaces the device: the guest has NO network
        // interface, and reaches the outside only through the host's
        // CONNECT proxy, which enforces the allowlist per connection
        // without root. Both at once would be a second, unfiltered path.
        network: if *proxy {
            None
        } else {
            network_attachment(policy)
        },
        proxy: *proxy,
        // vsock in every tier: the agent/shell channels ride it even with no
        // network device (`crate::vsock` handles the host side).
        vsock_uds: Some(paths.runtime_dir().join("vsock.sock")),
    }
}

/// The kernel-cmdline channel for proxy mode: the guest agent reads this
/// and points `HTTPS_PROXY` at its own loopback bridge, which forwards to
/// the host's proxy over vsock (`crate::proxy`).
/// The declared `environment.packages`, as a kernel-cmdline parameter the
/// guest's init reads and installs with its OWN nix at boot (through the
/// enforcing proxy) — so packages never require nix on the host. Names are
/// validated to the nixpkgs-attribute charset; anything else is dropped with
/// a note rather than passed through to a shell line.
fn packages_parameters(packages: &[String]) -> String {
    let names: Vec<&str> = packages
        .iter()
        .map(String::as_str)
        .filter(|name| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+'))
        })
        .collect();
    if names.is_empty() {
        return String::new();
    }
    format!(" rachna.packages={}", names.join(","))
}

/// The declared `environment.variables`, base64-encoded as `rachna.env64=…`
/// on the kernel cmdline. Base64 because a value may contain spaces, `=` and
/// commas, none of which survive a naive cmdline split; the guest reverses
/// it with busybox `base64 -d`. Empty when nothing is declared.
fn env_parameters(env_file: Option<&str>) -> String {
    let Some(text) = env_file.filter(|text| !text.is_empty()) else {
        return String::new();
    };
    format!(" rachna.env64={}", base64_encode(text.as_bytes()))
}

/// Standard base64 (RFC 4648, padded). Hand-rolled: the host crate has no
/// base64 dependency and adding one for 25 lines is backwards — the guest
/// side is busybox's `base64 -d`, which reads exactly this alphabet.
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(ALPHABET[(n >> 18 & 63) as usize] as char);
        out.push(ALPHABET[(n >> 12 & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6 & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn proxy_parameters(proxy: bool) -> String {
    if proxy {
        format!(
            " {}={}",
            crate::proxy::CMDLINE_PROXY_PARAM,
            crate::proxy::GUEST_PROXY_URL
        )
    } else {
        String::new()
    }
}

/// The host-mediated network attachment for a policy, if its tier permits
/// any network at all.
///
/// `tier = "none"` gets **no device**, not a filtered one — deny-by-default
/// is structural (`03` §1). Every other tier gets a device attached to an
/// fd the broker owns, so each frame crosses `net::decide_frame` (`02` §7:
/// `VZFileHandleNetworkDeviceAttachment` over a plain socketpair needs no
/// privileges on macOS).
///
/// macOS only for now: on Linux the fd is the tap `rachna-netd` will hand
/// over (`tap.rs`), which is not built yet, so a networked policy there still
/// refuses at the capability check rather than attaching something
/// unenforceable.
#[cfg(all(unix, target_os = "macos"))]
fn network_attachment(
    policy: &Policy,
) -> Option<std::sync::Arc<crate::backend::linux::NetworkAttachment>> {
    use std::os::unix::net::UnixDatagram;
    if !policy.tier.permits_any_network() {
        return None;
    }
    let (guest, host) = UnixDatagram::pair().ok()?;
    Some(std::sync::Arc::new(
        crate::backend::linux::NetworkAttachment {
            guest_fd: guest.into(),
            host_fd: host.into(),
        },
    ))
}

/// Linux: no attachment yet — see `tap.rs`.
#[cfg(all(unix, not(target_os = "macos")))]
fn network_attachment(
    _policy: &Policy,
) -> Option<std::sync::Arc<crate::backend::linux::NetworkAttachment>> {
    None
}

/// The tag the guest mounts the workspace by.
///
/// One constant rather than a string at each end: the host names the share
/// and the guest's init mounts it, and a mismatch is a guest with no
/// workspace and nothing on the console to say why.
pub const WORKSPACE_TAG: &str = "workspace";

/// The tag-to-destination map, as kernel command-line parameters.
///
/// # Why the command line and not a file
///
/// VZ identifies a share by a **tag** and gives the host no way to say
/// where the guest should mount it — the guest decides. A tag is also
/// length-limited and cannot contain `/`, so the destination cannot be
/// encoded in the tag itself.
///
/// A file beside the console was the first idea and does not work: the
/// guest cannot read the host's runtime directory, which is the whole
/// point of the isolation. The kernel command line is the one channel that
/// reaches a guest before anything is mounted, which is exactly when the
/// init needs this.
///
/// Rendered as `rachna.mount=tag:/path`, repeated. Paths with spaces are
/// refused earlier rather than quoted here: the kernel command line has no
/// quoting, so a space would silently split one mount into two.
#[must_use]
fn mount_parameters(shares: &[Share]) -> String {
    shares
        .iter()
        .filter_map(|share| {
            // Only shares with a declared destination. The workspace's is
            // fixed and the guest's init already knows it.
            let guest_path = share.guest_path.as_ref()?;
            let path = guest_path.to_string_lossy();
            // A space would split the parameter, so such a mount is
            // dropped WITH the summary still showing it — which would be a
            // permission silently not applied. Refused at parse time
            // instead; this is the belt.
            if path.contains(char::is_whitespace) {
                return None;
            }
            Some(format!(" rachna.mount={}:{path}", share.tag))
        })
        .collect()
}

/// The substituters a guest may use, from the policy, as a kernel parameter.
///
/// # Why the guest fetching is a PERMISSION rather than a prohibition
///
/// `guest.nix` forced `nix.settings.substituters = []` with the reasoning
/// that a fetching guest *"would escape both the reproducibility contract
/// and the network policy"*. The second half is measurably wrong, from the
/// same file:
///
/// ```text
/// networking.firewall.enable = false; # the host enforces, not the guest
/// ```
///
/// The host enforces. A guest reaching `cache.nixos.org` when
/// `network.allow` does not include it is **blocked by the host** — that is
/// the policy working, not being escaped. And if the user DID allow it, the
/// fetch is a permission they declared, which is what a policy file is for.
///
/// The first half is weaker than written too: `devenv.lock` and `flake.lock`
/// pin inputs by hash, so two people with the same lockfile get the same
/// closure whichever side fetched it.
///
/// What survives is narrower and real — a fetch the guest performs is one
/// the host's audit trail did not see (`21` §2.1a). That is a reason to
/// RECORD it, not to prevent the user from asking for it.
///
/// So this emits `rachna.substituters=<url>,<url>` for every allowed
/// endpoint that is a known binary cache, and nothing when the policy
/// allows none. A guest with no parameter keeps the old behaviour exactly.
/// The `rachna.forward=<guest-port>,…` kernel parameter: every granted
/// port, so the guest agent can listen for host connections on the
/// matching vsock port and relay them to `127.0.0.1:<port>` in the VM.
///
/// A kernel parameter because it is the only channel that reaches the
/// guest before anything is mounted (same reason as
/// [`substituter_parameters`]). GUEST ports only — the host-side listen
/// port is bound by the host and never crosses into the guest, and the
/// guest never sees rachna.nix, only the derived numbers.
#[must_use]
pub fn forward_parameters(policy: &Policy) -> String {
    let mut ports: Vec<u16> = policy
        .grants
        .iter()
        .filter_map(|grant| match grant {
            crate::grant::Grant::Port { guest, .. } => Some(*guest),
            _ => None,
        })
        .collect();
    ports.sort_unstable();
    ports.dedup();
    if ports.is_empty() {
        return String::new();
    }
    format!(
        " rachna.forward={}",
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(",")
    )
}

#[must_use]
pub fn substituter_parameters(policy: &Policy) -> String {
    // KNOWN CACHES ONLY, not every allowed host. `network.allow` is about
    // what the project's code may reach — `registry.npmjs.org` is a
    // legitimate grant that has nothing to do with Nix — and turning each
    // one into a substituter would hand nix a list of hosts to ask for
    // store paths, which is both useless and a wider claim than the user
    // made.
    //
    // A short allowlist rather than a pattern: a substituter is trusted to
    // serve store paths, so "it matched a regex" is not a good enough
    // reason to trust one.
    const CACHES: &[(&str, &str)] = &[
        ("cache.nixos.org", "https://cache.nixos.org"),
        ("devenv.cachix.org", "https://devenv.cachix.org"),
        (
            "nix-community.cachix.org",
            "https://nix-community.cachix.org",
        ),
    ];

    let mut urls: Vec<&str> = Vec::new();
    for grant in &policy.grants {
        if let crate::grant::Grant::Network { endpoint } = grant {
            if let Some((_, url)) = CACHES.iter().find(|(host, _)| *host == endpoint.host()) {
                if !urls.contains(url) {
                    urls.push(url);
                }
            }
        }
    }
    if urls.is_empty() {
        String::new()
    } else {
        format!(" rachna.substituters={}", urls.join(","))
    }
}

/// Every directory the guest can see.
///
/// The workspace, plus whatever `filesystem.mounts` declares. **The
/// declared mounts were being gated and audited and never mounted** — the
/// policy carried them, the summary showed them, and this function built a
/// one-element list containing only the workspace. A permission the user
/// approved and the guest never received.
///
/// `~` is expanded at both ends, with the two meanings `expand_home`
/// describes: the host's home in `source`, the guest's in `target`.
fn shares_for(policy: &Policy, project_dir: &Path, home: &Path) -> Vec<Share> {
    let mut shares = vec![Share {
        tag: WORKSPACE_TAG.to_owned(),
        host_path: project_dir.to_path_buf(),
        socket: PathBuf::new(),
        // WRITABLE. A guest that cannot write to the workspace cannot
        // compile, install dependencies, or run a formatter — the
        // isolation that matters is the HOST boundary (`00` §3), not the
        // project directory the user is working in.
        read_only: false,
        // The workspace has a fixed destination the guest's init knows.
        guest_path: None,
    }];

    for (index, grant) in policy.grants.iter().enumerate() {
        let crate::grant::Grant::Filesystem {
            path,
            target,
            access,
        } = grant
        else {
            continue;
        };
        let host_path = crate::grant::expand_home(path, home);
        // CANONICALIZED so a symlinked source attaches the directory it
        // points at, not the link: the exclusion check works on the share's
        // real inode, and an unresolved link would be shared as itself.
        // A source that does not resolve is left as written — the launch
        // refuses it below rather than mounting something unverifiable.
        let host_path = std::fs::canonicalize(&host_path).unwrap_or(host_path);
        // The project directory is already shared as the workspace. A
        // config that also mounts `.` would otherwise get two shares of
        // one directory, which VZ accepts and the guest then sees twice.
        if host_path == project_dir
            || host_path
                == std::fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf())
        {
            continue;
        }
        shares.push(Share {
            // Tags must be unique and are what the guest mounts by, so
            // they are generated rather than taken from the path — a path
            // contains `/`, which is not a legal tag.
            tag: format!("mount{index}"),
            host_path,
            socket: PathBuf::new(),
            read_only: *access == crate::decision::Access::ReadOnly,
            // Where the guest puts it. `None` means the guest's default.
            guest_path: target
                .as_ref()
                .map(|t| crate::grant::expand_home(t, Path::new(crate::grant::GUEST_HOME))),
        });
    }
    shares
}

/// Where this project's writable root copy lives.
///
/// Beside the closure and state images, in the project's `disks/`.
#[must_use]
pub fn root_image(paths: &ProjectPaths) -> PathBuf {
    paths.closure_image().with_file_name("root.img")
}

/// Creates the project's state volume if it does not exist.
///
/// **This is what makes the environment persistent**, and it is a separate
/// disk from the root on purpose: `00` §7's layers put the durable data
/// here, so a root image that is rebuilt or replaced does not take the
/// database with it.
///
/// An empty ext4 is not created here — the guest formats it on first use,
/// because `mke2fs` is a guest-side tool and shelling out to one on the
/// host would make the host's toolchain part of the boot path.
///
/// # Errors
///
/// The underlying IO error. A failure is usually a full disk.
pub fn provision_state(policy: &Policy, paths: &ProjectPaths) -> Result<PathBuf, std::io::Error> {
    let target = paths.state_image();
    if target.exists() {
        return Ok(target);
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    // Sparse: `19` §2.1's default is 20 GiB, and allocating that eagerly
    // would cost a user 20 GiB per project for a database holding
    // kilobytes.
    let file = std::fs::File::create(&target)?;
    file.set_len(policy.resources.disk_mib * 1024 * 1024)?;
    Ok(target)
}

/// Gives this project its own writable copy of the root image.
///
/// Copied rather than shared because the guest writes to it — Postgres's
/// data directory lives there — and two projects sharing one root would
/// corrupt each other's databases. Copy-on-write would be better and is a
/// step-14 concern; correctness first (`01` §3b).
///
/// Returns the project's root path, copying only if it is not already there.
///
/// # Errors
///
/// The underlying IO error, with the paths named: a failure here is usually
/// a full disk, and a user needs to know which file.
pub fn provision_root(image: &Image, paths: &ProjectPaths) -> Result<PathBuf, std::io::Error> {
    // `root_image`, NOT `state_image`. Using the latter here conflated the
    // two volumes: the root copy occupied the state path, no second disk
    // was attached, and the guest's init fell back to a tmpfs `/data` — so
    // Postgres ran `initdb` on EVERY boot and the todos were silently
    // recreated rather than persisted. Measured by counting `initdb` runs
    // in the console across a stop/start cycle: two boots, two initdbs.
    let target = root_image(paths);
    // STAMPED with the image this copy was made from. Without it, a
    // project that runs `rachna build` after changing packages gets a NEW
    // image directory (the directory name carries the closure key) but
    // keeps booting the OLD root — measured: `start` printed "boots THIS
    // image, with your packages" while the guest ran the previous
    // entrypoint, because the kernel/initramfs are read per-boot but the
    // root disk was copied once.
    let stamp = target.with_file_name("root.image");
    // The stamp is path + size + mtime of the SOURCE root, so a rebuild
    // into the same directory (same closure key, new entrypoint baked)
    // still counts as a new image — the path alone would not.
    let source = std::fs::canonicalize(&image.root).unwrap_or_else(|_| image.root.clone());
    let meta = std::fs::metadata(&source).ok();
    let from = format!(
        "{}@{}:{}",
        source.display(),
        meta.as_ref().map_or(0, |m| m.len()),
        meta.and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs())
    );
    if target.exists() && std::fs::read_to_string(&stamp).ok().as_deref() == Some(from.as_str()) {
        return Ok(target);
    }
    if let Some(parent) = target.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::copy(&image.root, &target).map_err(|error| {
        std::io::Error::new(
            error.kind(),
            format!(
                "cannot copy {} to {}: {error}",
                image.root.display(),
                target.display()
            ),
        )
    })?;
    // The copy must be WRITABLE even when the source is not: published
    // guest tarballs store root.img as 444 (nix store files are read-only)
    // and fs::copy preserves that, and VZ refuses a read-only file attached
    // as a writable disk — measured: "the storage device attachment is
    // invalid" at every boot of an install.sh-installed image.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&target)?.permissions();
        perms.set_mode(perms.mode() | 0o200);
        std::fs::set_permissions(&target, perms)?;
    }
    std::fs::write(&stamp, &from)?;
    Ok(target)
}

// The image-assembly script and its two repo-relative companions, embedded
// so an INSTALLED binary can assemble a project image. The script references
// `$(dirname "$0")/../guest/…`, so the materialised layout has to keep the
// `ci/` + `guest/` shape — a drift guard test below asserts the embedded
// copies are byte-identical to the repo files.

/// A runnable copy of `ci/build-guest.sh`.
///
/// From a source checkout the repo's own script is used. From an installed
/// binary — where `env!("CARGO_MANIFEST_DIR")` names a CI runner path that
/// does not exist on the user's machine — the embedded copies are written
/// to a temp dir in the same `ci/` + `guest/` layout, and the temp dir is
#[cfg(test)]
mod tests {
    use super::*;
    use crate::decide::Capabilities;
    use crate::policy::{Profile, Tier};
    use crate::resources::Resources;

    /// A policy granting these hosts on 443.
    #[test]
    fn granted_ports_ride_the_cmdline_as_guest_ports_sorted_and_deduped() {
        // The forward channel's contract with the guest init: guest ports
        // only (the host bind port never crosses into the guest), comma-
        // separated because a space would end the kernel parameter.
        let mut policy = policy_allowing(&[]);
        policy.grants = vec![
            crate::grant::Grant::Port {
                guest: 6379,
                host: 6379,
            },
            crate::grant::Grant::Port {
                guest: 5432,
                host: 15432,
            },
            crate::grant::Grant::Port {
                guest: 6379,
                host: 6379,
            },
        ];
        assert_eq!(forward_parameters(&policy), " rachna.forward=5432,6379");
        policy.grants.clear();
        assert_eq!(forward_parameters(&policy), "");
    }

    #[test]
    fn declared_packages_ride_the_cmdline_and_weird_names_are_dropped() {
        // The guest installs these itself at boot, so the cmdline is the
        // only channel — and a name is validated to the nixpkgs-attribute
        // charset, because the guest parses this into a nix invocation.
        assert_eq!(
            packages_parameters(&["nodejs_22".to_owned(), "postgresql_16".to_owned()]),
            " rachna.packages=nodejs_22,postgresql_16"
        );
        assert_eq!(packages_parameters(&[]), "");
        assert_eq!(
            packages_parameters(&[
                "hello".to_owned(),
                "evil;rm -rf /".to_owned(),
                "".to_owned()
            ]),
            " rachna.packages=hello"
        );
    }

    #[test]
    fn base64_encode_matches_rfc4648_vectors() {
        // The guest reverses this with busybox `base64 -d`, so the vectors
        // are the RFC's own: a wrong alphabet or padding breaks the decode
        // guest-side, not here.
        for (input, expected) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("hello world", "aGVsbG8gd29ybGQ="),
            ("A=b, c;d", "QT1iLCBjO2Q="),
        ] {
            assert_eq!(base64_encode(input.as_bytes()), expected, "{input:?}");
        }
        // Every byte value at once, pinned to the exact RFC 4648 encoding:
        // this is what kills the `| -> ^` mutants — the two differ exactly
        // when two input bits overlap, which the printable vectors never
        // produce but 0x00..0xFF does on nearly every chunk.
        let all: Vec<u8> = (0..=255).collect();
        assert_eq!(
            base64_encode(&all),
            "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0+P0BBQkNERUZHSElKS0xNTk9QUVJTVFVWV1hZWltcXV5fYGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9fn+AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2en6ChoqOkpaanqKmqq6ytrq+wsbKztLW2t7i5uru8vb6/wMHCw8TFxsfIycrLzM3Oz9DR0tPU1dbX2Nna29zd3t/g4eLj5OXm5+jp6uvs7e7v8PHy8/T19vf4+fr7/P3+/w=="
        );
    }

    #[test]
    fn declared_variables_ride_the_cmdline_base64_encoded() {
        // Values contain spaces, `=` and commas — exactly what a naive
        // cmdline split would destroy — so the whole file is one base64
        // blob under rachna.env64.
        assert_eq!(env_parameters(None), "");
        assert_eq!(env_parameters(Some("")), "");
        assert_eq!(
            env_parameters(Some("GREETING=hi there\nPORT=3000\n")),
            " rachna.env64=R1JFRVRJTkc9aGkgdGhlcmUKUE9SVD0zMDAwCg=="
        );
    }

    #[test]
    fn proxy_mode_carries_the_proxy_url_on_the_cmdline_and_no_network_device() {
        // Rootless allowlist: the cmdline is the ONLY channel to the guest
        // before it has mounted anything, so the proxy URL rides there.
        assert_eq!(
            proxy_parameters(true),
            format!(
                " {}={}",
                crate::proxy::CMDLINE_PROXY_PARAM,
                crate::proxy::GUEST_PROXY_URL
            )
        );
        assert_eq!(proxy_parameters(false), "");

        let policy = policy_allowing(&["cache.nixos.org:443"]);
        let root = scratch("proxy-mode");
        install_image(&crate::layout::guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
        ));
        let image = Image::find(&root).expect("found");
        let project = crate::layout::ProjectId::new("demo-abcd").expect("valid id");
        let paths = ProjectPaths::new(&root, &project);

        let launch = launch_for(
            &policy,
            &image,
            &paths,
            Path::new("/some/project"),
            Path::new("/Users/someone"),
            Volumes {
                root: PathBuf::from("/tmp/root.img"),
                state: PathBuf::from("/tmp/state.img"),
            },
            &Boot {
                proxy: true,
                packages: &[],
                env_file: None,
            },
        );
        assert!(launch.proxy);
        // No device: with a network device attached, the guest would have a
        // second, unfiltered path around the proxy.
        assert!(launch.network.is_none());
        assert!(launch.cmdline.contains(crate::proxy::CMDLINE_PROXY_PARAM));
        assert!(launch.cmdline.contains(crate::proxy::GUEST_PROXY_URL));

        // And off: a device is attached as before and no proxy param rides.
        let plain = launch_for(
            &policy,
            &image,
            &paths,
            Path::new("/some/project"),
            Path::new("/Users/someone"),
            Volumes {
                root: PathBuf::from("/tmp/root.img"),
                state: PathBuf::from("/tmp/state.img"),
            },
            &Boot {
                proxy: false,
                packages: &[],
                env_file: None,
            },
        );
        assert!(!plain.proxy);
        assert!(!plain.cmdline.contains(crate::proxy::CMDLINE_PROXY_PARAM));
        let _ = std::fs::remove_dir_all(&root);
    }

    fn policy_allowing(hosts: &[&str]) -> Policy {
        let mut policy = policy();
        policy.grants = hosts
            .iter()
            .map(|host| crate::grant::Grant::Network {
                endpoint: crate::grant::Endpoint::new(*host, 443).expect("a valid endpoint"),
            })
            .collect();
        policy
    }

    #[test]
    fn a_policy_granting_no_cache_allows_no_substituters() {
        // THE DEFAULT, and it must be unchanged: a project that grants no
        // binary cache gets exactly the old forced-empty behaviour, so
        // this mechanism widens nothing by itself.
        assert_eq!(substituter_parameters(&policy()), "");
        assert_eq!(
            substituter_parameters(&policy_allowing(&["registry.npmjs.org"])),
            "",
            "an ordinary grant is not a substituter"
        );
    }

    #[test]
    fn granting_a_cache_lets_the_guest_use_it() {
        // `environment.packages = [ "devenv" ]` plus a cache grant is the
        // whole devenv story, with no Rachna integration: the workspace
        // mount already carries `devenv.nix`, and `26` §6b measured the
        // alternative — devenv installed and failing at `github.com` DNS.
        //
        // The host emits this; the guest's `rachna-substituters` unit
        // reads it off `/proc/cmdline`. A kernel parameter because it is
        // the only channel that reaches a guest before anything is
        // mounted.
        let rendered = substituter_parameters(&policy_allowing(&["cache.nixos.org"]));
        assert_eq!(rendered, " rachna.substituters=https://cache.nixos.org");
    }

    #[test]
    fn only_known_caches_become_substituters() {
        // `network.allow` is about what a project's CODE may reach, and
        // `registry.npmjs.org` is a legitimate grant with nothing to do
        // with Nix. Turning every allowed host into a substituter would
        // hand nix a list of hosts to ask for store paths — useless, and a
        // wider claim than the user made.
        //
        // A substituter is trusted to SERVE STORE PATHS, so "it matched a
        // pattern" is not a good enough reason to trust one.
        let rendered = substituter_parameters(&policy_allowing(&[
            "registry.npmjs.org",
            "cache.nixos.org",
            "evil.example.com",
            "devenv.cachix.org",
        ]));
        assert!(rendered.contains("cache.nixos.org"), "{rendered}");
        assert!(rendered.contains("devenv.cachix.org"), "{rendered}");
        assert!(!rendered.contains("npmjs"), "{rendered}");
        assert!(!rendered.contains("evil"), "{rendered}");
    }

    #[test]
    fn the_parameter_has_no_space_in_it() {
        // A space would END the kernel parameter, so the second URL would
        // become a separate boot argument the kernel does not understand —
        // and the guest would silently get one substituter instead of two.
        // Commas on the wire; the guest converts them.
        let rendered =
            substituter_parameters(&policy_allowing(&["cache.nixos.org", "devenv.cachix.org"]));
        let value = rendered
            .trim()
            .strip_prefix("rachna.substituters=")
            .expect("the parameter is named");
        assert!(!value.contains(' '), "{rendered}");
        assert_eq!(value.split(',').count(), 2, "{rendered}");
    }

    #[test]
    fn a_cache_granted_twice_appears_once() {
        // Two grants for one host — different ports, say — must not make
        // nix try the same substituter twice.
        let mut policy = policy_allowing(&["cache.nixos.org"]);
        policy.grants.push(crate::grant::Grant::Network {
            endpoint: crate::grant::Endpoint::new("cache.nixos.org", 80).expect("valid"),
        });
        let rendered = substituter_parameters(&policy);
        assert_eq!(rendered.matches("cache.nixos.org").count(), 1, "{rendered}");
    }

    fn policy() -> Policy {
        Policy {
            tier: Tier::Allowlist,
            profile: Profile::Development,
            grants: Vec::new(),
            resources: Resources {
                cpus: 2,
                memory_mib: 1024,
                disk_mib: 2048,
                processes: 64,
            },
            capabilities: Capabilities::all(),
        }
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("rachna-boot-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch");
        dir
    }

    #[test]
    fn the_host_arch_is_the_name_the_guest_images_are_published_under() {
        // A LITERAL, not `host_arch()` on both sides. Every other use in
        // this file passes it to the path builder AND to the expectation,
        // so `host_arch` returning `""` cancelled out and the mutant
        // survived — the same self-referential trap as sizing a chunking
        // test by the chunk constant.
        //
        // The value is a published contract, not an internal detail:
        // `ci/build-guest.sh` names its output `<version>-<arch>` and the
        // release archives are `rachna-guest-<version>-<arch>.tar.gz`. A
        // different spelling here means the binary looks in a directory
        // the installer never wrote — reported as "no guest image" on a
        // machine that just downloaded one.
        #[cfg(target_arch = "aarch64")]
        assert_eq!(host_arch(), "aarch64");
        #[cfg(not(target_arch = "aarch64"))]
        assert_eq!(host_arch(), "x86_64");

        // Non-empty and path-safe whatever the target, because this
        // becomes one component of a directory name.
        assert!(!host_arch().is_empty());
        assert!(!host_arch().contains('/'));
        assert!(
            ["aarch64", "x86_64"].contains(&host_arch()),
            "{} is not an arch the build script publishes",
            host_arch()
        );
    }

    // ---- which image a project gets -------------------------------------

    /// Writes the three files `Image::find` requires into `dir`.
    fn install_image(dir: &Path) {
        std::fs::create_dir_all(dir).expect("dirs");
        for name in ["Image", "initramfs.gz", "root.img"] {
            std::fs::write(dir.join(name), name.as_bytes()).expect(name);
        }
    }

    /// An `ExecSpec` declaring `packages`.

    #[test]
    fn a_missing_image_names_the_script_that_builds_one() {
        // `00` §3.3: a message that names no action is not actionable, and
        // this is the first wall a new user hits.
        let root = scratch("missing");
        let error = Image::find(&root).expect_err("no image is installed");
        let text = error.to_string();
        assert!(text.contains("build-guest.sh"), "{text}");
        assert!(text.contains("guests/"), "{text}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_partial_image_names_the_missing_file_rather_than_failing_vaguely() {
        // `24` §6 measured a TWO-of-three snapshot restoring with no error
        // at all. A partial guest image is the same trap one layer up, so
        // each file is checked and named.
        let root = scratch("partial");
        let dir = crate::layout::guest_dir(&root, crate::layout::GUEST_VERSION, host_arch());
        std::fs::create_dir_all(&dir).expect("dirs");
        std::fs::write(dir.join("Image"), b"kernel").expect("kernel");
        std::fs::write(dir.join("initramfs.gz"), b"initrd").expect("initrd");
        // root.img deliberately absent.

        let error = Image::find(&root).expect_err("an incomplete image must be refused");
        let text = error.to_string();
        assert!(
            text.contains("root.img"),
            "the error did not name the missing file: {text}"
        );
        assert!(text.contains("incomplete"), "{text}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_complete_image_is_found() {
        // The positive case, so the two refusals above are not vacuous.
        let root = scratch("complete");
        let dir = crate::layout::guest_dir(&root, crate::layout::GUEST_VERSION, host_arch());
        std::fs::create_dir_all(&dir).expect("dirs");
        for name in ["Image", "initramfs.gz", "root.img"] {
            std::fs::write(dir.join(name), b"x").expect("file");
        }
        let image = Image::find(&root).expect("a complete image is found");
        assert!(image.kernel.ends_with("Image"));
        assert!(image.root.ends_with("root.img"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_launch_carries_the_policys_resource_limits() {
        // The point of this module: `19` §2.1's declared limits must reach
        // the hypervisor, or they are documentation.
        let root = scratch("launch");
        let dir = crate::layout::guest_dir(&root, crate::layout::GUEST_VERSION, host_arch());
        std::fs::create_dir_all(&dir).expect("dirs");
        for name in ["Image", "initramfs.gz", "root.img"] {
            std::fs::write(dir.join(name), b"x").expect("file");
        }
        let image = Image::find(&root).expect("found");
        let project = crate::layout::ProjectId::new("demo-abcd").expect("valid id");
        let paths = ProjectPaths::new(&root, &project);

        let launch = launch_for(
            &policy(),
            &image,
            &paths,
            Path::new("/some/project"),
            Path::new("/Users/someone"),
            Volumes {
                root: PathBuf::from("/tmp/root.img"),
                state: PathBuf::from("/tmp/state.img"),
            },
            &Boot {
                proxy: false,
                packages: &[],
                env_file: None,
            },
        );
        // THE WORKSPACE IS SHARED. Without it the environment cannot see
        // the project it exists to work on, which is `00` §1's premise.
        assert_eq!(launch.shares.len(), 1, "the workspace was not shared");
        assert_eq!(launch.shares[0].tag, WORKSPACE_TAG);
        assert_eq!(launch.shares[0].host_path, Path::new("/some/project"));
        assert!(
            !launch.shares[0].read_only,
            "a read-only workspace cannot be built in"
        );
        // TWO disks, in order: the guest sees /dev/vda (root) and /dev/vdb
        // (state), and its init mounts vdb at /data. One disk meant a
        // tmpfs /data and a database recreated on every boot.
        assert_eq!(launch.disks.len(), 2, "the state volume was not attached");
        assert!(
            launch.disks[0].path.ends_with("root.img"),
            "{:?}",
            launch.disks
        );
        assert!(
            launch.disks[1].path.ends_with("state.img"),
            "{:?}",
            launch.disks
        );
        assert!(
            launch.disks.iter().all(|disk| !disk.read_only),
            "a read-only volume cannot hold a database: {:?}",
            launch.disks
        );
        assert_eq!(
            launch.cpus, 2,
            "the policy's cpu count did not reach the launch"
        );
        assert_eq!(
            launch.memory_mib, 1024,
            "the policy's memory did not reach the launch"
        );
        // And the command line matches what the initramfs looks for — a
        // mismatch here is a boot failure with nothing on the console.
        assert!(
            launch.cmdline.contains("root=/dev/vda"),
            "{}",
            launch.cmdline
        );
        assert!(
            launch.cmdline.contains("console=hvc0"),
            "{}",
            launch.cmdline
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_state_volume_is_separate_from_the_root_and_survives_a_restart() {
        // THE persistence property, and the bug it closes.
        // `provision_root` wrote the root copy to `state_image()`, so no
        // second disk was attached, the guest's init fell back to a tmpfs
        // `/data`, and Postgres ran `initdb` on every boot. Measured in
        // the console across a stop/start cycle: two boots, two initdbs,
        // "persistent" todos that were actually recreated each time.
        let root_dir = scratch("state");
        let dir = crate::layout::guest_dir(&root_dir, crate::layout::GUEST_VERSION, host_arch());
        std::fs::create_dir_all(&dir).expect("dirs");
        for name in ["Image", "initramfs.gz", "root.img"] {
            std::fs::write(dir.join(name), b"x").expect("file");
        }
        let image = Image::find(&root_dir).expect("found");
        let project = crate::layout::ProjectId::new("stateful-01").expect("id");
        let paths = ProjectPaths::new(&root_dir, &project);

        let root = provision_root(&image, &paths).expect("root");
        let state = provision_state(&policy(), &paths).expect("state");
        assert_ne!(
            root, state,
            "the root copy and the state volume are the same file"
        );

        // The declared size, sparse: 20 GiB eagerly allocated per project
        // would be unusable.
        let declared = policy().resources.disk_mib * 1024 * 1024;
        assert_eq!(
            std::fs::metadata(&state).expect("metadata").len(),
            declared,
            "the state volume is not the size the policy declares"
        );

        // AND IT SURVIVES. A second start must not replace it, or every
        // start would discard the database.
        std::fs::write(&state, b"the guest has written here").expect("write");
        let again = provision_state(&policy(), &paths).expect("again");
        assert_eq!(
            std::fs::read(&again).expect("readable"),
            b"the guest has written here",
            "starting again replaced the state volume"
        );
        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn a_declared_mount_reaches_the_guest_and_not_only_the_summary() {
        // THE gap. The policy carried `filesystem.mounts`, the permission
        // summary showed them, and `launch_for` built a share list
        // containing only the workspace — so a mount the user read and
        // approved was never given to the guest. A permission that is
        // audited and not applied is worse than one that is absent: the
        // user believes they have it.
        let root_dir = scratch("mounts");
        let dir = crate::layout::guest_dir(&root_dir, crate::layout::GUEST_VERSION, host_arch());
        std::fs::create_dir_all(&dir).expect("dirs");
        for name in ["Image", "initramfs.gz", "root.img"] {
            std::fs::write(dir.join(name), b"x").expect("file");
        }
        let image = Image::find(&root_dir).expect("found");
        let project = crate::layout::ProjectId::new("mounted-01").expect("id");
        let paths = ProjectPaths::new(&root_dir, &project);

        let mut policy = policy();
        policy.grants = vec![crate::grant::Grant::Filesystem {
            path: PathBuf::from("~/.zshrc"),
            target: Some(PathBuf::from("~/.zshrc")),
            access: crate::decision::Access::ReadOnly,
        }];

        let launch = launch_for(
            &policy,
            &image,
            &paths,
            Path::new("/some/project"),
            Path::new("/Users/someone"),
            Volumes {
                root: PathBuf::from("/tmp/root.img"),
                state: PathBuf::from("/tmp/state.img"),
            },
            &Boot {
                proxy: false,
                packages: &[],
                env_file: None,
            },
        );

        // The workspace, plus the declared mount.
        assert_eq!(launch.shares.len(), 2, "{:?}", launch.shares);
        let declared = launch
            .shares
            .iter()
            .find(|s| s.tag != WORKSPACE_TAG)
            .expect("the declared mount is missing from the shares");

        // BOTH ends resolved, against different homes.
        assert_eq!(
            declared.host_path,
            PathBuf::from("/Users/someone/.zshrc"),
            "the source's `~` was not expanded against the host's home"
        );
        assert_eq!(
            declared.guest_path.as_deref(),
            Some(Path::new("/home/dev/.zshrc")),
            "the target's `~` was not expanded against the guest's home"
        );
        // Read-only carried through: a dotfile the guest can rewrite is one
        // it can use to change what runs on the HOST next time.
        assert!(declared.read_only, "a read-only mount became writable");

        // And the guest is TOLD where to put it, on the kernel command
        // line — VZ has no field for a destination, so without this the
        // share arrives anonymous and the guest mounts it anywhere.
        assert!(
            launch
                .cmdline
                .contains(&format!("rachna.mount={}:/home/dev/.zshrc", declared.tag)),
            "the destination never reached the guest: {}",
            launch.cmdline
        );
        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn a_symlinked_mount_source_is_shared_as_the_directory_it_points_at() {
        // `shares_for` canonicalizes the source so the share — and the
        // exclusion check, which works on the share's real inode — covers
        // the directory the link names, not the link itself.
        let root_dir = scratch("symlink");
        let dir = crate::layout::guest_dir(&root_dir, crate::layout::GUEST_VERSION, host_arch());
        std::fs::create_dir_all(&dir).expect("dirs");
        for name in ["Image", "initramfs.gz", "root.img"] {
            std::fs::write(dir.join(name), b"x").expect("file");
        }
        let image = Image::find(&root_dir).expect("found");
        let project = crate::layout::ProjectId::new("symlink-01").expect("id");
        let paths = ProjectPaths::new(&root_dir, &project);

        let real = root_dir.join("real-config");
        let link = root_dir.join("config-link");
        std::fs::create_dir_all(&real).expect("dir");
        std::os::unix::fs::symlink(&real, &link).expect("link");

        let mut policy = policy();
        policy.grants = vec![crate::grant::Grant::Filesystem {
            path: link.clone(),
            target: Some(PathBuf::from("/home/dev/.config")),
            access: crate::decision::Access::ReadOnly,
        }];
        let launch = launch_for(
            &policy,
            &image,
            &paths,
            Path::new("/some/project"),
            Path::new("/Users/someone"),
            Volumes {
                root: PathBuf::from("/tmp/root.img"),
                state: PathBuf::from("/tmp/state.img"),
            },
            &Boot {
                proxy: false,
                packages: &[],
                env_file: None,
            },
        );
        let declared = launch
            .shares
            .iter()
            .find(|s| s.tag != WORKSPACE_TAG)
            .expect("the declared mount is missing");
        assert_eq!(
            declared.host_path,
            std::fs::canonicalize(&real).expect("real"),
            "the symlink was shared as a link, not as the directory it names"
        );
        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn mounting_the_project_directory_does_not_share_it_twice() {
        // `{ source = "."; }` is a reasonable thing to write, and the
        // workspace is already that directory — two shares of one path is
        // something VZ accepts and the guest then sees twice.
        let root_dir = scratch("dupe");
        let dir = crate::layout::guest_dir(&root_dir, crate::layout::GUEST_VERSION, host_arch());
        std::fs::create_dir_all(&dir).expect("dirs");
        for name in ["Image", "initramfs.gz", "root.img"] {
            std::fs::write(dir.join(name), b"x").expect("file");
        }
        let image = Image::find(&root_dir).expect("found");
        let project = crate::layout::ProjectId::new("dupe-0001").expect("id");
        let paths = ProjectPaths::new(&root_dir, &project);

        let mut policy = policy();
        policy.grants = vec![crate::grant::Grant::Filesystem {
            path: PathBuf::from("/some/project"),
            target: None,
            access: crate::decision::Access::ReadWrite,
        }];

        let launch = launch_for(
            &policy,
            &image,
            &paths,
            Path::new("/some/project"),
            Path::new("/Users/someone"),
            Volumes {
                root: PathBuf::from("/tmp/root.img"),
                state: PathBuf::from("/tmp/state.img"),
            },
            &Boot {
                proxy: false,
                packages: &[],
                env_file: None,
            },
        );
        assert_eq!(
            launch.shares.len(),
            1,
            "the project directory was shared twice: {:?}",
            launch.shares
        );
        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_project_dir_is_not_shared_twice() {
        // Kills `||` -> `&&` in the project-dir dedup: here only the SECOND
        // side of the `||` holds (canonicalized host_path == canonicalized
        // project_dir, but != the raw symlink path), so the `&&` mutant
        // fails to skip and adds a duplicate share.
        let root = scratch("dupe-link");
        let real = root.join("real");
        std::fs::create_dir_all(&real).expect("real dir");
        let link = root.join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");

        let mut policy = policy();
        policy.grants = vec![crate::grant::Grant::Filesystem {
            path: link.clone(),
            target: None,
            access: crate::decision::Access::ReadWrite,
        }];
        let shares = shares_for(&policy, &link, Path::new("/home/x"));
        assert_eq!(
            shares.len(),
            1,
            "only the workspace: the symlinked project dir must dedup, got {shares:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }
    #[cfg(unix)]
    #[test]
    fn a_read_only_source_root_is_copied_owner_writable() {
        // Published guest tarballs store root.img as 444 (nix store files
        // are read-only) and fs::copy preserves that; VZ then refuses the
        // attachment as a writable disk — measured: "the storage device
        // attachment is invalid" on every boot. The copy must be writable.
        use std::os::unix::fs::PermissionsExt;
        let root_dir = scratch("provision-ro");
        let dir = crate::layout::guest_dir(&root_dir, crate::layout::GUEST_VERSION, host_arch());
        std::fs::create_dir_all(&dir).expect("dirs");
        for name in ["Image", "initramfs.gz", "root.img"] {
            std::fs::write(dir.join(name), b"x").expect("file");
        }
        std::fs::set_permissions(dir.join("root.img"), std::fs::Permissions::from_mode(0o444))
            .expect("chmod source");
        let image = Image::find(&root_dir).expect("found");
        let project = crate::layout::ProjectId::new("ro-0001").expect("id");
        let paths = ProjectPaths::new(&root_dir, &project);

        let target = provision_root(&image, &paths).expect("copied");
        let mode = std::fs::metadata(&target)
            .expect("meta")
            .permissions()
            .mode();
        assert!(
            mode & 0o200 != 0,
            "the copy must be owner-writable, got {mode:o}"
        );
        let _ = std::fs::remove_dir_all(&root_dir);
    }
    #[test]
    fn the_image_cmdline_contributes_only_its_init_param() {
        // `console=` from the image must NOT ride along: on VZ the host's
        // `console=hvc0` is the one that produces output. The real NixOS
        // guest's initrd needs `init=`, measured as emergency mode without.
        let root = scratch("cmdline-init");
        std::fs::create_dir_all(&root).expect("dir");
        std::fs::write(
            root.join("cmdline"),
            "init=/nix/store/abc-nixos-system/init console=ttyS0 panic=1\n",
        )
        .expect("write");
        assert_eq!(
            init_param(&root.join("cmdline")),
            Some("/nix/store/abc-nixos-system/init".to_owned())
        );
        assert_eq!(init_param(&root.join("missing")), None);

        let dir = crate::layout::guest_dir(&root, crate::layout::GUEST_VERSION, host_arch());
        std::fs::create_dir_all(&dir).expect("dirs");
        for name in ["Image", "initramfs.gz", "root.img"] {
            std::fs::write(dir.join(name), b"x").expect("file");
        }
        std::fs::copy(root.join("cmdline"), dir.join("cmdline")).expect("cmdline");
        let image = Image::find(&root).expect("found");
        let project = crate::layout::ProjectId::new("init-01").expect("id");
        let paths = ProjectPaths::new(&root, &project);
        let launch = launch_for(
            &policy(),
            &image,
            &paths,
            Path::new("/some/project"),
            Path::new("/Users/x"),
            Volumes {
                root: PathBuf::from("/tmp/root.img"),
                state: PathBuf::from("/tmp/state.img"),
            },
            &Boot {
                proxy: false,
                packages: &[],
                env_file: None,
            },
        );
        assert!(
            launch
                .cmdline
                .contains("init=/nix/store/abc-nixos-system/init"),
            "{}",
            launch.cmdline
        );
        assert!(
            launch.cmdline.contains("console=hvc0") && !launch.cmdline.contains("ttyS0"),
            "the host console must win: {}",
            launch.cmdline
        );
        let _ = std::fs::remove_dir_all(&root);
    }
}
