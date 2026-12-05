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

    /// Finds the image for a project, preferring one built for its packages.
    ///
    /// # The two cases, and why a fallback rather than an error
    ///
    /// A spec declaring no packages and no services ([`ExecSpec::is_bare`])
    /// wants the shared base image, and gets it — that is the common case
    /// and it must not require a build.
    ///
    /// A spec that DOES declare packages wants an image built for them. If
    /// that image is not installed yet, this falls back to the base rather
    /// than refusing: the base guest ships `devenv` and `direnv`
    /// (`guest/guest.nix`), so a project can still work in it while the
    /// build is arranged. The caller is told which it got, because "your
    /// packages are not here yet" is information a user needs — silently
    /// booting the base image is the kind of quiet downgrade `idea.md`
    /// §16.2 forbids.
    ///
    /// # Errors
    ///
    /// The same as [`Image::find`], and for the same reasons: a project
    /// directory that exists but is incomplete names its missing file
    /// rather than silently falling back, because an incomplete image is a
    /// broken install rather than an absent one.
    pub fn find_for(
        rachna_root: &Path,
        exec: &crate::exec::ExecSpec,
    ) -> Result<(Self, Provenance), BootError> {
        if exec.is_bare() {
            return Ok((Self::find(rachna_root)?, Provenance::Base));
        }
        let dir = crate::layout::project_guest_dir(
            rachna_root,
            crate::layout::GUEST_VERSION,
            host_arch(),
            &exec.closure_key(),
        );
        // THE KERNEL, not the directory.
        //
        // `dir.is_dir()` was the first version and it broke `rachna start`
        // as soon as `rachna build` existed:
        //
        //   $ rachna build      # writes <dir>/closure-path
        //   $ rachna start
        //   rachna: the guest image is incomplete:
        //     …-35e97d38cf5431ea/Image is missing. Rebuild it:
        //       ./ci/build-guest.sh
        //
        // `build` creates that directory to record the closure path, so
        // the directory exists with no image in it — and the old check
        // committed to it, then reported a broken install and pointed at
        // the wrong script. The advice was unfollowable: `build-guest.sh`
        // builds the BASE image and would never populate a project
        // directory.
        //
        // An image's identity is its kernel, so that is what is tested.
        // `in_dir` still reports a SPECIFIC missing file afterwards, which
        // keeps the real case — a kernel present and an initramfs missing,
        // i.e. a genuinely broken install — distinguishable from a build
        // that has not produced an image yet.
        if dir.join("Image").is_file() {
            return Ok((Self::in_dir(dir)?, Provenance::Project));
        }
        // A CLOSURE WITHOUT AN IMAGE is its own state, because the advice
        // differs: telling someone to run `rachna build` after they just
        // ran it reads as the tool being broken.
        let provenance = if crate::closure::closure_record(&dir).is_file() {
            Provenance::ClosureBuiltButNoImage
        } else {
            Provenance::BaseNotYetBuilt
        };
        Ok((Self::find(rachna_root)?, provenance))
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

/// Which image a project got, so the CLI can say so.
///
/// Reported rather than inferred: `idea.md` §16.2 forbids a silent
/// downgrade, and booting the base image when a project asked for packages
/// is exactly that unless it is stated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// The project declared no packages, so the shared base image is right.
    Base,
    /// An image built for this project's package set.
    Project,
    /// The project declared packages and nothing has been built for them.
    ///
    /// The base guest boots, but the declared packages are NOT present and
    /// the user must be told — and told to run `rachna build`.
    BaseNotYetBuilt,
    /// The closure IS built; turning it into an image is not implemented.
    ///
    /// Distinct from [`Self::BaseNotYetBuilt`] because the advice differs
    /// and the wrong advice is worse than none. Measured: after a
    /// successful `rachna build`, `start` told the user to run `rachna
    /// build` — which they had just done, and which would change nothing.
    /// A message that names an action the user already took reads as the
    /// tool not working.
    ClosureBuiltButNoImage,
}

impl Provenance {
    /// Whether `start` must build the project image before booting.
    ///
    /// `Base` and `Project` carry everything the config declared; the
    /// other two mean packages are declared but no image holds them, and
    /// booting anyway would be the silent downgrade `idea.md` §16.2
    /// forbids — so `start` builds first (see `run::ensure_image`).
    #[must_use]
    pub const fn needs_build(self) -> bool {
        matches!(self, Self::BaseNotYetBuilt | Self::ClosureBuiltButNoImage)
    }

    /// What to tell the user, or nothing when there is nothing to say.
    #[must_use]
    pub const fn warning(self) -> Option<&'static str> {
        match self {
            Self::Base | Self::Project => None,
            // DOES NOT CLAIM `devenv shell` STILL WORKS, which an earlier
            // version of this message did. `26` §6b measured it inside the
            // real guest: devenv 2.4.0 and nix 2.34.8 are both present and
            // working, and `devenv shell` fails at its first step —
            // locking `github:cachix/devenv` — because
            // `substituters = mkForce []` and deny-by-default networking
            // mean the guest cannot fetch anything. Telling a user to fall
            // back on something that cannot work is worse than saying
            // nothing.
            // The closure exists, so "run `rachna build`" would be wrong
            // advice — they did. Says what is actually missing instead.
            Self::ClosureBuiltButNoImage => Some(
                "this project's packages are built, but assembling them \
                 into a guest image is not implemented yet — so the base \
                 guest is booting WITHOUT them. Nothing you can run fixes \
                 this today; it is the next piece of work",
            ),
            Self::BaseNotYetBuilt => Some(
                "this project declares packages and no image is built for \
                 them yet. `rachna start` builds one automatically (fetched \
                 on the host, because a guest that could fetch its own would \
                 escape the network policy); `rachna build` does it up front",
            ),
        }
    }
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
    proxy: bool,
) -> Launch {
    let Volumes { root, state } = volumes;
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
            "console=hvc0 root=/dev/vda rw{}{}{}{}{}",
            mount_parameters(&shares),
            substituter_parameters(policy),
            forward_parameters(policy),
            proxy_parameters(proxy),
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
        // Proxy mode replaces the device: the guest has NO network
        // interface, and reaches the outside only through the host's
        // CONNECT proxy, which enforces the allowlist per connection
        // without root. Both at once would be a second, unfiltered path.
        network: if proxy {
            None
        } else {
            network_attachment(policy)
        },
        proxy,
    }
}

/// The kernel-cmdline channel for proxy mode: the guest agent reads this
/// and points `HTTPS_PROXY` at its own loopback bridge, which forwards to
/// the host's proxy over vsock (`crate::proxy`).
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
const BUILD_GUEST_SH: &str = include_str!("../ci/build-guest.sh");
const AARCH64_INIT_SH: &str = include_str!("../guest/aarch64-init.sh");
const TODOS_JS: &str = include_str!("../guest/todos.js");

/// A runnable copy of `ci/build-guest.sh`.
///
/// From a source checkout the repo's own script is used. From an installed
/// binary — where `env!("CARGO_MANIFEST_DIR")` names a CI runner path that
/// does not exist on the user's machine — the embedded copies are written
/// to a temp dir in the same `ci/` + `guest/` layout, and the temp dir is
/// removed when this value is dropped.
#[derive(Debug)]
pub struct BuilderScript {
    path: PathBuf,
    materialized: Option<PathBuf>,
}

impl BuilderScript {
    /// The script to run with `bash`.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The prebuilt guest agent for this host's arch, when the installer
    /// put one in `<rachna_root>/libexec/` — handed to the script as
    /// `RACHNA_GUEST_AGENT` so it does not have to cross-compile the agent
    /// from a source checkout it does not have.
    #[must_use]
    pub fn prebuilt_agent(&self, rachna_root: &Path) -> Option<PathBuf> {
        let candidate = rachna_root
            .join("libexec")
            .join(format!("rachna-guest-agent-{}", host_arch()));
        candidate.is_file().then_some(candidate)
    }
}

impl Drop for BuilderScript {
    fn drop(&mut self) {
        if let Some(dir) = self.materialized.take() {
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Writes the embedded builder files into `dir` in the layout the script
/// expects (`ci/build-guest.sh`, `guest/aarch64-init.sh`, `guest/todos.js`)
/// and returns the script path.
fn materialize_builder(dir: &Path) -> std::io::Result<PathBuf> {
    let ci = dir.join("ci");
    let guest = dir.join("guest");
    std::fs::create_dir_all(&ci)?;
    std::fs::create_dir_all(&guest)?;
    std::fs::write(ci.join("build-guest.sh"), BUILD_GUEST_SH)?;
    std::fs::write(guest.join("aarch64-init.sh"), AARCH64_INIT_SH)?;
    std::fs::write(guest.join("todos.js"), TODOS_JS)?;
    Ok(ci.join("build-guest.sh"))
}

/// Resolves the image-assembly script, preferring the source checkout.
///
/// # Errors
///
/// The underlying IO error when the embedded copies cannot be written.
pub fn builder_script() -> std::io::Result<BuilderScript> {
    let dev = Path::new(env!("CARGO_MANIFEST_DIR")).join("ci/build-guest.sh");
    if dev.is_file() {
        return Ok(BuilderScript {
            path: dev,
            materialized: None,
        });
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = std::env::temp_dir().join(format!("rachna-builder-{}-{nanos}", std::process::id()));
    let path = materialize_builder(&dir)?;
    Ok(BuilderScript {
        path,
        materialized: Some(dir),
    })
}

/// Why a project image could not be built.
#[derive(Debug)]
pub enum BuildError {
    /// The pinned nixpkgs could not be resolved to a store path.
    Pin { stderr: String },
    /// The package list could not be planned.
    Plan(crate::closure::PlanError),
    /// Packages with no prebuilt binary would have to compile (`06` §27:
    /// rachna fetches, it does not compile).
    WouldCompile(Vec<String>),
    /// `nix build` itself failed.
    Build { stderr: String },
    /// The build succeeded but printed no store path.
    NoStorePath,
    /// The assembly script could not run or failed.
    Assemble { why: String },
    /// After assembly, the project image still is not there.
    StillMissing { dir: PathBuf },
    /// IO while recording the closure.
    Io(std::io::Error),
}

impl std::fmt::Display for BuildError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Pin { stderr } => write!(
                f,
                "cannot resolve the pinned nixpkgs ({}):\n{}",
                crate::layout::nixpkgs_flake_ref(),
                stderr.trim()
            ),
            Self::Plan(why) => write!(f, "{why}"),
            Self::WouldCompile(names) => {
                writeln!(f, "these packages have no prebuilt binary for this system,")?;
                writeln!(f, "so building them here would compile from source:")?;
                for name in names {
                    writeln!(f, "  {name}")?;
                }
                write!(
                    f,
                    "\nRachna fetches, it does not compile. Pick a package that \
                     is cached for this system, or add a prebuilt one to your store."
                )
            }
            Self::Build { stderr } => write!(f, "the build failed:\n{}", stderr.trim()),
            Self::NoStorePath => {
                f.write_str("the build reported success but printed no store path")
            }
            Self::Assemble { why } => write!(f, "the image assembly failed: {why}"),
            Self::StillMissing { dir } => write!(
                f,
                "the build reported success but {} still has no kernel",
                dir.display()
            ),
            Self::Io(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for BuildError {}

/// Builds the guest image for this project's declared packages, host-side.
///
/// This is the whole of `rachna build`, in the library so that BOTH the
/// explicit verb and `start`'s auto-build (when the config declares
/// packages and no image carries them yet — `run::ensure_image`) run the
/// same code. Two copies would diverge on the measured details the script
/// and the plan carry.
///
/// Fetch-only: a dry run refuses any package that would compile (`06` §27).
/// The guest never fetches — `19` §3 — so everything is resolved here on
/// the host, against the pinned nixpkgs.
///
/// # Errors
///
/// Any step failing, with the stage named.
/// Pure half of the pin resolution. Extracted from `build_project_image`
/// because the sweep found the match guard `usable_output(output.ok, …)`
/// replaced with `true`/`false` surviving — nothing drove it without a real
/// `nix`, and the fast mutation gate excludes real-nix tests for time.
fn pin_from_output(output: crate::closure::NixOutput) -> Result<PathBuf, BuildError> {
    use crate::closure::usable_output;
    if usable_output(output.ok, &output.stdout) {
        Ok(PathBuf::from(output.stdout.trim()))
    } else {
        Err(BuildError::Pin {
            stderr: output.stderr,
        })
    }
}

/// Pure half of the dry-run precheck (same extraction reason: `!…is_empty()`
/// with the `!` deleted survived).
fn require_nothing_to_compile(to_compile: Vec<String>) -> Result<(), BuildError> {
    if to_compile.is_empty() {
        Ok(())
    } else {
        Err(BuildError::WouldCompile(to_compile))
    }
}

/// Pure half of the build invocation (`Ok(output) if output.ok` guards
/// replaced with `true`/`false` survived for the same reason).
fn build_output(
    output: crate::closure::NixOutput,
) -> Result<crate::closure::NixOutput, BuildError> {
    if output.ok {
        Ok(output)
    } else {
        Err(BuildError::Build {
            stderr: output.stderr,
        })
    }
}

/// Pure half of the store-path parsing (the `-man`/`-doc`/empty filters).
fn store_paths_from_stdout(stdout: &str) -> Vec<&str> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .filter(|line| !line.ends_with("-man") && !line.ends_with("-doc"))
        .collect()
}

/// Pure half of the entrypoint choice (`name == "dev"` flipped survived).
fn dev_entrypoint(exec: &crate::exec::ExecSpec) -> String {
    exec.entrypoints
        .iter()
        .find(|(name, _)| name == "dev")
        .or_else(|| exec.entrypoints.first())
        .map(|(_, command)| command.clone())
        .unwrap_or_default()
}

/// Pure half of the final status match (`status.success()` guards replaced
/// with `true`/`false` survived).
fn check_assemble(status: std::process::ExitStatus) -> Result<(), BuildError> {
    if status.success() {
        Ok(())
    } else {
        Err(BuildError::Assemble {
            why: format!("exit {status}"),
        })
    }
}

pub fn build_project_image(
    rachna_root: &Path,
    exec: &crate::exec::ExecSpec,
    policy: &crate::decide::Policy,
) -> Result<Image, BuildError> {
    use crate::closure::{spawn, would_compile, BuildPlan};

    // THE PIN, RESOLVED TO A STORE PATH. `layout` owns the full revision;
    // `nix eval <flake>#path` turns it into a path. A download, not a
    // build, so it is inside the fetch-only promise.
    let pin = match spawn(
        &[
            "eval".into(),
            "--raw".into(),
            format!("{}#path", crate::layout::nixpkgs_flake_ref()).into(),
        ],
        &["NIX_PATH"],
    ) {
        Ok(output) => pin_from_output(output)?,
        Err(why) => return Err(BuildError::Assemble { why }),
    };

    let plan = BuildPlan::for_spec(exec, &pin).map_err(BuildError::Plan)?;

    // ASKED FIRST: a dry run says what WOULD be compiled, and a package
    // with no prebuilt binary is reported rather than becoming a long wait.
    let dry = spawn(&plan.dry_run_args(), plan.cleared_env())
        .map_err(|why| BuildError::Assemble { why })?;
    let to_compile = would_compile(&dry.stderr, plan.closure_key());
    require_nothing_to_compile(to_compile)?;

    println!("building {} package(s)", exec.packages.len());
    let built = match spawn(plan.args(), plan.cleared_env()) {
        Ok(output) => build_output(output)?,
        Err(why) => return Err(BuildError::Assemble { why }),
    };

    // Several paths, one per line: the expression evaluates to a LIST,
    // because a Mac cannot build a Linux `buildEnv`. `-man`/`-doc`
    // outputs are dropped — `nix build` prints every output of a
    // multi-output package.
    let store_paths: Vec<&str> = store_paths_from_stdout(&built.stdout);
    if store_paths.is_empty() {
        return Err(BuildError::NoStorePath);
    }

    // RECORDED beside the image: `nix build --print-out-paths` is the only
    // thing that knows these paths, and re-running the build to ask again
    // would defeat the caching this exists for.
    let dir = crate::layout::project_guest_dir(
        rachna_root,
        crate::layout::GUEST_VERSION,
        host_arch(),
        plan.closure_key(),
    );
    std::fs::create_dir_all(&dir).map_err(BuildError::Io)?;
    std::fs::write(
        crate::closure::closure_record(&dir),
        format!("{}\n", store_paths.join("\n")),
    )
    .map_err(BuildError::Io)?;
    for path in &store_paths {
        println!("  package: {path}");
    }
    println!(
        "  recorded: {}",
        crate::closure::closure_record(&dir).display()
    );

    // AND THEN THE IMAGE, because a closure on disk is not runnable.
    let entrypoint = dev_entrypoint(exec);

    println!("assembling the guest image");
    let script = builder_script().map_err(BuildError::Io)?;
    let mut builder = std::process::Command::new("bash");
    builder
        .arg(script.path())
        .arg(&dir)
        .arg(host_arch())
        .env("RACHNA_CLOSURE", store_paths.join(" "))
        .env("RACHNA_ENTRYPOINT", &entrypoint)
        // `environment.variables` as NAME=value lines, PLUS one placeholder
        // per declared `secrets` entry — never the value (`00` §3.6). One
        // string with newlines, NOT the process environment, so a variable
        // named like one of the script's own cannot change the assembly.
        .env("RACHNA_VARIABLES", {
            let mut text = exec.variables_file_text();
            for line in crate::credential::placeholder_env_lines(policy) {
                text.push_str(&line);
                text.push('\n');
            }
            text
        })
        .env("RACHNA_CLOSURE_KEY", plan.closure_key());
    if let Some(agent) = script.prebuilt_agent(rachna_root) {
        builder.env("RACHNA_GUEST_AGENT", agent);
    }
    match builder.status() {
        Ok(status) => check_assemble(status)?,
        Err(error) => {
            return Err(BuildError::Assemble {
                why: format!("cannot run {}: {error}", script.path().display()),
            });
        }
    }

    println!();
    println!("  image: {}", dir.display());
    if entrypoint.is_empty() {
        println!("  no entrypoint declared — `rachna start` boots a shell");
    } else {
        println!("  entrypoint: {entrypoint}");
    }

    // The kernel is the image's identity (see `find_for`), so re-resolve
    // rather than trusting the script's exit status.
    match Image::find_for(rachna_root, exec) {
        Ok((image, Provenance::Project)) => Ok(image),
        Ok((_, _)) | Err(_) => Err(BuildError::StillMissing { dir }),
    }
}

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
            true,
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
            false,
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
    fn spec_with(packages: &[&str]) -> crate::exec::ExecSpec {
        crate::exec::ExecSpec {
            packages: packages.iter().map(|p| (*p).to_owned()).collect(),
            ..crate::exec::ExecSpec::default()
        }
    }

    #[test]
    fn a_project_with_no_packages_uses_the_shared_base_image() {
        // The COMMON case, and it must not require a build. `08` §4.1.1
        // calls the shared guest directory the only shared thing — 493 MB
        // per guest version rather than per project.
        let root = scratch("bare-spec");
        install_image(&crate::layout::guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
        ));

        let (image, provenance) =
            Image::find_for(&root, &crate::exec::ExecSpec::default()).expect("the base image");
        assert_eq!(provenance, Provenance::Base);
        assert_eq!(provenance.warning(), None, "nothing to warn about");
        assert!(image.kernel.ends_with("Image"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_project_with_packages_gets_the_image_built_for_them() {
        // THE case this wiring exists for. Before it, packages had nowhere
        // to go and the image shipped Node and Postgres baked in — so every
        // project booted with someone else's dependencies.
        let root = scratch("project-spec");
        let exec = spec_with(&["nodejs_22", "postgresql_16"]);
        // Both installed, so the test proves a PREFERENCE rather than
        // merely the absence of the base.
        install_image(&crate::layout::guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
        ));
        let project_dir = crate::layout::project_guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
            &exec.closure_key(),
        );
        install_image(&project_dir);

        let (image, provenance) = Image::find_for(&root, &exec).expect("the project image");
        assert_eq!(provenance, Provenance::Project);
        assert_eq!(provenance.warning(), None);
        assert!(
            image.kernel.starts_with(&project_dir),
            "{:?} is not in the project's image directory",
            image.kernel
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn provenance_decides_whether_start_must_build_first() {
        // The pure half of auto-build-on-start: `start` must build exactly
        // when the config declared packages and no image carries them —
        // never for a bare config (the shared base is correct there) and
        // never when the project image already exists.
        assert!(!Provenance::Base.needs_build());
        assert!(!Provenance::Project.needs_build());
        assert!(Provenance::BaseNotYetBuilt.needs_build());
        assert!(Provenance::ClosureBuiltButNoImage.needs_build());
    }

    #[test]
    fn a_declared_package_set_with_no_image_yet_says_so_rather_than_booting_quietly() {
        // `idea.md` §16.2 forbids a silent downgrade: the declared packages
        // are NOT there, and a user who is not told will debug a missing
        // `node` as though the image were broken.
        let root = scratch("not-built");
        install_image(&crate::layout::guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
        ));

        let (_, provenance) =
            Image::find_for(&root, &spec_with(&["nodejs_22"])).expect("the base image still boots");
        assert_eq!(provenance, Provenance::BaseNotYetBuilt);
        // `start` builds in this case rather than booting the base without
        // the declared packages — the no-silent-downgrade rule is enforced
        // by building, not by warning.
        assert!(provenance.needs_build());
        let warning = provenance.warning().expect("this case must warn");
        assert!(warning.contains("no image is built"), "{warning}");
        // NAMES THE COMMAND (`00` §3.3). A warning with no action leaves
        // the user guessing what to run.
        assert!(warning.contains("rachna build"), "{warning}");
        // MUST NOT claim `devenv shell` is a workaround. An earlier version
        // said "where `devenv shell` still works", and `26` §6b measured
        // that inside the real guest: devenv is present and FAILS, because
        // `substituters = mkForce []` means it cannot lock its own inputs.
        // Pointing a user at something that cannot work is worse than
        // saying nothing.
        assert!(
            !warning.contains("devenv shell"),
            "`26` §6b: devenv shell cannot work in the guest: {warning}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn two_projects_with_the_same_packages_share_one_image() {
        // The cache-hit property, end to end: the second project's first
        // `rachna start` must find the image the first one built. Keying by
        // project id instead would build the same image once per project,
        // which for a team sharing a stack is the cost this avoids.
        let root = scratch("shared-image");
        let one = spec_with(&["nodejs_22", "postgresql_16"]);
        // Written in the other order, which `ExecSpec` preserves and
        // `closure_key` must not.
        let other = spec_with(&["postgresql_16", "nodejs_22"]);
        install_image(&crate::layout::guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
        ));
        install_image(&crate::layout::project_guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
            &one.closure_key(),
        ));

        let (first, _) = Image::find_for(&root, &one).expect("built for one");
        let (second, provenance) = Image::find_for(&root, &other).expect("a hit for the other");
        assert_eq!(provenance, Provenance::Project, "the second must HIT");
        assert_eq!(first.kernel, second.kernel);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_different_package_set_does_not_reuse_another_projects_image() {
        // The other half: a hit must require the SAME packages. Reusing an
        // image built for a different set would boot a guest missing what
        // the project declared, with nothing saying so.
        let root = scratch("no-false-hit");
        install_image(&crate::layout::guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
        ));
        install_image(&crate::layout::project_guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
            &spec_with(&["nodejs_22"]).closure_key(),
        ));

        let (_, provenance) = Image::find_for(&root, &spec_with(&["python3"]))
            .expect("the base image is the fallback");
        assert_eq!(provenance, Provenance::BaseNotYetBuilt);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_built_closure_does_not_tell_you_to_build_it_again() {
        // MEASURED DEFECT. After a successful `rachna build`, `start` said
        //
        //   this project declares packages and no image is built for them
        //   yet … Run `rachna build` first
        //
        // to a user who had just run exactly that. Advice naming an action
        // already taken reads as the tool not working, which is how this
        // was reported.
        let root = scratch("closure-advice");
        let exec = spec_with(&["jq"]);
        install_image(&crate::layout::guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
        ));
        let project_dir = crate::layout::project_guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
            &exec.closure_key(),
        );
        std::fs::create_dir_all(&project_dir).expect("dirs");
        std::fs::write(
            crate::closure::closure_record(&project_dir),
            "/nix/store/abc-rachna-project-x\n",
        )
        .expect("record");

        let (_, provenance) = Image::find_for(&root, &exec).expect("the base image boots");
        assert_eq!(provenance, Provenance::ClosureBuiltButNoImage);
        let warning = provenance.warning().expect("this case must warn");
        assert!(
            !warning.contains("rachna build"),
            "do not re-suggest a command the user just ran: {warning}"
        );
        assert!(warning.contains("WITHOUT them"), "{warning}");
        assert!(
            warning.contains("not implemented yet"),
            "say what is actually missing: {warning}"
        );

        // And WITHOUT the record it is the other state, with the other
        // advice. The two must not collapse into one message.
        std::fs::remove_file(crate::closure::closure_record(&project_dir)).expect("rm");
        let (_, provenance) = Image::find_for(&root, &exec).expect("still boots");
        assert_eq!(provenance, Provenance::BaseNotYetBuilt);
        assert!(provenance
            .warning()
            .expect("must warn")
            .contains("rachna build"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_directory_holding_only_a_closure_record_is_not_an_image() {
        // THE REGRESSION. `rachna build` writes `closure-path` into the
        // project image directory, so that directory exists with no image
        // in it. The first version of `find_for` tested `dir.is_dir()` and
        // committed to it, which broke `rachna start` the moment `build`
        // existed:
        //
        //   rachna: the guest image is incomplete:
        //     …-35e97d38cf5431ea/Image is missing. Rebuild it:
        //       ./ci/build-guest.sh
        //
        // Two things wrong at once: it reported a broken install for a
        // directory nothing had built an image into, and the advice was
        // unfollowable — `build-guest.sh` builds the BASE image and never
        // populates a project directory.
        let root = scratch("closure-only");
        let exec = spec_with(&["jq"]);
        install_image(&crate::layout::guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
        ));
        let project_dir = crate::layout::project_guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
            &exec.closure_key(),
        );
        std::fs::create_dir_all(&project_dir).expect("dirs");
        std::fs::write(
            crate::closure::closure_record(&project_dir),
            "/nix/store/abc-rachna-project-x\n",
        )
        .expect("record");

        let (image, provenance) =
            Image::find_for(&root, &exec).expect("a closure record is not a broken image");
        // `ClosureBuiltButNoImage`, not `BaseNotYetBuilt`: the record IS
        // present, and the two states carry different advice.
        assert_eq!(provenance, Provenance::ClosureBuiltButNoImage);
        assert!(
            image.kernel.starts_with(crate::layout::guest_dir(
                &root,
                crate::layout::GUEST_VERSION,
                host_arch()
            )),
            "must fall back to the BASE image: {:?}",
            image.kernel
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn an_incomplete_project_image_is_an_error_not_a_quiet_fallback() {
        // A directory that exists and is missing a file is a BROKEN install,
        // not an absent one. Falling back would hide it, and the user would
        // keep booting the base image wondering why their packages never
        // appear.
        let root = scratch("incomplete-project");
        let exec = spec_with(&["nodejs_22"]);
        install_image(&crate::layout::guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
        ));
        let project_dir = crate::layout::project_guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
            &exec.closure_key(),
        );
        std::fs::create_dir_all(&project_dir).expect("dirs");
        std::fs::write(project_dir.join("Image"), b"k").expect("k");
        // initramfs.gz and root.img deliberately absent.

        let error = Image::find_for(&root, &exec).expect_err("an incomplete image must be refused");
        let text = error.to_string();
        assert!(text.contains("initramfs.gz"), "{text}");
        assert!(text.contains("incomplete"), "{text}");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_service_alone_is_enough_to_need_a_project_image() {
        // `services.postgres.enable` with no `environment.packages` still
        // changes the closure, so `is_bare` must not look only at packages.
        let root = scratch("service-only");
        install_image(&crate::layout::guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
        ));
        let exec = crate::exec::ExecSpec {
            services: vec![crate::exec::Service {
                name: "postgres".to_owned(),
                enable: true,
                port: Some(5432),
            }],
            ..crate::exec::ExecSpec::default()
        };
        assert!(!exec.is_bare());

        let (_, provenance) = Image::find_for(&root, &exec).expect("falls back");
        assert_eq!(
            provenance,
            Provenance::BaseNotYetBuilt,
            "a declared service needs its own image too"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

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
            false,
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
            false,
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
            false,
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
            false,
        );
        assert_eq!(
            launch.shares.len(),
            1,
            "the project directory was shared twice: {:?}",
            launch.shares
        );
        let _ = std::fs::remove_dir_all(&root_dir);
    }

    #[test]
    fn each_project_gets_its_own_writable_root() {
        // Two projects sharing one root image would corrupt each other's
        // Postgres data directory. Copying is the correctness-first choice
        // (`01` §3b); copy-on-write is a step-14 concern.
        let root = scratch("provision");
        let dir = crate::layout::guest_dir(&root, crate::layout::GUEST_VERSION, host_arch());
        std::fs::create_dir_all(&dir).expect("dirs");
        std::fs::write(dir.join("Image"), b"k").expect("k");
        std::fs::write(dir.join("initramfs.gz"), b"i").expect("i");
        std::fs::write(dir.join("root.img"), b"shared-root").expect("r");
        let image = Image::find(&root).expect("found");

        let first = crate::layout::ProjectId::new("first-0001").expect("id");
        let second = crate::layout::ProjectId::new("second-0002").expect("id");
        let first_root = provision_root(&image, &ProjectPaths::new(&root, &first)).expect("first");
        let second_root =
            provision_root(&image, &ProjectPaths::new(&root, &second)).expect("second");

        assert_ne!(
            first_root, second_root,
            "two projects shared one root image"
        );
        assert_eq!(
            std::fs::read(&first_root).expect("readable"),
            b"shared-root",
            "the copy does not match the source"
        );

        // And a second call does NOT re-copy: that would discard the
        // project's state on every start, which is the opposite of `00`
        // §7's persistence.
        std::fs::write(&first_root, b"project-has-written-here").expect("write");
        let again = provision_root(&image, &ProjectPaths::new(&root, &first)).expect("again");
        assert_eq!(
            std::fs::read(&again).expect("readable"),
            b"project-has-written-here",
            "starting again overwrote the project's own state"
        );

        // But a DIFFERENT image re-copies: after `rachna build` with new
        // packages the image lives in a new directory, and booting the
        // new kernel with the old root ran the previous entrypoint —
        // measured on a real start.
        let new_dir = crate::layout::project_guest_dir(
            &root,
            crate::layout::GUEST_VERSION,
            host_arch(),
            "newclosurekey",
        );
        std::fs::create_dir_all(&new_dir).expect("dirs");
        std::fs::write(new_dir.join("Image"), b"k2").expect("k");
        std::fs::write(new_dir.join("initramfs.gz"), b"i2").expect("i");
        std::fs::write(new_dir.join("root.img"), b"new-root").expect("r");
        let new_image = Image::in_dir(new_dir.clone()).expect("new image");
        let refreshed =
            provision_root(&new_image, &ProjectPaths::new(&root, &first)).expect("refresh");
        assert_eq!(
            std::fs::read(&refreshed).expect("readable"),
            b"new-root",
            "the project kept booting the previous image's root disk"
        );

        // And a REBUILD INTO THE SAME image directory (same closure key,
        // new entrypoint) also re-copies — the stamp is not just the path.
        std::fs::write(new_dir.join("root.img"), b"rebuilt-root").expect("r");
        let rebuilt =
            provision_root(&new_image, &ProjectPaths::new(&root, &first)).expect("rebuilt");
        assert_eq!(
            std::fs::read(&rebuilt).expect("readable"),
            b"rebuilt-root",
            "a rebuilt image in the same directory did not refresh the root"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_embedded_builder_copies_match_the_repo_files() {
        // include_str! reads at compile time; this fails the build-time
        // embedding if someone edits the script without a rebuild seeing
        // it — the same drift-guard shape as the nixpkgs-rev test in
        // layout.rs.
        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert_eq!(
            BUILD_GUEST_SH,
            std::fs::read_to_string(root.join("ci/build-guest.sh")).expect("script"),
            "embedded ci/build-guest.sh drifted from the repo copy"
        );
        assert_eq!(
            AARCH64_INIT_SH,
            std::fs::read_to_string(root.join("guest/aarch64-init.sh")).expect("init"),
            "embedded guest/aarch64-init.sh drifted from the repo copy"
        );
        assert_eq!(
            TODOS_JS,
            std::fs::read_to_string(root.join("guest/todos.js")).expect("todos"),
            "embedded guest/todos.js drifted from the repo copy"
        );
    }

    #[test]
    fn a_materialized_builder_keeps_the_layout_the_script_relative_refs_need() {
        // The script resolves `$(dirname "$0")/../guest/aarch64-init.sh` and
        // `…/todos.js`, so the temp layout must be `ci/` + `guest/`, not a
        // flat dir. An installed binary that flattens it gets a script that
        // cannot find its own init and fails three minutes into a boot.
        let dir = scratch("builder");
        let script = materialize_builder(&dir).expect("materialize");
        assert!(script.ends_with("ci/build-guest.sh"));
        assert_eq!(
            std::fs::read_to_string(script.parent().expect("ci").join("build-guest.sh"))
                .expect("script readable"),
            BUILD_GUEST_SH
        );
        let guest = dir.join("guest");
        assert!(
            guest.join("aarch64-init.sh").is_file(),
            "the script's ../guest/aarch64-init.sh must resolve"
        );
        assert!(
            guest.join("todos.js").is_file(),
            "the script's ../guest/todos.js must resolve"
        );
        // And the rendered init's agent path is the binary itself, matching
        // the GUEST_AGENT_PATH the script substitutes.
        assert!(BUILD_GUEST_SH.contains("GUEST_AGENT_PATH=/opt/rachna/rachna-guest-agent"));
        assert!(AARCH64_INIT_SH.contains("@GUEST_AGENT@ all"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn builder_script_prefers_the_checkout_and_falls_back_to_the_embedded_copy() {
        // In a test build CARGO_MANIFEST_DIR is the repo, so the dev path is
        // taken; the materialized fallback is what an installed binary hits
        // (its CARGO_MANIFEST_DIR is a CI runner path that does not exist).
        let script = builder_script().expect("script");
        assert!(script.path().is_file());
        assert!(
            script.materialized.is_none(),
            "a source checkout must use the repo script, not a temp copy"
        );
    }

    #[test]
    fn dropping_a_materialized_builder_removes_its_temp_dir() {
        // The temp dir holds the only copy of the builder script for an
        // installed binary; leaking it per `rachna build` would litter
        // TMPDIR. (A surviving cargo-mutants mutant here — drop replaced
        // with () — is what this test exists to kill.)
        let dir = scratch("builder-drop");
        let script_path = materialize_builder(&dir).expect("materialize");
        let builder = BuilderScript {
            path: script_path,
            materialized: Some(dir.clone()),
        };
        assert!(dir.is_dir());
        drop(builder);
        assert!(!dir.is_dir(), "the materialised builder dir survived Drop");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn build_error_messages_name_the_stage_and_the_cause() {
        // A Display impl that prints nothing would make every build failure
        // read as an empty `rachna: ` line; the mutation sweep found exactly
        // that mutant (fmt -> Ok(default)) surviving.
        let cases: Vec<(BuildError, &str)> = vec![
            (
                BuildError::Pin {
                    stderr: "dns failed".into(),
                },
                "pinned nixpkgs",
            ),
            (
                BuildError::Plan(crate::closure::PlanError::Bare),
                "no packages",
            ),
            (
                BuildError::WouldCompile(vec!["jq-1.8.2".into()]),
                "jq-1.8.2",
            ),
            (
                BuildError::WouldCompile(vec!["jq-1.8.2".into()]),
                "does not compile",
            ),
            (
                BuildError::Build {
                    stderr: "out of disk".into(),
                },
                "out of disk",
            ),
            (BuildError::NoStorePath, "no store path"),
            (
                BuildError::Assemble {
                    why: "exit 1".into(),
                },
                "assembly failed",
            ),
            (
                BuildError::StillMissing {
                    dir: PathBuf::from("/tmp/x"),
                },
                "/tmp/x",
            ),
            (
                BuildError::Io(std::io::Error::other("io broke")),
                "io broke",
            ),
        ];
        for (error, needle) in cases {
            let text = error.to_string();
            assert!(!text.is_empty(), "{error:?} printed nothing");
            assert!(
                text.contains(needle),
                "{error:?} -> {text:?} lacks {needle:?}"
            );
        }
    }

    #[test]
    fn the_prebuilt_agent_is_found_under_libexec_only_when_present() {
        let root = scratch("agent");
        let script = builder_script().expect("script");
        assert_eq!(
            script.prebuilt_agent(&root),
            None,
            "no libexec dir means no agent, not an error"
        );
        let libexec = root.join("libexec");
        std::fs::create_dir_all(&libexec).expect("libexec");
        let agent = libexec.join(format!("rachna-guest-agent-{}", host_arch()));
        std::fs::write(&agent, b"ELF").expect("agent");
        assert_eq!(script.prebuilt_agent(&root), Some(agent));
        let _ = std::fs::remove_dir_all(&root);
    }

    fn nix_output(ok: bool, stdout: &str, stderr: &str) -> crate::closure::NixOutput {
        crate::closure::NixOutput {
            ok,
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
        }
    }

    #[test]
    fn pin_resolution_needs_a_successful_non_empty_output() {
        // Kills the `usable_output(…)` guard mutants at the old call site:
        // `true` accepts a failed/empty eval, `false` rejects a good one.
        let good = pin_from_output(nix_output(true, "/nix/store/abc-nixpkgs\n", ""));
        assert_eq!(good.expect("ok"), PathBuf::from("/nix/store/abc-nixpkgs"));
        assert!(matches!(
            pin_from_output(nix_output(false, "", "boom")),
            Err(BuildError::Pin { .. })
        ));
        assert!(matches!(
            pin_from_output(nix_output(true, "  \n", "")),
            Err(BuildError::Pin { .. })
        ));
    }

    #[test]
    fn the_dry_run_precheck_rejects_anything_that_would_compile() {
        // Kills `delete !` on `!to_compile.is_empty()`.
        assert!(require_nothing_to_compile(vec![]).is_ok());
        assert!(matches!(
            require_nothing_to_compile(vec!["hello".to_owned()]),
            Err(BuildError::WouldCompile(_))
        ));
    }

    #[test]
    fn a_failed_build_reports_its_stderr() {
        // Kills the `output.ok` match-guard mutants.
        assert!(build_output(nix_output(true, "/nix/store/x", "")).is_ok());
        assert!(matches!(
            build_output(nix_output(false, "", "error: nope")),
            Err(BuildError::Build { .. })
        ));
    }

    #[test]
    fn store_paths_skip_man_doc_and_blank_lines() {
        // Kills the filter mutants (`!`, `&&` in the -man/-doc filter).
        let paths = store_paths_from_stdout(
            "\n/nix/store/a-hello\n/nix/store/b-hello-man\n/nix/store/c-hello-doc\n\n",
        );
        assert_eq!(paths, vec!["/nix/store/a-hello"]);
    }

    #[test]
    fn the_dev_entrypoint_wins_over_others() {
        // Kills `name == "dev"` flipped to `!=`.
        let with = |entrypoints: Vec<(&str, &str)>| crate::exec::ExecSpec {
            entrypoints: entrypoints
                .into_iter()
                .map(|(n, c)| (n.to_owned(), c.to_owned()))
                .collect(),
            ..crate::exec::ExecSpec::default()
        };
        assert_eq!(
            dev_entrypoint(&with(vec![("serve", "serve.sh"), ("dev", "dev.sh")])),
            "dev.sh"
        );
        assert_eq!(
            dev_entrypoint(&with(vec![("serve", "serve.sh")])),
            "serve.sh"
        );
        assert_eq!(dev_entrypoint(&with(vec![])), "");
    }

    #[test]
    fn the_assemble_status_must_be_success() {
        // Kills the `status.success()` guard mutants. ExitStatus cannot be
        // constructed, so real one-shot commands provide it.
        let ok = std::process::Command::new("true")
            .status()
            .expect("true runs");
        let bad = std::process::Command::new("false")
            .status()
            .expect("false runs");
        assert!(check_assemble(ok).is_ok());
        assert!(matches!(
            check_assemble(bad),
            Err(BuildError::Assemble { .. })
        ));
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
            false,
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
