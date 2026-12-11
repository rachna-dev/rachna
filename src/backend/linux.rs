//! The Linux backend: Cloud Hypervisor.
//!
//! Chosen on measured grounds (`03` §1, `04` §2), and every flag below comes
//! from a measurement rather than the documentation — in two cases the
//! documentation implied the opposite.
//!
//! # `--memory shared=on` is what makes restore fast
//!
//! `04`'s headline finding **inverts** what the docs implied. `03` §1 warned
//! that virtiofs (`shared=on`) looked mutually exclusive with fast restore,
//! forcing a choice between a live workspace mount and quick resume. The
//! opposite is true, measured:
//!
//! | | snapshot | restore + resume | size |
//! |---|---|---|---|
//! | **`shared=on`** | **44 ms** | **150 ms** | sparse |
//! | `shared=off` | 1174 ms | — | 2.1 GB (full RAM) |
//!
//! A **38× faster** snapshot with the thing we need anyway. So `shared=on` is
//! not a tuning choice, it is the configuration.
//!
//! # The console wiring is the other inverted finding
//!
//! `04` §4.2 and `05` §4.3: `--serial file=` with `console=ttyS0`. The
//! `--console file=` / `hvc0` variant produces **zero output and zero
//! errors**, which is the worst possible failure shape — it looks like a
//! guest that booted silently.
//!
//! # Why this module builds arguments rather than spawning
//!
//! Same reason as `eval.rs`: the security-critical part is *which flags are
//! passed*, and that is table-testable with no hypervisor. Spawning belongs
//! to the layer above, which is also where `04` §3's two host requirements
//! (`/dev/kvm` access, `CAP_NET_ADMIN` for a tap) are checked.

use crate::backend::Capabilities;
use crate::resources::Resources;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// What the Linux backend can do, as measured.
///
/// The one `false` is the tier-1 gap: `09` §4 recovered a planted secret from
/// a snapshot file, so snapshots are **not** encrypted at rest here. Reported
/// honestly rather than aspirationally, because `01` §2.6 forbids claiming a
/// capability we do not have — and the conformance suite surfaces it as a
/// skip on every run until it is closed.
#[must_use]
pub const fn measured_capabilities() -> Capabilities {
    Capabilities {
        memory_snapshot: true,
        // `09` §4, measured BROKEN: a planted secret was recoverable.
        encrypted_snapshots: false,
        // `10` §3 and `13` §1: cgroup v2 CPUQuota and io limits both enforce.
        cpu_quota: true,
        io_quota: true,
    }
}

/// A host directory the guest can see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Share {
    /// The tag the guest mounts by.
    pub tag: String,
    /// The host directory being shared.
    ///
    /// **The backends need different things from a share and this is the
    /// one they agree on.** Cloud Hypervisor talks to a `virtiofsd` that
    /// was pointed at this path; Virtualization.framework shares the
    /// directory itself and has no daemon and no socket. So the path is on
    /// the type and the socket is Linux's business.
    pub host_path: PathBuf,
    /// The vhost-user socket `virtiofsd` is listening on.
    ///
    /// Linux only. Empty on macOS, where there is no daemon to talk to.
    pub socket: PathBuf,
    /// Whether the guest may write to it.
    ///
    /// `00` §3's deny-by-default applies to the workspace too: a `tool`
    /// grant that only reads should not get a writable mount.
    pub read_only: bool,
    /// Where the guest should put it.
    ///
    /// `None` means the guest's own default for that share — the workspace.
    /// Carried here because the guest has to be TOLD: a tag identifies a
    /// share, and only the host knows the destination the user declared.
    /// Without it a `.zshrc` mapped to `~/.zshrc` would arrive as an
    /// anonymous share the guest mounts wherever it likes, which for a
    /// shell config is the difference between working and inert.
    pub guest_path: Option<PathBuf>,
}

/// A block device to attach.
///
/// Order is significant: the guest addresses these as `/dev/vda`, `/dev/vdb`
/// in attachment order, and `snapshot.rs` records that order because
/// restoring into a swapped configuration would hand the guest its state
/// disk as its closure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    /// The image path.
    pub path: PathBuf,
    /// Whether the guest may write to it.
    pub read_only: bool,
}

/// Everything needed to launch a guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Launch {
    /// The PVH-capable ELF kernel.
    ///
    /// `05` §4.4: nixpkgs ships only a `bzImage`, and CH needs an ELF. The
    /// guest flake extracts one and asserts it is ELF, because an empty or
    /// still-compressed image fails at boot with no useful message.
    pub kernel: PathBuf,
    /// The initrd.
    pub initrd: PathBuf,
    /// The kernel command line.
    pub cmdline: String,
    /// Memory in mebibytes.
    pub memory_mib: u64,
    /// vCPU count.
    pub cpus: u32,
    /// Block devices, in attachment order.
    pub disks: Vec<Disk>,
    /// virtiofs shares.
    pub shares: Vec<Share>,
    /// Where to write the serial console.
    pub console_log: PathBuf,
    /// The API socket, for `ch-remote`.
    pub api_socket: PathBuf,
    /// Where `vm.snapshot` writes while the VM is paused. CH runs under
    /// landlock, so this directory must be in its rules or the snapshot
    /// write fails with EACCES (measured on the minipc: HTTP 500
    /// "Error creating VM config snapshot file: Permission denied").
    pub snapshot_dir: Option<PathBuf>,
    /// Host-mediated networking: `None` when the policy's tier is `none`
    /// (no device at all — deny-by-default is structural, `03` §1).
    ///
    /// `guest_fd` is attached to the VM's network device; `host_fd` is the
    /// other end, which the broker reads and writes raw L2 frames on. On
    /// macOS that is a `socketpair(AF_UNIX, SOCK_DGRAM)` (`02` §7, no
    /// privileges); on Linux it is the tap fd (`--net fd=`).
    ///
    /// `Arc` so `Launch`'s `Clone` is a pointer clone — the fds themselves
    /// are dup'd only where they are handed to the hypervisor.
    pub network: Option<std::sync::Arc<NetworkAttachment>>,
    /// Rootless allowlist enforcement: no network device at all; the guest
    /// reaches the network only through a host-side CONNECT proxy on vsock
    /// (`crate::proxy`), so the policy is enforced per-connection without
    /// root. Mutually exclusive with `network` — `network` is `None` here.
    pub proxy: bool,
    /// The vsock UDS path (`--vsock cid=3,socket=…` — CH v54's key is
    /// `socket`, Firecracker's is `uds_path`; measured: CH rejects
    /// `uds_path` with "Unknown option"). Present in EVERY tier, not just
    /// proxy mode: the agent (42424) and shell (42425) channels ride vsock
    /// even with no network device. Handled host-side by `crate::vsock`.
    pub vsock_uds: Option<PathBuf>,
}

/// One end of the data path for host-mediated networking.
#[cfg(unix)]
#[derive(Debug)]
pub struct NetworkAttachment {
    /// The fd the guest's network device is attached to.
    pub guest_fd: std::os::unix::io::OwnedFd,
    /// The fd the broker owns; every guest frame arrives here.
    pub host_fd: std::os::unix::io::OwnedFd,
}

/// Two attachments are the same data path iff they hold the same fds.
///
/// `OwnedFd` has no `PartialEq`, so this compares raw descriptors — the only
/// identity an fd has. Used by `Launch`'s derived `PartialEq`, which tests
/// rely on.
#[cfg(unix)]
impl PartialEq for NetworkAttachment {
    fn eq(&self, other: &Self) -> bool {
        use std::os::unix::io::AsRawFd;
        self.guest_fd.as_raw_fd() == other.guest_fd.as_raw_fd()
            && self.host_fd.as_raw_fd() == other.host_fd.as_raw_fd()
    }
}
#[cfg(unix)]
impl Eq for NetworkAttachment {}

impl Launch {
    /// The `cloud-hypervisor` arguments.
    ///
    /// Built as one list so the security-critical set reads top to bottom
    /// with each flag's reason beside it.
    #[must_use]
    pub fn args(&self) -> Vec<OsString> {
        let mut args: Vec<OsString> = vec![
            "--kernel".into(),
            self.kernel.clone().into(),
            "--initramfs".into(),
            self.initrd.clone().into(),
            "--cmdline".into(),
            self.cmdline.clone().into(),
            // `shared=on` is NOT tuning. `04`: it makes snapshot 38× faster
            // (44 ms vs 1174 ms) and restore possible at all with virtiofs
            // attached — inverting what the documentation implied.
            "--memory".into(),
            format!("size={}M,shared=on", self.memory_mib).into(),
            // `core_scheduling=vm` keeps the guest's vCPUs off hyperthread
            // siblings shared with host work, which closes the SMT
            // side-channel class. `11` §2 measured it **free** —
            // 8347/8346/9414 ms against a baseline of 10098/8590/8468 — and
            // `15` §3.6 is explicit: "both it and core_scheduling=vm should
            // be on by default; neither costs anything measurable."
            //
            // So it is not configurable. A free mitigation behind a flag is
            // a mitigation most users never get.
            "--cpus".into(),
            format!("boot={},core_scheduling=vm", self.cpus).into(),
            // `--serial file=` with `console=ttyS0` in the cmdline. The
            // `--console file=` / hvc0 variant produces ZERO output and ZERO
            // errors (`04` §4.2) — a guest that looks like it booted
            // silently, which is the worst failure to debug.
            "--serial".into(),
            {
                let mut flag = OsString::from("file=");
                flag.push(&self.console_log);
                flag
            },
            "--console".into(),
            "off".into(),
            // Needed for pause/resume/snapshot at all: `ch-remote` talks to
            // this socket, and `04` §4.3 notes CH does not print a pty path
            // to stdout, so the API is the only reliable channel.
            "--api-socket".into(),
            self.api_socket.clone().into(),
        ];

        // vsock in every tier: the agent/shell channels need it even with no
        // network device, and proxy mode's guest→host 41080 rides it too.
        if let Some(uds) = &self.vsock_uds {
            args.push("--vsock".into());
            args.push(format!("cid={},socket={}", crate::vsock::GUEST_CID, uds.display()).into());
        }

        for disk in &self.disks {
            {
                // `--disk` takes ONE value: it must be repeated per disk.
                // Pushing the flag once and then every spec makes the second
                // `path=…` a stray positional — measured on the minipc: CH
                // booted the kernel but attached no block device, so the
                // initramfs died with "mounting /dev/vda: No such device".
                args.push("--disk".into());
                let mut spec = OsString::from("path=");
                spec.push(&disk.path);
                // REQUIRED from CH v54. Measured on v54.0.0: omitting it is a
                // fatal `ParsingConfig(Validation(ImageTypeRequired))` —
                // "Image type required for disk" — where v53 (the version the
                // 04 spike used) inferred it. `04` §7 recommended targeting
                // v54 for its n-2 migration guarantee, and this is the
                // behaviour change that came with it.
                //
                // `raw` because Rachna's disks are raw images: a squashfs or
                // erofs closure (`00` §7 Layer C) and an ext4 state volume.
                spec.push(",image_type=raw");
                if disk.read_only {
                    spec.push(",readonly=on");
                }
                args.push(spec);
            }
        }

        if !self.shares.is_empty() {
            args.push("--fs".into());
            for share in &self.shares {
                let mut spec = OsString::from(format!("tag={},socket=", share.tag));
                spec.push(&share.socket);
                args.push(spec);
            }
        }

        // Landlock last, because its ruleset is derived from every path
        // above. `15` §3.6: defence against a **compromised VMM** — the one
        // attack a VM boundary cannot stop, and `idea.md` §19's first listed
        // risk. Measured free, so it is on by default rather than offered.
        args.extend(self.landlock_args());

        args
    }

    /// The Landlock flags, derived from the paths this launch already uses.
    ///
    /// Derived rather than configured, for the reason `exclusion.rs` exists:
    /// a hand-written allowlist beside a hand-written device list is two
    /// lists that drift, and the failure is a VM that cannot open its own
    /// disk. Every path the VMM legitimately touches is already a field on
    /// [`Launch`], so the ruleset is a projection of it.
    ///
    /// # What this actually restricts, measured
    ///
    /// Landlock applies **after** the VMM has opened its disks, so denying
    /// the disk images proves nothing — a probe doing that booted fine and
    /// looked like a decorative flag. The discriminating test is a file
    /// opened *later*: with a snapshot directory inside the rules,
    /// `ch-remote snapshot` wrote 204 MB; with the same directory outside
    /// them, it was **refused**. So the restriction is real, and what it
    /// buys is that a compromised VMM cannot write outside these paths.
    ///
    /// `/dev/kvm` is included because the VMM needs it and a ruleset without
    /// it would be a VM that cannot start — the kind of "secure" default
    /// that gets switched off.
    ///
    /// # A path CH will CREATE must be named by its directory
    ///
    /// Measured, and this would have broken every VM. **CH validates that
    /// every rule path exists at startup**, and the console log, API socket
    /// and virtiofs sockets do not exist yet — CH and virtiofsd create them.
    /// Naming them directly is a fatal
    /// `Validation(LandlockPathDoesNotExist("…/console.log"))` before the
    /// guest starts at all.
    ///
    /// So those get a rule on their **containing directory**, `rw`. That is
    /// looser than naming the file and it is the only thing that works; the
    /// directory is per-project runtime state (`layout.rs`), so the widening
    /// is bounded to paths Rachna owns rather than to anything useful to an
    /// attacker.
    ///
    /// Found by running the invocation this function generates rather than
    /// by reading it. The argument list looked correct and every unit test
    /// passed.
    fn landlock_args(&self) -> Vec<OsString> {
        let mut args: Vec<OsString> = vec!["--landlock".into()];
        let mut rules: Vec<OsString> = Vec::new();

        let mut rule = |path: &Path, access: &str| {
            let mut spec = OsString::from("path=");
            spec.push(path);
            spec.push(format!(",access={access}"));
            rules.push(spec);
        };

        rule(Path::new("/dev/kvm"), "rw");
        // These exist before CH runs: the boot bundle and the disk images.
        rule(&self.kernel, "r");
        rule(&self.initrd, "r");
        for disk in &self.disks {
            rule(&disk.path, if disk.read_only { "r" } else { "rw" });
        }
        // The snapshot destination exists already (the project's durable
        // tree creates it), so it can be named directly — unlike the paths
        // below, which CH creates itself.
        if let Some(dir) = &self.snapshot_dir {
            rule(dir, "rw");
        }

        // These do NOT exist yet, so the rule names the directory. Collected
        // and deduplicated because the console log, the API socket and every
        // share socket normally share one runtime directory, and repeating
        // it would make the argument list grow with the share count for no
        // additional access.
        let will_be_created = core::iter::once(self.console_log.as_path())
            .chain(core::iter::once(self.api_socket.as_path()))
            .chain(self.shares.iter().map(|share| share.socket.as_path()));
        let mut runtime_dirs: Vec<&Path> = Vec::new();
        for path in will_be_created {
            if let Some(parent) = path.parent() {
                if !parent.as_os_str().is_empty() && !runtime_dirs.contains(&parent) {
                    runtime_dirs.push(parent);
                }
            }
        }
        for dir in runtime_dirs {
            rule(dir, "rw");
        }

        if !rules.is_empty() {
            args.push("--landlock-rules".into());
            args.extend(rules);
        }
        args
    }
}

/// Whether an argument list requests shared memory.
///
/// `04`: `--memory shared=on` is what makes snapshot fast *and* virtiofs
/// possible, so a launch without it cannot be snapshotted. Separated from
/// [`Launch::supports_snapshot`] so both outcomes are testable.
#[must_use]
pub fn args_support_snapshot(args: &[OsString]) -> bool {
    args.iter()
        .any(|arg| arg.to_string_lossy().contains("shared=on"))
}

/// The `systemd-run` wrapper that applies the host-side resource limits.
///
/// **Why the VMM is wrapped rather than configured.** `10` §3 measured that a
/// four-vCPU guest on sixteen cores could consume 400 % CPU, and that a
/// cgroup held it near its 200 % quota with `nr_throttled 119` over a
/// cumulative 20.1 s. Cloud Hypervisor has no CPU-quota flag of its own, so
/// the limit lives in the cgroup the VMM runs inside — which is also where
/// `MemoryMax` backstops the guest kernel's own OOM behaviour (`10` §2:
/// 2066 MiB peak against a 3072 MiB ceiling, with the VMM alive throughout).
///
/// `--user --scope` rather than a system unit: the broker is unprivileged
/// (`06` §7 keeps `CAP_NET_ADMIN` in `rachna-netd` alone), and `10` §1
/// measured this host with `cpu io memory pids` delegated to the user, which
/// is what makes a user scope able to set these at all.
///
/// # The memory ceiling is deliberately above the guest's
///
/// A `MemoryMax` equal to the guest's memory would have the host kill the
/// VMM at the same moment the guest kernel starts reclaiming — so a guest
/// using its own memory as designed would die. `10` §2's measurement is the
/// shape to keep: the guest kernel OOM-kills inside its own limit, and the
/// host cgroup is a **backstop** for the VMM's own overhead rather than a
/// second copy of the same limit.
#[must_use]
pub fn resource_scope_args(resources: &Resources, scope_name: &str) -> Vec<OsString> {
    vec![
        "--user".into(),
        "--scope".into(),
        format!("--unit={scope_name}").into(),
        "-p".into(),
        format!("CPUQuota={}%", resources.host_cpu_quota_percent()).into(),
        // The backstop, not a duplicate of the guest's own ceiling. The
        // margin covers the VMM's own allocations — device state, virtiofs
        // buffers — which are outside the guest's memory and would otherwise
        // make a guest at its limit kill the process running it.
        "-p".into(),
        format!("MemoryMax={}M", resources.memory_mib + VMM_OVERHEAD_MIB).into(),
        // `15` §3.2 measured that a host TasksMax CANNOT contain a guest fork
        // bomb — during a 400-process fork the host saw `pids.current
        // 15/256`, because guest processes are not host tasks. So this
        // bounds the VMM's OWN threads and the real limit is guest-side
        // (`guest.nix`'s DefaultTasksMax). Set low deliberately: a VMM
        // spawning hundreds of threads is a bug, not a workload.
        "-p".into(),
        format!("TasksMax={HOST_VMM_TASKS_MAX}").into(),
    ]
}

/// Headroom above the guest's memory for the VMM's own allocations.
///
/// `10` §2 measured a 2 GiB guest's cgroup peaking at 2066 MiB — 18 MiB over
/// the guest's own figure. 512 MiB is generous against that, and the
/// direction matters: too small kills a working guest, too large only weakens
/// a backstop whose real enforcement is the guest kernel's.
pub const VMM_OVERHEAD_MIB: u64 = 512;

/// The VMM's own thread ceiling.
///
/// Not the guest's process limit, which `15` §3.2 proved a host cgroup cannot
/// enforce. This bounds Cloud Hypervisor's own threads: a few per vCPU plus
/// device workers.
pub const HOST_VMM_TASKS_MAX: u32 = 256;

/// The `virtiofsd` arguments for one share.
///
/// `16` §5.2 found **four per guest**, fully independent — so they are
/// started in parallel (`01` §5b.2), and serialising them would be pointless
/// latency on every start *and* every restore.
#[must_use]
pub fn virtiofsd_args(socket: &Path, shared_dir: &Path) -> Vec<OsString> {
    vec![
        "--socket-path".into(),
        socket.into(),
        "--shared-dir".into(),
        shared_dir.into(),
        // `13` §2 measured the worker child running with Seccomp: 2,
        // NoNewPrivs: 1 and a separate pid namespace — virtiofsd is fully
        // confined by default, correcting `11` §6 which claimed otherwise.
        // Sandboxing is left at its default precisely because the default is
        // the confined one.
        // `metadata`, NOT `auto`. Measured on a real guest, 400 000 stats
        // against the guest's own ext4 as the baseline (`26` §1):
        //
        //   never      8 544/s   44.5x slower than local
        //   auto      94 540/s    4.1x          <- what this used to pass
        //   metadata 255 867/s    1.5x
        //   always   286 905/s    1.5x
        //
        // 4.1x to 1.5x for one word, and `metadata` rather than `always`
        // because `always` is no faster here and additionally caches file
        // CONTENTS — which changes what the guest sees when the host edits
        // a file it has open, and the workspace is a live mount of the
        // user's own directory (`00` §10).
        //
        // For scale: a build that stats ~100k paths pays 1.06s of
        // filesystem overhead under `auto` and 0.39s under `metadata`,
        // against 0.25s on local disk.
        "--cache".into(),
        "metadata".into(),
        // `--writeback` is NOT passed, and its absence is deliberate.
        //
        // It was enabled for every run in `26`'s sweep, so its individual
        // contribution is unknown — `26` §6 lists it as untested for
        // exactly this reason. A first version of this function added it
        // and justified it by citing `04` §1's `--memory shared=on`
        // finding, which is about MEMORY and says nothing about write
        // caching; that was a bad argument for a plausible change.
        //
        // It stays off until measured on its own, because the workspace is
        // a live mount of the user's directory and buffering writes
        // changes when the host sees them.
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn launch() -> Launch {
        Launch {
            kernel: PathBuf::from("/bundle/vmlinux"),
            initrd: PathBuf::from("/bundle/initrd"),
            cmdline: "console=ttyS0 panic=1".to_owned(),
            memory_mib: 2048,
            cpus: 2,
            disks: vec![
                Disk {
                    path: PathBuf::from("/p/closure.img"),
                    read_only: true,
                },
                Disk {
                    path: PathBuf::from("/p/state.img"),
                    read_only: false,
                },
            ],
            shares: vec![Share {
                host_path: PathBuf::from("/workspace-on-host"),
                read_only: false,
                guest_path: None,
                tag: "workspace".to_owned(),
                socket: PathBuf::from("/p/vfs.sock"),
            }],
            console_log: PathBuf::from("/p/console.log"),
            api_socket: PathBuf::from("/p/api.sock"),
            snapshot_dir: Some(PathBuf::from("/p/snapshots")),
            network: None,
            proxy: false,
            vsock_uds: None,
        }
    }

    fn rendered(launch: &Launch) -> Vec<String> {
        launch
            .args()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn shared_on_is_always_set_because_it_is_what_makes_restore_fast() {
        // 04's headline, which INVERTS the documentation: 03 §1 warned
        // virtiofs looked mutually exclusive with fast restore. Measured,
        // shared=on makes snapshot 38x faster (44ms vs 1174ms) AND is
        // required for virtiofs. Not a tuning knob.
        let args = rendered(&launch());
        let memory = args
            .iter()
            .position(|a| a == "--memory")
            .map(|i| args[i + 1].clone())
            .expect("--memory is passed");
        assert!(memory.contains("shared=on"), "{memory}");
        assert!(memory.contains("size=2048M"), "{memory}");
        assert!(args_support_snapshot(&launch().args()));
    }

    #[test]
    fn a_launch_without_shared_on_is_not_snapshottable() {
        // Mutation testing found `supports_snapshot` untested: every fixture
        // has shared=on, so a mutant returning a constant `true` agreed with
        // all of them.
        //
        // The negative case cannot arise from `Launch` today — `args()`
        // always emits shared=on — so it is constructed by checking the
        // predicate's actual input. That matters because 03 §1 wrongly
        // believed virtiofs and fast restore were exclusive, and a future
        // change that made shared=on conditional would silently break
        // snapshots while this method kept saying yes.
        let without: Vec<OsString> = ["--memory", "size=2048M"]
            .iter()
            .map(OsString::from)
            .collect();
        assert!(
            !args_support_snapshot(&without),
            "shared=off is not snapshottable"
        );

        let with: Vec<OsString> = ["--memory", "size=2048M,shared=on"]
            .iter()
            .map(OsString::from)
            .collect();
        assert!(args_support_snapshot(&with));

        // And the real launch always has it.
        assert!(args_support_snapshot(&launch().args()));
    }

    #[test]
    fn the_console_uses_serial_file_and_not_the_silent_hvc0_variant() {
        // 04 §4.2 / 05 §4.3: `--console file=` with hvc0 produces ZERO
        // output and ZERO errors — a guest that looks like it booted
        // silently, which is the worst failure shape to debug. So the serial
        // path is pinned and `--console off` is explicit.
        let args = rendered(&launch());
        let serial = args
            .iter()
            .position(|a| a == "--serial")
            .map(|i| args[i + 1].clone())
            .expect("--serial is passed");
        assert_eq!(serial, "file=/p/console.log");

        let console = args
            .iter()
            .position(|a| a == "--console")
            .map(|i| args[i + 1].clone())
            .expect("--console is passed");
        assert_eq!(console, "off", "hvc0 would be silent");
    }

    #[test]
    fn disks_keep_their_order_and_their_read_only_flags() {
        // The guest addresses these as /dev/vda, /dev/vdb IN ORDER, which is
        // why snapshot.rs records the order: restoring into a swapped config
        // would hand the guest its state disk as its closure.
        let args = rendered(&launch());
        // `--disk` takes ONE value and must be REPEATED per disk: a single
        // flag followed by two `path=…` specs leaves the second a stray
        // positional and CH attaches no block device at all (measured on the
        // minipc: kernel booted, initramfs died on "mounting /dev/vda: No
        // such device"). So assert flag-then-value pairs, in order.
        let disk_flags: Vec<usize> = args
            .iter()
            .enumerate()
            .filter(|(_, a)| *a == "--disk")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(disk_flags.len(), 2, "one --disk per disk, got {args:?}");
        assert_eq!(
            args[disk_flags[0] + 1],
            "path=/p/closure.img,image_type=raw,readonly=on"
        );
        assert_eq!(args[disk_flags[1] + 1], "path=/p/state.img,image_type=raw");
    }

    #[test]
    fn every_disk_declares_its_image_type() {
        // Measured on CH v54.0.0: omitting image_type is a FATAL
        // `ParsingConfig(Validation(ImageTypeRequired))`, where v53 inferred
        // it. The VM does not start at all, so this is not a nicety — and
        // `04` §7 recommended targeting v54, which is where the requirement
        // arrived.
        // Scoped to the arguments that FOLLOW `--disk`, not to every
        // `path=` in the list. The proxy "starts with path=" was correct
        // until Landlock arrived, whose rules are also `path=…` — and the
        // test then failed on `path=/dev/kvm,access=rw`, demanding an
        // image_type for a device that is not a disk. A test keyed on a
        // coincidence of syntax rather than on the thing it means.
        let args = rendered(&launch());
        let start = args.iter().position(|a| a == "--disk").expect("--disk");
        let disks: Vec<&String> = args[start + 1..]
            .iter()
            .take_while(|a| !a.starts_with("--"))
            .collect();
        assert!(!disks.is_empty(), "no disk arguments to check");
        for arg in disks {
            assert!(
                arg.contains("image_type="),
                "{arg} would make CH refuse to start"
            );
        }
    }

    fn rendered_os(args: &[OsString]) -> Vec<String> {
        args.iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn a_declared_cpu_count_reaches_the_cgroup_as_a_quota() {
        // `15` §3.2's conclusion, wired: "declaring cpus = 4 must produce
        // BOTH a vCPU count and a host CPU quota, or the limit is cosmetic."
        // `--cpus boot=` is the count; this is the quota.
        let resources = Resources {
            cpus: 4,
            ..Resources::default()
        };
        let args = rendered_os(&resource_scope_args(&resources, "rachna-app"));
        assert!(
            args.contains(&"CPUQuota=400%".to_owned()),
            "the declared vCPU count did not become a quota: {args:?}"
        );
        // A user scope, because the broker is unprivileged (`06` §7).
        assert!(args.contains(&"--user".to_owned()));
        assert!(args.contains(&"--scope".to_owned()));
    }

    #[test]
    fn the_memory_backstop_is_above_the_guest_s_own_ceiling() {
        // `10` §2 measured a 2 GiB guest peaking at 2066 MiB host-side — 18
        // MiB over. A MemoryMax equal to the guest's would have the host
        // kill the VMM exactly when the guest kernel starts reclaiming, so a
        // guest using its memory as designed would die.
        let resources = Resources {
            memory_mib: 2048,
            ..Resources::default()
        };
        let args = rendered_os(&resource_scope_args(&resources, "rachna-app"));
        let memory = args
            .iter()
            .find(|arg| arg.starts_with("MemoryMax="))
            .expect("a memory ceiling");
        assert_eq!(memory, "MemoryMax=2560M");
        // Above the guest's own figure, and by more than the 18 MiB measured.
        let ceiling: u64 = memory
            .trim_start_matches("MemoryMax=")
            .trim_end_matches('M')
            .parse()
            .expect("a number");
        assert!(
            ceiling > 2048,
            "the backstop is at or below the guest's limit"
        );
        assert!(
            ceiling - 2048 >= 64,
            "only {} MiB of headroom",
            ceiling - 2048
        );
    }

    #[test]
    fn the_host_task_limit_is_not_the_guest_s_process_limit() {
        // `15` §3.2 measured that a host TasksMax CANNOT contain a guest fork
        // bomb: during a 400-process fork the host saw pids.current 15/256,
        // because guest processes are not host tasks. So this number bounds
        // the VMM's own threads, and must NOT track `resources.processes` —
        // doing so would look like enforcement and be none.
        let small = Resources {
            processes: 8,
            ..Resources::default()
        };
        let large = Resources {
            processes: 4096,
            ..Resources::default()
        };
        let tasks = |r: &Resources| -> String {
            rendered_os(&resource_scope_args(r, "s"))
                .into_iter()
                .find(|arg| arg.starts_with("TasksMax="))
                .expect("a task limit")
        };
        assert_eq!(
            tasks(&small),
            tasks(&large),
            "the host task limit tracked the GUEST process limit, which a \
             host cgroup cannot enforce"
        );
        assert_eq!(tasks(&small), format!("TasksMax={HOST_VMM_TASKS_MAX}"));
    }

    #[test]
    fn the_scope_is_named_so_a_leaked_one_is_identifiable() {
        // `24` §6a: an ad-hoc probe left a VM running for hours. A named
        // scope makes `systemctl --user list-units` say which project it
        // belonged to.
        let args = rendered_os(&resource_scope_args(
            &Resources::default(),
            "rachna-orders-api-a3f2",
        ));
        assert!(args.contains(&"--unit=rachna-orders-api-a3f2".to_owned()));
    }

    #[test]
    fn core_scheduling_is_always_on_because_it_is_free() {
        // `11` §2 measured it free — 8347/8346/9414 ms against a baseline of
        // 10098/8590/8468 — and `15` §3.6 says "neither costs anything
        // measurable". A free mitigation behind a flag is one most users
        // never get, so it is not configurable.
        let args = rendered(&launch());
        let cpus = args
            .iter()
            .position(|a| a == "--cpus")
            .map(|i| args[i + 1].clone())
            .expect("--cpus");
        assert!(
            cpus.contains("core_scheduling=vm"),
            "the SMT side-channel mitigation is off: {cpus}"
        );
        // And the vCPU count survives, since both live in one argument.
        assert!(cpus.contains("boot="), "{cpus}");
    }

    #[test]
    fn landlock_is_enabled_and_its_rules_cover_every_path_the_vmm_uses() {
        // `15` §3.6: defence against a COMPROMISED VMM — the one attack a VM
        // boundary cannot stop. A ruleset missing a path the VMM needs is a
        // VM that will not start, which is the kind of "secure" default
        // people switch off, so the rules are derived from `Launch` rather
        // than written beside it.
        let launch = launch();
        let args = rendered(&launch);
        assert!(args.contains(&"--landlock".to_owned()));

        let start = args
            .iter()
            .position(|a| a == "--landlock-rules")
            .expect("--landlock-rules");
        let rules: Vec<&String> = args[start + 1..]
            .iter()
            .take_while(|a| !a.starts_with("--"))
            .collect();

        // Paths that EXIST before CH runs are named directly.
        for required in [
            "/dev/kvm",
            launch.kernel.to_str().expect("utf8"),
            launch.initrd.to_str().expect("utf8"),
            // The snapshot destination: without this rule `vm.snapshot`
            // fails under landlock with EACCES (measured on the minipc).
            launch
                .snapshot_dir
                .as_ref()
                .expect("set")
                .to_str()
                .expect("utf8"),
        ] {
            assert!(
                rules.iter().any(|rule| rule.contains(required)),
                "no Landlock rule covers {required}: {rules:?}"
            );
        }

        // Paths CH CREATES are covered by their directory, not by name.
        // Measured: naming them is a fatal
        // `Validation(LandlockPathDoesNotExist("…/console.log"))` before the
        // guest starts, because CH checks every rule path exists. An earlier
        // version of this test demanded the file by name and so asserted
        // the one shape that cannot work — it passed while the real
        // invocation refused to boot.
        for created in [&launch.console_log, &launch.api_socket] {
            let parent = created.parent().expect("a parent").to_str().expect("utf8");
            assert!(
                rules
                    .iter()
                    .any(|rule| **rule == format!("path={parent},access=rw")),
                "no Landlock rule covers the directory of {}: {rules:?}",
                created.display()
            );
            assert!(
                !rules
                    .iter()
                    .any(|rule| rule.contains(created.to_str().expect("utf8"))),
                "{} is named directly, which CH refuses as nonexistent",
                created.display()
            );
        }
        for disk in &launch.disks {
            let path = disk.path.to_str().expect("utf8");
            assert!(
                rules.iter().any(|rule| rule.contains(path)),
                "no Landlock rule covers the disk {path}"
            );
        }
        // Same for share sockets: virtiofsd creates them, so the rule is on
        // the directory.
        for share in &launch.shares {
            let parent = share
                .socket
                .parent()
                .expect("a parent")
                .to_str()
                .expect("utf8");
            assert!(
                rules
                    .iter()
                    .any(|rule| **rule == format!("path={parent},access=rw")),
                "no Landlock rule covers the directory of {}",
                share.socket.display()
            );
        }

        // And one directory appears ONCE however many files live in it.
        // The console log, API socket and share sockets normally share a
        // runtime directory (`layout.rs`), and repeating it would grow the
        // argument list with the share count for no additional access.
        let mut dirs: Vec<&String> = rules
            .iter()
            .filter(|rule| rule.ends_with(",access=rw"))
            .copied()
            .collect();
        let total = dirs.len();
        dirs.sort();
        dirs.dedup();
        assert_eq!(total, dirs.len(), "a Landlock rule is repeated: {rules:?}");
    }

    #[test]
    fn a_read_only_disk_gets_a_read_only_landlock_rule() {
        // The access level is carried through rather than blanket `rw`:
        // granting write to the shared closure image would let a
        // compromised VMM corrupt a disk every project on this host boots
        // from (`08` §4.1.1 — the closure is THE shared thing).
        let args = rendered(&launch());
        let start = args
            .iter()
            .position(|a| a == "--landlock-rules")
            .expect("--landlock-rules");
        let rules: Vec<&String> = args[start + 1..]
            .iter()
            .take_while(|a| !a.starts_with("--"))
            .collect();

        for disk in &launch().disks {
            let path = disk.path.to_str().expect("utf8");
            let rule = rules
                .iter()
                .find(|rule| rule.contains(path))
                .unwrap_or_else(|| panic!("no rule for {path}"));
            let expected = if disk.read_only {
                "access=r"
            } else {
                "access=rw"
            };
            assert!(
                rule.ends_with(expected),
                "{path} is read_only={} but its rule is {rule}",
                disk.read_only
            );
        }
    }

    #[test]
    fn a_share_passes_its_tag_and_socket() {
        let args = rendered(&launch());
        let start = args.iter().position(|a| a == "--fs").expect("--fs");
        assert_eq!(args[start + 1], "tag=workspace,socket=/p/vfs.sock");
    }

    #[test]
    fn the_api_socket_is_always_passed() {
        // Without it there is no pause, resume or snapshot at all: ch-remote
        // talks to this socket, and 04 §4.3 notes CH does not print a pty
        // path to stdout, so the API is the only reliable channel.
        assert!(rendered(&launch()).contains(&"--api-socket".to_owned()));
    }

    #[test]
    fn a_launch_with_no_disks_or_shares_omits_those_flags() {
        // An empty `--disk` with no value would make CH reject the whole
        // invocation, so the flag has to be absent rather than present-empty.
        let bare = Launch {
            disks: vec![],
            shares: vec![],
            ..launch()
        };
        let args = rendered(&bare);
        assert!(!args.contains(&"--disk".to_owned()));
        assert!(!args.contains(&"--fs".to_owned()));
        // And it is still snapshottable, because shared=on does not depend
        // on there being a share.
        assert!(args_support_snapshot(&bare.args()));
    }

    #[test]
    fn vsock_uds_emits_cid_and_path_when_set() {
        let mut l = launch();
        assert!(!rendered(&l).contains(&"--vsock".to_owned()));
        l.vsock_uds = Some(PathBuf::from("/p/run/vsock.sock"));
        let args = rendered(&l);
        let at = args.iter().position(|a| a == "--vsock").expect("--vsock");
        assert_eq!(args[at + 1], "cid=3,socket=/p/run/vsock.sock");
    }

    #[test]
    fn the_linux_capabilities_report_the_tier_one_snapshot_gap_honestly() {
        // 09 §4 RECOVERED a planted secret from a snapshot file. 01 §2.6
        // forbids claiming a capability we lack, so this is false until the
        // gap is closed — and the conformance suite surfaces it as a skip on
        // every run until then.
        let capabilities = measured_capabilities();
        assert!(
            !capabilities.encrypted_snapshots,
            "claiming encryption would hide a measured tier-1 gap"
        );
        assert!(capabilities.memory_snapshot, "04 §1");
        assert!(capabilities.cpu_quota, "10 §3: cgroup CPUQuota enforces");
        assert!(capabilities.io_quota, "13 §1");
    }

    #[test]
    fn virtiofsd_gets_a_socket_and_a_shared_dir() {
        let args: Vec<String> = virtiofsd_args(Path::new("/p/vfs.sock"), Path::new("/p/workspace"))
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.contains(&"--socket-path".to_owned()));
        assert!(args.contains(&"/p/vfs.sock".to_owned()));
        assert!(args.contains(&"--shared-dir".to_owned()));
        assert!(args.contains(&"/p/workspace".to_owned()));
    }

    #[test]
    fn virtiofsd_caches_metadata_because_that_is_what_was_measured() {
        // `26` §1, on a real guest, 400 000 stats against the guest's own
        // ext4 as the baseline:
        //
        //   never      8 544/s   44.5x slower than local
        //   auto      94 540/s    4.1x   <- the previous value
        //   metadata 255 867/s    1.5x
        //   always   286 905/s    1.5x
        //
        // Pinned as a LITERAL rather than "contains --cache", because the
        // whole point is the value: `auto` is a valid-looking setting that
        // costs 2.7x, and a test that only checked the flag was present
        // would not have noticed.
        let args: Vec<String> = virtiofsd_args(Path::new("/s"), Path::new("/d"))
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        let at = args
            .iter()
            .position(|a| a == "--cache")
            .expect("a cache policy must be set explicitly");
        assert_eq!(
            args[at + 1],
            "metadata",
            "`26` §1 measured metadata at 1.5x of local and auto at 4.1x"
        );

        // `always` is no faster and additionally caches file CONTENTS,
        // which changes what the guest sees when the host edits a file it
        // has open — and the workspace is a live mount of the user's own
        // directory (`00` §10).
        assert_ne!(args[at + 1], "always");

        // `--writeback` is unmeasured on its own (`26` §6): it was on for
        // every run in the sweep, so its contribution is unknown. Asserted
        // ABSENT so enabling it has to be a deliberate change with a
        // measurement behind it.
        assert!(
            !args.iter().any(|a| a == "--writeback"),
            "writeback is untested in isolation: {args:?}"
        );
    }

    #[test]
    fn virtiofsd_is_left_at_its_default_sandboxing() {
        // 13 §2 measured the worker child running with Seccomp: 2,
        // NoNewPrivs: 1 and a separate pid namespace — virtiofsd is FULLY
        // confined by default, correcting 11 §6 which claimed otherwise.
        // Passing a sandbox flag would risk weakening what is already right.
        let args: Vec<String> = virtiofsd_args(Path::new("/s"), Path::new("/d"))
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            !args.iter().any(|a| a.contains("sandbox")),
            "do not override a default that is already confined: {args:?}"
        );
    }
}
