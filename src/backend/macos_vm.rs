//! Virtualization.framework, driven from Rust. **The only module that may
//! use `unsafe`.**
//!
//! # Why `unsafe` lives here and nowhere else
//!
//! `Cargo.toml` sets `unsafe_code = "deny"`, and `17`'s choice of
//! `objc2-virtualization` rested on the belief that the binding was safe
//! Rust. **It is not** — all 502 of its functions are `pub unsafe fn`, with
//! no safe function anywhere in it. `17`'s 2026-11-09 correction records how
//! that claim survived a probe which could not have tested it.
//!
//! So a macOS backend requires `unsafe`. The project owner chose to
//! *contain* it rather than ban it (no macOS backend at all) or move it
//! behind a Swift shim (the same `unsafe`, but where neither clippy nor
//! `cargo-mutants` can see it). `unsafe_code` is a **deny**, not a
//! **forbid**, precisely so one module can lift it.
//!
//! **`tests/unsafe_containment.rs` asserts this is the only such module**,
//! because nothing else would stop a second one appearing quietly.
//!
//! # The rule that kills a VZ guest silently
//!
//! **Every call must be dispatched ONTO the queue the VM was created with.**
//! Getting this wrong is a crash with no diagnostic — exit -5 (SIGTRAP),
//! nothing on stdout or stderr, the process simply ending between two
//! `println!`s. That is why it is structural here rather than checked.
//!
//! Three measurements got this right, and the first two were wrong turns
//! worth recording (`02` §6):
//!
//! 1. Private queue, `start` called from the **main thread** — died
//!    silently. Creating a VM with a queue and then calling from elsewhere
//!    is the violation.
//! 2. **Main** queue, calls from `main` — worked, and is a trap: it only
//!    works from `main`. `libtest` runs every test on a *spawned* thread,
//!    where `NSRunLoop::currentRunLoop()` is a different run loop than the
//!    main queue, so callbacks could never fire and all four lifecycle
//!    tests died mid-test. **A design that only works on the main thread is
//!    a design that cannot be tested.**
//! 3. **Private queue, every call dispatched onto it** — works from any
//!    thread, and needs no run loop of ours at all: a dispatch queue runs
//!    its own. This is what the module does.
//!
//! So there is no run-loop pumping here. An earlier version pumped
//! `NSRunLoop` on the calling thread, which was necessary only because of
//! choice 2 and is dead weight under choice 3.
//!
//! Consequence for the design: a VZ guest lives **inside this process** and
//! dies with it. `supervise.rs`'s spawn-and-record-a-PID model is right for
//! Cloud Hypervisor and structurally wrong here.

#![allow(
    unsafe_code,
    reason = "Virtualization.framework is an ObjC API and every one of \
              objc2-virtualization's 502 functions is `unsafe fn`. This is \
              the single module permitted to lift the crate-level deny, \
              asserted by tests/unsafe_containment.rs."
)]
#![cfg(target_os = "macos")]

use crate::backend::linux::Launch;
use objc2::rc::Retained;
use objc2::runtime::ProtocolObject;
use objc2::{define_class, msg_send, AnyThread, DefinedClass};
use objc2_foundation::{
    NSArray, NSError, NSFileHandle, NSObject, NSObjectProtocol, NSString, NSURL,
};
use objc2_virtualization::{
    VZDirectorySharingDeviceConfiguration, VZDiskImageStorageDeviceAttachment,
    VZEntropyDeviceConfiguration, VZFileHandleNetworkDeviceAttachment, VZFileSerialPortAttachment,
    VZLinuxBootLoader, VZMACAddress, VZNetworkDeviceConfiguration, VZSerialPortConfiguration,
    VZSharedDirectory, VZSingleDirectoryShare, VZSocketDevice, VZSocketDeviceConfiguration,
    VZStorageDeviceConfiguration, VZVirtioBlockDeviceConfiguration,
    VZVirtioConsoleDeviceSerialPortConfiguration, VZVirtioEntropyDeviceConfiguration,
    VZVirtioFileSystemDeviceConfiguration, VZVirtioNetworkDeviceConfiguration,
    VZVirtioSocketConnection, VZVirtioSocketDevice, VZVirtioSocketDeviceConfiguration,
    VZVirtioSocketListener, VZVirtioSocketListenerDelegate, VZVirtualMachine,
    VZVirtualMachineConfiguration, VZVirtualMachineState,
};
use std::os::unix::io::{AsRawFd, FromRawFd};
use std::path::Path;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// How long to wait for `start` to call back before giving up.
///
/// `05` §5 measured 6.97 s to full boot on a real NixOS guest, so this is
/// boot time plus headroom rather than a guess. A hang here means the
/// framework never answered, which is worth reporting as itself.
const OPERATION_TIMEOUT: Duration = Duration::from_secs(60);

/// How often to re-read a guest's console while waiting for it.
const POLL: Duration = Duration::from_millis(100);

/// A pending VZ operation's result, and the condvar its block signals.
///
/// Named because the inline type is unreadable — `Arc<(Mutex<Option<Result<(),
/// String>>>, Condvar)>` says nothing at a glance about what it carries.
type Completion = Arc<(Mutex<Option<Result<(), String>>>, Condvar)>;

/// What went wrong, in the order a user can act on it.
/// Why a declared mount cannot be shared with the guest.
///
/// Separate from [`VmError`] so each case carries its own fix. `00` §3.3:
/// an error that names no action is not actionable, and a mount is the one
/// part of `rachna.nix` a user is most likely to get wrong — it is the only
/// field naming a path on their own machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MountProblem {
    /// The path does not exist on the host.
    Absent,
    /// The path is a file, and VZ shares only directories.
    ///
    /// Not a limitation worth hiding behind a shim. Sharing the parent
    /// directory would widen the grant the user wrote — `~/.gitconfig`
    /// becoming `~` — which is the opposite of deny-by-default, so this
    /// refuses and says what to write instead.
    NotADirectory,
}

impl std::fmt::Display for MountProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Absent => f.write_str(
                "no such path on this machine. Check the spelling, or remove \
                 the entry from `filesystem.mounts`",
            ),
            // The ALTERNATIVE, not just the refusal. A user who wrote
            // `source = "~/.gitconfig"` wants their git identity in the
            // guest, and "VZ shares directories" alone leaves them stuck.
            Self::NotADirectory => f.write_str(
                "Virtualization.framework shares a directory, never a single \
                 file. Put the file in a directory of its own and share that \
                 — e.g. `source = \"~/.config/git\"; target = \"~/.config/git\"`, \
                 which is where git already looks",
            ),
        }
    }
}

#[derive(Debug)]
pub enum VmError {
    /// The configuration is not valid for this host.
    Invalid(String),
    /// The framework refused to start the VM.
    StartFailed(String),
    /// `start` never called back.
    StartTimedOut,
    /// A path the GUEST IMAGE needs does not exist.
    ///
    /// A broken or incomplete install — the kernel, initramfs or root image
    /// that `ci/build-guest.sh` writes. Distinct from
    /// [`Self::UnusableMount`] because the two have nothing in common but
    /// the word "missing": one is fixed by re-fetching the image, the other
    /// by editing `rachna.nix`, and a single variant forced one message to
    /// advise both.
    Missing(std::path::PathBuf),
    /// A `filesystem.mounts` entry cannot be shared.
    ///
    /// Virtualization.framework shares a **directory**, never a single
    /// file, so `source = "~/.gitconfig"` cannot work however the host
    /// spells it. Measured: with the two cases sharing one variant, that
    /// mount reported
    ///
    /// ```text
    /// the guest image is incomplete: /Users/you/.gitconfig is missing.
    ///   Run `rachna doctor` to re-fetch it
    /// ```
    ///
    /// — wrong on all three counts. The file EXISTS, the guest image is
    /// fine, and `rachna doctor` cannot fix a config. `00` §3.3's rule is
    /// that an error names the action; this one named the wrong one.
    UnusableMount {
        /// The host path as the config named it, after `~` expansion.
        path: std::path::PathBuf,
        /// Why it cannot be shared.
        why: MountProblem,
    },
    /// Save or restore failed.
    SaveRestore(String),
    /// This configuration cannot be snapshotted at all.
    ///
    /// Separate from [`Self::SaveRestore`] because `02` §4 makes
    /// `validateSaveRestoreSupport` a **distinct gate** from `validate`, to
    /// be surfaced as a capability rather than discovered at the first
    /// suspend.
    SnapshotUnsupported(String),
}

impl std::fmt::Display for VmError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(why) => write!(f, "this host cannot run that configuration: {why}"),
            Self::StartFailed(why) => write!(f, "the guest did not start: {why}"),
            Self::StartTimedOut => write!(
                f,
                "the guest did not start within {}s, and Virtualization.framework \
                 never reported why",
                OPERATION_TIMEOUT.as_secs()
            ),
            // Names the file AND what to do. "x does not exist" was the
            // first version, and the error-message test rejected it: a user
            // reading it learns nothing about why rachna wanted that path
            // or how to get it.
            Self::Missing(path) => write!(
                f,
                "the guest image is incomplete: {} is missing. \
                 Re-fetch or build it: ./ci/build-guest.sh",
                path.display()
            ),
            Self::UnusableMount { path, why } => write!(
                f,
                "filesystem.mounts cannot share {}: {why}",
                path.display()
            ),
            Self::SaveRestore(why) => write!(f, "the snapshot could not be used: {why}"),
            Self::SnapshotUnsupported(why) => write!(
                f,
                "this environment cannot be suspended: {why}. `rachna stop` \
                 still works, and loses the running state"
            ),
        }
    }
}

impl std::error::Error for VmError {}

/// What to do with the console log when building a configuration.
///
/// An enum rather than a `bool`, because `build(launch, true)` says nothing
/// about what is true (AGENTS.md, "prefer enums") — and getting it wrong
/// here is a lost session rather than a cosmetic bug.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Console {
    /// Truncate: this is a cold boot, and a stale readiness marker would
    /// make the next `start` report success without waiting.
    Fresh,
    /// Leave it exactly as it is: a restore's configuration must match the
    /// snapshot's, and a replaced console file does not (`02` §4).
    Keep,
}

/// A live guest, and the handle its lifecycle runs through.
///
/// Not `Send`: every VZ call must happen on the queue the VM was created
/// with (`02` §6.2), and the type system is the right place to enforce that
/// — a `Guest` moved to another thread is the silent-death bug.
pub struct Guest {
    /// The queue the VM was created with. **Every** call goes through it.
    queue: dispatch2::DispatchRetained<dispatch2::DispatchQueue>,
    vm: Retained<VZVirtualMachine>,
    /// Kept so [`Self::restore`] can reuse the SAME configuration object.
    ///
    /// `02` §4 measured that rebuilding an equivalent config fails restore
    /// with `VZErrorRestore` — so holding it is not an optimisation.
    config: Retained<VZVirtualMachineConfiguration>,
    snapshotable: bool,
    /// The dup'd guest-side fd of the network attachment, held so the device
    /// stays backed while the VM runs. `None` when the tier is `none` and no
    /// device was attached. Never read — holding it IS the point — so the
    /// underscore keeps the dead-code lint quiet about that.
    #[cfg(unix)]
    _network_fd: Option<std::os::unix::io::OwnedFd>,
    /// The agent connection's fd, once [`Self::connect_agent`] has
    /// succeeded. `None` until then — and forever on images that do not
    /// ship `rachna-agent`, which is reported, not hidden. Shared with the
    /// api-server thread, so it holds only the fd (Send+Sync), not the
    /// connection object.
    agent: Arc<Mutex<Option<std::os::unix::io::OwnedFd>>>,
    /// Same shape as `agent`, for the shell vsock port.
    shell: Arc<Mutex<Option<std::os::unix::io::OwnedFd>>>,
    /// Keeps the vsock connection objects alive; they OWN the fds the slots
    /// above dup. Main-thread only, so they are not in the Arcs.
    _agent_connection: Option<Retained<VZVirtioSocketConnection>>,
    _shell_connection: Option<Retained<VZVirtioSocketConnection>>,
    /// The proxy-mode listener and its delegate, held so the weak
    /// `setDelegate` reference never dangles while the VM runs. `None`
    /// unless [`Self::attach_proxy_listener`] was called.
    _proxy_listener: Option<Retained<VZVirtioSocketListener>>,
    _proxy_delegate: Option<Retained<ProxyListenerDelegate>>,
}

// The agent/shell vsock ports live in `crate::agent` now — one owner, shared
// with the Linux CH/UDS backend (`crate::vsock`). Re-exported so existing
// `macos_vm::AGENT_VSOCK_PORT` paths keep working.
pub use crate::agent::{AGENT_VSOCK_PORT, SHELL_VSOCK_PORT};

/// The delegate behind the proxy-mode vsock listener.
///
/// In proxy mode the guest has no network device; this listener on
/// [`crate::proxy::PROXY_VSOCK_PORT`] is its only route to the host, and
/// every accepted connection is relayed to the iron-proxy gateway
/// ([`crate::ironproxy::Gateway`]), which enforces the rendered allowlist per
/// CONNECT. The relay is dumb on purpose — the guest is assumed compromised,
/// so the host-side gateway enforces everything. The gateway travels in the
/// ivar because the delegate is created before the listener is attached.
struct ProxyListenerDelegateIvars {
    gateway: Arc<crate::ironproxy::Gateway>,
}

define_class!(
    // SAFETY: NSObject has no subclassing requirements; the delegate does
    // not implement Drop.
    #[unsafe(super = NSObject)]
    #[ivars = ProxyListenerDelegateIvars]
    struct ProxyListenerDelegate;

    // SAFETY: NSObjectProtocol has no safety requirements.
    unsafe impl NSObjectProtocol for ProxyListenerDelegate {}

    impl ProxyListenerDelegate {
        // The selector MUST be registered inside `define_class!`: only here
        // does `#[unsafe(method(...))]` exist, and only with it does the ObjC
        // runtime find the method — a bare trait impl satisfies the type
        // system but VZ never calls it (measured: the guest's vsock connect
        // was RESET, not refused, when this lived outside the macro).
        //
        // SAFETY: the selector and signature match the protocol's declaration.
        // The return is `Bool`, not `bool` — the macro's trampoline speaks
        // ObjC; the plain-`bool` trait impl below forwards to this.
        #[unsafe(method(listener:shouldAcceptNewConnection:fromSocketDevice:))]
        unsafe fn accept_proxy_connection(
            &self,
            _listener: &VZVirtioSocketListener,
            connection: &VZVirtioSocketConnection,
            _socket_device: &VZVirtioSocketDevice,
        ) -> objc2::runtime::Bool {
            // The fd is owned by `connection` and closed when the framework
            // releases it, so dup FIRST: the dup shares the open file
            // description and stays usable afterwards — the same trick
            // `try_connect_port` uses to keep its fd past the completion.
            let raw = unsafe { connection.fileDescriptor() };
            let dup = unsafe { libc::dup(raw) };
            if dup < 0 {
                return false.into();
            }
            // SAFETY: `dup` succeeded, so the fd is owned by this thread.
            let stream = unsafe { std::fs::File::from_raw_fd(dup) };
            let gateway = self.ivars().gateway.clone();
            let _ = std::thread::Builder::new()
                .name("rachna-proxy".to_owned())
                .spawn(move || {
                    // Dumb relay to iron-proxy, which owns the decision: read
                    // the CONNECT line, answer 200/403 from the allowlist.
                    if let Ok(upstream) = std::net::TcpStream::connect(gateway.addr()) {
                        crate::proxy::relay(stream, upstream);
                    }
                });
            true.into()
        }
    }
);

// SAFETY: the method forwards to the selector registered on the class above.
unsafe impl VZVirtioSocketListenerDelegate for ProxyListenerDelegate {
    unsafe fn listener_shouldAcceptNewConnection_fromSocketDevice(
        &self,
        listener: &VZVirtioSocketListener,
        connection: &VZVirtioSocketConnection,
        socket_device: &VZVirtioSocketDevice,
    ) -> bool {
        // SAFETY: same arguments, same semantics; the class method does the
        // work, this impl only adapts `Bool` to `bool` for the trait. The
        // `Sel` is the selector the macro expects as the hidden first arg.
        unsafe {
            self.accept_proxy_connection(
                objc2::sel!(listener:shouldAcceptNewConnection:fromSocketDevice:),
                listener,
                connection,
                socket_device,
            )
        }
        .as_bool()
    }
}

impl ProxyListenerDelegate {
    fn new(gateway: Arc<crate::ironproxy::Gateway>) -> Retained<Self> {
        let this = Self::alloc().set_ivars(ProxyListenerDelegateIvars { gateway });
        // SAFETY: the signature of NSObject's `init` is correct.
        unsafe { msg_send![super(this), init] }
    }
}

impl std::fmt::Debug for Guest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guest")
            .field("state", &self.state())
            .field("snapshotable", &self.snapshotable)
            .finish()
    }
}

/// Where a guest is, in our vocabulary rather than VZ's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VmState {
    /// No vCPU is running and no memory is held.
    Stopped,
    /// Running.
    Running,
    /// vCPUs stopped, memory retained. The only state a snapshot may be
    /// taken from (`02` §4).
    Paused,
    /// Starting, pausing, resuming, or stopping.
    Transitioning,
    /// The framework reported an error state.
    Failed,
}

fn url(path: &Path) -> Retained<NSURL> {
    // No `unsafe`: the compiler says this one is safe, and keeping an
    // unneeded block here would dilute the ones that are load-bearing.
    // Every `unsafe` in this file should be a place a reviewer must think.
    NSURL::fileURLWithPath(&NSString::from_str(&path.to_string_lossy()))
}

fn describe(error: *mut NSError) -> String {
    if error.is_null() {
        return "no error reported".to_owned();
    }
    // SAFETY: checked non-null, and VZ hands us a valid NSError.
    unsafe { (*error).localizedDescription() }.to_string()
}

impl Guest {
    /// Builds the configuration and constructs the VM, without starting it.
    ///
    /// Splitting construction from [`Self::start`] is deliberate: `02` §4
    /// requires `validateSaveRestoreSupport` be surfaced as a capability at
    /// **config** time rather than discovered at the first suspend, and that
    /// answer has to exist before anything boots.
    ///
    /// # Errors
    ///
    /// [`VmError::Missing`] if the kernel or initrd is absent — checked
    /// here because VZ's own failure for a missing kernel is an exception
    /// rather than an error return. [`VmError::Invalid`] if the host
    /// refuses the configuration.
    pub fn new(launch: &Launch) -> Result<Self, VmError> {
        Self::build(launch, Console::Fresh)
    }

    /// Builds a `Guest` whose configuration must match a snapshot's.
    ///
    /// **Measured limit (`02` §6.11): a rebuilt configuration cannot
    /// restore at all.** The same `Guest` restores its own snapshot
    /// reliably; a second one built from an identical [`Launch`] is
    /// refused with "invalid argument", and four candidate causes were
    /// eliminated. So this is useful only *within* the process that saved
    /// — it does not make a snapshot portable across a command boundary,
    /// and `rachna resume` as a separate process cannot work this way.
    ///
    /// **`02` §4's hardest constraint**: *"Rebuilding an equivalent config
    /// with a fresh console pipe fails with `VZErrorRestore` / 'invalid
    /// argument'"*. Measured again here, from the other end — a supervisor
    /// is a NEW PROCESS, so it cannot hold the original configuration
    /// object and must rebuild one the snapshot accepts.
    ///
    /// What broke it was [`Console::Fresh`]'s truncation: renaming the
    /// console aside and creating a new file is a *different* attachment,
    /// and restore rejected it with "invalid argument" — the supervisor
    /// then cold-booted and the suspended session was lost.
    ///
    /// # Errors
    ///
    /// As [`Self::new`].
    pub fn for_restore(launch: &Launch) -> Result<Self, VmError> {
        Self::build(launch, Console::Keep)
    }

    fn build(launch: &Launch, console: Console) -> Result<Self, VmError> {
        for required in [&launch.kernel, &launch.initrd] {
            if !required.exists() {
                return Err(VmError::Missing(required.clone()));
            }
        }
        // The dup'd fd of the network attachment, filled in below if the
        // launch carries one; stored on the Guest at the end.
        #[cfg(unix)]
        let mut _network_fd: Option<std::os::unix::io::OwnedFd> = None;

        // SAFETY: every call below is an ObjC message send through
        // objc2-virtualization. The arguments are owned Rust values or
        // Retained ObjC objects that outlive the call, and this runs before
        // any VM exists so there is no queue affinity to violate yet.
        unsafe {
            let boot = VZLinuxBootLoader::initWithKernelURL(
                VZLinuxBootLoader::alloc(),
                &url(&launch.kernel),
            );
            boot.setInitialRamdiskURL(Some(&url(&launch.initrd)));
            boot.setCommandLine(&NSString::from_str(&launch.cmdline));

            let config = VZVirtualMachineConfiguration::new();
            config.setBootLoader(Some(&boot));
            config.setCPUCount(launch.cpus as usize);
            config.setMemorySize(launch.memory_mib * 1024 * 1024);

            // The console is FILE-backed, not a pipe. `02` §4 measured that
            // a fresh console pipe breaks restore with VZErrorRestore, and
            // `05` §4.3 that the serial console is the only reliable channel
            // out of a guest — so this is both the log and the diagnostic.
            if let Some(parent) = launch.console_log.parent() {
                let _ = std::fs::create_dir_all(parent);
            }
            // TRUNCATED, not appended — and this is a correctness
            // requirement, not tidiness. A caller decides the guest is up
            // by finding a marker in this file (`02` §6.3, because the VM's
            // own state lies), so an appended log means the NEXT start
            // matches the PREVIOUS boot's marker and reports success
            // immediately.
            //
            // Measured: with `append`, a second `rachna start` returned
            // "started" without waiting, leaving TWO supervisors running
            // against one state file — and `stop` could only tear down the
            // one it knew about.
            //
            // The previous boot's log is not lost silently: it is moved
            // aside, because the most useful console is usually the one
            // from the boot that just failed.
            match console {
                // A cold boot gets a fresh log, so a readiness marker in
                // it is about THIS boot (`02` §6.10).
                Console::Fresh => {
                    if launch.console_log.exists() {
                        let previous = launch.console_log.with_extension("log.previous");
                        let _ = std::fs::rename(&launch.console_log, previous);
                    }
                    let _ = std::fs::File::create(&launch.console_log);
                }
                // A restore must leave it ALONE. Replacing the file is a
                // different attachment, and `02` §4's `VZErrorRestore`
                // follows.
                Console::Keep => {
                    let _ = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&launch.console_log);
                }
            }
            let attachment = VZFileSerialPortAttachment::initWithURL_append_error(
                VZFileSerialPortAttachment::alloc(),
                &url(&launch.console_log),
                true,
            )
            .map_err(|error| VmError::Invalid(error.localizedDescription().to_string()))?;
            let port = VZVirtioConsoleDeviceSerialPortConfiguration::new();
            port.setAttachment(Some(&attachment));
            let ports: Retained<NSArray<VZSerialPortConfiguration>> =
                NSArray::from_retained_slice(&[Retained::into_super(port)]);
            config.setSerialPorts(&ports);

            // Entropy: a guest without it blocks on first use of
            // /dev/random, which looks like a hang rather than a missing
            // device.
            let entropy = VZVirtioEntropyDeviceConfiguration::new();
            let entropies: Retained<NSArray<VZEntropyDeviceConfiguration>> =
                NSArray::from_retained_slice(&[Retained::into_super(entropy)]);
            config.setEntropyDevices(&entropies);

            // The network device, attached to OUR fd when the policy's tier
            // permits network (`03` §1). `VZFileHandleNetworkDeviceAttachment`
            // hands every guest frame to the broker on the other end of the
            // socketpair, which is what makes the allowlist enforceable —
            // `VZNATNetworkDeviceAttachment` would be unmediated and is never
            // used behind a policy that claims one (`02` §9.7).
            //
            // `tier = "none"` attaches NO device: deny-by-default is
            // structural, the guest has no interface at all.
            if let Some(net) = &launch.network {
                // try_clone dups the fd so this module does not take
                // ownership of the caller's copy; the dup is stored on the
                // Guest below and lives as long as the VM.
                let fd = net
                    .guest_fd
                    .try_clone()
                    .map_err(|e| VmError::Invalid(format!("dup network fd: {e}")))?;
                // (Inside the surrounding unsafe block, like every VZ call.)
                let handle = NSFileHandle::initWithFileDescriptor_closeOnDealloc(
                    NSFileHandle::alloc(),
                    fd.as_raw_fd(),
                    false,
                );
                let attachment = VZFileHandleNetworkDeviceAttachment::initWithFileHandle(
                    VZFileHandleNetworkDeviceAttachment::alloc(),
                    &handle,
                );
                let device = VZVirtioNetworkDeviceConfiguration::new();
                device.setAttachment(Some(&attachment));
                let mac = VZMACAddress::initWithString(
                    VZMACAddress::alloc(),
                    &NSString::from_str(crate::net::nat::GUEST_MAC_STR),
                )
                .ok_or_else(|| VmError::Invalid("the broker MAC string is invalid".to_owned()))?;
                device.setMACAddress(&mac);
                let devices: Retained<NSArray<VZNetworkDeviceConfiguration>> =
                    NSArray::from_retained_slice(&[Retained::into_super(device)]);
                config.setNetworkDevices(&devices);
                _network_fd = Some(fd);
            }

            // The agent channel for `rachna exec`: a virtio socket device,
            // attached unconditionally — exec is the control plane, not a
            // network grant, so `tier = "none"` still gets it.
            let socket_cfg = VZVirtioSocketDeviceConfiguration::new();
            let socket_devices: Retained<NSArray<VZSocketDeviceConfiguration>> =
                NSArray::from_retained_slice(&[Retained::into_super(socket_cfg)]);
            config.setSocketDevices(&socket_devices);

            // Disks, in attachment order — the guest addresses these as
            // /dev/vda, /dev/vdb in this order, and `snapshot.rs` records
            // that order because restoring into a swapped configuration
            // would hand the guest its state disk as its closure.
            if !launch.disks.is_empty() {
                let mut attached: Vec<Retained<VZStorageDeviceConfiguration>> = Vec::new();
                for disk in &launch.disks {
                    if !disk.path.exists() {
                        return Err(VmError::Missing(disk.path.clone()));
                    }
                    let image = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
                        VZDiskImageStorageDeviceAttachment::alloc(),
                        &url(&disk.path),
                        disk.read_only,
                    )
                    .map_err(|error| VmError::Invalid(error.localizedDescription().to_string()))?;
                    let block = VZVirtioBlockDeviceConfiguration::initWithAttachment(
                        VZVirtioBlockDeviceConfiguration::alloc(),
                        &image,
                    );
                    attached.push(Retained::into_super(block));
                }
                let devices: Retained<NSArray<VZStorageDeviceConfiguration>> =
                    NSArray::from_retained_slice(&attached);
                config.setStorageDevices(&devices);
            }

            // Directory shares: the workspace, and whatever else the
            // policy grants. VZ shares a host DIRECTORY — no virtiofsd, no
            // socket — which is why `Share` carries a path.
            if !launch.shares.is_empty() {
                let mut devices: Vec<Retained<VZDirectorySharingDeviceConfiguration>> = Vec::new();
                for share in &launch.shares {
                    // WHICH failure, because the fixes are unrelated: an
                    // absent path is a typo, a file is a VZ limitation with
                    // a documented alternative. Both used to report "the
                    // guest image is incomplete … run `rachna doctor`",
                    // which was wrong about the cause and about the action.
                    //
                    // `is_dir` follows symlinks, which is what we want:
                    // `~/.gitconfig` is a symlink into the Nix store on a
                    // home-manager machine, and the question is what it
                    // points AT.
                    if !share.host_path.is_dir() {
                        let why = if share.host_path.exists() {
                            MountProblem::NotADirectory
                        } else {
                            MountProblem::Absent
                        };
                        return Err(VmError::UnusableMount {
                            path: share.host_path.clone(),
                            why,
                        });
                    }
                    // `02` §4.1, measured on the guest side: never mount a
                    // host share over a directory systemd owns. The TAG is
                    // what the guest mounts by, and the guest decides
                    // where — so the host's job is to name it accurately
                    // and not to pick the mount point.
                    // The TAG carries the destination to the guest, because
                    // VZ has no field for one: a share is identified by tag
                    // and the guest decides where to mount it. So the tag is
                    // the whole protocol between the two halves, and
                    // `guest_path` has to be encoded somewhere the guest can
                    // read — `share_map` beside the console does that, since
                    // a tag is limited to 36 characters and a path is not.
                    let tag = NSString::from_str(&share.tag);
                    // The tag must be valid, and VZ is the authority on
                    // what that means rather than us guessing a charset.
                    VZVirtioFileSystemDeviceConfiguration::validateTag_error(&tag).map_err(
                        |error| {
                            VmError::Invalid(format!(
                                "`{}` is not a usable share tag: {}",
                                share.tag,
                                error.localizedDescription()
                            ))
                        },
                    )?;

                    let directory = VZSharedDirectory::initWithURL_readOnly(
                        VZSharedDirectory::alloc(),
                        &url(&share.host_path),
                        share.read_only,
                    );
                    let single = VZSingleDirectoryShare::initWithDirectory(
                        VZSingleDirectoryShare::alloc(),
                        &directory,
                    );
                    let device = VZVirtioFileSystemDeviceConfiguration::initWithTag(
                        VZVirtioFileSystemDeviceConfiguration::alloc(),
                        &tag,
                    );
                    device.setShare(Some(&single));
                    devices.push(Retained::into_super(device));
                }
                let list: Retained<NSArray<VZDirectorySharingDeviceConfiguration>> =
                    NSArray::from_retained_slice(&devices);
                config.setDirectorySharingDevices(&list);
            }

            config
                .validateWithError()
                .map_err(|error| VmError::Invalid(error.localizedDescription().to_string()))?;

            // The SEPARATE gate (`02` §4). Recorded rather than refused: a
            // project that never suspends is still usable, and `00` §3.7
            // wants a missing capability stated rather than silently absent.
            let snapshotable = config.validateSaveRestoreSupportWithError().is_ok();

            // A PRIVATE queue, not the main one. `02` §6.2: the main queue
            // works only from `main`, which makes the backend untestable —
            // `libtest` runs on spawned threads. Every call is dispatched
            // onto this queue instead, which works from anywhere.
            let queue = dispatch2::DispatchQueue::new("sh.rachna.vz", None);
            let vm = VZVirtualMachine::initWithConfiguration_queue(
                VZVirtualMachine::alloc(),
                &config,
                &queue,
            );

            Ok(Self {
                queue,
                vm,
                config,
                snapshotable,
                #[cfg(unix)]
                _network_fd,
                agent: Arc::new(Mutex::new(None)),
                shell: Arc::new(Mutex::new(None)),
                _agent_connection: None,
                _shell_connection: None,
                _proxy_listener: None,
                _proxy_delegate: None,
            })
        }
    }

    /// Whether this configuration can be suspended to disk.
    ///
    /// `02` §4's separate gate, answered at config time.
    #[must_use]
    pub const fn can_snapshot(&self) -> bool {
        self.snapshotable
    }

    /// Connects to the guest agent on [`AGENT_VSOCK_PORT`] and stores the
    /// connection for [`Self::agent_fd`].
    ///
    /// # Errors
    ///
    /// [`VmError::Invalid`] when the guest does not answer — which is what
    /// an image without `rachna-agent` looks like, so the message says
    /// that rather than reporting a bare timeout.
    pub fn connect_agent(&mut self) -> Result<(), VmError> {
        let (connection, fd) = self.connect_port(AGENT_VSOCK_PORT)?;
        self._agent_connection = Some(connection);
        if let Ok(mut slot) = self.agent.lock() {
            *slot = Some(fd);
        }
        Ok(())
    }

    /// One vsock connection to `port` in the guest, kept as a bare fd —
    /// the port-forwarding path: each accepted host connection gets its
    /// own stream to `FORWARD_VSOCK_BASE + guest_port`.
    ///
    /// Single attempt, no retry: the forward listeners start only after
    /// the agent channel is up, so the guest is booted and a refusal is a
    /// real refusal (the guest agent has no forwarder for that port),
    /// which the caller reports rather than retrying forever.
    ///
    /// # Errors
    ///
    /// [`VmError`] when the guest does not answer on that port.
    pub fn connect_vsock(&self, port: u32) -> Result<std::os::unix::io::OwnedFd, VmError> {
        self.try_connect_port(port).map(|(_connection, fd)| fd)
    }

    /// Connects to the guest's interactive shell on [`SHELL_VSOCK_PORT`].
    ///
    /// # Errors
    ///
    /// Same as [`Self::connect_agent`]: [`VmError::Invalid`] when the guest
    /// does not answer, which is what an image without the shell listener
    /// looks like.
    pub fn connect_shell(&mut self) -> Result<(), VmError> {
        let (connection, fd) = self.connect_port(SHELL_VSOCK_PORT)?;
        self._shell_connection = Some(connection);
        if let Ok(mut slot) = self.shell.lock() {
            *slot = Some(fd);
        }
        Ok(())
    }

    /// A connector for the api server's shell relay: a fresh shell-fd dup
    /// per call.
    #[must_use]
    pub fn shell_connector(
        &self,
    ) -> std::sync::Arc<dyn Fn() -> Option<std::os::unix::io::OwnedFd> + Send + Sync> {
        let slot = self.shell.clone();
        std::sync::Arc::new(move || slot.lock().ok()?.as_ref()?.try_clone().ok())
    }

    /// Connects to a vsock port in the guest, retrying while the guest is
    /// still booting: the VM reports Running before its init has started
    /// the listener, so a refused connect on the first attempt is
    /// indistinguishable from a missing one. 30s covers a cold boot.
    fn connect_port(
        &self,
        port: u32,
    ) -> Result<
        (
            Retained<VZVirtioSocketConnection>,
            std::os::unix::io::OwnedFd,
        ),
        VmError,
    > {
        let deadline = std::time::Instant::now() + Duration::from_secs(30);
        let mut last = None;
        while std::time::Instant::now() < deadline {
            match self.try_connect_port(port) {
                Ok(pair) => return Ok(pair),
                Err(error) => {
                    last = Some(error);
                    std::thread::sleep(Duration::from_millis(500));
                }
            }
        }
        Err(last.unwrap_or(VmError::Invalid(format!(
            "the guest did not answer on vsock port {port}"
        ))))
    }

    /// One connect attempt to a vsock port in the guest.
    fn try_connect_port(
        &self,
        port: u32,
    ) -> Result<
        (
            Retained<VZVirtioSocketConnection>,
            std::os::unix::io::OwnedFd,
        ),
        VmError,
    > {
        // The completion carries a `Retained` (not Send) plus the dup'd fd;
        // only the raw pointer and the fd cross the channel, and the
        // connection is rebuilt with `from_raw` on this thread, where it is
        // stored — the retain in the block balances that from_raw.
        let (tx, rx) = std::sync::mpsc::channel::<(usize, i32)>();
        self.on_queue(move |vm| {
            // The completion block needs its own sender; the failure paths
            // below (no device, downcast miss) use the original.
            let block_tx = tx.clone();
            let block = block2::RcBlock::new(
                move |conn: *mut VZVirtioSocketConnection, err: *mut NSError| {
                    if conn.is_null() || !err.is_null() {
                        let _ = block_tx.send((0, -1));
                        return;
                    }
                    // SAFETY: `conn` is a live object the framework handed the
                    // completion; into_raw keeps that retain alive across the
                    // channel, and the fd is dup'd so it survives even if the
                    // connection object is released.
                    let raw_fd = unsafe { conn.as_ref().map(|c| c.fileDescriptor()) };
                    let Some(raw_fd) = raw_fd else {
                        let _ = block_tx.send((0, -1));
                        return;
                    };
                    let dup = unsafe { libc::dup(raw_fd) };
                    // SAFETY: `conn` is a live object the framework handed the
                    // completion; retain + into_raw moves that retain across
                    // the channel as a plain pointer.
                    let Some(connection) = (unsafe { Retained::retain(conn) }) else {
                        let _ = block_tx.send((0, -1));
                        return;
                    };
                    let ptr = Retained::into_raw(connection);
                    let _ = block_tx.send((ptr as usize, dup));
                },
            );
            // SAFETY: on the VM queue (`02` §6.2). The configuration attaches
            // the device; the live VZVirtioSocketDevice is fetched from the
            // running VM because VZVirtioSocketDeviceConfiguration has no
            // socketDevice property in this binding — KVC setValue:forKey:
            // throws NSUndefinedKeyException for it, and Rust cannot catch
            // foreign exceptions, so the config object is left plain.
            let devices = unsafe { vm.socketDevices() };
            let Some(device) = devices.firstObject() else {
                let _ = tx.send((0, -1));
                return;
            };
            // The only socket device this configuration attaches is the
            // virtio one, so the downcast cannot fail; a failure still
            // reports "no answer" rather than panicking.
            let Ok(device) = Retained::<VZSocketDevice>::downcast::<VZVirtioSocketDevice>(device)
            else {
                let _ = tx.send((0, -1));
                return;
            };
            // SAFETY: as above; the framework copies the block.
            unsafe {
                device.connectToPort_completionHandler(port, &block);
            }
        });
        // Wait OUTSIDE on_queue: the completion is delivered on the VM's own
        // queue, so blocking that queue here would deadlock it against
        // itself.
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok((ptr, dup)) if ptr != 0 && dup >= 0 => {
                // SAFETY: the block retained the connection and handed the
                // pointer over exactly once; rebuilding it here transfers
                // that retain to the main thread, where it is stored so the
                // fd the slot above dups stays owned.
                let Some(connection) =
                    (unsafe { Retained::from_raw(ptr as *mut VZVirtioSocketConnection) })
                else {
                    return Err(VmError::Invalid(
                        "the guest vsock connection could not be recovered".to_owned(),
                    ));
                };
                // SAFETY: the block dup'd a live fd and handed it over exactly
                // once; the raw fd is now owned here.
                let fd = unsafe { std::os::unix::io::OwnedFd::from_raw_fd(dup) };
                Ok((connection, fd))
            }
            Ok(_) | Err(_) => Err(VmError::Invalid(format!(
                "the guest did not answer on vsock port {port} — the image may \
                 not expose it yet"
            ))),
        }
    }

    /// Attaches the host-side CONNECT-proxy listener on vsock port
    /// [`crate::proxy::PROXY_VSOCK_PORT`].
    ///
    /// Proxy mode (rootless allowlist): the guest has NO network device, so
    /// this listener is its only route out, and every accepted connection
    /// is answered by [`crate::proxy::serve`], which enforces the policy
    /// per CONNECT. Call before [`Self::start`] so a guest that connects
    /// during boot is never refused for a missing listener.
    ///
    /// # Errors
    ///
    /// [`VmError::Invalid`] when the VM has no virtio socket device.
    pub fn attach_proxy_listener(&mut self, policy: &crate::decide::Policy) -> Result<(), VmError> {
        // iron-proxy is the enforcement data path in proxy mode; the policy is
        // RENDERED into its config, so rachna.nix stays the single authority.
        // A missing binary is a missing capability: refuse to start rather
        // than silently downgrade to a weaker path (`01` §3b).
        let gateway = crate::ironproxy::spawn_gateway(policy)
            .map_err(|e| VmError::Invalid(format!("{e}; refusing to start without it")))?;
        // `on_queue` requires its return to be Send, and `Retained` is not —
        // so, as in `try_connect_port`, only raw pointers cross the queue and
        // the objects are rebuilt here, on the thread that stores them. Each
        // pointer was produced by `into_raw`, which transfers the +1 retain.
        let attached = self.on_queue(move |vm| -> Result<(usize, usize), VmError> {
            // SAFETY: on the VM queue (`02` §6.2), as try_connect_port.
            let devices = unsafe { vm.socketDevices() };
            let Some(device) = devices.firstObject() else {
                return Err(VmError::Invalid("the VM has no socket device".to_owned()));
            };
            // The only socket device this configuration attaches is the
            // virtio one; a failure reports rather than panics.
            let Ok(device) = Retained::<VZSocketDevice>::downcast::<VZVirtioSocketDevice>(device)
            else {
                return Err(VmError::Invalid(
                    "the socket device is not a virtio one".to_owned(),
                ));
            };
            // SAFETY: plain `new` on a fresh listener object.
            let listener = unsafe { VZVirtioSocketListener::new() };
            let delegate = ProxyListenerDelegate::new(gateway);
            // SAFETY: setDelegate is a WEAK reference, so the delegate
            // must outlive the listener — both are stored on the Guest
            // below, delegate included.
            unsafe { listener.setDelegate(Some(ProtocolObject::from_ref(&*delegate))) };
            // SAFETY: on the VM queue; the port is host-chosen (`01` §2.5).
            unsafe { device.setSocketListener_forPort(&listener, crate::proxy::PROXY_VSOCK_PORT) };
            Ok((
                Retained::into_raw(listener) as usize,
                Retained::into_raw(delegate) as usize,
            ))
        });
        match attached {
            // SAFETY: each pointer came from `into_raw` above and is consumed
            // exactly once here; the retains keep the objects alive while
            // stored on the Guest.
            Ok((listener_ptr, delegate_ptr)) => {
                let listener =
                    unsafe { Retained::<VZVirtioSocketListener>::from_raw(listener_ptr as *mut _) };
                let delegate =
                    unsafe { Retained::<ProxyListenerDelegate>::from_raw(delegate_ptr as *mut _) };
                match (listener, delegate) {
                    (Some(listener), Some(delegate)) => {
                        self._proxy_listener = Some(listener);
                        self._proxy_delegate = Some(delegate);
                        Ok(())
                    }
                    _ => Err(VmError::Invalid(
                        "the proxy listener could not be recovered".to_owned(),
                    )),
                }
            }
            Err(error) => Err(error),
        }
    }

    /// A dup of the agent connection's fd, for one `rachna exec` session.
    ///
    /// `None` when [`Self::connect_agent`] has not succeeded — callers
    /// report that as "the guest agent is not connected", not as a crash.
    #[must_use]
    pub fn agent_fd(&self) -> Option<std::os::unix::io::OwnedFd> {
        let slot = self.agent.lock().ok()?;
        slot.as_ref()?.try_clone().ok()
    }

    /// A connector for the api server: a fresh agent-fd dup per call.
    #[must_use]
    pub fn agent_connector(
        &self,
    ) -> std::sync::Arc<dyn Fn() -> Option<std::os::unix::io::OwnedFd> + Send + Sync> {
        let slot = self.agent.clone();
        std::sync::Arc::new(move || slot.lock().ok()?.as_ref()?.try_clone().ok())
    }

    /// Where the guest is now.
    #[must_use]
    pub fn state(&self) -> VmState {
        // ON THE QUEUE, like every other call. `state` is a property read
        // and VZ still documents queue affinity for it; reading it from
        // another thread is the same violation as calling `start` there.
        let raw = self.on_queue(|vm| {
            // SAFETY: dispatched onto the VM's own queue.
            unsafe { vm.state() }
        });
        match raw {
            VZVirtualMachineState::Stopped => VmState::Stopped,
            VZVirtualMachineState::Running => VmState::Running,
            VZVirtualMachineState::Paused => VmState::Paused,
            VZVirtualMachineState::Error => VmState::Failed,
            _ => VmState::Transitioning,
        }
    }

    /// Boots the guest and waits for the framework to confirm it.
    ///
    /// # Errors
    ///
    /// [`VmError::StartFailed`] with the framework's own message, or
    /// [`VmError::StartTimedOut`] if it never answers.
    pub fn start(&self) -> Result<(), VmError> {
        let outcome = self.await_completion(|vm, handler| {
            // SAFETY: on the main queue, which is the queue the VM was
            // created with (`02` §6.2).
            unsafe { vm.startWithCompletionHandler(handler) }
        })?;
        outcome.map_err(VmError::StartFailed)
    }

    /// Stops the guest, discarding its running state.
    ///
    /// # Errors
    ///
    /// [`VmError::StartFailed`] carrying the framework's message — the
    /// variant is shared because a failed stop and a failed start are the
    /// same shape of problem for a caller.
    pub fn stop(&self) -> Result<(), VmError> {
        if self.state() == VmState::Stopped {
            return Ok(());
        }
        let outcome = self.await_completion(|vm, handler| {
            // SAFETY: as `start`.
            unsafe { vm.stopWithCompletionHandler(handler) }
        })?;
        outcome.map_err(VmError::StartFailed)
    }

    /// Asks the guest to shut itself down, and waits for it to stop.
    ///
    /// **Not [`Self::stop`]**, and the difference cost a corrupted
    /// filesystem to find. `stop` is documented by Apple as *"a destructive
    /// operation … without giving the guest a chance to stop cleanly"* — so
    /// a `rachna stop` built on it killed the guest with its state volume
    /// unflushed, and the next boot mounted a filesystem reporting
    /// `EXT4-fs error … deleted inode referenced`. The data was on the
    /// disk; the metadata describing it was not.
    ///
    /// This sends the guest the equivalent of a power button press, so its
    /// init unmounts and syncs. Falls back to a destructive stop when the
    /// guest does not respond — a guest that ignores shutdown must not
    /// leave `rachna stop` hanging forever.
    ///
    /// # Errors
    ///
    /// [`VmError::StartFailed`] if neither path could stop the guest.
    pub fn shutdown(&self, grace: Duration) -> Result<(), VmError> {
        if self.state() == VmState::Stopped {
            return Ok(());
        }

        // PAUSE FIRST, and this order is the whole fix. Pausing stops the
        // vCPUs with memory and devices intact, which drains the
        // virtio-blk queue — the writes the guest has already issued reach
        // the image before the VM goes away.
        //
        // The previous version asked the guest first and paused only after
        // the grace period expired. That looked more polite and was worse:
        // a busybox `sh` acting as init never acts on VZ's ACPI event (a
        // `trap` fires only after the current command returns, and the
        // loop sits in `sleep`), so every stop burned the full grace
        // waiting for an answer that never came — and `run::stop`'s own
        // budget expired meanwhile and signalled the supervisor dead,
        // mid-flush. Measured: the state volume came back unformatted on
        // the next boot, and Postgres ran `initdb` again.
        //
        // Best-effort: a guest that cannot be paused still has to be
        // stopped, and refusing to stop it would leave it running.
        let paused = self.pause().is_ok();

        // Then ask, for the guests that DO listen — a NixOS guest with
        // systemd will unmount properly, which is strictly better than
        // relying on a drained queue. Only from a non-paused state, since
        // `canRequestStop` is false while paused.
        if !paused {
            let requested = self.on_queue(|vm| {
                // SAFETY: on the VM's own queue.
                unsafe {
                    if vm.canRequestStop() {
                        vm.requestStopWithError().is_ok()
                    } else {
                        false
                    }
                }
            });
            if requested {
                let deadline = Instant::now() + grace;
                while Instant::now() < deadline {
                    if self.state() == VmState::Stopped {
                        return Ok(());
                    }
                    std::thread::sleep(POLL);
                }
            }
        }

        self.stop()
    }

    /// Pauses the guest: vCPUs stop, memory is retained.
    ///
    /// # Errors
    ///
    /// The framework's message if it refuses.
    pub fn pause(&self) -> Result<(), VmError> {
        let outcome = self.await_completion(|vm, handler| {
            // SAFETY: as `start`.
            unsafe { vm.pauseWithCompletionHandler(handler) }
        })?;
        outcome.map_err(VmError::StartFailed)
    }

    /// Resumes a paused guest.
    ///
    /// # Errors
    ///
    /// The framework's message if it refuses.
    pub fn resume(&self) -> Result<(), VmError> {
        let outcome = self.await_completion(|vm, handler| {
            // SAFETY: as `start`.
            unsafe { vm.resumeWithCompletionHandler(handler) }
        })?;
        outcome.map_err(VmError::StartFailed)
    }

    /// Writes the guest's memory to `path`. The guest must be **paused**.
    ///
    /// `02` §4: the VM must be `Paused` before saving, which is why
    /// `suspend` is compound (pause → save → stop) and needs a
    /// transitioning state.
    ///
    /// # Errors
    ///
    /// [`VmError::SnapshotUnsupported`] if this configuration was never
    /// savable, or [`VmError::SaveRestore`] if the write failed.
    pub fn save(&self, path: &Path) -> Result<(), VmError> {
        if !self.snapshotable {
            return Err(VmError::SnapshotUnsupported(
                "validateSaveRestoreSupport refused this device set".to_owned(),
            ));
        }
        if self.state() != VmState::Paused {
            return Err(VmError::SaveRestore(format!(
                "the guest must be paused before saving, and it is {:?}",
                self.state()
            )));
        }
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|error| VmError::SaveRestore(error.to_string()))?;
        }
        let target = url(path);
        let outcome = self.await_completion(|vm, handler| {
            // SAFETY: as `start`; `target` outlives the call.
            unsafe { vm.saveMachineStateToURL_completionHandler(&target, handler) }
        })?;
        outcome.map_err(VmError::SaveRestore)
    }

    /// Restores memory from `path`, landing **paused** (`02` §4).
    ///
    /// # Errors
    ///
    /// [`VmError::Missing`] if there is no snapshot there, or
    /// [`VmError::SaveRestore`] with the framework's message — which `02`
    /// §4 notes a macOS update can cause, and which a caller must treat as
    /// "fall back to a cold boot, loudly" rather than as a broken install.
    pub fn restore(&self, path: &Path) -> Result<(), VmError> {
        if !path.exists() {
            return Err(VmError::Missing(path.to_path_buf()));
        }
        // The SAME config object, held since construction. `02` §4 measured
        // that an equivalent rebuilt config fails with VZErrorRestore.
        let _ = &self.config;
        let source = url(path);
        let outcome = self.await_completion(|vm, handler| {
            // SAFETY: as `start`.
            unsafe { vm.restoreMachineStateFromURL_completionHandler(&source, handler) }
        })?;
        outcome.map_err(VmError::SaveRestore)
    }

    /// Waits until the guest writes `marker` to its console, or the
    /// deadline passes.
    ///
    /// **The console, not the VM's state.** `02` §6.3 measured a VM
    /// reporting `Running` while the guest had produced nothing — so the
    /// only honest evidence a guest is alive is output the *guest* wrote.
    ///
    /// Returns whether the marker appeared.
    pub fn wait_for_console(&self, log: &Path, marker: &str, within: Duration) -> bool {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if std::fs::read_to_string(log)
                .unwrap_or_default()
                .contains(marker)
            {
                return true;
            }
            if self.state() == VmState::Failed {
                return false;
            }
            // A plain sleep. The dispatch queue runs the VM on its own
            // thread (`02` §6, measurement 3), so this thread has nothing
            // to pump and sleeping starves nobody.
            std::thread::sleep(POLL);
        }
        false
    }

    /// Runs `work` on the VM's queue and returns its value.
    ///
    /// Synchronous, because every caller needs the answer before
    /// proceeding, and `exec_sync` is what makes "on the queue" true rather
    /// than hoped for.
    fn on_queue<T, F>(&self, work: F) -> T
    where
        F: FnOnce(&VZVirtualMachine) -> T + Send,
        T: Send,
    {
        // The VM pointer crosses into the closure as an address because
        // `Retained` is not `Send`. That is sound here and nowhere else:
        // `exec_sync` blocks this thread until the closure finishes, so
        // `self.vm` provably outlives the borrow, and the closure runs on
        // the queue the VM belongs to.
        let address = Retained::as_ptr(&self.vm) as usize;
        let mut slot = None;
        self.queue.exec_sync(|| {
            // SAFETY: `address` came from `self.vm` immediately above, and
            // `exec_sync` guarantees this runs before that borrow ends.
            let vm: &VZVirtualMachine = unsafe { &*(address as *const VZVirtualMachine) };
            slot = Some(work(vm));
        });
        // `expect` here would be a panic in the module that drives the VM,
        // which `Cargo.toml` warns against for exactly this code. The
        // closure cannot have been skipped — `exec_sync` is synchronous by
        // definition — so there is nothing to recover FROM; the honest move
        // is to make that unrepresentable rather than assert it at runtime.
        match slot {
            Some(value) => value,
            // Unreachable without `exec_sync` breaking its own contract.
            // Expressed as a loop on the queue rather than a panic so a
            // broken contract degrades into a visible hang in the backend
            // instead of unwinding across the ObjC boundary, which is
            // undefined behaviour.
            None => Self::exec_sync_broke_its_contract(),
        }
    }

    /// `exec_sync` returned without running its closure.
    ///
    /// Not reachable: `exec_sync` is synchronous by contract. It is a
    /// function rather than a `panic!` because unwinding across the
    /// Objective-C boundary is undefined behaviour, so a hang that shows up
    /// in a backtrace is strictly better than a panic that corrupts the
    /// process — and `Cargo.toml` warns on `panic` in this crate for the
    /// same reason.
    fn exec_sync_broke_its_contract() -> ! {
        loop {
            std::thread::sleep(Duration::from_secs(1));
        }
    }

    /// Issues a completion-handler call on the queue and waits for it.
    ///
    /// The shared shape of every lifecycle operation: VZ answers through a
    /// block, so the call is dispatched onto the queue and this thread
    /// waits on a condvar the block signals. Written once so `start`,
    /// `stop`, `pause`, `resume`, `save` and `restore` cannot each get the
    /// queue affinity subtly wrong — which is a silent crash, not a bug
    /// report (`02` §6).
    fn await_completion<F>(&self, issue: F) -> Result<Result<(), String>, VmError>
    where
        F: FnOnce(&VZVirtualMachine, &block2::DynBlock<dyn Fn(*mut NSError)>) + Send,
    {
        let done: Completion = Arc::new((Mutex::new(None), Condvar::new()));

        let signal = Arc::clone(&done);
        self.on_queue(move |vm| {
            let handler = block2::RcBlock::new(move |error: *mut NSError| {
                let outcome = if error.is_null() {
                    Ok(())
                } else {
                    Err(describe(error))
                };
                let (lock, waiters) = &*signal;
                if let Ok(mut slot) = lock.lock() {
                    *slot = Some(outcome);
                }
                waiters.notify_all();
            });
            issue(vm, &handler);
        });

        let (lock, waiters) = &*done;
        let mut slot = lock.lock().map_err(|_| VmError::StartTimedOut)?;
        let deadline = Instant::now() + OPERATION_TIMEOUT;
        while slot.is_none() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            let (next, timed_out) = waiters
                .wait_timeout(slot, left)
                .map_err(|_| VmError::StartTimedOut)?;
            slot = next;
            if timed_out.timed_out() && slot.is_none() {
                break;
            }
        }
        slot.take().ok_or(VmError::StartTimedOut)
    }
}

/// Probes whether host-mediated networking can be set up on this host: a
/// socketpair for the guest side and a BPF device for the WAN side.
/// `02` §7 measured both needing no privileges on macOS.
#[cfg(target_os = "macos")]
pub fn probe_network() -> Result<(), String> {
    std::os::unix::net::UnixDatagram::pair().map_err(|e| format!("socketpair: {e}"))?;
    bpf_open().map_err(|e| {
        format!(
            "no usable /dev/bpf device ({e}); they are root-only on this \
             host, and the broker's WAN side needs one on en0"
        )
    })?;
    Ok(())
}

/// Opens any `/dev/bpfN`.
///
/// `02` §7 measured the devices as mode 0666 and needing no privileges —
/// that was wrong on a current macOS: they are `crw------- root:wheel` here,
/// so opening one needs root. Recorded so the next reader does not trust
/// the old number (`00` §7's correction pattern).
#[cfg(target_os = "macos")]
fn bpf_open() -> std::io::Result<std::fs::File> {
    (0..256)
        .find_map(|i| {
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(format!("/dev/bpf{i}"))
                .ok()
        })
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "no /dev/bpf device"))
}

/// Opens the WAN side of the network broker: a BPF fd bound to `interface`.
///
/// All BPF ioctls in the crate live here — this is the one module
/// `tests/unsafe_containment.rs` permits to lift the `unsafe_code` deny —
/// because rustix deliberately does not wrap BPF device ioctls and std has
/// no safe path to one (`Cargo.toml` records the `libc` choice).
#[cfg(target_os = "macos")]
pub fn bpf_wan(interface: &str) -> std::io::Result<std::fs::File> {
    use std::os::unix::io::AsRawFd;
    let file = bpf_open()?;
    let fd = file.as_raw_fd();
    // SAFETY: `fd` is a valid, open BPF device, and these are the standard
    // BPF setup ioctls (`02` §7), each checked for -1. `ifr_name` is a fixed
    // 16-byte field and the name is length-checked before the copy.
    unsafe {
        let mut ifr: libc::ifreq = std::mem::zeroed();
        let name = std::ffi::CString::new(interface).map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad interface name")
        })?;
        let bytes = name.as_bytes_with_nul();
        if bytes.len() > ifr.ifr_name.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "interface name too long",
            ));
        }
        ifr.ifr_name
            .as_mut_ptr()
            .copy_from_nonoverlapping(bytes.as_ptr().cast::<libc::c_char>(), bytes.len());
        if libc::ioctl(fd, libc::BIOCSETIF, &mut ifr) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let one: libc::c_int = 1;
        if libc::ioctl(fd, libc::BIOCSHDRCMPLT, &one) < 0 {
            return Err(std::io::Error::last_os_error());
        }
        if libc::ioctl(fd, libc::BIOCIMMEDIATE, &one) < 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_error_names_something_a_user_can_act_on() {
        let cases = [
            VmError::Invalid("bad cpu count".to_owned()),
            VmError::StartFailed("no entitlement".to_owned()),
            VmError::StartTimedOut,
            VmError::Missing(std::path::PathBuf::from("/no/kernel")),
            VmError::UnusableMount {
                path: std::path::PathBuf::from("/Users/you/.gitconfig"),
                why: MountProblem::NotADirectory,
            },
            VmError::UnusableMount {
                path: std::path::PathBuf::from("/Users/you/typo"),
                why: MountProblem::Absent,
            },
            VmError::SaveRestore("invalidated by a macOS update".to_owned()),
            VmError::SnapshotUnsupported("device set".to_owned()),
        ];
        for case in &cases {
            let text = case.to_string();
            assert!(text.len() > 25, "{case:?} says too little: {text}");
            assert!(
                text.chars().next().is_some_and(char::is_lowercase),
                "{case:?} should read as a sentence fragment: {text}"
            );
        }
    }

    #[test]
    fn a_bad_mount_blames_the_config_rather_than_the_guest_image() {
        // MEASURED DEFECT. `filesystem.mounts` with `source = "~/.gitconfig"`
        // — the shape the README documented — reported
        //
        //   the guest image is incomplete: /Users/you/.gitconfig is missing.
        //     Run `rachna doctor` to re-fetch it
        //
        // and every clause of that is wrong: the file EXISTS, the guest image
        // is fine, and `rachna doctor` cannot fix a `rachna.nix` entry. One
        // `VmError::Missing` variant was serving two unrelated causes, so its
        // message had to pick one and picked the other.
        let file = VmError::UnusableMount {
            path: std::path::PathBuf::from("/Users/you/.gitconfig"),
            why: MountProblem::NotADirectory,
        };
        let text = file.to_string();
        assert!(text.contains("filesystem.mounts"), "{text}");
        assert!(text.contains("/Users/you/.gitconfig"), "{text}");
        // Does NOT send the user to the wrong tool, or blame the install.
        assert!(!text.contains("rachna doctor"), "{text}");
        assert!(!text.contains("guest image"), "{text}");
        // `00` §3.3: names the ACTION. A refusal with no alternative leaves
        // a user who wanted their git identity in the guest stuck, and the
        // tempting workaround — sharing the parent — would silently widen
        // `~/.gitconfig` to `~`.
        assert!(
            text.contains("~/.config/git"),
            "the message must offer the directory that works: {text}"
        );
        assert!(text.contains("never a single file"), "{text}");

        // The other cause keeps its own advice.
        let absent = VmError::UnusableMount {
            path: std::path::PathBuf::from("/Users/you/typo"),
            why: MountProblem::Absent,
        };
        let text = absent.to_string();
        assert!(text.contains("no such path"), "{text}");
        assert!(text.contains("Check the spelling"), "{text}");
        assert!(
            !text.contains("never a single file"),
            "an absent path is not a file-vs-directory problem: {text}"
        );
    }

    #[test]
    fn the_guest_image_error_points_at_a_command_that_works() {
        // The OTHER half of the split: a genuinely incomplete install needs
        // re-fetching. The advice must name something that WORKS — `rachna
        // doctor` is not built (exits 70), and an offered command that fails
        // spends the user's trust — so it points at the script that builds
        // the image, same as BootError::NoImage.
        let text = VmError::Missing(std::path::PathBuf::from("/no/kernel")).to_string();
        assert!(text.contains("guest image is incomplete"), "{text}");
        assert!(text.contains("ci/build-guest.sh"), "{text}");
        assert!(!text.contains("rachna doctor"), "{text}");
        // The run of stray spaces that was in the literal.
        assert!(
            !text.contains("  "),
            "double spaces in the message: {text:?}"
        );
    }

    #[test]
    fn an_unsnapshotable_config_says_what_still_works() {
        // `00` §3.7: a missing capability must be stated, not silently
        // absent — and the message has to leave the user somewhere to go.
        let message = VmError::SnapshotUnsupported("no".to_owned()).to_string();
        assert!(message.contains("rachna stop"), "{message}");
        assert!(message.contains("loses the running state"), "{message}");
    }

    #[test]
    fn a_timeout_says_the_framework_was_silent() {
        // The distinction that matters when debugging: a refusal carries
        // Apple's message, a timeout means there was none.
        let message = VmError::StartTimedOut.to_string();
        assert!(message.contains("never reported why"), "{message}");
        assert!(
            message.contains(&OPERATION_TIMEOUT.as_secs().to_string()),
            "a timeout should say how long it waited: {message}"
        );
    }

    #[test]
    fn a_missing_kernel_is_refused_before_the_framework_sees_it() {
        // VZ throws an EXCEPTION for a missing kernel rather than returning
        // an error, and an exception here is a crash with no diagnostic
        // (`02` §4's entitlement row is the same class of problem). So the
        // check has to happen on our side of the boundary.
        let launch = Launch {
            kernel: std::path::PathBuf::from("/definitely/not/here/Image"),
            initrd: std::path::PathBuf::from("/definitely/not/here/initrd"),
            cmdline: "console=hvc0".to_owned(),
            memory_mib: 512,
            cpus: 1,
            disks: Vec::new(),
            shares: Vec::new(),
            console_log: std::path::PathBuf::from("/tmp/rachna-test-console.log"),
            api_socket: std::path::PathBuf::from("/tmp/rachna-test-api.sock"),
            snapshot_dir: None,
            network: None,
            proxy: false,
            vsock_uds: None,
        };
        match Guest::new(&launch) {
            Err(VmError::Missing(path)) => {
                assert!(path.to_string_lossy().contains("Image"), "{path:?}");
            }
            other => panic!("a missing kernel was not refused: {other:?}"),
        }
    }
}
