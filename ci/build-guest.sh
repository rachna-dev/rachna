#!/usr/bin/env bash
# Builds a guest root image with Node and Postgres.
#
# ARCH is a parameter: `aarch64` for Apple Silicon and ARM Linux hosts,
# `x86_64` for Intel Linux. Pass it as $2 or set GUEST_ARCH; it defaults to
# this machine's. The whole script was aarch64-only, which made "publish an
# image users can download" impossible for half the hosts that can run one.
#
# WHY THIS EXISTS, and what it is not: `guest/flake.nix` is the real guest,
# and it needs 240 derivations BUILT for aarch64-linux (02 §6.9) — which an
# aarch64-darwin host with no Linux builder cannot do. This assembles an
# equivalent root by SUBSTITUTION only: every package is fetched prebuilt
# and signed from cache.nixos.org, so 21 §2.1a's integrity chain holds.
#
# Use it to run a real guest on a Mac today. Prefer the flake wherever a
# Linux builder exists.
set -euo pipefail

# Must match `layout::GUEST_VERSION`: `08` §4.1.1 names the guest by
# version AND arch so an upgrade cannot overwrite an image that existing
# snapshots still reference.
GUEST_VERSION="${GUEST_VERSION:-26.11-3181085}"
# The guest's architecture. `uname -m` on this host by default, since the
# common case is building for the machine you are on.
case "${2:-${GUEST_ARCH:-$(uname -m)}}" in
  arm64|aarch64) ARCH=aarch64 ;;
  x86_64|amd64)  ARCH=x86_64 ;;
  *) echo "unsupported guest arch: ${2:-$(uname -m)}" >&2; exit 1 ;;
esac
NIX_SYSTEM="$ARCH-linux"
# The default output directory is the shared base image that
# `Image::find` loads — there is exactly one image kind now: the stand-in
# with nix baked in. Packages declared in `rachna.nix` are installed INSIDE
# the guest at boot, so no per-project image is ever built host-side.
# here: a second implementation of the same hash is how the host and the
# build would disagree about which image is which.
#
# Defined HERE rather than beside `RACHNA_PACKAGES` below, because `OUT`
# reads it on the next line — the first version set it afterwards, where
# the assignment was dead and the default path silently never carried a key.
RACHNA_CLOSURE_KEY="${RACHNA_CLOSURE_KEY:-}"

if [ -n "$RACHNA_CLOSURE_KEY" ]; then
  OUT="${1:-$HOME/.rachna/guests/$GUEST_VERSION-$ARCH-$RACHNA_CLOSURE_KEY}"
else
  OUT="${1:-$HOME/.rachna/guests/$GUEST_VERSION-$ARCH}"
fi
PINNED="nixpkgs/3181085bfd08663b6b9e60bc7a8395c2aaa741bd"
# Node comes from a different pin DELIBERATELY: at the pinned rev, nodejs_22
# needs building and nodejs_20 fails an end-of-life assertion (02 §6.9).
NODE_PIN="nixpkgs/nixos-25.05"

# THE PROJECT'S PACKAGES, from `rachna.nix`.
#
# `ExecSpec` (`src/exec.rs`) parses `environment.packages` into a list of
# nixpkgs attribute names, and this is where that list becomes files in an
# image. Before this existed the image had Node and Postgres baked in with
# their store paths substituted into the init as `@NODE@`/`@POSTGRES@` —
# so every project booted with someone else's dependencies, and a project
# needing anything else could not say so. `00-PRODUCT.md` §1 promises an
# isolated Linux computer that `rachna.nix` configures, which a fixed
# package set is not.
#
# Space-separated attribute names, e.g. `RACHNA_PACKAGES="ripgrep fd jq"`.
# Each is fetched for the GUEST's system and symlinked into `/opt/packages`,
# with its `bin` added to the guest's PATH.
#
# EMPTY BY DEFAULT. There is no default package set, and that is the point.
#
# This used to default to `nodejs_22 postgresql_16` so an unparameterised
# build produced the image the demo init expected. The consequence was that
# EVERY project shipped Node and Postgres whether or not it asked: a project
# declaring `jq` and `ripgrep` booted with a Postgres server and a Node
# todos app running beside it, which is someone else's dependencies in your
# environment.
#
# `19` §4.5's property is that an empty `rachna.nix` is valid, and `00` §1's
# promise is an isolated computer that YOUR config describes. Both mean the
# default is nothing.
#
# The demo still exists and is now opt-in: `RACHNA_DEMO=1` adds the packages
# it needs and runs it.
RACHNA_PACKAGES="${RACHNA_PACKAGES-${3-}}"

# The shipped demo — a Node todos app on Postgres — which `16` §1 measured
# the lifecycle against. Worth keeping, because "a real service stack
# survives suspend and restore" is a claim that needs something real to
# demonstrate it. Worth keeping OPTIONAL, because it is a demo.
RACHNA_DEMO="${RACHNA_DEMO:-}"
if [ -n "$RACHNA_DEMO" ]; then
  RACHNA_PACKAGES="$RACHNA_PACKAGES nodejs_22 postgresql_16"
fi

# AN OPTIONAL EXTRA CLOSURE (demo/manual use). Rachna itself never sets
# this: `environment.packages` are installed INSIDE the guest at boot.
# Given a store path here, its whole closure is copied into the image and
# its `bin` goes on the guest's PATH.
#
# A PATH rather than a package list, because the host has already done the
# evaluation: `19` §3 forbids the guest fetching anything, and re-deriving
# the closure here would mean two places that decide what a project
# contains. `26` §6b measured why the guest cannot do it — devenv is in the
# image and fails at `github.com` because `substituters = mkForce []`.
#
# Empty means no project closure, which is the base guest: valid, and what
# `19` §4.5 requires of an empty `rachna.nix`.
RACHNA_CLOSURE="${RACHNA_CLOSURE:-}"

# WHAT TO RUN once the guest is up, from `entrypoints`.
#
# `rachna.nix` can declare `entrypoints = { dev = "npm run dev"; }`, and
# until now nothing read them — they were parsed, validated, and discarded.
# This is the other half of a project running: the packages are present AND
# something starts.
RACHNA_ENTRYPOINT="${RACHNA_ENTRYPOINT:-}"

say() { printf '\n▸ %s\n' "$*"; }

say "fetching the guest kernel ($NIX_SYSTEM)"
KERNEL_DIR=$(nix build --no-link --print-out-paths \
  "$PINNED#legacyPackages.${NIX_SYSTEM}.linuxPackages.kernel")
# The kernel filename is ARCH-SPECIFIC: aarch64 ships `Image`, x86_64
# ships `bzImage`. Measured — the first parameterised run fetched the
# x86_64 kernel fine and then failed with "no Image in /nix/store/…".
case "$ARCH" in
  aarch64) KERNEL="$KERNEL_DIR/Image" ;;
  x86_64)  KERNEL="$KERNEL_DIR/bzImage" ;;
esac
# VZLinuxBootLoader takes the uncompressed Image; the vmlinux extraction in
# guest/flake.nix is a Cloud Hypervisor/x86 concern (02 §6.5).
test -f "$KERNEL" || { echo "no Image in $KERNEL_DIR" >&2; exit 1; }

# The kernel's MODULES, as a separate output. `CONFIG_VIRTIO_FS=m` on this
# nixpkgs — virtiofs is a module, not built in — and the kernel's `out`
# ships only Image/System.map/dtbs. Without these the guest cannot mount
# the workspace at all: measured as `no virtiofs share tagged 'workspace'`
# with only two virtio devices in the guest, which looked host-side and
# was not.
say "fetching the kernel modules for $NIX_SYSTEM (virtiofs is CONFIG_VIRTIO_FS=m)"
MODULES=$(nix build --no-link --print-out-paths \
  "$PINNED#legacyPackages.${NIX_SYSTEM}.linuxPackages.kernel.modules")
test -d "$MODULES/lib/modules" || { echo "no modules in $MODULES" >&2; exit 1; }

say "fetching busybox, e2fsprogs"
BUSYBOX=$(nix build --no-link --print-out-paths \
  "$PINNED#legacyPackages.${NIX_SYSTEM}.pkgsStatic.busybox")

# NIX ITSELF, in the guest: `environment.packages` are installed INSIDE the
# VM at boot (see aarch64-init.sh), so no nix is ever needed on the host.
# The guest's only network route is the enforcing CONNECT proxy, and the
# default allowlist ships cache.nixos.org:443 — so the guest can fetch
# packages from the binary cache and from NOTHING else (anything else is a
# 403 from the host proxy). The pinned nixpkgs source is baked in at
# /opt/nixpkgs, because a flake/channel fetch would go to github.com, which
# the allowlist correctly refuses.
say "fetching nix and the pinned nixpkgs source"
NIXPKG=$(nix build --no-link --print-out-paths \
  "$PINNED#legacyPackages.${NIX_SYSTEM}.nix" | grep -v -- '-man$' | grep -v -- '-doc$' | head -1)
test -d "$NIXPKG" || { echo "no store path for nix" >&2; exit 1; }
# The pinned nixpkgs as an unpacked source path. `fetchTarball` on the rev's
# GitHub archive (the same pin `guest/flake.lock` records) — `#outPath` on
# the flake ref is not a stable attribute across nix versions (measured:
# "does not provide attribute … outPath" on 2.34).
NIXPKGS_REV=$(echo "$PINNED" | sed -E 's|.*/([0-9a-f]{40}).*|\1|')
test -n "$NIXPKGS_REV" && [ ${#NIXPKGS_REV} -eq 40 ] || { echo "could not read the nixpkgs rev from $PINNED" >&2; exit 1; }
NIXPKGS_SRC=$(nix eval --impure --raw --expr \
  "builtins.fetchTarball \"https://github.com/NixOS/nixpkgs/archive/$NIXPKGS_REV.tar.gz\"")
test -d "$NIXPKGS_SRC" || { echo "no nixpkgs source at rev $NIXPKGS_REV" >&2; exit 1; }
# CA bundle: without it TLS to cache.nixos.org fails and nix falls back to
# building every package from source, which needs a build-users-group the
# minimal guest does not have (measured: "the group 'nixbld' … does not
# exist" right after a successful evaluation).
CACERT=$(nix build --no-link --print-out-paths \
  "$PINNED#legacyPackages.${NIX_SYSTEM}.cacert")
CACERT_BUNDLE="$CACERT/etc/ssl/certs/ca-bundle.crt"
test -f "$CACERT_BUNDLE" || { echo "no CA bundle in $CACERT" >&2; exit 1; }

# THE PROJECT'S PACKAGES, each fetched for the guest's system.
#
# One loop over `$RACHNA_PACKAGES` instead of a named variable per package.
# The previous version had `POSTGRES=` and `NODE=` as separate lines, which
# is why the image could only ever contain those two: adding a third meant
# editing this script, so `environment.packages` had nowhere to go.
#
# `-man` outputs are dropped. `nix build` on `postgresql_16` prints several
# store paths — the package and its `man`/`doc` outputs — and taking the
# first was already wrong once: the measured failure was an image whose
# `$POSTGRES/bin/postgres` did not exist because `-man` sorted first.
PACKAGE_PATHS=""
POSTGRES=""
NODE=""
for attr in $RACHNA_PACKAGES; do
  # nodejs comes from a DIFFERENT pin deliberately: at the pinned rev
  # `nodejs_22` needs building and `nodejs_20` fails an end-of-life
  # assertion (`02` §6.9). Substitution-only is the whole premise of this
  # script, so a package that would compile is fetched from a rev where it
  # does not.
  case "$attr" in
    nodejs*) pin="$NODE_PIN" ;;
    *)       pin="$PINNED" ;;
  esac
  say "fetching $attr"
  path=$(nix build --no-link --print-out-paths \
    "$pin#legacyPackages.${NIX_SYSTEM}.$attr" \
    | grep -v -- '-man$' | grep -v -- '-doc$' | head -1)
  test -n "$path" || { echo "no store path for $attr" >&2; exit 1; }
  test -d "$path" || { echo "$attr: $path is not a directory" >&2; exit 1; }
  PACKAGE_PATHS="$PACKAGE_PATHS $path"
  # The two the stand-in's init substitutes by name. Recorded as they go
  # past rather than fetched separately, so the demo keeps working while
  # the list is general.
  case "$attr" in
    postgresql*) POSTGRES="$path" ;;
    nodejs*)     NODE="$path" ;;
  esac
done
E2FS=$(nix build --no-link --print-out-paths "nixpkgs#e2fsprogs" | grep -- '-bin$' | head -1)
# A GUEST-ARCH e2fsprogs as well, because busybox's `mke2fs` writes
# **ext2** and ships no `mkfs.ext4` — and this kernel has no ext2 driver
# at all. Measured on the second boot of a project:
#
#   ext4 = mount: mounting /dev/vdb on /data failed: Invalid argument
#   ext2 = mount: mounting /dev/vdb on /data failed: No such device
#
# So the guest could not mount the filesystem it had just created, decided
# the volume was unformatted, and reformatted it — losing the database on
# every stop/start. The real mke2fs writes ext4, which the kernel mounts.
GUEST_E2FS=$(nix build --no-link --print-out-paths \
  "$PINNED#legacyPackages.${NIX_SYSTEM}.e2fsprogs" | grep -- '-bin$' | head -1)
test -x "$GUEST_E2FS/bin/mke2fs" || { echo "no mke2fs in $GUEST_E2FS" >&2; exit 1; }

# THE GUEST AGENT, normally cross-compiled for the guest's arch
# (guest/build-agent.nix). This is the ONE thing in the image that is
# compiled rather than substituted — a vsock listener has no prebuilt
# equivalent in the cache (nixpkgs' socat is built without vsock; verified).
# The cross rustc is itself a prebuilt host binary, so this runs on a Mac
# with no Linux builder.
#
# A prebuilt agent can be passed via RACHNA_GUEST_AGENT (CI does this). The
# agent is a static musl binary, so it needs no closure copied beside it.
if [ -n "${RACHNA_GUEST_AGENT:-}" ]; then
  test -x "$RACHNA_GUEST_AGENT" || {
    echo "RACHNA_GUEST_AGENT is not an executable: $RACHNA_GUEST_AGENT" >&2
    exit 1
  }
  GUEST_AGENT=""                 # not a store path: nothing for path-info to copy
  GUEST_AGENT_BIN="$RACHNA_GUEST_AGENT"
  say "using the prebuilt guest agent: $GUEST_AGENT_BIN"
else
  say "building the guest agent for $ARCH (cross)"
  GUEST_AGENT=$(ARCH="$ARCH" nix build --impure --no-link --print-out-paths \
    -f "$(dirname "$0")/../guest/build-agent.nix")
  GUEST_AGENT_BIN="$GUEST_AGENT/bin/rachna-guest-agent"
  test -x "$GUEST_AGENT_BIN" || {
    echo "no rachna-guest-agent in $GUEST_AGENT" >&2; exit 1;
  }
fi

# EVERY fetched package must be a GUEST-arch Linux binary, or `nix build`
# silently gave us the host's build — which fails at boot with no useful
# message.
#
# Generalised from a hardcoded `$NODE/bin/node` and `$POSTGRES/bin/postgres`:
# with packages coming from `rachna.nix`, neither is guaranteed to be in the
# list, and a check naming absent files would either error on a valid build
# or be deleted. So it checks one real executable from each package that has
# any.
case "$ARCH" in
  aarch64) want='ELF.*aarch64' ;;
  x86_64)  want='ELF.*x86-64' ;;
esac
for path in $PACKAGE_PATHS $GUEST_E2FS $GUEST_AGENT; do
  # The first actual ELF in the package's `bin`, if it has one. A package
  # may legitimately ship no executables (a library, a font) — that is not
  # an error, so an empty `bin` is skipped rather than failing.
  binary=""
  for candidate in "$path"/bin/*; do
    if [ -f "$candidate" ] && [ -x "$candidate" ] \
         && file "$candidate" | grep -q 'ELF'; then
      binary="$candidate"
      break
    fi
  done
  test -n "$binary" || continue
  file "$binary" | grep -qE "$want" || {
    echo "$binary is not an $ARCH Linux ELF — wrong system fetched" >&2
    exit 1
  }
done
# The agent itself when it came prebuilt (a file, not a store path, so the
# loop above never saw it). Same check: a host-arch agent fails at boot with
# no useful message.
file "$GUEST_AGENT_BIN" | grep -qE "$want" || {
  echo "$GUEST_AGENT_BIN is not an $ARCH Linux ELF — wrong agent fetched" >&2
  exit 1
}

WORK=$(mktemp -d)
# `chmod -R u+w` before the delete: `cp -a` preserves the nix store's
# read-only permissions, and `rm -rf` then fails on every single path.
# Found by running this script — the image built and the cleanup failed,
# which would have left ~400 MiB in TMPDIR on every invocation.
# The trap PRESERVES the exit status explicitly.
#
# **Not because the implicit form was broken** — measured both ways in
# isolation and a trap ending in `rm -rf` also exits 1, because bash
# restores `$?` around an EXIT trap. The reported `exit 0` came from the
# CALLER: `build-guest.sh | tail -6` takes the pipeline's status, which is
# `tail`'s. My own command masked it, and I blamed the script.
#
# Kept anyway, for one reason that is not cosmetic: `rm -rf` on a tree
# containing read-only nix store paths CAN fail, and then the implicit
# status really is `rm`'s. Making it explicit costs four lines and removes
# the question.
cleanup() {
  status=$?
  # `chmod -R` over the copied nix store paths took MINUTES on a tree of
  # 55 closures and made the build look hung long after the image was
  # written — I killed one mid-`install`, which left a root.img whose ext4
  # superblock was valid and whose journal was not (`Could not load
  # journal inode`). That is `24` §6's trap exactly: a partial artefact
  # that inspects as complete.
  #
  # `find -exec chmod` on DIRECTORIES only is what `rm -rf` actually needs
  # — a read-only file in a writable directory deletes fine.
  find "$WORK" -type d -exec chmod u+w {} + 2>/dev/null || true
  rm -rf "$WORK" 2>/dev/null || true
  exit $status
}
trap cleanup EXIT
ROOT="$WORK/root"
# "/opt/rachna" holds the shipped demo app; "/workspace" is a MOUNT POINT
# for the user's project, so it stays empty in the image.
mkdir -p "$ROOT"/{bin,sbin,dev,proc,sys,tmp,etc,var,run,workspace,data,opt/rachna,nix/store}

# ONLY THE TWO MODULES THE GUEST LOADS. `cp -a` of the whole tree copied
# **139 MB** so that `insmod` could use two files — and then the image had
# to be large enough to hold all of it. Measured: that step alone was the
# longest in the build and it ran out of disk twice on a machine with a
# few hundred MB spare.
#
# The guest loads `fuse` and `virtiofs` by path and has no `modprobe`, so
# nothing else in that tree is reachable. Copying it was not caution, it
# was waste.
say "copying the two kernel modules the guest loads"
MODVER=$(basename "$MODULES/lib/modules"/*)
FUSEDIR="lib/modules/$MODVER/kernel/fs/fuse"
mkdir -p "$ROOT/$FUSEDIR"
for module in fuse virtiofs; do
  cp "$MODULES/$FUSEDIR/$module.ko.xz" "$ROOT/$FUSEDIR/" 2>/dev/null \
    || cp "$MODULES/$FUSEDIR/$module.ko" "$ROOT/$FUSEDIR/"
done
# The vsock modules the guest agent needs (virtio-vsock transport + core).
# Copied BEFORE the `xz -d` pass below so they are decompressed with the rest.
VSOCKDIR="lib/modules/$MODVER/kernel/net/vmw_vsock"
mkdir -p "$ROOT/$VSOCKDIR"
for module in vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport; do
  cp "$MODULES/$VSOCKDIR/$module.ko.xz" "$ROOT/$VSOCKDIR/" 2>/dev/null \
    || cp "$MODULES/$VSOCKDIR/$module.ko" "$ROOT/$VSOCKDIR/" \
    || { echo "missing vsock module $module — the guest agent cannot listen" >&2; exit 1; }
done
chmod -R u+w "$ROOT/lib/modules"
# Decompressed: busybox's `insmod` does not handle .xz, and the guest has
# no `modprobe` to do it for us.
#
# `xz` comes from the store rather than PATH. The first version used a
# bare `xz` and the shell reported "command not found" — which the `||
# true` swallowed, so the script reported success while shipping modules
# the guest could not load. A tool that is not on PATH is exactly what
# `|| true` must not hide.
XZ=$(nix build --no-link --print-out-paths "nixpkgs#xz" | grep -- '-bin$' | head -1)
test -x "$XZ/bin/xz" || { echo "no xz in $XZ" >&2; exit 1; }
find "$ROOT/lib/modules" -name '*.ko.xz' -exec "$XZ/bin/xz" -d {} \;
# And ASSERT the result, because a silent no-op here ships a guest that
# cannot mount its workspace.
test -f "$ROOT/lib/modules/$(basename "$MODULES/lib/modules"/*)/kernel/fs/fuse/virtiofs.ko" || {
  echo "virtiofs.ko was not decompressed — the guest cannot mount virtiofs" >&2
  exit 1
}

# EVERY package's closure, not a fixed pair. `nix path-info -r` is given the
# whole list so a package's own dependencies come too — a binary without its
# libc fails at exec with "not found", which reads like a missing file rather
# than a missing closure.
# THE PROJECT'S CLOSURE joins the roots, so its whole dependency tree is
# copied. `nix path-info -r` is what expands it: a `buildEnv` is only
# symlinks, and without its references the guest would have `bin/jq`
# pointing at a store path that is not there — which fails at exec with
# "not found" and reads as a missing binary rather than a missing closure.
# SEVERAL paths, space separated, because a Mac cannot build a Linux
# `buildEnv` — nix refuses a foreign-platform derivation even when the work
# is linking files (`02` §6.9). So the host FETCHES each package, which is
# substitution and has no platform, and the merging happens here.
for one in $RACHNA_CLOSURE; do
  test -d "$one" || {
    echo "RACHNA_CLOSURE names something that is not a directory: $one" >&2
    exit 1
  }
done
if [ -n "$RACHNA_CLOSURE" ]; then
  say "including $(echo "$RACHNA_CLOSURE" | wc -w | tr -d ' ') project package(s)"
fi
CLOSURE_ROOTS="$PACKAGE_PATHS $GUEST_E2FS $GUEST_AGENT $RACHNA_CLOSURE $NIXPKG $CACERT"
# shellcheck disable=SC2086  # word splitting is the point: a LIST of roots
say "copying closures ($(nix path-info -r $CLOSURE_ROOTS | wc -l | tr -d ' ') paths)"
# shellcheck disable=SC2086  # as above
for path in $(nix path-info -r $CLOSURE_ROOTS); do
  cp -a "$path" "$ROOT/nix/store/" 2>/dev/null || true
done

# ONE `bin` FOR THE PROJECT, merged here rather than by `buildEnv`.
#
# `/opt/packages/bin` is what the init puts on PATH, so the guest needs one
# directory however many packages were declared. Symlinks into the store
# copies, which are already in the image.
#
# FIRST WINS on a collision, matching the order `environment.packages`
# declares — and a collision is reported rather than silently resolved,
# because two packages providing `python` is something the user should know
# about rather than discover at runtime.
if [ -n "$RACHNA_CLOSURE" ]; then
  mkdir -p "$ROOT/opt/packages/bin"
  for one in $RACHNA_CLOSURE; do
    [ -d "$one/bin" ] || continue
    for exe in "$one"/bin/*; do
      [ -e "$exe" ] || continue
      name=$(basename "$exe")
      target="$ROOT/opt/packages/bin/$name"
      if [ -e "$target" ]; then
        echo "  note: $name is provided by more than one package; keeping the first"
        continue
      fi
      ln -s "$one/bin/$name" "$target"
    done
  done
  say "merged $(find "$ROOT/opt/packages/bin" -type l | wc -l | tr -d ' ') executable(s) into /opt/packages/bin"
fi

cp "$BUSYBOX/bin/busybox" "$ROOT/bin/busybox"
chmod +w "$ROOT/bin/busybox"

# nix's bin at a fixed path the init puts on PATH, and the pinned nixpkgs
# at /opt/nixpkgs (NIX_PATH=nixpkgs=/opt/nixpkgs guest-side).
mkdir -p "$ROOT/opt/nix/bin" "$ROOT/nix/var/nix/profiles" "$ROOT/nix/var/log/nix" "$ROOT/root"
for exe in "$NIXPKG"/bin/*; do
  [ -e "$exe" ] || continue
  ln -sf "$exe" "$ROOT/opt/nix/bin/$(basename "$exe")"
done
cp -a "$NIXPKGS_SRC" "$ROOT/opt/nixpkgs"
chmod -R u+w "$ROOT/opt/nixpkgs"

# CA bundle at the conventional path, plus a system nix.conf: substitute
# from cache.nixos.org with its public key trusted (we run as root, so the
# system config's trusted keys apply), verify TLS with the baked bundle, and
# build as root without the nixbld group if a substitute is ever missing.
mkdir -p "$ROOT/etc/ssl/certs" "$ROOT/etc/nix"
ln -sf "$CACERT_BUNDLE" "$ROOT/etc/ssl/certs/ca-certificates.crt"
cat > "$ROOT/etc/nix/nix.conf" <<'NIXCONF'
substituters = https://cache.nixos.org
trusted-public-keys = cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY=
ssl-cert-file = /etc/ssl/certs/ca-certificates.crt
build-users-group =
sandbox = false
NIXCONF
( cd "$ROOT"
  # `mke2fs` included: the guest FORMATS its own state volume on first
  # use, because the host handing over a pre-formatted image would put the
  # host's e2fsprogs in the guest's boot path.
  # `dd` and `time` are for the WORKSPACE THROUGHPUT PROBE in the init.
  # virtiofs performance was never measured on macOS — `01` §3 lists it as
  # the deciding risk for the Windows backend and `02` §6 records "no disk
  # images attached, all benchmarks were RAM-only" — and it is the number
  # that decides whether editing a project over the mount is usable.
  # `nc` is for services a project runs inside the guest to be reachable
  # through a forwarded port (the forwarder relays to 127.0.0.1:<port>).
  # `udhcpc` is for the eth0 DHCP block in the init: the network broker
  # answers DHCP itself, and with tier = "none" no device exists so the
  # call is skipped — but the applet must be linked either way.
  for c in sh mount umount echo cat ls sleep poweroff mkdir chown su id ps \
           grep env ln date head tail cut printf touch ip ifconfig hostname \
           mke2fs mkfs.ext2 blkid sync halt reboot insmod lsmod find uname stat df \
           ps tr wc timeout kill dd time rm udhcpc sed nc base64; do
    ln -sf busybox "bin/$c"
  done )

printf 'root:x:0:0:root:/root:/bin/sh\npostgres:x:1000:1000:postgres:/data:/bin/sh\n' > "$ROOT/etc/passwd"
printf 'root:x:0:\npostgres:x:1000:\n' > "$ROOT/etc/group"
echo rachna > "$ROOT/etc/hostname"

# The guest's init. Store paths are substituted in, because Postgres
# resolves share/ and lib/ from argv[0] and a /bin symlink breaks it
# (02 §6.9).
#
# THE STAND-IN'S INIT NEEDS NODE AND POSTGRES SPECIFICALLY. It runs a demo
# app and a database, so it is not package-agnostic the way the rest of this
# script now is — and if they are absent, `$NODE` is empty and `@NODE@`
# becomes `/bin/node`, a path that does not exist. The init would then boot,
# report a dead app, and look like a runtime bug.
#
# So an absent package is refused HERE, with the reason, rather than
# producing an image that fails confusingly three minutes into a boot. The
# real guest (`guest/guest.nix` via `guest#vz-image`) has no such
# constraint: it declares services properly and ships `devenv`, which is
# why it is what should eventually replace this.
# Only when the DEMO is asked for. The guard exists because the demo init
# needs both binaries by name; a project that wants neither must not be
# refused for not having them.
for required in ${RACHNA_DEMO:+POSTGRES NODE}; do
  eval "value=\$$required"
  if [ -z "$value" ]; then
    cat >&2 <<MSG
this stand-in image's init runs a Node demo app on Postgres, so both must be
in RACHNA_PACKAGES — $required is missing.

  got:  RACHNA_PACKAGES="$RACHNA_PACKAGES"
  need: at least "nodejs_22 postgresql_16"

Building an image without them produces an init pointing at /bin/node, which
boots and then reports a dead app. For a package set of your own, build the
real guest instead:

  nix build ./guest#packages.$NIX_SYSTEM.vz-image
MSG
    exit 1
  fi
done
# THE ENTRYPOINT IS NOT SUBSTITUTED BY `sed`, and the others are.
#
# A store path is safe in a `s|…|…|` replacement; an arbitrary shell
# command is not. Measured with `entrypoints.dev = "echo HELLO; jq
# --version | head -1"`:
#
#   sed: 1: "s|@ENTRYPOINT@|echo HEL ...": bad flag in substitute command: 'h'
#
# because the `|` in the command closed sed's delimiter. Escaping it well
# enough for every shell metacharacter a user may legitimately write is
# the kind of quoting problem that is never quite finished — and getting
# it wrong silently corrupts the command rather than failing.
#
# So the command is written to a FILE in the image and the init reads it.
# No quoting, no delimiter, and `rachna.nix` can contain any command a
# shell accepts.
printf '%s\n' "$RACHNA_ENTRYPOINT" > "$ROOT/etc/rachna-entrypoint"

# `environment.variables`, as `NAME=value` lines the init sources.
#
# A FILE, like the entrypoint, and for a sharper reason: these are
# arbitrary user strings, and putting them in this script's own
# environment would let a variable named `ARCH` or `ROOT` change how the
# image is assembled.
RACHNA_VARIABLES="${RACHNA_VARIABLES:-}"
printf '%s\n' "$RACHNA_VARIABLES" > "$ROOT/etc/rachna-variables"

# THE DEMO MARKER, which the init tests for. A file rather than a
# substitution, for the same reason the entrypoint is: the init should not
# have to be rewritten to change what it runs.
if [ -n "$RACHNA_DEMO" ]; then
  : > "$ROOT/etc/rachna-demo"
fi

# The agent lands at ONE in-image path regardless of where it came from
# (store path or prebuilt file), so the init's @GUEST_AGENT@ is always the
# binary itself, not a directory.
GUEST_AGENT_PATH=/opt/rachna/rachna-guest-agent
sed -e "s|@POSTGRES@|$POSTGRES|g" -e "s|@NODE@|$NODE|g" -e "s|@E2FS@|$GUEST_E2FS|g" \
  -e "s|@CLOSURE@|$RACHNA_CLOSURE|g" -e "s|@GUEST_AGENT@|$GUEST_AGENT_PATH|g" \
  "$(dirname "$0")/../guest/aarch64-init.sh" > "$ROOT/init"
# CHECKED HERE, because a syntax error in the guest's init is a kernel
# panic three minutes into a boot ("Attempted to kill init"), with the
# reason nowhere in the output. Measured: an editing slip left a
# duplicated `else`/`fi` and cost a full build-and-boot cycle to find.
sh -n "$ROOT/init" || { echo "the guest init has a syntax error" >&2; exit 1; }

# EVERY COMMAND THE INIT CALLS MUST EXIST IN THE IMAGE. busybox returns
# nothing for an applet that was never linked, and command substitution
# swallows the error — so `$(tail -5 /data/todos.log | tr '\n' '|')`
# expands to an empty string and the console shows a probe that looks
# like a measurement and is a blank.
#
# `tr` was missing for most of a session. Every diagnostic in this file
# pipes through it, so every one of them read empty, and I diagnosed
# against blanks: concluded the app had not started, then that /data was
# gone, then that the filesystem had been truncated. The third time this
# shape of bug has cost hours (`02` §6.12 is the other two).
#
# A diagnostic that silently produces nothing is worse than no
# diagnostic, because it gets believed.
# SHELL BUILTINS are excluded: `cd`, `echo` and friends are the shell
# itself, not applets, and flagging them made this check fail its first
# real run. A check whose false positives block the build gets disabled,
# which is how a good check becomes no check.
# Every word in a COMMAND POSITION: line start, after a pipe, after `&&`
# or `||`, or just inside `$(`. The first version only looked at `$(`
# openings — and `tr` is always reached through a pipe, so removing `tr`
# deliberately did not trip the check. A check that cannot fail is not a
# check, which is the same lesson as the test that passed with the gate
# removed.
#
# Shell BUILTINS are excluded: flagging `cd` made this fail its first
# real run, and a check whose false positives block the build gets
# disabled.
# Keywords and builtins are not applets. Also excluded: anything inside a
# `node -e "…"` block, because that is JavaScript and `res.on` is not a
# command the image is missing.
BUILTINS=" cd echo read test printf set export trap exit eval shift wait true false \
break continue return local if then else elif fi for while until do done case \
esac in function select time "
missing=""
# shellcheck disable=SC2013  # word splitting is the point: one applet per word
for applet in $(sed -E '/node -e "/,/^  "/d; s/#.*//' "$ROOT/init" \
                | grep -ohE '(^|[|]|&&|[|][|]|[$][(]|;)[[:space:]]*[a-z][a-z0-9_-]*([[:space:]]|$)' \
                | sed -E 's/^[^a-z]*//; s/[[:space:]]*$//' | sort -u); do
  case "$BUILTINS" in *" $applet "*) continue ;; esac
  # Only words that LOOK like tools we might have forgotten: anything
  # already present, or defined as a function in the init, is fine.
  grep -qE "^$applet\(\)" "$ROOT/init" && continue
  test -e "$ROOT/bin/$applet" || missing="$missing $applet"
done
if [ -n "$missing" ]; then
  echo "the guest init calls commands the image does not have:$missing" >&2
  echo "add them to the busybox applet list above" >&2
  exit 1
fi

# THE STATE VOLUME MUST BE FORMATTED WITH A FILESYSTEM THE KERNEL CAN
# MOUNT. busybox's `mke2fs` writes ext2 and this kernel has no ext2
# driver, so the guest could not mount what it had just created, decided
# the volume was blank, and reformatted it on EVERY boot — losing the
# database on every `rachna stop` / `rachna start`.
#
# Asserted here because the failure is silent and expensive: the guest
# prints RACHNA-STATE-FORMATTING either way, and only a second boot tells
# you the data is gone.
# The RENDERED init, where `@E2FS@` has already become a store path — so
# the pattern matches the substituted form, not the template. Checking for
# `@E2FS@` here failed on a correct build, which is the kind of false
# positive that gets a check deleted rather than fixed.
grep -qE '/bin/mke2fs -t ext4' "$ROOT/init" || {
  echo "the guest init does not format /data as ext4 with the real mke2fs." >&2
  echo "busybox mke2fs writes ext2, which this kernel cannot mount —" >&2
  echo "the volume would be reformatted on every boot." >&2
  exit 1
}
test -x "$ROOT/nix/store/$(basename "$GUEST_E2FS")/bin/mke2fs" || {
  echo "e2fsprogs is not in the image, so the init's mke2fs will not exist" >&2
  exit 1
}

chmod +x "$ROOT/init"
cp "$(dirname "$0")/../guest/todos.js" "$ROOT/opt/rachna/todos.js"
install -m 0755 "$GUEST_AGENT_BIN" "$ROOT$GUEST_AGENT_PATH"

say "building the initramfs"
INITRAMFS="$WORK/initramfs"
mkdir -p "$INITRAMFS"/{bin,dev,proc,sys,mnt}
cp "$BUSYBOX/bin/busybox" "$INITRAMFS/bin/busybox"
chmod +w "$INITRAMFS/bin/busybox"
# The same two modules, copied directly rather than copy-then-delete: the
# initramfs is loaded into GUEST MEMORY, so every byte is RAM the guest
# does not get, and the host does not need to touch 139 MB to place 2 MB.
mkdir -p "$INITRAMFS/$FUSEDIR"
for module in fuse virtiofs; do
  cp "$MODULES/$FUSEDIR/$module.ko.xz" "$INITRAMFS/$FUSEDIR/" 2>/dev/null \
    || cp "$MODULES/$FUSEDIR/$module.ko" "$INITRAMFS/$FUSEDIR/"
done
# virtio_pci + virtio_blk: on x86_64 nixpkgs builds them as MODULES, and the
# initramfs is what must load them before /dev/vda exists — measured on the
# minipc: without these, CH's disks enumerate on PCI (1af4:1042) but no
# driver binds, so the init's `mount /dev/vda` fails with ENXIO and the
# guest drops to a shell ("RACHNA-INITRAMFS-FAILED"). aarch64 has them
# built in, which is why macOS never noticed.
VIRTIO_PCI_DIR="lib/modules/$MODVER/kernel/drivers/virtio"
VIRTIO_BLK_DIR="lib/modules/$MODVER/kernel/drivers/block"
# aarch64 nixpkgs builds virtio_pci/virtio_blk INTO the kernel (CONFIG=y),
# so the .ko files do not exist there — requiring them aborted every aarch64
# build with "missing virtio_blk" even though the guest would boot fine.
# x86_64 builds them as modules and the initramfs must load them, so there
# they stay mandatory.
if [ "$ARCH" = "x86_64" ]; then
  mkdir -p "$INITRAMFS/$VIRTIO_PCI_DIR" "$INITRAMFS/$VIRTIO_BLK_DIR"
  # The whole drivers/virtio dir, not a hand-picked list: on 6.18 virtio_pci
  # depends on virtio_pci_modern_dev/virtio_pci_legacy_dev and virtio.ko on
  # virtio_ring — missing any one fails insmod with "unknown symbol" (measured
  # on the minipc, three rounds). The dir is a few hundred KB.
  # `shopt -s nullglob`: every module here is .ko.xz, so a bare *.ko glob stays
  # LITERAL in bash, cp fails on it, and the `|| exit 1` aborts the whole build
  # while leaving the previous image in place (measured on the minipc).
  shopt -s nullglob
  for module in "$MODULES/$VIRTIO_PCI_DIR"/*.ko "$MODULES/$VIRTIO_PCI_DIR"/*.ko.xz; do
    cp "$module" "$INITRAMFS/$VIRTIO_PCI_DIR/" \
      || { echo "missing $module — /dev/vda will never appear on x86_64" >&2; exit 1; }
  done
  shopt -u nullglob
  # Exactly one module name, but kept as a loop so the .ko.xz/.ko fallback and
  # the error message read the same as the virtio_pci glob loop above it.
  # shellcheck disable=SC2043 # single-element loop is deliberate (see comment)
  for module in virtio_blk; do
    cp "$MODULES/$VIRTIO_BLK_DIR/$module.ko.xz" "$INITRAMFS/$VIRTIO_BLK_DIR/" 2>/dev/null \
      || cp "$MODULES/$VIRTIO_BLK_DIR/$module.ko" "$INITRAMFS/$VIRTIO_BLK_DIR/" \
      || { echo "missing $module — /dev/vda will never appear on x86_64" >&2; exit 1; }
  done
fi
# ext4 + jbd2: the root disk is ext4, and on this kernel ext4 is a MODULE —
# without it, `mount -t ext4 /dev/vda` fails with ENODEV ("No such device")
# even though the block device exists (measured on the minipc).
# ext4's full dependency set: mbcache (fs/mbcache.ko) and crc16
# (lib/crc/crc16.ko) — missing either fails insmod with "unknown symbol"
# (measured on the minipc).
# Same explicit style as the virtio_blk loop above (a function indirection
# silently matched nothing once — measured; explicit loops fail loudly).
# ext4/jbd2/mbcache/crc16 are x86_64-only too: aarch64 builds ext4 into the
# kernel, so the .ko files do not exist there and requiring them aborted
# every aarch64 build.
if [ "$ARCH" = "x86_64" ]; then
  for pair in "kernel/fs/ext4:ext4" "kernel/fs/jbd2:jbd2" "kernel/fs:mbcache" "kernel/lib/crc:crc16"; do
    rel="${pair%%:*}"; name="${pair#*:}"
    mkdir -p "$INITRAMFS/lib/modules/$MODVER/$rel"
    cp "$MODULES/lib/modules/$MODVER/$rel/$name.ko.xz" "$INITRAMFS/lib/modules/$MODVER/$rel/" 2>/dev/null \
      || cp "$MODULES/lib/modules/$MODVER/$rel/$name.ko" "$INITRAMFS/lib/modules/$MODVER/$rel/" \
      || { echo "missing $name in $rel" >&2; exit 1; }
  done
fi
chmod -R u+w "$INITRAMFS/lib/modules"
find "$INITRAMFS/lib/modules" -name '*.ko.xz' -exec "$XZ/bin/xz" -d {} \;

# SELF-VERIFICATION: the initramfs must contain every module the init
# insmods, or the guest drops to a shell on a headless boot with no host-side
# clue why. Measured on the minipc: a copy step that silently matched nothing
# shipped an image without ext4/virtio_blk and every boot failed ENXIO.
# Fail the BUILD here, not the boot.
# The virtio_pci/virtio_blk entries are x86_64-only: on aarch64 they are
# built into the kernel and never appear as .ko (see the copy block above).
REQUIRED_MODULES="
  kernel/fs/fuse/fuse.ko
  kernel/fs/fuse/virtiofs.ko
"
if [ "$ARCH" = "x86_64" ]; then
  REQUIRED_MODULES="$REQUIRED_MODULES
  kernel/drivers/virtio/virtio_ring.ko
  kernel/drivers/virtio/virtio.ko
  kernel/drivers/virtio/virtio_pci_legacy_dev.ko
  kernel/drivers/virtio/virtio_pci_modern_dev.ko
  kernel/drivers/virtio/virtio_pci.ko
  kernel/drivers/block/virtio_blk.ko
  kernel/lib/crc/crc16.ko
  kernel/fs/mbcache.ko
  kernel/fs/jbd2/jbd2.ko
  kernel/fs/ext4/ext4.ko
"
fi
for required in $REQUIRED_MODULES; do
  test -f "$INITRAMFS/lib/modules/$MODVER/$required" \
    || { echo "initramfs is missing $required — the guest would not boot" >&2; exit 1; }
done

( cd "$INITRAMFS"
  # `cat` is NOT optional: the declared-mount loop reads
  # `/proc/cmdline`, and without it `$(cat /proc/cmdline)` expands to
  # nothing with the error swallowed by command substitution. That cost a
  # long detour — the guest looked like it was receiving no command line
  # while demonstrably acting on `root=/dev/vda`, and I was about to write
  # up a VZ device-tree theory to explain the contradiction.
  #
  # `02` §6.12 is the same lesson: check the measuring tool before
  # blaming the mechanism.
  for c in sh mount echo cat switch_root sleep ls mkdir insmod tr; do
    ln -sf busybox "bin/$c"
  done
  cat > init <<'INIT'
#!/bin/sh
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
# x86_64 builds virtio as modules (aarch64 has them built in): load them
# BEFORE waiting for /dev/vda, or the wait below times out on CH. Glob the
# module dir — the heredoc is quoted, so build-time vars are NOT expanded.
# ORDER MATTERS, measured on the minipc: virtio.ko needs virtio_break_device
# from virtio_ring.ko, and virtio_pci needs vp_* from virtio.ko — loading in
# the wrong order fails every insmod with "unknown symbol".
insmod /lib/modules/*/kernel/drivers/virtio/virtio_ring.ko
insmod /lib/modules/*/kernel/drivers/virtio/virtio.ko
insmod /lib/modules/*/kernel/drivers/virtio/virtio_pci_legacy_dev.ko
insmod /lib/modules/*/kernel/drivers/virtio/virtio_pci_modern_dev.ko
insmod /lib/modules/*/kernel/drivers/virtio/virtio_pci.ko
insmod /lib/modules/*/kernel/drivers/block/virtio_blk.ko
# ext4 root: deps first — crc16, mbcache, jbd2 — then ext4 itself.
insmod /lib/modules/*/kernel/lib/crc/crc16.ko
insmod /lib/modules/*/kernel/fs/mbcache.ko
insmod /lib/modules/*/kernel/fs/jbd2/jbd2.ko
insmod /lib/modules/*/kernel/fs/ext4/ext4.ko
i=0
# Integer sleep only: busybox `sleep 0.25` can fail on a fractional arg,
# which makes this loop spin 20 times in milliseconds and mount BEFORE
# virtio_blk binds (measured on the minipc: vda appears at ~0.48s, mount
# attempted at ~0.46s → ENXIO). 20 × 1s is the budget.
while [ $i -lt 20 ]; do [ -b /dev/vda ] && break; sleep 1; i=$((i+1)); done
mount -t ext4 /dev/vda /mnt || { echo "RACHNA-INITRAMFS-FAILED"; exec sh; }

# THE WORKSPACE IS MOUNTED HERE, before switch_root — and that is the
# finding, not a preference. Mounting it after switch_root produced a live
# virtiofs mount serving an EMPTY tree: `/proc/mounts` showed it, `ls -a`
# listed nothing, and a standalone probe doing the same mount from an
# initramfs saw the host's files. `switch_root` was the difference.
#
# `switch_root` moves /proc, /sys and /dev for us but not arbitrary
# mounts, so the share is mounted into the NEW root's /workspace before
# pivoting — after which it is simply part of the filesystem the guest
# boots into.
#
# The modules are loaded here too, so the root init does not need
# `insmod` itself. `CONFIG_VIRTIO_FS=m` on this kernel, and the kernel
# package ships no modules directory — they come from a separate
# `modules` output.
MODDIR=$(echo /lib/modules/*/kernel/fs/fuse)
insmod "$MODDIR/fuse.ko" 2>/dev/null
insmod "$MODDIR/virtiofs.ko" 2>/dev/null

mkdir -p /mnt/workspace
if mount -t virtiofs workspace /mnt/workspace 2>/dev/null; then
  echo "RACHNA-INITRAMFS-WORKSPACE: $(ls /mnt/workspace | tr '\n' ' ')"
else
  echo "RACHNA-INITRAMFS-WORKSPACE-FAILED"
fi

echo "RACHNA-CMDLINE: $(cat /proc/cmdline)"

# DECLARED MOUNTS, from `rachna.mount=tag:/path` on the kernel command
# line. The host cannot tell VZ where a share belongs — a share is
# identified by tag and the guest decides — so the command line carries
# the map. It is also the only channel that reaches a guest before
# anything is mounted, which is when this is needed.
#
# Mounted into `/mnt`, which `switch_root` is about to make `/`, so each
# lands at its final path and a dotfile is in place before any shell
# starts.
for param in $(cat /proc/cmdline); do
  case "$param" in
    rachna.mount=*)
      spec=${param#rachna.mount=}
      tag=${spec%%:*}
      dest=${spec#*:}
      # The parent is created because a declared destination may be
      # somewhere the image has nothing — a home directory, say.
      mkdir -p "/mnt$dest" 2>/dev/null
      if mount -t virtiofs "$tag" "/mnt$dest" 2>/dev/null; then
        echo "RACHNA-MOUNT: $tag -> $dest"
        # READ THROUGH IT, not just "mounted". `02` §6.12: this mount
        # reports success while `find`/`ls` return nothing, so "mounted" is
        # the mechanism's verdict on itself and the file list is the
        # evidence a user cares about. The shell's own glob is what works.
        echo "RACHNA-MOUNT-FILES: $tag -> $(cd "/mnt$dest" && echo *)"
      else
        echo "RACHNA-MOUNT-FAILED: $tag -> $dest"
      fi
      ;;
  esac
done

exec switch_root /mnt /init
INIT
  chmod +x init
  find . | cpio -o -H newc 2>/dev/null | gzip -9 > "$WORK/initramfs.gz" )

say "building the root image"
mkdir -p "$OUT"
# SIZED FROM THE CONTENT, with headroom, rather than a flat 2 GiB. The
# guest writes its data to a separate state volume (`08` §4.1.3), so the
# root only ever holds what this script puts in it — and a 2 GiB
# declaration meant the build needed 2 GiB of free disk to assemble ~700
# MB of files. It failed on exactly that, twice.
CONTENT_MB=$(du -sm "$ROOT" | cut -f1)
# HEADROOM is at least 2 GiB on top of content: declared environment.packages
# install into the guest's /nix/store ON THE ROOT DISK at boot, and measured
# in the dogfood run, rustc+gcc+cargo filled a content-sized (~1 GiB) root
# exactly ("No space left on device" in nix-install.log). Sparse zeros
# compress away in the published archive, so the cost is guest disk, not
# download size.
HEADROOM=$(( CONTENT_MB / 2 ))
# Measured in the dogfood run: 2 GiB of headroom filled exactly when
# cargo+rustc+gcc installed ("No space left on device"); those closures are
# ~2 GiB. 4 GiB leaves room for a real project's toolchain.
[ "$HEADROOM" -lt 4096 ] && HEADROOM=4096
IMAGE_MB=$(( CONTENT_MB + HEADROOM + 256 ))
say "root image: ${CONTENT_MB}MB of content -> ${IMAGE_MB}MB image (${HEADROOM}MB headroom for in-guest package installs)"
# BUILT AT ITS DESTINATION, not built in $WORK and copied. The copy
# needed the image's size TWICE — 1.2 GB of free disk for a 615 MB
# artefact — and that is what ran out, three times on this machine.
#
# The trade is that a failed build leaves a partial file where the good
# one belongs, so it is removed first and verified after: `$OUT/root.img`
# existing is never by itself evidence that it is usable.
mkdir -p "$OUT"
rm -f "$OUT/root.img"
python3 -c "
f = open('$OUT/root.img', 'wb')
f.truncate($IMAGE_MB * 1024 * 1024)
f.close()"
 # `-i 2048`: one inode per 2 KiB. The baked nixpkgs source is ~200k small
# files, and the default ratio (one per 16 KiB) runs out of inodes before
# the bytes do (measured: "Could not allocate inode … while making dir").
"$E2FS/bin/mke2fs" -t ext4 -i 2048 -d "$ROOT" -F -L rachna-root -q "$OUT/root.img"

# Installed as `Image` whatever the source was called: the host code
# looks for one name, and which kernel format it is is the guest's
# business.
install -m 0644 "$KERNEL" "$OUT/Image"
install -m 0644 "$WORK/initramfs.gz" "$OUT/initramfs.gz"
chmod 0644 "$OUT/root.img"

# VERIFY WHAT WAS INSTALLED, not what was built. A truncated copy leaves a
# root.img whose ext4 superblock is intact and whose journal is not — the
# guest then fails with `EXT4-fs (vda): Could not load journal inode` and
# drops to an initramfs shell. Measured, after a build was interrupted
# mid-`install`.
#
# That is `24` §6's finding again: a partial artefact that inspects as
# complete. The superblock alone is not evidence, so the sizes are
# compared and `e2fsck` is asked.
for artefact in Image initramfs.gz root.img; do
  test -s "$OUT/$artefact" || {
    echo "$OUT/$artefact is missing or empty" >&2
    exit 1
  }
done
# `-n` is read-only, so this answers rather than repairs: a filesystem we
# would have to repair is one we should rebuild.
"$E2FS/bin/e2fsck" -n -f "$OUT/root.img" >/dev/null 2>&1 || {
  echo "the installed root.img does not pass e2fsck — rebuild rather than ship it" >&2
  exit 1
}

# A caller that pipes this script's output gets the PIPELINE's status, not
# the script's — `… | tail -6` reports `tail`'s 0 over a failed build. That
# cost a wrong diagnosis, so the final line is unambiguous: its absence
# means the build did not finish, whatever the exit status looked like.
say "done"
printf '  kernel:    %s\n' "$OUT/Image"
printf '  initramfs: %s\n' "$OUT/initramfs.gz"
printf '  root:      %s (%s)\n' "$OUT/root.img" "$(du -h "$OUT/root.img" | cut -f1)"
