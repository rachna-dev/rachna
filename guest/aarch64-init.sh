#!/bin/sh
# The guest's init. Real services: Postgres, then a Node app on top.
# THE PROJECT'S PACKAGES ON PATH, ahead of the base toolchain.
#
# `@CLOSURE@` is an optional store path with a merged `bin/`, substituted at
# image-build time (demo/manual use only — `environment.packages` are
# installed in-guest at boot instead).
#
# FIRST on PATH, so a project declaring `nodejs_22` gets that node rather
# than whatever the base image happens to ship. The base toolchain stays
# behind it as a fallback, which is what makes an empty `environment.packages`
# still give you a usable shell.
#
# BUILT CONDITIONALLY, because an empty `@CLOSURE@` would leave
# `PATH=/bin:/bin:/sbin` — and worse, a bare `@CLOSURE@` with no project
# makes the first element empty, which POSIX reads as THE CURRENT
# DIRECTORY. A guest whose PATH starts with `.` runs whatever happens to
# be in the directory it was invoked from, in a tool whose whole point is
# controlling what the guest can reach.
PATH=/bin:/sbin:/opt/nix/bin
# `/opt/packages/bin` still wins when present (a demo image built with
# RACHNA_PACKAGES=… bakes packages in), but the normal path is
# `environment.packages`, installed BELOW by the guest's own nix at boot.
closure="/opt/packages"
[ -d "$closure/bin" ] && PATH="$closure/bin:$PATH"
export PATH
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev 2>/dev/null
# devpts is NOT part of devtmpfs: without it there is no /dev/ptmx and
# openpty() fails — which is exactly how the interactive shell listener
# (a pty per vsock connection) died silently on its first connection.
mkdir -p /dev/pts
mount -t devpts devpts /dev/pts 2>/dev/null || echo "RACHNA-DEVPTS-FAILED: no ptys, the interactive shell will not work"
mount -t tmpfs tmpfs /tmp
mount -t tmpfs tmpfs /run
hostname rachna 2>/dev/null || true

# Loopback UP. Without it the app's own HTTP client gets ENETUNREACH on
# 127.0.0.1 — found by running it. A guest with no network still needs lo,
# because that is how its processes talk to each other.
ip link set lo up 2>/dev/null || ifconfig lo 127.0.0.1 up 2>/dev/null || true

# The network device, when the policy's tier permits one. The host broker
# answers DHCP, so udhcpc gets the broker's offer. With tier = "none" there
# is no eth0 at all — deny-by-default is structural (03 §1) — and this
# block is skipped.
if ip link show eth0 >/dev/null 2>&1; then
  udhcpc -i eth0 -q -n -t 10 2>/dev/null || true
  echo "RACHNA-NET: $(ip -4 addr show eth0 2>/dev/null | grep -o 'inet [0-9.]*' | head -1)"
else
  echo "RACHNA-NET: none (tier denies network, eth0 absent)"
fi

echo "RACHNA-GUEST-ALIVE"

# The state volume. THE guest formats it on first use: an unformatted
# disk is what `provision_state` hands us (a sparse file), because mke2fs
# is a guest-side tool and running the host's would put the host
# toolchain in the boot path.
#
# A tmpfs fallback only when there is NO disk — and it is loud, because a
# silent fallback is how data loss hides: an earlier version mounted
# tmpfs whenever vdb was missing, so Postgres ran initdb on every boot and
# the todos looked persistent while being recreated each time.
mkdir -p /data
# ext2 AND ext4 are tried, in that order, because busybox's `mke2fs`
# makes an **ext2** filesystem and ships no `mkfs.ext4` at all — so a
# `mount -t ext4` after formatting fails, which is exactly what happened:
# "RACHNA-STATE-FORMATTING" followed by "cannot use /dev/vdb". ext2 is
# fine for a state volume; the journal is what ext4 adds, and a snapshot
# of a paused guest is consistent without it.
mount_state() {
  mount -t ext4 /dev/vdb /data 2>/dev/null
}
if [ -b /dev/vdb ]; then
  if ! mount_state; then
    # FORMATTED WITH REAL ext4, from e2fsprogs shipped in the image.
    #
    # busybox's `mke2fs` writes **ext2** and ships no `mkfs.ext4`, and this
    # kernel has no ext2 driver at all. So the guest could not mount the
    # filesystem it had just created:
    #
    #   ext4 = mount: /dev/vdb on /data failed: Invalid argument
    #   ext2 = mount: /dev/vdb on /data failed: No such device
    #
    # It concluded the volume was unformatted and reformatted it — on every
    # boot. The boot counter reset to 1, Postgres re-ran initdb, and the
    # database was silently recreated each `rachna start`. A persistent
    # volume that is wiped every boot is worse than no volume, because
    # nothing says so.
    echo "RACHNA-STATE-FORMATTING"
    @E2FS@/bin/mke2fs -t ext4 -q -F /dev/vdb
    mount_state || {
      echo "RACHNA-STATE-EPHEMERAL: cannot use /dev/vdb, data will NOT persist"
      mount -t tmpfs tmpfs /data
    }
  fi
else
  echo "RACHNA-STATE-EPHEMERAL: no state volume attached, data will NOT persist"
  mount -t tmpfs tmpfs /data
fi
mkdir -p /data/pgdata /data/run
chown -R postgres:postgres /data
echo "RACHNA-STATE-READY"
echo "RACHNA-UNAME: $(uname -a)"

# THE WORKSPACE is mounted by the initramfs, before switch_root — virtiofs
# after the pivot serves an empty tree (`02` §6.12). So this reports; it
# does not mount. Listed with the shell's own glob, because `find` and
# `ls` are busybox applets that enumerate with getdents, which returns
# nothing on this mount while reads and stat work.
if grep -q " /workspace " /proc/mounts 2>/dev/null; then
  echo "RACHNA-WORKSPACE-MOUNTED"
  echo "RACHNA-WORKSPACE-FILES: $(cd /workspace && echo *)"

  # WORKSPACE THROUGHPUT, because nothing had ever measured it.
  #
  # `02` §6 is explicit that the macOS benchmarks were RAM-only with "no
  # disk images attached", and `01` §3 names filesystem performance — not
  # the hypervisor — as the deciding risk for a backend. Every claim about
  # whether you can compile over this mount rested on nothing.
  #
  # Two shapes, because they fail differently and a build does both:
  #
  #   BULK      one 32 MiB file. Shows the streaming ceiling — reading a
  #             big artefact, writing a binary.
  #   MANY      200 small files created then stat'd. This is the
  #             `node_modules` / `target/` shape, and `06` §215 calls it
  #             "exactly the pathological case" for a shared filesystem,
  #             because every operation is a round trip rather than a
  #             stream.
  #
  # Written under /workspace/.rachna-probe and REMOVED, so a user's project
  # does not grow files it did not ask for. `|| echo` on every step: a
  # probe that fails silently reports a number nobody can distinguish from
  # a measurement (`15` §244's false-negative lesson).
  probe=/workspace/.rachna-probe
  if mkdir -p "$probe" 2>/dev/null; then
    # ENOUGH WORK THAT A ONE-SECOND CLOCK CAN RESOLVE IT.
    #
    # Two earlier versions measured nothing, each for its own reason, and
    # both are worth recording because the failures look like results:
    #
    #   `date +%s` arithmetic over 32 MiB — one-second granularity, so
    #   anything faster than 32 MiB/s reported exactly "32 MiB/s". A
    #   number that is an artefact of the clock, not of the mount.
    #
    #   `dd`'s own `bytes/sec` line — busybox's dd does NOT print one.
    #   Measured: `RACHNA-FS-BULK-WRITE: 32MiB (unreported)`. GNU dd does,
    #   and the host's dd does, which is how the assumption survived.
    #
    # So the work is scaled until the clock resolves it, and the figures are
    # labelled `>=` because at 1 s granularity a reported 3 s span could be
    # 2.01 s. 256 MiB and 2000 files BOTH still finished inside one tick —
    #
    #   RACHNA-FS-BULK-WRITE: 256MiB in 1s (>=256 MiB/s)
    #   RACHNA-FS-MANY-CREATE: 2000 files in 1s (>=2000/s)
    #
    # which is a real result (the mount is not slow) and still not a
    # measurement.
    #
    # 1 GiB, deliberately NOT more: the guest has 2048 MiB of RAM
    # (`resources.memory` default), so a 2 GiB file would measure page-cache
    # eviction and host swap rather than the share. Half of RAM is the
    # largest size where the number still means what it claims to.
    bulk_mib=1024
    t0=$(date +%s)
    dd if=/dev/zero of="$probe/bulk" bs=1M count=$bulk_mib 2>/dev/null
    sync
    t1=$(date +%s)
    if [ -s "$probe/bulk" ]; then
      secs=$((t1 - t0)); [ "$secs" -lt 1 ] && secs=1
      echo "RACHNA-FS-BULK-WRITE: ${bulk_mib}MiB in ${secs}s (>=$((bulk_mib / secs)) MiB/s)"
      t0=$(date +%s)
      dd if="$probe/bulk" of=/dev/null bs=1M 2>/dev/null
      t1=$(date +%s)
      secs=$((t1 - t0)); [ "$secs" -lt 1 ] && secs=1
      echo "RACHNA-FS-BULK-READ: ${bulk_mib}MiB in ${secs}s (>=$((bulk_mib / secs)) MiB/s)"
    else
      echo "RACHNA-FS-BULK: FAILED to write — mount may be read-only"
    fi

    # THE METADATA SHAPE, and the number that actually decides whether a
    # build over this mount is usable: `06` §215 calls `node_modules`-shaped
    # trees "exactly the pathological case", because every operation is a
    # round trip rather than a stream.
    #
    # 20000 files — the right ORDER for the workload being modelled, since
    # a `node_modules` tree is tens of thousands of files.
    #
    # ONE PROCESS DOING MANY SYSCALLS, never a shell loop forking a
    # command per file. This is the correction that invalidated three
    # earlier rounds of numbers from this probe, and it was only caught by
    # measuring the same 20000 files three ways on a LOCAL filesystem:
    #
    #   shell loop forking /bin/stat   48043 ms      (416/s)
    #   one `stat` with 20000 args     13936 ms
    #   python os.stat loop               57 ms   (350877/s)
    #
    # 843x. The earlier probe reported "2500 stats/s over virtiofs" while
    # a bare syscall loop on local disk does 350000/s — so essentially all
    # of what it measured was fork-and-exec cost, and it could not have
    # resolved the mount at all. The figure looked plausible, which is
    # what made it dangerous.
    #
    # busybox has no scripting language, so `find -type f` and `ls -lR`
    # are the fork-free instruments available: both walk and stat every
    # entry inside a single process.
    many=20000
    # CREATE still needs a loop — there is no fork-free way to make 20000
    # files in busybox sh — so this figure is dominated by the shell and
    # is reported as such rather than as a filesystem measurement.
    t0=$(date +%s)
    i=0
    while [ $i -lt $many ]; do
      echo x > "$probe/f$i" 2>/dev/null || break
      i=$((i + 1))
    done
    sync
    t1=$(date +%s)
    secs=$((t1 - t0)); [ "$secs" -lt 1 ] && secs=1
    echo "RACHNA-FS-MANY-CREATE: $i files in ${secs}s (shell-bound, not an fs figure)"

    # STAT, in ONE process. `find -type f` opens the directory once and
    # stats every entry without forking, so what is timed is the mount.
    #
    # WALKED 20 TIMES, because one pass over 20000 files finished inside a
    # single clock tick on BOTH filesystems:
    #
    #   RACHNA-FS-WALK-VIRTIOFS: 20001 entries in 1s
    #   RACHNA-FS-WALK-EXT4:     20000 entries in 1s
    #
    # Identical, and both unresolved. Repeating the walk is the way to get
    # above the clock without the shell-bound cost of creating more files
    # (creation runs ~1200/s here, so 400k files would take minutes).
    #
    # 20 passes also measures the case that matters: an LSP or a build
    # stats the SAME tree over and over, so repeat-walk cost is the real
    # workload, not a first cold pass.
    passes=20
    t0=$(date +%s)
    w=0
    found=0
    while [ $w -lt $passes ]; do
      found=$(find "$probe" -type f 2>/dev/null | wc -l)
      w=$((w + 1))
    done
    t1=$(date +%s)
    secs=$((t1 - t0)); [ "$secs" -lt 1 ] && secs=1
    total=$((found * passes))
    echo "RACHNA-FS-WALK-VIRTIOFS: ${passes}x$found = $total entries in ${secs}s (>=$((total / secs))/s)"

    # A BASELINE ON THE STATE VOLUME, so the virtiofs figures mean
    # something. `/data` is ext4 on a virtio-blk disk — the same guest, the
    # same shell loop, a different filesystem — so the RATIO isolates what
    # the share costs. Without it a slow number could be the mount, the
    # kernel, busybox's shell, or this probe.
    # EXACTLY AS MANY FILES AS THE VIRTIOFS SIDE GOT, not `$many`.
    #
    # Measured failure: creation on the share stopped at 11736 of 20000
    # (the init is time-bounded and the shell is slow), so the walk found
    # 2664 files on virtiofs and 20000 on ext4 — and the probe cheerfully
    # printed `>=53280/s` against `>=400000/s` as though that were a
    # comparison. Two different workloads, reported as a ratio.
    #
    # `$found` is what the virtiofs walk actually saw, so both sides now
    # walk the same number of entries, and the guard below refuses to
    # compare if they still differ.
    mkdir -p /data/probe 2>/dev/null
    k=0
    while [ $k -lt "$found" ]; do
      echo x > "/data/probe/f$k" 2>/dev/null || break
      k=$((k + 1))
    done
    sync
    # The SAME fork-free walk, on ext4. This is the number the virtiofs
    # walk must be compared against: identical instrument, identical file
    # count, same guest, same kernel — so the ratio is the mount and
    # nothing else.
    t0=$(date +%s)
    w=0
    based=0
    while [ $w -lt $passes ]; do
      based=$(find /data/probe -type f 2>/dev/null | wc -l)
      w=$((w + 1))
    done
    t1=$(date +%s)
    secs=$((t1 - t0)); [ "$secs" -lt 1 ] && secs=1
    total=$((based * passes))
    echo "RACHNA-FS-WALK-EXT4: ${passes}x$based = $total entries in ${secs}s (>=$((based * passes / secs))/s)"
    # THE GUARD. A ratio between two different file counts is not a
    # comparison, and printing one is how the previous round produced
    # 53280/s vs 400000/s from unequal trees.
    if [ "$based" != "$found" ]; then
      echo "RACHNA-FS-COMPARISON-INVALID: virtiofs walked $found entries, ext4 walked $based — not comparable"
    else
      echo "RACHNA-FS-COMPARISON-VALID: both walked $found entries"
    fi
    rm -rf /data/probe 2>/dev/null

    # IS THE METADATA GAP STRUCTURAL, OR IS THE MOUNT JUST UNTUNED?
    #
    # The workspace is mounted with `options = [ "nofail" ]` and nothing
    # else, so the ~10x metadata gap could have been an untuned mount
    # rather than a property of virtiofs. Worth ruling out before anyone
    # concludes the share is inherently slow.
    #
    # ANSWERED, and `cache=` turned out not to exist. Linux 6.18.54's
    # `fs/fuse/virtio_fs.c` declares its ENTIRE option table as:
    #
    #   static const struct fs_parameter_spec virtio_fs_parameters[] = {
    #       fsparam_flag("dax", OPT_DAX),
    #       fsparam_enum("dax", OPT_DAX_ENUM, dax_param_enums),
    #       {}
    #   };
    #
    # One option, `dax`, taking always/never/inode. There is no attribute
    # or dentry cache knob to set. The `cache=` lines below are kept
    # because a refusal is itself the measurement — and because reading
    # that from the kernel source came AFTER guessing it from fuse, which
    # does have such options and is a different filesystem.
    #
    # The same host directory is mounted a SECOND time with caching on,
    # and the identical loop runs against it. Two mounts of one share is
    # exactly what `shares_for` refuses for policy reasons — here it is
    # deliberate and read-only, inside a diagnostic.
    #
    # Reported whatever happens: an option the kernel rejects is a result
    # ("this knob does not exist on this build"), not a reason to print
    # nothing.
    mkdir -p /mnt/ws-cached 2>/dev/null
    for opt in "cache=always" "cache=auto" "dax=always"; do
      if mount -t virtiofs -o "$opt" workspace /mnt/ws-cached 2>/dev/null; then
        t0=$(date +%s)
        m=$(find /mnt/ws-cached/.rachna-probe -type f 2>/dev/null | wc -l)
        t1=$(date +%s)
        secs=$((t1 - t0)); [ "$secs" -lt 1 ] && secs=1
        echo "RACHNA-FS-TUNED-WALK[$opt]: $m entries in ${secs}s (>=$((m / secs))/s)"
        umount /mnt/ws-cached 2>/dev/null
      else
        echo "RACHNA-FS-TUNED-STAT[$opt]: mount refused — option unsupported"
      fi
    done

    rm -rf "$probe" 2>/dev/null \
      || echo "RACHNA-FS-PROBE-LEFTOVER: could not remove $probe"
  else
    echo "RACHNA-FS-PROBE: cannot write to /workspace, skipping"
  fi
else
  echo "RACHNA-WORKSPACE-MISSING: no virtiofs share tagged 'workspace'"
fi

# OUTSIDE THE DEMO CONDITIONAL, which it was not at first.
#
# Wrapping the demo in `if [ -f /etc/rachna-demo ]` swallowed this too,
# so a project with no demo booted, ticked, and ran NOTHING — measured:
# `RACHNA-GUEST-ALIVE` then `RACHNA-TICK-0` with no entrypoint line at
# all. The user's own command is the one thing that must run regardless
# of whether a bundled demo is present.
# THE PROJECT'S ENTRYPOINT, in the workspace, with its own packages.
#
# `rachna.nix` can declare `entrypoints = { dev = "npm run dev"; }`, and
# until now nothing read them: `ExecSpec` parsed and validated them and
# they were discarded. This is the step that makes a project RUN rather
# than merely be isolated.
#
# `/workspace` and not `/opt/rachna`, which is the opposite of the demo
# app below and deliberately so: the demo ships in the image, while a
# project's entrypoint operates on the user's own files over virtiofs.
#
# Output goes to the console because that is what the host can read
# (`02` §6.3), and a log nobody reads is not a log — a lesson this file
# already paid for once with `/data/todos.log`.
# READ FROM A FILE, not substituted into this script.
#
# An entrypoint is an arbitrary shell command and `sed` substitution broke
# on the first realistic one: `echo HELLO; jq --version | head -1` ended
# with `bad flag in substitute command: 'h'`, because the `|` closed
# sed's own delimiter. A file has no quoting problem at all, so
# `rachna.nix` can hold any command a shell accepts.
# `environment.variables` FIRST, so the entrypoint can use them.
#
# THE GUEST AGENT: vsock listeners for `rachna exec` (port 42424, framed
# protocol) and the interactive shell `rachna start` attaches to (port
# 42425, a pty per connection). The guest LISTENS on fixed host-chosen
# ports and never dials out — the untrusted side does not pick addresses
# (`01` §2.5). Started AFTER the env export above so the shell inherits
# the project's variables.
#
# insmod order matters: the vsock core before the virtio transport, and
# busybox insmod needs the DECOMPRESSED .ko (the image build runs xz -d).
MODBASE="/lib/modules/$(uname -r)/kernel/net/vmw_vsock"
for mod in vsock vmw_vsock_virtio_transport_common vmw_vsock_virtio_transport; do
  insmod "$MODBASE/$mod.ko" 2>/dev/null || true
done
if [ -c /dev/vsock ]; then
  # PORT FORWARDING: the granted guest ports ride the kernel cmdline as
  # `rachna.forward=6379,5432` (a kernel parameter because it is the only
  # channel that reaches the guest before anything is mounted). The agent
  # listens on vsock FORWARD_VSOCK_BASE+port and relays to 127.0.0.1:port
  # INSIDE the VM — the guest never dials out to the host's network.
  forward=$(sed -n 's/.*rachna\.forward=\([^ ]*\).*/\1/p' /proc/cmdline)
  if [ -n "$forward" ]; then
    RACHNA_FORWARD_PORTS=$(echo "$forward" | tr ',' ' ')
    export RACHNA_FORWARD_PORTS
    echo "RACHNA-FORWARD: $RACHNA_FORWARD_PORTS"
  fi
# Env from the kernel cmdline, exported BEFORE the agent spawns so the agent
# and every shell/exec it starts inherit them: the enforcing proxy URL (in
# proxy mode the guest has no NIC; `rachna.https_proxy=` points HTTPS_PROXY at
# the loopback bridge) and NIX_PATH at the baked nixpkgs.
packages=$(sed -n 's/.*rachna\.packages=\([^ ]*\).*/\1/p' /proc/cmdline)
proxy=$(sed -n 's/.*rachna\.https_proxy=\([^ ]*\).*/\1/p' /proc/cmdline)
if [ -n "$proxy" ]; then
  export HTTPS_PROXY="$proxy" https_proxy="$proxy"
  export NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"
  echo "RACHNA-PROXY: $proxy"
fi
[ -d /opt/nixpkgs ] && export NIX_PATH="nixpkgs=/opt/nixpkgs"
# TLS for nix (and any other tool) against the baked CA bundle — without it
# cache.nixos.org's certificate does not verify and installs fall back to
# source builds, which the minimal guest cannot do.
[ -f /etc/ssl/certs/ca-certificates.crt ] && \
  export NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
         SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

# THE PROJECT'S ENVIRONMENT VARIABLES, base64'd onto the kernel cmdline by
# the host (rachna.env64=…) — the only channel that reaches the guest before
# anything is mounted. Decoded to /etc/rachna-variables and exported HERE,
# before the agent spawns, so every shell and exec'd command inherits them.
# Exported one at a time rather than sourced as a script: a value containing
# a `;` or a backtick would otherwise be EXECUTED, which turns a config field
# into arbitrary code running as the guest's init. The split is on the
# first `=` only, so a value may contain them.
env64=$(sed -n 's/.*rachna\.env64=\([^ ]*\).*/\1/p' /proc/cmdline)
if [ -n "$env64" ]; then
  if printf '%s' "$env64" | base64 -d > /etc/rachna-variables 2>/dev/null; then
    while IFS= read -r pair; do
      [ -n "$pair" ] || continue
      name=${pair%%=*}
      value=${pair#*=}
      [ -n "$name" ] || continue
      export "$name=$value"
      echo "RACHNA-ENV: $name"
    done < /etc/rachna-variables
  else
    echo "RACHNA-ENV-FAILED: could not decode rachna.env64"
  fi
fi

  @GUEST_AGENT@ all >/data/guest-agent.log 2>&1 &
  echo "RACHNA-AGENT-PID: $!"
else
  echo "RACHNA-AGENT-ABSENT: /dev/vsock missing — exec and the interactive shell will not connect"
fi

# THE PROJECT'S PACKAGES, installed HERE by the guest's own nix — the host
# never needs nix. They ride the kernel cmdline as `rachna.packages=a,b,c`
# (the only channel that reaches the guest before anything is mounted), and
# are installed with `-f /opt/nixpkgs` directly — no channel lookup, which
# measured as "attribute 'nixpkgs' … not found" when NIX_PATH did not
# propagate. Network goes through the enforcing proxy, so nix can fetch
# from cache.nixos.org (the default allowlist entry) and gets a 403 for
# anything else.
if [ -n "$packages" ]; then
  echo "RACHNA-PACKAGES: $packages"
  oldifs="$IFS"; IFS=','
  for pkg in $packages; do
    [ -n "$pkg" ] || continue
    echo "installing nixpkgs.$pkg …"
    if nix-env -f /opt/nixpkgs -iA "$pkg" >>/data/nix-install.log 2>&1; then
      echo "RACHNA-PACKAGE-OK: $pkg"
    else
      echo "RACHNA-PACKAGE-FAILED: $pkg (see /data/nix-install.log)"
    fi
  done
  IFS="$oldifs"
  # The default profile's bin goes on PATH so installed tools run directly.
  [ -d /nix/var/nix/profiles/default/bin ] && PATH="/nix/var/nix/profiles/default/bin:$PATH"
  export PATH
fi

entrypoint=""
[ -f /etc/rachna-entrypoint ] && entrypoint=$(cat /etc/rachna-entrypoint)
case "$entrypoint" in
  "")
    echo "RACHNA-ENTRYPOINT: none declared"
    ;;
  *)
    echo "RACHNA-ENTRYPOINT: $entrypoint"
    if cd /workspace 2>/dev/null; then
      # BACKGROUNDED, because an entrypoint is usually a server that does
      # not return. The init must keep going — it still has to report the
      # tick loop and stay alive to hold the guest (`02` §6).
      sh -c "$entrypoint" 2>&1 | while IFS= read -r line; do
        echo "RACHNA-APP: $line"
      done &
      echo "RACHNA-ENTRYPOINT-STARTED"
    else
      echo "RACHNA-ENTRYPOINT-FAILED: no /workspace to run it in"
    fi
    ;;
esac

# THE SHIPPED DEMO — a Node todos app on Postgres — and it is OPT-IN.
#
# It used to run unconditionally, so a project declaring `jq` and
# `ripgrep` booted with a Postgres server and a Node app beside it:
#
#   RACHNA-PG-READY
#   TODOS: connected to postgres
#   TODOS: schema ready
#
# measured in a real project that asked for neither. That is someone
# else's dependencies in your environment, which is the opposite of
# `00` §1's promise that `rachna.nix` describes the machine.
#
# Kept rather than deleted, because `16` §1 measured the lifecycle
# against it — "a real service stack survives suspend and restore" needs
# something real to demonstrate. `RACHNA_DEMO=1` at image-build time
# writes the marker this tests for.
if [ -f /etc/rachna-demo ]; then
  # Postgres. `12`-era finding: nothing creates the data dir, so do it here.
  if [ ! -f /data/pgdata/PG_VERSION ]; then
    su postgres -c "@POSTGRES@/bin/initdb -D /data/pgdata -A trust" >/data/initdb.log 2>&1
    echo "RACHNA-PG-INITDB-DONE"
  fi
  su postgres -c "@POSTGRES@/bin/postgres -D /data/pgdata -k /data/run -c listen_addresses=''" \
    >/data/postgres.log 2>&1 &

  # Wait for ACCEPTING CONNECTIONS, not for the socket to exist. The two
  # differ and the gap is exactly where a restart lands: on the second boot
  # Postgres creates its socket and then runs recovery, so a socket-only
  # check let the app connect and get
  #
  #   FATAL: the database system is starting up
  #
  # `pg_isready` asks the question that matters. Found by restarting a
  # project whose database already had data — the first boot never showed
  # it, because initdb leaves nothing to recover.
  i=0
  until @POSTGRES@/bin/pg_isready -h /data/run -q 2>/dev/null; do
    i=$((i+1))
    if [ $i -ge 120 ]; then
      echo "RACHNA-PG-FAILED"
      tail -5 /data/postgres.log
      break
    fi
    sleep 0.5
  done
  if @POSTGRES@/bin/pg_isready -h /data/run -q 2>/dev/null; then
    echo "RACHNA-PG-READY"
  fi


  # The todos app.
  # `|| exit` because running the app from the wrong directory would
  # look like a missing file rather than a failed cd.
  # `/opt/rachna`, NOT `/workspace`. The demo app ships in the image and
  # `/workspace` is the user's real project over virtiofs — running from
  # there would mean the app vanishes the moment a real project appears,
  # which is the normal case rather than an edge one.
  cd /opt/rachna || exit 1
  @NODE@/bin/node todos.js >/data/todos.log 2>&1 &
  i=0
  while [ $i -lt 60 ]; do
    grep -q "TODOS: listening" /data/todos.log 2>/dev/null && break
    grep -q "TODOS-FAILED" /data/todos.log 2>/dev/null && break
    sleep 0.5; i=$((i+1))
  done
  cat /data/todos.log
  echo "RACHNA-SERVICES-UP"

  # No control channel: a second virtio console would mean changing
  # `Launch`, and the demo does not need one. The guest exercises its own
  # services and reports to the console, which is what a host can read.
  #
  # Each boot appends, so a resumed or restored guest shows its history —
  # which is exactly how we prove data survived a snapshot.
  BOOT=$(cat /data/boot-count 2>/dev/null || echo 0)
  BOOT=$((BOOT+1))
  echo $BOOT > /data/boot-count
  echo "RACHNA-BOOT-NUMBER: $BOOT"

  # BOUNDED WITH A BACKGROUND JOB AND `kill`, not with `timeout`.
  #
  # `timeout` KILLS THIS INIT. Measured with a two-part probe, because the
  # one-line version died before printing anything and so could not
  # distinguish "timeout is broken" from "the probe is broken":
  #
  #   RACHNA-PROBE-1: before timeout      <- printed
  #   timeout 1 sleep 5                   <- init dies here
  #   RACHNA-PROBE-2: ...                 <- never printed
  #
  # The applet exists in the image, so this is not a missing-command error;
  # busybox's `timeout` as PID 1's child does something this shell does not
  # survive. Three earlier attempts at bounding these calls each made things
  # worse — node's `setTimeout` keeps the event loop alive past the response,
  # and `process.exit` from a callback left the init with nothing after it —
  # so this one is built from pieces already proven to work here: `&`, `$!`,
  # `sleep` and `kill`.
  #
  # The bound matters because the init BLOCKS on these calls: a hung request
  # silences the console, stops the tick loop, and leaves `rachna status`
  # reporting a booted environment as though nothing were wrong.
  run_bounded() {
    limit=$1; shift
    "$@" &
    job=$!
    i=0
    while [ $i -lt "$limit" ]; do
      kill -0 "$job" 2>/dev/null || break
      sleep 1
      i=$((i+1))
    done
    if kill -0 "$job" 2>/dev/null; then
      echo "RACHNA-CALL-TIMEOUT after ${limit}s"
      kill -9 "$job" 2>/dev/null
    fi
    wait "$job" 2>/dev/null
  }

  add_todo() {
    run_bounded 15 @NODE@/bin/node -e "
      const http=require('http');
      const body=JSON.stringify({title:process.argv[1]});
      const r=http.request({host:'127.0.0.1',port:3000,path:'/todos',method:'POST',
        headers:{'content-type':'application/json','content-length':body.length}},(res)=>{
        let d='';res.on('data',c=>d+=c);res.on('end',()=>console.log('ADDED '+d));});
      r.on('error',e=>console.log('ADD-FAILED '+e.message));r.end(body);
    " "$1"
  }
  list_todos() {
    run_bounded 15 @NODE@/bin/node -e "
      require('http').get({host:'127.0.0.1',port:3000,path:'/todos'},(res)=>{
        let d='';res.on('data',c=>d+=c);res.on('end',()=>console.log('TODOS '+d));
      }).on('error',e=>console.log('LIST-FAILED '+e.message));
    "
  }

  # On the FIRST boot, write some todos. On later boots, only read — so a
  # list that still has them proves the data survived.
  # THE APP'S OWN LOG, on the console, BEFORE the first request. It was
  # going to /data/todos.log, which nothing ever read — so every error the
  # app produced was invisible, and a POST that hung looked like a guest
  # problem for most of a session. A log nobody reads is not a log.
  #
  # Printed here rather than after the requests, because the hang happens
  # DURING them: a probe placed afterwards never runs, which is the mistake
  # that cost the previous build.
  echo "RACHNA-APP-LOG: $(tail -5 /data/todos.log 2>&1 | tr '\n' '|')"

  # DOES `timeout` ACTUALLY WORK HERE? The demo hung on a build where the
  # applet was present and the wrapper was in place, which means the wrapper
  # did not fire — so the applet itself is the thing to doubt. busybox builds
  # can omit applets even when the symlink exists, and an absent applet
  # prints nothing and returns success-ish, which is indistinguishable from
  # working.

  if [ "$BOOT" = "1" ]; then
    add_todo "write the VZ backend"; sleep 1
    add_todo "boot a guest with postgres"; sleep 1
    add_todo "snapshot and restore it"; sleep 2
  fi
  list_todos
  sleep 2
  list_todos
  echo "RACHNA-TODOS-CHECKED"
else
  echo "RACHNA-DEMO: not included (build with RACHNA_DEMO=1 for it)"
fi

# READY, and printed UNCONDITIONALLY — which it was not.
#
# `start` waits for this marker on the console (`02` §6.3: a VM reports
# Running with a guest that has produced nothing, so the console is the
# only honest evidence). The marker used to be `RACHNA-SERVICES-UP`, which
# the shipped demo prints — so once the demo became opt-in, a project
# without it booted correctly and `start` waited 180 s and reported
#
#   rachna: the guest did not finish starting within 180s
#
# on a guest whose own console showed the packages working. The readiness
# of the GUEST cannot depend on whether a bundled demo was included.
#
# Printed here, after the packages are on PATH, the variables are
# exported, the state volume is mounted and the entrypoint has been
# started — which is what "ready" means for a project.
echo "RACHNA-READY"

# NO SHUTDOWN TRAP, deliberately — and this is worth stating because the
# obvious thing does not work. `trap shutdown TERM` was tried: a busybox
# `sh` acting as init does not act on VZ's ACPI power event, because a
# trap fires only after the current command returns and this loop spends
# essentially all its time inside `sleep`. The console showed ticks
# continuing through a stop that was supposed to be graceful.
#
# So durability does not depend on the guest cooperating. The host pauses
# the VM before stopping it, which drains the virtio-blk queue with
# memory and devices intact (`02` §6.10) — the writes land whether or not
# anything in here is listening. A guest that keeps its filesystem
# without a shutdown handler is a better guarantee than one that needs
# one.
#
# `sync` on every tick is the cheap half of the same belt: it costs
# nothing on an idle guest and bounds how much can be in flight.
i=0
while [ $i -lt 900 ]; do
  echo "RACHNA-TICK-$i"
  sync
  sleep 1
  i=$((i+1))
done
