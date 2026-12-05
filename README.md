# Rachna

> **One tool on your machine. Everything else runs in an isolated Linux VM you can
> pause, snapshot, or throw away.**

Each project gets a Linux virtual machine with **deny-by-default** access to your
host — no network, no filesystem, no credentials — unless `rachna.nix` says so.
The config file is the only authority, it lives in your repo, and its permissions
are shown to you every single time the environment starts.

```
$ cd ~/Projects/todo-api
$ rachna init
wrote rachna.nix
edit it, then: rachna start

$ rachna start

  rachna.nix grants, first run:

  network   registry.npmjs.org:443
  fs        none
  tool      none
  port      none
  secret    none (development profile forbids it)

  this config has not run here before.

  [a] accept all and start
  [q] quit, and change rachna.nix first

started
  console: ~/.rachna/projects/todo-api-ae1b5d9d/run/console.log
  stop it with: rachna stop

/workspace # npm run dev        <- at a terminal, `start` drops you INTO the
                                   guest shell (like `devenv shell`); `exit`
                                   leaves the VM running
```

In another tab, while it runs: `rachna exec "npm test"` runs a command inside
the same running VM and streams its output, and a second `rachna start` in the
same directory just attaches another shell to it. Each directory with a
`rachna.nix` is its own VM. Closing the terminal that started it shuts the VM
down gracefully. Inside the VM you are root — the VM is the boundary; the host
stays deny-by-default.

You press `a`. There is no flag that skips this at a terminal — `--accept` exists
for CI and does nothing when stdin is a TTY, deliberately: a flag that worked
interactively would let you accept a cloned repo's permissions in the same breath
as asking to start it.

## Platform support

| | |
|---|---|
| macOS, Apple Silicon | Virtualization.framework — working |
| Linux | Cloud Hypervisor — in progress |

Early days, honestly stated: the CLI and the macOS backend work end to end.
The default guest is a busybox stand-in; the real NixOS guest
(`guest/guest.nix`) boots on Apple Silicon too via `RACHNA_GUEST=real-ext4`
(see below), and the Linux/Cloud Hypervisor launch path is not built yet —
Linux binaries publish, but `rachna start` on Linux exits 70 (unimplemented)
rather than pretending.

## Install

```sh
brew tap rachna-dev/rachna && brew install rachna
# or, without Homebrew:
curl -fsSL https://raw.githubusercontent.com/rachna-dev/rachna/main/ci/install.sh | sh
```

Fetches the binary and the Linux guest image for your machine, verifies both
against published checksums, and puts `rachna` in `~/.local/bin`. No Nix
needed. Pin a version with `RACHNA_VERSION=v0.1.0`; the default is `latest`.

Two guest images are published per architecture, and they are different
things:

| | size | what it is |
|---|---|---|
| default | ~143 MB | A busybox root. Proven on real hardware, and what `rachna start` boots today. Runs a fixed demo rather than a declared service set. |
| `RACHNA_GUEST=real` | ~637 MB | `guest/guest.nix` built for real, squashfs root — a NixOS system with systemd and `devenv` in the image. For the Linux/Cloud Hypervisor path: VZ on macOS cannot attach a squashfs (measured: `the storage device attachment is invalid`). |
| `RACHNA_GUEST=real-ext4` | larger | The same NixOS guest as a bare ext4 disk — the only root shape VZ attaches on a Mac. **Booted on real Apple Silicon: kernel, initrd, ext4 root, systemd activation, the rachna agent and `rachna exec` all pass** (measured: `Linux rachna 6.18.54 … aarch64`, `devenv`/`nix`/`direnv` on PATH). The agent prints the `RACHNA-READY` console marker once its vsock listeners are bound, so `rachna start` reports `started` as soon as exec/shell are actually servable. |

The real guest is the one Rachna is designed around; it stays opt-in because
it is ~4× the stand-in's size, not because it is unproven — booting an
unbooted image as the default would make a user's first `rachna start` the
thing that discovers it does not work.

Downloading the binary in a **browser** instead will get you a macOS malware
dialog — `rachna` links Virtualization.framework, which Gatekeeper
scrutinises when no Developer ID vouches for it. `curl` does not set the
quarantine attribute, so the installer sidesteps that; if you do download it
by hand, run `xattr -d com.apple.quarantine rachna` first.

## Building from source

Needs [Nix](https://nixos.org/download) with flakes, and macOS on Apple Silicon.

```sh
git clone git@github.com:rachna-dev/rachna.git && cd rachna
devenv shell -- build          # compiles and signs it for Virtualization.framework
bash ci/build-guest.sh         # the guest image, ~10 min, 615 MB
```

Use `devenv shell -- build` rather than `cargo build` on macOS: the binary
needs the `com.apple.security.virtualization` entitlement to create a VM at
all, and every relink discards it. The signature is ad-hoc — no certificate
or Apple account involved. A binary you build yourself is not quarantined and
never hits Gatekeeper, so building from source is also the no-Apple-account
path around the macOS malware dialog on the downloaded release; a
Developer ID–notarized release (repo variable `NOTARIZE=true` plus the
`APPLE_*` secrets in `release.yml`) removes the `xattr` step instead.

Then in any project directory:

```sh
rachna init && rachna start
```

The build is a one-time cost — the guest image is shared across every project
(`~/.rachna/guests/`), so ten projects cost one image plus whatever each writes.

## What `rachna.nix` accepts today

```nix
{
  # ── what is in the environment ──────────────────────────────────────────
  environment.packages  = [ "nodejs_22" "postgresql_16" ];   # any nixpkgs name
  environment.variables = { NODE_ENV = "development"; };

  services.postgres = { enable = true; port = 5432; };
  entrypoints       = { dev = "npm run dev"; };              # rachna run dev

  # ── what it is allowed to do ────────────────────────────────────────────
  tier = "allowlist";                              # open | internet | allowlist | none
  profile = "development";                         # sealed | development | online

  network.allow = [ "registry.npmjs.org:443" ];    # empty list = no network

  ports = [ { guest = 3000; host = 3000; } ];

  tools = [                                        # a tool is its own principal
    { kind = "lsp"; name = "rust-analyzer";
      network = false; }                           # defaults to false
  ];

  resources = { cpus = 4; memory = "2GB";
                disk = "500MB"; processes = 512; }; # disk default 20GB, sparse

  filesystem.mounts = [                            # DIRECTORIES, not files
    { source = "~/.config/git";                    # ~ = your home
      target = "~/.config/git";                    # ~ = the guest's home
      access = "read-only"; }                      # read-only unless stated
  ];
}
```

The project directory containing `rachna.nix` is **mounted automatically** —
you never declare it. It lands on `/workspace` in the guest, read-write,
because a guest that cannot write to the workspace cannot compile or install
anything. `rachna.nix` itself is excluded from that mount: a guest able to
edit its own policy could grant itself permissions.

`filesystem.mounts` is for everything *else*, and each entry must be a
**directory** — Virtualization.framework shares a directory, never a single
file. `source = "~/.gitconfig"` is refused rather than silently widened to
`~`, which is why the example above shares `~/.config/git` (where git also
looks) instead.

Every field is optional. An empty `rachna.nix` is valid and gives you the base
guest — busybox plus the rachna agent, fetched prebuilt (measured live: the
published stand-in has no `devenv` on PATH). Anything else comes from
`environment.packages = [ "devenv" "ripgrep" … ]`, fetched host-side into the
project's own image; `devenv` is also baked into the real NixOS guest
(`RACHNA_GUEST=real-ext4`, booted on Apple Silicon; `real` is the squashfs
shape for the Linux/Cloud Hypervisor path).

`environment.packages` takes **any nixpkgs attribute name**, and Rachna does not
check the list: Nix does, against the pinned revision, and it gives a better
answer than a copy of the package set would. A project that declares packages
gets its own guest image, keyed by the package set — so two projects declaring
the same thing share one image and the second one's first start is a cache hit.

Deleting a line makes the environment **stricter**, never looser. An empty
allowlist denies all network rather than permitting it.

A project cannot pin its own nixpkgs revision — that belongs to the `rachna`
version, so two people with the same `rachna.nix` get the same machine.

## Network enforcement (and why a stock Mac can run an allowlist)

`tier` decides what network the VM gets at all:

| tier | meaning | enforcement |
|---|---|---|
| `none` | **no network device attached** — deny-by-default is structural | nothing to enforce; there is no NIC |
| `allowlist` | only `network.allow` entries | see below |
| `internet` / `open` | unrestricted | device attached, no per-host filtering |

On macOS the classic data-path enforcement is a BPF filter on the WAN
interface — and `/dev/bpf` is `crw------- root:wheel`, so a stock Mac **cannot
open it** (measured: EACCES as uid 501). Rachna never silently downgrades, so
this used to mean `tier = "allowlist"` refused to start on a normal Mac.

The fix is to make the allowlist enforceable with **no privilege at all**: in
proxy mode the guest gets **no network device**, so there is no data path to
filter or bypass. Its only route out is a loopback CONNECT proxy inside the
guest (port 8080, bridged by the agent over vsock to port 41080 on the host),
where the host answers every `CONNECT host:port` through the one policy engine.
Only HTTPS CONNECT is proxied — plain-HTTP absolute-URI requests get a 405,
because a host allowlist cannot be checked honestly against cleartext — and
literal IPs are refused under an allowlist (a name list that resolves for the
guest is not a boundary). Verified live on an unprivileged Mac: the guest has
no `eth0`, `CONNECT example.com:443` → `403 not in network.allow`,
`CONNECT 93.184.216.34:443` → 403, `CONNECT cache.nixos.org:443` → 200 and the
connection relays. When the host *can* create a tap (root, or Linux with the
helper), the broker path on a socketpair is used instead; the policy decision
is the same either way.

## Examples

[`examples/`](examples/) has three copy-and-run projects:
[`minimal`](examples/minimal/) (one package),
[`node-postgres`](examples/node-postgres/) (Node + Postgres in the VM, both
ports forwarded to 127.0.0.1 on the host), and
[`devenv`](examples/devenv/) (devenv + direnv as plain packages; the guest
consumes `devenv.nix`/`.envrc` itself).

## A typical session

```sh
cd ~/Projects/todo-api
rachna init            # writes rachna.nix — edit it: packages, ports, network
rachna start           # prints the grants, waits for `a`, boots, drops you INTO the guest shell
# ...in the guest shell now: npm run dev, etc. `exit` leaves the VM running...
rachna exec "npm test" # ...from another tab, against the SAME running VM
rachna status          # what is running, and what it is allowed
rachna suspend         # park it (1.3s measured); the project costs no vCPU while parked
rachna resume          # ...and bring it back (0.8s measured)
rachna stop            # shut it down for good
```

Each directory with a `rachna.nix` is its own VM. A second `rachna start` in the
same directory attaches another shell to the already-running VM instead of
booting a second one. `exec`/`run` with nothing running refuse with exit 77 and
say `rachna start first`.

## Commands

Everything `rachna --help` lists, grouped, with what works today:

**Environment — the lifecycle** (all working)

| Command | What it does |
|---|---|
| `rachna init` | write a starter `rachna.nix` — `tier = "allowlist"` with only `network.allow = [ "cache.nixos.org:443" ]` active, so `nix` can fetch packages out of the box. Enforced **rootlessly** on macOS via the CONNECT proxy (see *Network enforcement*) |
| `rachna start` | print the grants every time, then boot the VM **if not already running** and at a terminal drop you into the guest shell. At a terminal the gate waits for `a`; with **no TTY** (CI/pipeline) it accepts automatically after printing the summary, and says so. **Builds the project's image first** when `environment.packages` is declared and no image carries them yet — the fetch/build logs stream on your terminal |
| `rachna stop` | graceful shutdown (guest init unmounts + syncs), then discard state |
| `rachna suspend [name]` / `rachna resume [name]` | write the guest's memory to disk and stop / bring it back |
| `rachna snapshots` | what is parked, and which can be resumed |
| `rachna status` | running / suspended / stopped, and what each is allowed |
| `rachna build` | build this project's guest image host-side from `environment.packages`, ahead of time (CI, or before you sit down). `start` does this automatically when needed — first start fetches, later starts are instant. Works from an installed binary too (builder script embedded; guest agent is the published prebuilt one from `~/.rachna/libexec/`) |
| `rachna exec <cmd>` | run a command in the **running** VM; stdout/stderr stream to your terminal, exit code propagates |
| `rachna run <name>` | run a declared `entrypoints.<name>` command **in the running VM** (e.g. `entrypoints = { dev = "npm run dev"; }` → `rachna run dev`); streams output, propagates the exit code, refuses with exit 77 when nothing is running |

**Tool shims** (working): symlink `rachna` under a tool's name —
`ln -s ~/.local/bin/rachna ~/.rachna/bin/rust-analyzer` — and run
`rachna <tool> [args…]` as `rust-analyzer [args…]`: an **exposed** tool
(`tools.expose` in `rachna.nix`) runs inside the running VM with arguments
verbatim. Only exposed tools are proxied; the refusal names the exact grant
that would allow it.

**Editing permissions**: there are deliberately no `allow`/`revoke`/`expose`/`add`/`set`/`secret`
verbs — `rachna.nix` is the only authority and there is no temporary grant. Edit the
file by hand; an unknown verb says so. A change while the VM runs is detected and shown
by `status` (never auto-applied); restart to apply it, and the gate asks again if the
change widens the grants.

**Config & audit** (parsed, **not built yet**, exit 70): `config inspect|diff|validate`,
`doctor`, `audit [--narrow] [--ci]`, `explain <run-id>`.

Port forwarding and secret placeholders are live: `ports = [ { guest = 6379; host = 6379; } ]`
binds **127.0.0.1** on the host and relays to the guest over vsock (no host
network device, so it works on a stock Mac with no root; verified live:
a guest service on 6379 answers on the host's 127.0.0.1:6379). A declared
`secrets = [ "GITHUB_TOKEN" ]` gives the guest
`GITHUB_TOKEN=rachna-placeholder-GITHUB_TOKEN` — the env var keeps the
application's own name; only the placeholder value carries the rachna
marker, and never the real value. The host-side proxy that would substitute the real value
on the way out (`00` §3.6) is **not built yet**.

Port forwarding and secret placeholders are live: `ports = [ { guest = 6379; host = 6379; } ]`
binds **127.0.0.1** on the host and relays to the guest over vsock (no host
network device, so it works on a stock Mac with no root); a declared
`secrets = [ "GITHUB_TOKEN" ]` gives the guest
`GITHUB_TOKEN=rachna-placeholder-GITHUB_TOKEN` — the env var keeps the
application's own name; only the placeholder value carries the rachna
marker, and never the real value. The host-side proxy that would substitute the real value
on the way out (`00` §3.6) is **not built yet**.

## How the guest reaches your Mac (and your Mac reaches the guest)

Four channels, all declared in `rachna.nix`, all enforced host-side:

| channel | declared as | direction | status |
|---|---|---|---|
| workspace + mounts | project dir is automatic (`/workspace`, rw); `filesystem.mounts` for the rest | host ↔ guest files | working (virtiofs; `rachna.nix` itself is excluded from the mount) |
| port forwards | `ports = [ { guest = 6379; host = 6379; } ]` | host `127.0.0.1:host` → guest `127.0.0.1:guest` over vsock | working, live-verified |
| tool shims | `tools = [ { kind = "lsp"; name = "rust-analyzer"; } ]` + symlink `rachna` as the tool name | you run `rust-analyzer …` on the host; it executes in the VM | working; only exposed tools proxy, the refusal names the narrowest grant that would allow it |
| secrets | `secrets = [ "GITHUB_TOKEN" ]` | guest sees `GITHUB_TOKEN=rachna-placeholder-GITHUB_TOKEN`; the real value never enters the VM | placeholder working; the host-side substitution proxy is **not built yet** |

And outbound: see *Network enforcement* above. `rachna exec "…"` / `rachna run <name>`
are the fifth channel — commands you send into the running VM over the api socket,
stdio streamed, exit code propagated.

## What happens in which scenario

| Scenario | Behavior |
|---|---|
| `start`, nothing running, at a terminal | gate → `a` → **build the project image first if `environment.packages` is declared and not built yet, with the fetch/assembly logs streaming on your terminal** → boot → you are **in the guest shell** |
| `start`, nothing running, in CI (no TTY) | gate → prints the summary, then **auto-accepts** (announced: `not a terminal — accepting`) → boot → returns when the guest prints its ready marker. At a terminal there is no flag that skips the keypress |
| `start`, VM already running | prints `already running`, attaches another shell to the **same** VM |
| you type `exit` in the guest shell | back at your host prompt; **the VM keeps running** |
| you close the terminal that started it | SIGHUP → supervisor shuts the VM down **gracefully** |
| `exec` / `run`, VM not running | `nothing is running here — rachna start first` (exit 77) |
| `exec` in the first seconds after `start` | retried until the guest agent channel is up (up to ~45s, covering the 30s agent-connect budget), then runs |
| `stop` | asks the supervisor gracefully first, signals only what survives |
| `rachna.nix` edited while running | **detected, never auto-applied** — `status` shows `⚠ rachna.nix changed since start (…) — restart to apply`; a widening change makes the restart's gate ask again |
| guest edits its own `rachna.nix` | possible (workspace is rw; the exclusion is advisory), but it changes nothing until the host re-reads it at the next `start` — the guest is never the authority |

Suspend and resume are measured at **1.3s** and **0.8s** for a ~128 MiB snapshot
of a guest running Postgres and Node. A suspended project costs no vCPU.

## How it fits together

```
you                      rachna (host binary)                 guest VM
│                              │                                  │
│  rachna start ─────────────► │ gate: print grants, wait for `a` │
│                              │ spawn supervisor (holds the VM)  │
│                              │   supervisor: VZ VM + api.sock   │
│                              │        │ connect vsock 42424/42425 ▼
│                              │        │              rachna-guest-agent (in image)
│                              │        │                ├─ 42424: framed exec protocol
│                              │        │                ├─ 42425: pty login shell per conn
│                              │        │                ├─ 40000+port: forwarder per granted port
│                              │        │                │    (→ 127.0.0.1:port inside the VM)
│                              │        │                └─ 8080: CONNECT-proxy bridge ─► host proxy
│                              │        │                     on vsock 41080 (allowlist mode, no NIC)
│  ◄── in the guest shell ◄────┼── api.sock ◄─ Shell frames ◄──────┘
│  (exit → VM stays up)        │
│                              │
│  rachna exec "cmd" ────────► │ api.sock ── Exec frame ──► agent ──► sh -c "cmd"
│  ◄── streamed output + code ─┘ ◄── Stdout/Stderr/Exited frames ◄─┘
│
│  app on host 127.0.0.1:6379 ► │ listener ── vsock 46379 ──► forwarder ──► guest :6379
│
│  rachna stop ──────────────► │ request file → supervisor → guest init syncs → VM dies
│
└── terminal closes ─────────► SIGHUP → same graceful shutdown as `stop`

host policy (deny-by-default) is enforced ON THE HOST, never trusted to the
guest: in allowlist mode with no tap capability the guest gets **no NIC at all**
and every connection crosses the CONNECT proxy on vsock 41080, decided per
request by the one policy engine (measured live: `CONNECT example.com:443` →
403, literal IPs → 403, `CONNECT cache.nixos.org:443` → 200); with tap
capability, frames cross an L2 broker on a socketpair instead. Either way
`tier = "none"` means no network device at all. fs is virtiofs mounts only,
env vars are injected by name, .git is tamper-checked at start/stop.
```

## Where things live

```
~/.rachna/
├── guests/26.11-3181085-aarch64/     the guest image — SHARED by all projects
└── projects/todo-api-ae1b5d9d/
    ├── rachna.db                     approvals and the audit trail
    ├── disks/root.img, state.img      this project's own disks
    ├── snapshots/<name>.vzvmsave      named snapshots
    └── run/                           console, pids — dies with the VM
```

Deleting `~/.rachna/` removes every trace. Nothing is installed elsewhere.

## Why a VM and not a container

A container shares your kernel. The isolation claim here is that a compromised
dependency in one project cannot read your SSH keys, reach your other projects,
or phone home — and a shared kernel makes that a much harder claim to keep.
Hardware virtualization is the boundary; the policy file decides what crosses it.

On macOS this is Apple's Virtualization.framework, which is also why
`ci/sign-macos.sh` exists: the binary needs an entitlement to create VMs at all.

## License

Not yet chosen.
