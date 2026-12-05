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

Early days, honestly stated: the CLI and the macOS backend work end to end,
with **no nix required on your Mac** — `rachna.nix` is parsed natively and the
guest image ships with nix inside it, so declared packages install in the VM
at boot. The Linux/Cloud Hypervisor launch path is not built yet — Linux
binaries publish, but `rachna start` on Linux exits 70 (unimplemented)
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

**One** guest image is published per architecture — a small compressed
archive with busybox, the rachna agent, and **nix plus the pinned nixpkgs
baked in**. `nix` works inside the VM out of the box: its only network route
is the enforcing CONNECT proxy, and the default `network.allow` ships
`cache.nixos.org:443`, so `nix-env -iA nixpkgs.<anything>` fetches from the
binary cache and gets a 403 for every other host. (The heavier NixOS guest
(`guest/guest.nix`, systemd + devenv) exists in the repo and booted on real
Apple Silicon during development, but is not published while it is being
reworked.)

Downloading the binary in a **browser** instead will get you a macOS malware
dialog — `rachna` links Virtualization.framework, which Gatekeeper
scrutinises when no Developer ID vouches for it. `curl` does not set the
quarantine attribute, so the installer normally needs nothing extra — and if
the binary *is* quarantined (browser download first), `install.sh` prints why
and removes the mark itself. Removing it needs **no password**: the binary
lives in your home (`~/.local/bin`), which you own; only a root-owned prefix
like `/usr/local/bin` would ask for one (`sudo xattr -d
com.apple.quarantine /usr/local/bin/rachna`). The brew tap needs none of
this — a brew-installed binary is never quarantined.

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

One image serves every project — it is downloaded once by the installer into
`~/.rachna/guests/`, and each project writes only its own disk.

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
guest. `environment.packages = [ "devenv" "ripgrep" … ]` takes any nixpkgs
attribute name, checked by nix itself against the pinned revision; the guest
installs them at boot with its own `nix-env` (through the proxy — only
allowlisted hosts answer), into its per-project disk, so the tools are on
PATH from the first `start`.

`environment.packages` takes **any nixpkgs attribute name**, and Rachna does not
check the list: Nix does, against the pinned revision baked into the image, and
it gives a better answer than a copy of the package set would. There is one
shared image for all projects — declared packages are installed *inside the VM
at boot* into the project's own disk, so the first `start` that declares a new
package takes as long as that `nix-env` run (console shows
`RACHNA-PACKAGE-OK: <name>` per package), and every later `start` of the same
project is instant.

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
# 0. once, on your Mac (no nix, no password — see Install):
brew tap rachna-dev/rachna && brew install rachna
# or: curl -fsSL https://raw.githubusercontent.com/rachna-dev/rachna/main/ci/install.sh | sh

cd ~/Projects/todo-api
rachna init            # writes rachna.nix — edit it: packages, ports, network, env
rachna start           # prints the grants, waits for `a`, boots, drops you INTO the guest shell

# rachna.nix for a web app with a database:
#   environment.packages  = [ "nodejs_22" "postgresql_16" ];
#   environment.variables = { NODE_ENV = "development"; DATABASE_URL = "postgres://localhost/todo"; };
#   services.postgres     = { enable = true; port = 5432; };
#   entrypoints           = { dev = "npm run dev"; test = "npm test"; };
#   ports                 = [ { guest = 5432; host = 5432; } ];   # host 127.0.0.1:5432 -> guest :5432
#   tools                 = [ { kind = "lsp"; name = "rust-analyzer"; } ];
#   network.allow         = [ "cache.nixos.org:443" "registry.npmjs.org:443" ];

# ...in the guest shell now: the packages are installed (by the guest's own nix),
# the env vars are set, `npm run dev` runs, postgres is on 127.0.0.1:5432 —
# reachable FROM YOUR MAC at 127.0.0.1:5432 through the forwarded port.
# `exit` leaves the VM running...

rachna exec "npm test"   # ...from another tab, against the SAME running VM
rachna run dev           # same, but runs the declared entrypoints.dev in the VM
rachna start             # a second `start` in the same dir ATTACHES another terminal to the running VM

# LSP from your editor: symlink rachna as the tool's name once
ln -s ~/.local/bin/rachna ~/.rachna/bin/rust-analyzer
# your editor runs `rust-analyzer …` on the host; it executes INSIDE the VM

rachna status            # this project: running, and what it is allowed
rachna status --all      # EVERY project with a live VM, with its source directory
rachna suspend           # park it (1.3s measured); costs no vCPU while parked
rachna resume            # ...and bring it back (0.8s measured)
rachna stop              # shut this project down for good
```

Each directory with a `rachna.nix` is its own VM, and several run at once in the
background — the VM is held by a detached supervisor, not by your terminal.
`rachna status --all` answers "what did I leave running" from anywhere.
`exec`/`run` with nothing running refuse with exit 77 and say `rachna start first`.

## Commands

Everything `rachna --help` lists, grouped, with what works today:

**Environment — the lifecycle** (all working)

| Command | What it does |
|---|---|
| `rachna init` | write a starter `rachna.nix` — `tier = "allowlist"` with only `network.allow = [ "cache.nixos.org:443" ]` active, so `nix` can fetch packages out of the box. Enforced **rootlessly** on macOS via the CONNECT proxy (see *Network enforcement*) |
| `rachna start` | print the grants every time, then boot the VM **if not already running** and at a terminal drop you into the guest shell. At a terminal the gate waits for `a`; with **no TTY** (CI/pipeline) it accepts automatically after printing the summary, and says so. Declared `environment.packages` install inside the guest at boot |
| `rachna stop` | graceful shutdown (guest init unmounts + syncs), then discard state |
| `rachna suspend [name]` / `rachna resume [name]` | write the guest's memory to disk and stop / bring it back |
| `rachna snapshots` | what is parked, and which can be resumed |
| `rachna status` | running / suspended / stopped, and what each is allowed |
| `rachna status --all` | every project with a live VM, with pid and source directory — the global "what is running" list |
| — | there is no `build` verb: `environment.packages` install inside the guest at `start`, via the guest's own nix. Nothing is built on the host, ever |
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


Port forwarding and secret placeholders are live: `ports = [ { guest = 6379; host = 6379; } ]`
binds **127.0.0.1** on the host and relays to the guest over vsock (no host
network device, so it works on a stock Mac with no root; verified live:
a guest service on 9090 answers on the host's 127.0.0.1:19090). In proxy
mode guest port 8080 is the proxy bridge's own port, so forwarding it is
refused with a clear message. `environment.variables` are delivered to the
guest base64-encoded on the kernel command line and exported before anything
starts, so `exec` and the shell both see them. A declared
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
| `start`, nothing running, at a terminal | gate → `a` → boot (the guest installs any declared `environment.packages` itself via nix, logging to the console) → you are **in the guest shell** |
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
