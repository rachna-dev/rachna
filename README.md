# Rachna

> **One tool on your machine. Everything else runs in an isolated Linux VM you can
> pause, snapshot, or throw away.**

Each project gets its own Linux virtual machine with **deny-by-default** access to
your host — no network, no filesystem, no credentials — unless its `rachna.nix`
says so. The config file is the only authority, it lives in your repo, and its
permissions are shown to you every single time the environment starts.

```
$ cd ~/Projects/todo-api
$ rachna init --template node-postgres   # or plain `rachna init` for a blank one
wrote the `node-postgres` example: 4 files in /Users/you/Projects/todo-api
edit rachna.nix, then: rachna start

$ rachna start

  rachna.nix grants, first run:

  network   none
  fs        none
  tool      none
  port      3000, 5432
  secret    none (development profile forbids it)

  this config has not run here before.

  [a] accept all and start
  [q] quit, and change rachna.nix first

started
  console: ~/.rachna/projects/todo-api-ae1b5d9d/run/console.log

/workspace # npm run dev        <- at a terminal, `start` drops you INTO the
                                   guest shell (like `devenv shell`); `exit`
                                   leaves the VM running
```

In another tab, while it runs: `rachna exec "npm test"` runs a command inside the
same running VM and streams its output, and a second `rachna start` in the same
directory just attaches another shell to it. Each directory with a `rachna.nix` is
its own VM. Closing the terminal that started it shuts the VM down gracefully.
Inside the VM you are root — the VM is the boundary; the host stays deny-by-default.

You press `a`. There is no flag that skips this at a terminal — `--accept` exists
for CI and does nothing when stdin is a TTY, deliberately: a flag that worked
interactively would let you accept a cloned repo's permissions in the same breath
as asking to start it.

## 5-minute tour

```sh
# install (no nix, no password needed — see Install below)
brew tap rachna-dev/rachna && brew install rachna
# or: curl -fsSL https://raw.githubusercontent.com/rachna-dev/rachna/main/ci/install.sh | sh

mkdir ~/Projects/hello && cd ~/Projects/hello
rachna init --template minimal     # ripgrep + jq, no network — edit rachna.nix to taste
rachna start                       # prints the grants, waits for `a`, boots, drops you in
```

Inside the guest shell: your project is at `/workspace`, read-write. `exit`
leaves the VM running. From the host, at any time:

```sh
rachna exec "rg --version"   # run a command in the RUNNING VM, output streamed
rachna run dev               # run a declared entrypoints.dev in the VM
rachna status --all          # every project with a live VM, from anywhere
rachna suspend               # park it (1.3s measured); costs no vCPU while parked
rachna resume                # bring it back (0.8s measured)
rachna stop                  # shut it down for good
```

## Platform support

| | | |
|---|---|---|
| macOS, Apple Silicon | Virtualization.framework | **working** end to end, no nix required on the Mac |
| Linux, x86_64 | Cloud Hypervisor | **working** (verified on a stock x86_64 Linux box: boot, `exec` over vsock, proxy-mode network enforcement, suspend/resume via the CH API) |
| Linux, aarch64 | Cloud Hypervisor | image builds (`ci/build-guest.sh aarch64`); not yet run on ARM hardware |
| Windows | — | not planned yet |

Early days, honestly stated: the CLI works on both macOS and x86_64 Linux. The
guest image ships with nix inside it, so `rachna.nix` is parsed natively on the
host and declared packages install in the VM at boot.

## Install

```sh
brew tap rachna-dev/rachna && brew install rachna
# or, without Homebrew:
curl -fsSL https://raw.githubusercontent.com/rachna-dev/rachna/main/ci/install.sh | sh
```

Fetches the binary and the Linux guest image for your machine, verifies both
against published checksums, and puts `rachna` in `~/.local/bin`. No Nix
needed. Pin a version with `RACHNA_VERSION=v0.1.0`; the default is `latest`.

**One** guest image is published per architecture — a small compressed archive
with busybox, the rachna agent, and **nix plus the pinned nixpkgs baked in**.
`nix` works inside the VM out of the box: its only network route is the
enforcing CONNECT proxy, and the default `network.allow` ships
`cache.nixos.org:443`, so `nix-env -iA nixpkgs.<anything>` fetches from the
binary cache and gets a 403 for every other host.

Downloading the binary in a **browser** instead will get you a macOS malware
dialog — `rachna` links Virtualization.framework, which Gatekeeper scrutinises
when no Developer ID vouches for it. `curl` does not set the quarantine
attribute, so the installer normally needs nothing extra — and if the binary
*is* quarantined (browser download first), `install.sh` prints why and removes
the mark itself. Removing it needs **no password**: the binary lives in your
home (`~/.local/bin`), which you own. The brew tap needs none of this.

## Building from source

Needs [Nix](https://nixos.org/download) with flakes, and macOS on Apple Silicon
or Linux x86_64.

```sh
git clone git@github.com:rachna-dev/rachna.git && cd rachna
devenv shell -- build          # compiles (and on macOS signs) the binary
bash ci/build-guest.sh         # the guest image, ~10 min, 615 MB — or let the installer fetch it
```

Use `devenv shell -- build` rather than `cargo build` on macOS: the binary needs
the `com.apple.security.virtualization` entitlement to create a VM at all, and
every relink discards it. The signature is ad-hoc — no certificate or Apple
account involved, and a binary you build yourself is never quarantined.

## Examples

[`examples/`](examples/) has three copy-and-run projects — or write them into
the current directory directly:

```sh
rachna init --template node-postgres   # also: minimal, devenv
```

| Example | What it shows |
|---|---|
| [`minimal`](examples/minimal/) | a bare `rachna.nix` plus two packages. The common case |
| [`node-postgres`](examples/node-postgres/) | a Node server and Postgres running *inside* the VM, both ports forwarded to `127.0.0.1` on the host — no root needed |
| [`devenv`](examples/devenv/) | `devenv` and `direnv` declared as plain packages — rachna knows nothing about them; the guest consumes `devenv.nix` / `.envrc` itself |

Every one boots with `tier = "none"` (no network device at all), so they work
on a stock machine with no root. See each example's `README.md` for the exact
commands and what was measured.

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
`~`.

Every field is optional; an empty `rachna.nix` is valid and gives you the base
guest. `environment.packages` takes **any nixpkgs attribute name** — Nix checks
the list against the pinned revision baked into the image, and it gives a
better answer than a copy of the package set would. Declared packages install
*inside the VM at boot* into the project's own disk (console shows
`RACHNA-PACKAGE-OK: <name>` per package), so the first `start` that declares a
new package takes as long as that `nix-env` run, and every later `start` of
the same project is instant.

Deleting a line makes the environment **stricter**, never looser. An empty
allowlist denies all network rather than permitting it. A project cannot pin
its own nixpkgs revision — that belongs to the `rachna` version, so two people
with the same `rachna.nix` get the same machine.

## Commands

Everything `rachna --help` lists, grouped:

| Command | What it does |
|---|---|
| `rachna init [--template <name>]` | write a starter `rachna.nix` — `tier = "allowlist"` with only `network.allow = [ "cache.nixos.org:443" ]`, enforced rootlessly (see below). `--template minimal \| node-postgres \| devenv` copies a bundled example (whole directory) instead |
| `rachna start` | print the grants every time, boot the VM **if not already running**, and at a terminal drop you into the guest shell. At a terminal the gate waits for `a`; with **no TTY** (CI/pipeline) it accepts automatically after printing the summary, and says so |
| `rachna stop` | graceful shutdown (guest init unmounts + syncs), then discard state |
| `rachna suspend [name]` / `rachna resume [name]` | write the guest's memory to disk and stop / bring it back — macOS/VZ (1.3s/0.8s measured) and Linux/Cloud Hypervisor via its API (44ms snapshot / ~150ms restore measured, `04` §1). Costs no vCPU while parked |
| `rachna snapshots` | what is parked, and which can be resumed |
| `rachna status [--all]` | what is running here and what it is allowed; `--all` lists every project with a live VM, with pid and source directory. Both forms **sweep stale state**: a record whose pids are all dead (crashed/killed supervisor) is deleted along with its sockets and markers — only `console.log`/`supervisor.log` survive, as evidence for `rachna logs` |
| `rachna exec <cmd>` | run a command in the **running** VM; stdout/stderr stream to your terminal, exit code propagates |
| `rachna run <name>` | run a declared `entrypoints.<name>` **in the running VM**; refuses with exit 77 when nothing is running |
| `rachna completions <shell>` | print a shell-completion script (`bash`, `zsh`, `fish`) — e.g. `source <(rachna completions bash)` |
| `rachna logs [-f]` | print the guest's serial console log (the file `start` prints); `-f` follows it like `tail -f`. Refuses with exit 77 and `no console log yet — has this project booted?` before the first boot |

**Tool shims**: symlink `rachna` under a tool's name —
`ln -s ~/.local/bin/rachna ~/.rachna/bin/rust-analyzer` — and run
`rust-analyzer [args…]` on the host: an **exposed** tool (`tools.expose` in
`rachna.nix`) executes inside the running VM with arguments verbatim. Only
exposed tools are proxied; the refusal names the exact grant that would allow
it.

**Editing permissions**: there are deliberately no `allow`/`revoke`/`expose`/
`add`/`set`/`secret` verbs — `rachna.nix` is the only authority and there is no
temporary grant. Edit the file by hand; an unknown verb says so. A change while
the VM runs is detected and shown by `status` (never auto-applied); restart to
apply it, and the gate asks again if the change widens the grants.

Port forwarding and secret placeholders are live: `ports = [ { guest = 6379; host = 6379; } ]`
binds **127.0.0.1** on the host and relays to the guest over vsock (verified
live: a guest service on 9090 answers on the host's 127.0.0.1:19090). In proxy
mode guest port 8080 is the proxy bridge's own port, so forwarding it is
refused with a clear message. `environment.variables` are delivered to the
guest base64-encoded on the kernel command line and exported before anything
starts. A declared `secrets = [ "GITHUB_TOKEN" ]` gives the guest
`GITHUB_TOKEN=rachna-placeholder-GITHUB_TOKEN` — the real value never enters
the VM; the host-side proxy that would substitute it on the way out is
**not built yet**.

## Network enforcement (rootless, on macOS *and* Linux)

`tier` decides what network the VM gets at all:

| tier | meaning | enforcement |
|---|---|---|
| `none` | **no network device attached** — deny-by-default is structural | nothing to enforce; there is no NIC |
| `allowlist` | only `network.allow` entries | see below |
| `internet` / `open` | unrestricted | device attached, no per-host filtering |

The classic data-path enforcement is a BPF filter on the WAN interface — and
`/dev/bpf` is root-only on macOS, and the Linux tap helper (`rachna-netd`) is
not built yet. Rachna never silently downgrades, so instead **proxy mode**
makes the allowlist enforceable with no privilege at all, on both platforms:
the guest gets **no network device**, so there is no data path to filter or
bypass. Its only route out is a loopback CONNECT proxy inside the guest
(port 8080, bridged by the agent over vsock to port 41080 on the host), where
the host answers every `CONNECT host:port` through the one policy engine —
backed by [iron-proxy](https://github.com/paradigmxyz/iron-proxy) on the host,
with `rachna.nix` rendered into its config (a missing binary refuses startup
rather than downgrading). Only HTTPS CONNECT is proxied — plain-HTTP
absolute-URI requests get a 405, because a host allowlist cannot be checked
honestly against cleartext — and the resolved IP is checked against denied
ranges (loopback, link-local/metadata, …) *before* dialling, so an allowlisted
name that rebinds onto `169.254.169.254` is refused, not dialled.

Verified live on an unprivileged machine: the guest has no `eth0`,
`CONNECT cache.nixos.org:443` → `200 Connection Established`,
`CONNECT example.com:443` → `403`, `CONNECT 169.254.169.254:443` → `403`.
When the host *can* create a tap (root), the broker path on a socketpair is
used instead; the policy decision is the same either way.

## How the guest reaches your Mac (and your Mac reaches the guest)

| channel | declared as | direction | status |
|---|---|---|---|
| workspace + mounts | project dir is automatic (`/workspace`, rw); `filesystem.mounts` for the rest | host ↔ guest files | working (virtiofs; `rachna.nix` itself is excluded from the mount) |
| port forwards | `ports = [ { guest = 6379; host = 6379; } ]` | host `127.0.0.1:host` → guest `127.0.0.1:guest` over vsock | working, live-verified |
| tool shims | `tools = [ { kind = "lsp"; name = "rust-analyzer"; } ]` + symlink | you run the tool on the host; it executes in the VM | working; only exposed tools proxy |
| secrets | `secrets = [ "GITHUB_TOKEN" ]` | guest sees a placeholder; the real value never enters the VM | placeholder working; substitution proxy **not built yet** |
| exec / run | — | commands you send into the running VM over the api socket | working, live-verified on macOS and Linux |

## What happens in which scenario

| Scenario | Behavior |
|---|---|
| `start`, nothing running, at a terminal | gate → `a` → boot → you are **in the guest shell** |
| `start`, nothing running, in CI (no TTY) | prints the summary, **auto-accepts** (announced) → boot → returns at the ready marker |
| `start`, VM already running | prints `already running`, attaches another shell to the **same** VM |
| you type `exit` in the guest shell | back at your host prompt; **the VM keeps running** |
| you close the terminal that started it | SIGHUP → graceful shutdown |
| `exec` / `run`, VM not running | `nothing is running here — rachna start first` (exit 77) |
| `exec` in the first seconds after `start` | retried until the guest agent channel is up (~45s budget), then runs |
| `rachna.nix` edited while running | **detected, never auto-applied** — `status` shows `⚠ rachna.nix changed since start — restart to apply` |
| guest edits its own `rachna.nix` | changes nothing until the host re-reads it at the next `start` — the guest is never the authority |

## How it fits together

```
you                      rachna (host binary)                 guest VM
│                              │                                  │
│  rachna start ─────────────► │ gate: print grants, wait for `a` │
│                              │ spawn supervisor (holds the VM)  │
│                              │   supervisor: VM + supervisor.sock│
│                              │        │ connect vsock 42424/42425 ▼
│                              │        │              rachna-guest-agent (in image)
│                              │        │                ├─ 42424: framed exec protocol
│                              │        │                ├─ 42425: pty login shell per conn
│                              │        │                ├─ 40000+port: forwarder per granted port
│                              │        │                └─ 8080: CONNECT-proxy bridge ─► host proxy
│                              │        │                     on vsock 41080 (allowlist mode, no NIC)
│  ◄── in the guest shell ◄────┼── supervisor.sock ◄─ Shell frames ─┘
│
│  rachna exec "cmd" ────────► │ supervisor.sock ── Exec ──► agent ──► sh -c "cmd"
│  ◄── streamed output + code ─┘ ◄── Stdout/Stderr/Exited frames ◄─┘
│
│  app on host 127.0.0.1:6379 ► │ listener ── vsock 46379 ──► forwarder ──► guest :6379
│
│  rachna stop ──────────────► │ request file → supervisor → guest init syncs → VM dies
└── terminal closes ─────────► SIGHUP → same graceful shutdown as `stop`

Host policy is enforced ON THE HOST, never trusted to the guest.
```

## Where things live

```
~/.rachna/
├── guests/26.11-3181085-<arch>/      the guest image — SHARED by all projects
└── projects/todo-api-ae1b5d9d/
    ├── rachna.db                     approvals and the audit trail
    ├── disks/root.img, state.img     this project's own disks
    ├── snapshots/<name>.vzvmsave     named snapshots (`.chsnap` directory on Linux)
    └── run/                          console, sockets, pids — dies with the VM
```

Deleting `~/.rachna/` removes every trace. Nothing is installed elsewhere.

## Dogfooding: rachna builds rachna

This repo's own [`rachna.nix`](rachna.nix) is a rachna project:

```sh
cd rachna            # the repo itself
rachna start         # boots a VM whose only network is cache.nixos.org + crates.io
rachna run build     # cargo build --workspace, INSIDE the VM, deps fetched
                     # through the enforcing proxy (every other host gets a 403)
```

The guest installs the Rust toolchain at boot with its own nix (allowlisted
host: `cache.nixos.org`), so the build's dependencies are fetched under the
same policy enforcement a user's project gets. The VM builds into
`/workspace/target-guest` so the host's `./target` (which may hold the running
binary) is untouched.

## Not built yet (honest list)

- The **secret-substitution proxy**: `secrets = […]` gives the guest a
  placeholder today; the host-side proxy that injects the real value on the
  way out is not built.
- The **NixOS-style module** for `rachna.nix`: configs are flat
  (`tier = …`, not `isolation = { … }`) until it lands.
- A **Developer ID–notarized** macOS release (removes the Gatekeeper note
  above for browser downloads).
- **aarch64 Linux** is built but unrun on real ARM hardware; **Windows** is
  not planned yet.
- **License**: not yet chosen.

## Why a VM and not a container

A container shares your kernel. The isolation claim here is that a compromised
dependency in one project cannot read your SSH keys, reach your other projects,
or phone home — and a shared kernel makes that a much harder claim to keep.
Hardware virtualization is the boundary; the policy file decides what crosses
it. On macOS that is Apple's Virtualization.framework; on Linux, Cloud
Hypervisor.

## Links

- [examples/](examples/) — three runnable projects, also available as
  `rachna init --template …`
- [design-docs/](design-docs/) — architecture, spikes, and measured findings
  behind every claim above (kept in the repo for honesty, not polished for
  marketing)
- Website: [`website/`](website/) — Astro source for the project site
  (`cd website && npm install && npm run dev`)
