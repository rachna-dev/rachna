# Examples

Three projects, simplest to most involved. Each is a directory with its own
`rachna.nix` — copy one, `cd` into it, `rachna start`.

| Directory | What it shows |
|---|---|
| [`minimal/`](minimal/) | a bare `rachna.nix` plus one package. The common case: `start` boots you into the guest shell (packages install inside the guest at first start) |
| [`node-postgres/`](node-postgres/) | a Node server and Postgres running *inside* the VM, with both ports forwarded to the host (`127.0.0.1:3000`, `127.0.0.1:5432`) |
| [`devenv/`](devenv/) | `devenv` and `direnv` declared as plain packages — rachna knows nothing about them; the guest consumes `devenv.nix` / `.envrc` itself |

Every one boots with `tier = "none"` (no network device at all), so they
work on a stock Mac with no root.
