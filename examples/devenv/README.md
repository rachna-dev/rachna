# devenv

`devenv`, `direnv` and `nix` as ordinary packages. Rachna's only job is to
put them in the image; `devenv.nix` and `.envrc` are the guest's business —
`direnv exec . <cmd>` / `use devenv` run devenv inside the VM.

```sh
cd examples/devenv
rachna start                 # boots the VM; packages install inside the guest at first start
rachna exec "devenv --version"
rachna exec "direnv allow /workspace && direnv exec /workspace 'echo ok'"
```

## What was measured, and what was not

- Measured (stand-in guest, `tier = "none"`): `devenv --version` and
  `direnv version` work. `devenv shell` fails at *locking its flake inputs*
  ("while updating the flake input 'devenv'") because the guest has no
  network and fetches nothing — `26` §6b. Resolving a project's inputs is
  the guest's concern, not rachna's: either the inputs are already in the
  image (the real NixOS guest, `RACHNA_GUEST=real`, vendors them via its own
  module system) or the project grants network (`tier = "allowlist"` with
  the hosts it needs — enforced rootlessly via the CONNECT proxy on both
  macOS and Linux).
- Not measured: the real NixOS guest (`guest/guest.nix`, published as
  `rachna-real-guest-*` but never booted) consuming `devenv.nix` end to end.
