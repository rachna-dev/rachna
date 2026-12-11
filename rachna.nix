# What this environment may do. Nothing here is implied:
# an empty allowlist denies all network, and deleting a line
# makes the environment stricter rather than looser.
#
# NOTE: flat for now. `19` §2.2's `isolation = { … }` nesting
# needs the NixOS-style module that does the flattening, which
# is not built yet.
#
# THIS FILE IS THE DOGFOOD: `rachna start` in this directory boots
# a VM whose only job is building and testing rachna itself —
# `rachna run build` / `rachna run test` run cargo INSIDE the VM,
# with the network allowlist below enforced by the host proxy
# (cache.nixos.org for nix packages, the crates.io endpoints for
# cargo's dependencies; everything else gets a 403).
{
  # The Rust toolchain, installed inside the guest at first boot
  # by the guest's own nix (through the enforcing proxy).
  environment.packages = [
    "cargo"
    "rustc"
    "gcc"
    "pkg-config"
  ];

  entrypoints = {
    # Build into a separate target dir: the host's ./target may be
    # in use by the rachna binary that is running this VM.
    build = "CARGO_TARGET_DIR=/workspace/target-guest cargo build --workspace";
    test = "CARGO_TARGET_DIR=/workspace/target-guest cargo test --workspace";
  };

  tier = "allowlist";
  profile = "development";
  network.allow = [
    "cache.nixos.org:443"
    "index.crates.io:443"
    "static.crates.io:443"
  ];
}
