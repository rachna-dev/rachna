# Cross-builds the guest agent (guest/agent) for the GUEST's architecture.
#
# ARCH comes from the environment (build-guest.sh exports it): "aarch64" or
# "x86_64". The cross rustc is a prebuilt host binary, so this runs on a Mac
# with no Linux builder; only the final crate compiles here, which takes
# seconds. Static musl so the image needs no dynamic loader for it.
#
# `cargoLock.lockFile` is the WORKSPACE lock at the repo root — the guest
# crate is a workspace member, so its deps are locked there.
let
  arch = builtins.getEnv "ARCH";
  system =
    if arch == "aarch64" then
      "aarch64-unknown-linux-musl"
    else if arch == "x86_64" then
      "x86_64-unknown-linux-musl"
    else
      throw "build-agent.nix: ARCH must be aarch64 or x86_64, got ${arch}";
  # Same pin as ci/build-guest.sh ($PINNED). Fetched without a hash (the
  # build runs with --impure); a wrong pin fails the ELF check below rather
  # than silently mixing revisions.
  pin = builtins.fetchTarball "https://github.com/NixOS/nixpkgs/archive/3181085bfd08663b6b9e60bc7a8395c2aaa741bd.tar.gz";
  pkgs = import pin {
    crossSystem = {
      config = system;
    };
  };
in
pkgs.rustPlatform.buildRustPackage {
  pname = "rachna-guest-agent";
  version = "0.1.0";
  src = pkgs.lib.cleanSource ../.;
  cargoLock.lockFile = ../Cargo.lock;
  buildAndTestSubdir = "guest/agent";
  # Fully static: the image has no loader on the guest agent's path unless
  # its closure is copied, and a static binary needs neither.
  RUSTFLAGS = "-C target-feature=+crt-static";
  installPhase = ''
    mkdir -p $out/bin
    cp target/${system}/release/rachna-guest-agent $out/bin/
  '';
  doCheck = false;
}
