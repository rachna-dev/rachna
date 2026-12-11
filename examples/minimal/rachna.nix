# The smallest useful environment: two tools, no network.
{
  # Any nixpkgs name. Installed INSIDE the guest at the first `start` that
  # declares them (the guest's own nix, through the enforcing proxy);
  # later starts of the same project are instant.
  environment.packages = [
    "ripgrep"
    "jq"
  ];

  # Deny-by-default: `none` means the VM has no network device at all.
  tier = "none";
  profile = "development";
}
