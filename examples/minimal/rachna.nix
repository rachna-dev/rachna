# The smallest useful environment: two tools, no network.
{
  # Any nixpkgs name. Fetched HOST-side into a project image on first
  # `rachna start` (later starts are instant); the guest itself never fetches.
  environment.packages = [
    "ripgrep"
    "jq"
  ];

  # Deny-by-default: `none` means the VM has no network device at all.
  tier = "none";
  profile = "development";
}
