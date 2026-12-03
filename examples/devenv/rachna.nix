# devenv and direnv are just packages here — rachna does not know or care
# that they exist. The guest gets them on PATH like any other tool, and the
# GUEST consumes devenv.nix / .envrc itself (direnv's `use devenv`).
{
  environment.packages = [
    "devenv"
    "direnv"
    "nix"
  ];

  tier = "none";
  profile = "development";
}
