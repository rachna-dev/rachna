# Homebrew tap — not published yet

`brew tap rachna-dev/rachna` requires a **separate GitHub repo**
`rachna-dev/homebrew-rachna` containing `Formula/rachna.rb`. The CI token is
scoped to `rachna-dev/rachna` only, so the repo must be created once by a
human (or a wider token):

The repo `rachna-dev/homebrew-rachna` exists and carries the current formula
(pushed via the API with this repo's token):

```sh
brew tap rachna-dev/rachna
brew install rachna
```

Then `brew tap rachna-dev/rachna && brew install rachna` works. The formula
installs the release binary (verified against its published sha256) and the
guest image into `~/.rachna/guests/<version>-<arch>/`, which is where the
binary looks for it.

Why a tap at all, given `ci/install.sh` works: discoverability
(`brew install rachna`), upgrades (`brew upgrade`), and no `curl | sh`.
The trade-off is the Gatekeeper one — a tap that ships a *prebuilt* binary
needs the notarized build (release.yml `notarize` job, `NOTARIZE=true` +
`APPLE_*` secrets) or users hit the quarantine dialog on `brew install` too.
A source-building formula would sidestep Gatekeeper entirely but needs a Rust
toolchain on the user's machine; the binary formula above is the fast path.

Per-release update: bump `version`, the binary `sha256`, and the guest
`sha256` in the tap's formula. This can later be automated by a
`tap-mirror`-style workflow; for now it is a 3-line manual edit.
