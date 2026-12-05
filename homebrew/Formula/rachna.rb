# Homebrew formula for rachna — lives in the `homebrew-rachna` repo, not here.
# This copy is the source of truth to paste when cutting a release:
#
#   gh repo create rachna-dev/homebrew-rachna --public   (once, by a human —
#     the CI token is scoped to rachna-dev/rachna and cannot create repos)
#   cp homebrew/Formula/rachna.rb ../homebrew-rachna/Formula/rachna.rb
#   # update version + sha256 from the release, then:
#   git -C ../homebrew-rachna commit -am "rachna v0.1.2" && git -C ../homebrew-rachna push
#
# Users then:  brew tap rachna-dev/rachna && brew install rachna
class Rachna < Formula
  desc "One isolated Linux microVM per project, configured by rachna.nix"
  homepage "https://github.com/rachna-dev/rachna"
  version "0.1.6"
  license "MIT"

  GUEST_VERSION = "26.11-3181085"

  on_arm do
    url "https://github.com/rachna-dev/rachna/releases/download/v#{version}/rachna-aarch64-apple-darwin.tar.gz"
    sha256 "8a5d26795a2423282690ec1fea5f4d43991ccaaa38b0cb562476cf11ba0ccad0"

    resource "guest" do
      url "https://github.com/rachna-dev/rachna/releases/download/v#{version}/rachna-guest-#{GUEST_VERSION}-aarch64.tar.gz"
      sha256 "005efb1ddb6ea78e71df1760ffa7a1705cc5e25ff87276f4f88f7dd5e1a6fb89"
    end

    # The single guest image carries the agent and nix inside it; there is
    # no separate agent asset and no host-side build step anymore.
  end

  on_intel do
    # No macOS Intel build is published; Linux x86_64 exists but the Linux
    # launch path is not built yet. Fail loudly rather than install a binary
    # that cannot start a VM.
    def install
      odie "rachna publishes Apple Silicon macOS and Linux builds only; no x86_64-darwin binary exists"
    end
  end

  def install
    bin.install "rachna"
    # The guest image goes where the binary looks for it:
    # ~/.rachna/guests/<version>-<arch>/ with Image/initramfs.gz/root.img.
    guest_dir = Pathname.new(Dir.home)/".rachna/guests/#{GUEST_VERSION}-aarch64"
    return if (guest_dir/"root.img").exist?

    resource("guest").stage do
      guest_dir.mkpath
      # verify against the published SHA256SUMS shipped inside the tarball
      system "shasum", "-a", "256", "-c", "SHA256SUMS"
      cp %w[Image initramfs.gz root.img SHA256SUMS], guest_dir
    end
  end

  def caveats
    <<~EOS
      rachna needs its Linux guest image, installed to
        ~/.rachna/guests/#{GUEST_VERSION}-<arch>/
      (done automatically on Apple Silicon; run `brew reinstall rachna` after
      a rachna upgrade that bumps the guest version).

      On macOS the binary links Virtualization.framework, so a browser download
      trips Gatekeeper ("Apple could not verify"); a brew-installed binary is
      not quarantined. If you download by hand instead:
        xattr -d com.apple.quarantine rachna

      Start a project:
        cd ~/my-project && rachna init && rachna start
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/rachna --version")
  end
end
