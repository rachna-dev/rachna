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
  version "0.1.5"
  license "MIT"

  GUEST_VERSION = "26.11-3181085"

  on_arm do
    url "https://github.com/rachna-dev/rachna/releases/download/v#{version}/rachna-aarch64-apple-darwin.tar.gz"
    sha256 "3c91625d54568b02a98b335e2f5c6043ff47ffe5e6439e0f70333fd8704ec76d"

    resource "guest" do
      url "https://github.com/rachna-dev/rachna/releases/download/v#{version}/rachna-guest-#{GUEST_VERSION}-aarch64.tar.gz"
      sha256 "c4da7e8b4915b072f0deb1d9e1f3b2cb088901926d3dd4d58356012b0dee58ef"
    end

    # The prebuilt guest agent, so `rachna build` (project images from
    # `environment.packages`) works without a source checkout.
    resource "agent" do
      url "https://github.com/rachna-dev/rachna/releases/download/v#{version}/rachna-guest-agent-#{GUEST_VERSION}-aarch64"
      sha256 "10354c099580da25fe8d143cf8d8e83e062bf93a096a899ee31ec4f3b59a49c9"
    end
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

    # The agent goes where `rachna build` looks for it:
    # ~/.rachna/libexec/rachna-guest-agent-<arch>
    agent_dir = Pathname.new(Dir.home)/".rachna/libexec"
    unless (agent_dir/"rachna-guest-agent-aarch64").exist?
      resource("agent").stage do
        agent_dir.mkpath
        cp "rachna-guest-agent-#{GUEST_VERSION}-aarch64",
           agent_dir/"rachna-guest-agent-aarch64"
      end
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
