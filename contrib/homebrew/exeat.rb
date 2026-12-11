# Copy to https://github.com/shipyard-media/homebrew-exeat as Formula/exeat.rb.
# Install: brew install shipyard-media/exeat/exeat
# Checksums stay REPLACE_ON_RELEASE until the v0.1.0 GitHub release exists.
class Exeat < Formula
  desc "Sandbox for AI coding agents"
  homepage "https://exeat.dev"
  version "0.1.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/shipyard-media/exeat/releases/download/v0.1.0/exeat-v0.1.0-aarch64-apple-darwin.tar.gz"
      sha256 "REPLACE_ON_RELEASE"
    end
    on_intel do
      url "https://github.com/shipyard-media/exeat/releases/download/v0.1.0/exeat-v0.1.0-x86_64-apple-darwin.tar.gz"
      sha256 "REPLACE_ON_RELEASE"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/shipyard-media/exeat/releases/download/v0.1.0/exeat-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_ON_RELEASE"
    end
    on_arm do
      url "https://github.com/shipyard-media/exeat/releases/download/v0.1.0/exeat-v0.1.0-aarch64-unknown-linux-gnu.tar.gz"
      sha256 "REPLACE_ON_RELEASE"
    end
  end

  def install
    bin.install "exeat"
  end

  test do
    assert_match "0.1.0", shell_output("#{bin}/exeat version")
  end
end
