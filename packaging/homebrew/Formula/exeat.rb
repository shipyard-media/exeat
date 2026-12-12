# Formula for the exeat CLI.
# Tap (not created yet): https://github.com/shipyard-media/homebrew-exeat
#   Formula/exeat.rb  ->  this file
# Install: brew install shipyard-media/exeat/exeat
#
# URLs are the planned v0.1.0 GitHub release assets. A sha256 of 64 zeros
# is a placeholder, not the release digest. After the release exists:
#   sh packaging/homebrew/fill-checksums.sh
# Source tarball (this formula does not install it):
#   https://github.com/shipyard-media/exeat/archive/refs/tags/v0.1.0.tar.gz
#   shasum -a 256 that file after the tag exists. It is not in SHA256SUMS.
class Exeat < Formula
  desc "Sandbox for running coding agents on open models"
  homepage "https://exeat.dev"
  version "0.1.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/shipyard-media/exeat/releases/download/v0.1.0/exeat-v0.1.0-aarch64-apple-darwin.tar.gz"
      # asset: exeat-v0.1.0-aarch64-apple-darwin.tar.gz
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_intel do
      url "https://github.com/shipyard-media/exeat/releases/download/v0.1.0/exeat-v0.1.0-x86_64-apple-darwin.tar.gz"
      # asset: exeat-v0.1.0-x86_64-apple-darwin.tar.gz
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  on_linux do
    on_intel do
      url "https://github.com/shipyard-media/exeat/releases/download/v0.1.0/exeat-v0.1.0-x86_64-unknown-linux-gnu.tar.gz"
      # asset: exeat-v0.1.0-x86_64-unknown-linux-gnu.tar.gz
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
    on_arm do
      url "https://github.com/shipyard-media/exeat/releases/download/v0.1.0/exeat-v0.1.0-aarch64-unknown-linux-gnu.tar.gz"
      # asset: exeat-v0.1.0-aarch64-unknown-linux-gnu.tar.gz
      sha256 "0000000000000000000000000000000000000000000000000000000000000000"
    end
  end

  def install
    bin.install "exeat"
  end

  test do
    assert_match "exeat #{version}", shell_output("#{bin}/exeat --version")
  end
end
