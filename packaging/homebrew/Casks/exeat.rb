# Menu bar app for exeat.
# Install: brew install --cask shipyard-media/tap/exeat
#
# The URL is the v0.1.0 disk image. The sha256 below is 64 zeros.
# packaging/homebrew/fill-checksums.sh fills it from SHA256SUMS.
# From a checkout of shipyard-media/exeat:
#   sh packaging/homebrew/fill-checksums.sh /path/to/homebrew-tap
cask "exeat" do
  version "0.1.0"
  # asset: Exeat-0.1.0.dmg
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/shipyard-media/exeat/releases/download/v#{version}/Exeat-#{version}.dmg"
  name "Exeat"
  desc "Sandbox for running coding agents on open models"
  homepage "https://exeat.dev/"

  depends_on macos: :sonoma

  app "Exeat.app"
end
