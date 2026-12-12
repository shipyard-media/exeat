# Cask for the Exeat menu bar app.
# Tap (not created yet): https://github.com/shipyard-media/homebrew-exeat
#   Casks/exeat.rb  ->  this file
# Install: brew install --cask shipyard-media/exeat/exeat
#
# The URL is the planned v0.1.0 DMG. A sha256 of 64 zeros is a placeholder,
# not the release digest. After the release exists:
#   sh packaging/homebrew/fill-checksums.sh
cask "exeat" do
  version "0.1.0"
  # asset: Exeat-0.1.0.dmg
  sha256 "0000000000000000000000000000000000000000000000000000000000000000"

  url "https://github.com/shipyard-media/exeat/releases/download/v#{version}/Exeat-#{version}.dmg"
  name "Exeat"
  desc "Sandbox for running coding agents on open models"
  homepage "https://exeat.dev"

  depends_on macos: ">= :sonoma"

  app "Exeat.app"

  zap trash: [
    "~/.exeat",
  ]
end
