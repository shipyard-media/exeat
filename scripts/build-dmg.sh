#!/bin/sh
# Build an unsigned Exeat.app disk image on macOS.
# Set EXEAT_SIGN_IDENTITY to a Developer ID Application identity to sign.
# Set EXEAT_NOTARY_PROFILE to a notarytool keychain profile to notarize.
set -eu

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

if [ "$(uname -s)" != "Darwin" ]; then
  echo "exeat: the disk image is built on macOS"
  exit 2
fi

"$ROOT/scripts/build-xcframework.sh"
cd "$ROOT/apps/mac"
swift build -c release --product ExeatApp
cd "$ROOT"

BIN=$(find "$ROOT/apps/mac/.build" -type f -path '*/release/ExeatApp' | head -n 1)
if [ -z "$BIN" ]; then
  echo "exeat: swift build did not produce ExeatApp"
  exit 1
fi

STAGE="$ROOT/dist/dmg-root"
APP="$STAGE/Exeat.app"
rm -rf "$STAGE"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/ExeatApp"
chmod 755 "$APP/Contents/MacOS/ExeatApp"
cat > "$APP/Contents/Info.plist" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key>
  <string>Exeat</string>
  <key>CFBundleDisplayName</key>
  <string>Exeat</string>
  <key>CFBundleIdentifier</key>
  <string>com.exeat.app</string>
  <key>CFBundleVersion</key>
  <string>0.1.0</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.0</string>
  <key>CFBundleExecutable</key>
  <string>ExeatApp</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

if [ -n "${EXEAT_SIGN_IDENTITY:-}" ]; then
  codesign --force --options runtime --timestamp \
    --sign "$EXEAT_SIGN_IDENTITY" "$APP"
  echo "exeat: signed with ${EXEAT_SIGN_IDENTITY}"
else
  echo "exeat: unsigned. Set EXEAT_SIGN_IDENTITY to sign with a Developer ID."
fi

DMG="$ROOT/dist/Exeat-0.1.0.dmg"
rm -f "$DMG"
hdiutil create -volname Exeat -srcfolder "$STAGE" -ov -format UDZO "$DMG"
echo "exeat: wrote ${DMG}"

if [ -n "${EXEAT_NOTARY_PROFILE:-}" ]; then
  xcrun notarytool submit "$DMG" --keychain-profile "$EXEAT_NOTARY_PROFILE" --wait
  xcrun stapler staple "$DMG"
  echo "exeat: notarized"
fi
