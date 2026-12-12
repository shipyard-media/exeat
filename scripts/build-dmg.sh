#!/bin/sh
# Build Exeat.app and a disk image on macOS. There is no installer package.
# When the keychain has the Developer ID Application identity below, the
# script signs the CLI, the app executable, the bundle, and the DMG with
# the hardened runtime and a secure timestamp, then notarizes with
# `xcrun notarytool submit --keychain-profile ${EXEAT_NOTARY_PROFILE:-exeat-notary}`.
set -eu

DEFAULT_ID="Developer ID Application: Todd Williams (5JJZ666ZG4)"

ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)
cd "$ROOT"

VERSION=$(sed -n 's/^version = "\([^"]*\)"/\1/p' "$ROOT/Cargo.toml" | head -n 1)
if [ -z "$VERSION" ]; then
  echo "exeat: Cargo.toml has no workspace version"
  exit 1
fi

if [ "$(uname -s)" != "Darwin" ]; then
  echo "exeat: the disk image is built on macOS"
  exit 2
fi

"$ROOT/scripts/build-xcframework.sh"
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --release -p exeat-cli --manifest-path "$ROOT/Cargo.toml" --target aarch64-apple-darwin
cargo build --release -p exeat-cli --manifest-path "$ROOT/Cargo.toml" --target x86_64-apple-darwin
mkdir -p "$ROOT/dist"
lipo -create \
  "$ROOT/target/aarch64-apple-darwin/release/exeat" \
  "$ROOT/target/x86_64-apple-darwin/release/exeat" \
  -output "$ROOT/dist/exeat"
echo "exeat: universal CLI (arm64+x86_64)"
cd "$ROOT/apps/mac"
if ! swift build -c release --product ExeatApp --arch arm64 --arch x86_64; then
  echo "exeat: Swift did not link x86_64. The app in this image is Apple silicon only."
  swift build -c release --product ExeatApp
fi
# Swift 6.4 prints the products directory. The last line is the path;
# earlier lines are build progress when the cache is cold.
BIN_DIR=$(swift build -c release --product ExeatApp --show-bin-path | tail -n 1)
cd "$ROOT"
BIN="${BIN_DIR%/}/ExeatApp"
if [ ! -f "$BIN" ]; then
  # swiftbuild uses .build/out/Products/Release, and .build/release is a
  # symlink. find without -L skips it, and the directory name is capitalized.
  BIN=$(find -L "$ROOT/apps/mac/.build" -type f -ipath '*/release/ExeatApp' 2>/dev/null | head -n 1 || true)
fi
if [ -z "${BIN:-}" ] || [ ! -f "$BIN" ]; then
  echo "exeat: swift build did not produce ExeatApp"
  exit 1
fi

STAGE="$ROOT/dist/dmg-root"
APP="$STAGE/Exeat.app"
rm -rf "$STAGE"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BIN" "$APP/Contents/MacOS/ExeatApp"
cp "$ROOT/dist/exeat" "$APP/Contents/MacOS/exeat"
# The menu bar falls back to this PNG when the SF Symbol is unavailable.
cp "$ROOT/apps/mac/Sources/ExeatApp/Resources/MenuBarIcon.png" "$APP/Contents/Resources/MenuBarIcon.png"
ln -s /Applications "$STAGE/Applications"
# The checked-in AppIcon.icns is built by apps/mac/Icon/render-icons.sh and
# carries the simplified 16 and 32 px drawings. Only fall back to scaling
# AppIcon.png when it is missing.
ICON_ICNS="$ROOT/apps/mac/Sources/ExeatApp/Resources/AppIcon.icns"
ICON_SRC="$ROOT/apps/mac/Sources/ExeatApp/Resources/AppIcon.png"
if [ -f "$ICON_ICNS" ]; then
  cp "$ICON_ICNS" "$APP/Contents/Resources/AppIcon.icns"
  echo "exeat: copied AppIcon.icns"
elif [ -f "$ICON_SRC" ] && command -v sips >/dev/null && command -v iconutil >/dev/null; then
  ICONSET="$ROOT/dist/AppIcon.iconset"
  rm -rf "$ICONSET"
  mkdir -p "$ICONSET"
  for size in 16 32 128 256 512; do
    sips -z "$size" "$size" "$ICON_SRC" --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
    double=$((size * 2))
    sips -z "$double" "$double" "$ICON_SRC" --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET" -o "$APP/Contents/Resources/AppIcon.icns"
  echo "exeat: wrote AppIcon.icns"
fi
chmod 755 "$APP/Contents/MacOS/ExeatApp" "$APP/Contents/MacOS/exeat"
cat > "$APP/Contents/Info.plist" <<EOF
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
  <string>${VERSION}</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleExecutable</key>
  <string>ExeatApp</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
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

identity="${EXEAT_SIGN_IDENTITY:-}"
if [ -z "$identity" ]; then
  if security find-identity -p codesigning -v 2>/dev/null | grep -F "$DEFAULT_ID" >/dev/null; then
    identity="$DEFAULT_ID"
  fi
fi

DMG="$ROOT/dist/Exeat-${VERSION}.dmg"
rm -f "$DMG"

if [ -n "$identity" ]; then
  # Inside out: the nested binaries, then the bundle.
  codesign --force --options runtime --timestamp --sign "$identity" \
    "$APP/Contents/MacOS/exeat"
  codesign --force --options runtime --timestamp --sign "$identity" \
    "$APP/Contents/MacOS/ExeatApp"
  codesign --force --options runtime --timestamp --sign "$identity" "$APP"
  echo "exeat: signed with ${identity}"
  profile="${EXEAT_NOTARY_PROFILE:-exeat-notary}"
  if xcrun notarytool history --keychain-profile "$profile" >/dev/null 2>&1; then
    APP_ZIP="$ROOT/dist/Exeat.zip"
    rm -f "$APP_ZIP"
    ditto -c -k --keepParent "$APP" "$APP_ZIP"
    xcrun notarytool submit "$APP_ZIP" --keychain-profile "$profile" --wait
    xcrun stapler staple "$APP"
    rm -f "$APP_ZIP"
    echo "exeat: notarized and stapled Exeat.app"
  fi
  hdiutil create -volname Exeat -srcfolder "$STAGE" -ov -format UDZO "$DMG"
  codesign --force --timestamp --sign "$identity" "$DMG"
  if xcrun notarytool history --keychain-profile "$profile" >/dev/null 2>&1; then
    xcrun notarytool submit "$DMG" --keychain-profile "$profile" --wait
    xcrun stapler staple "$DMG"
    echo "exeat: notarized with ${profile}"
  else
    echo "exeat: signed, not notarized. The keychain profile ${profile} is missing."
    echo "exeat: see docs/RELEASING.md for store-credentials."
  fi
else
  echo "exeat: unsigned. ${DEFAULT_ID} is not in the keychain."
  hdiutil create -volname Exeat -srcfolder "$STAGE" -ov -format UDZO "$DMG"
fi
echo "exeat: wrote ${DMG}"
