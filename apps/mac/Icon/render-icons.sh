#!/bin/sh
# Renders the exeat app icon (outline Pass, stack style) from its SVG sources with rsvg-convert.
# macOS's SVG renderer drops SVG filters, which would lose the tile's grain and drop shadow,
# so render with rsvg-convert (brew install librsvg), not qlmanage or a browser-less tool.
# The 16x16 slot uses the 16 px drawing, the 16x16@2x and 32x32 slots use the 32 px drawing,
# and 32x32@2x (64 px) and everything larger use the master.
# Writes Resources/AppIcon.png (1024 px) and, on macOS, Resources/AppIcon.icns via iconutil.
# Usage: apps/mac/Icon/render-icons.sh
set -eu
HERE=$(cd "$(dirname "$0")" && pwd)
RES="$HERE/../Sources/ExeatApp/Resources"
command -v rsvg-convert >/dev/null 2>&1 || { echo "render-icons: rsvg-convert not found (brew install librsvg)" >&2; exit 1; }
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
ICONSET="$WORK/AppIcon.iconset"
mkdir -p "$ICONSET"
for slot in 16x16:16 16x16@2x:32 32x32:32 32x32@2x:64 128x128:128 128x128@2x:256 256x256:256 256x256@2x:512 512x512:512 512x512@2x:1024; do
  name=${slot%%:*}
  px=${slot##*:}
  case $px in
    16) src=exeat-outline-pass-16.svg ;;
    32) src=exeat-outline-pass-32.svg ;;
    *)  src=exeat-outline-pass.svg ;;
  esac
  rsvg-convert -w "$px" -h "$px" "$HERE/$src" -o "$ICONSET/icon_$name.png"
done
cp "$ICONSET/icon_512x512@2x.png" "$RES/AppIcon.png"
if command -v iconutil >/dev/null 2>&1; then
  iconutil -c icns "$ICONSET" -o "$RES/AppIcon.icns"
  echo "rendered AppIcon.png and AppIcon.icns into $RES"
else
  echo "rendered AppIcon.png into $RES; iconutil not found, so AppIcon.icns was not rebuilt (run on macOS)"
fi
