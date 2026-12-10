#!/bin/sh
# Render every menu bar window state to PNGs, light and dark, at 2x.
#   scripts/app-screenshots.sh [outdir] [--image-renderer]
# The default outdir is ./app-screenshots (relative to where you run it).
# Needs macOS 14 or later with Swift; it does not need dist/libexeat_ffi.a.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)

if [ "$(uname -s)" != "Darwin" ]; then
  echo "app-screenshots: needs macOS. The views use SwiftUI and AppKit, which this system does not have." >&2
  echo "On Linux, check the logic behind them with: cd apps/mac && swift test" >&2
  exit 2
fi

if ! command -v swift >/dev/null 2>&1; then
  echo "app-screenshots: swift is not on PATH. Install Xcode or the Command Line Tools." >&2
  exit 2
fi

OUT=app-screenshots
EXTRA=""
for arg in "$@"; do
  case "$arg" in
    --image-renderer) EXTRA="--image-renderer" ;;
    -h|--help)
      sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    -*) echo "app-screenshots: unknown option $arg" >&2; exit 2 ;;
    *) OUT=$arg ;;
  esac
done

# Resolve before changing into the package, so a relative outdir lands
# where the caller asked.
mkdir -p "$OUT"
OUT=$(CDPATH= cd -- "$OUT" && pwd)

cd "$ROOT/apps/mac"
# shellcheck disable=SC2086
swift run -c release ExeatSnapshots "$OUT" $EXTRA
