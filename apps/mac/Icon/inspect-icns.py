#!/usr/bin/env python3
"""List the slots inside a macOS .icns file and check its declared length.

Reads the ICNS header (magic 'icns' and the declared total length) and walks
every chunk: a 4-byte OSType followed by a 4-byte length that includes the
8-byte chunk header. For each image chunk it prints the pixel size from the
PNG header, from the ARGB bitmap size implied by the OSType, or from the
legacy RGB/mask pair. Metadata chunks (TOC , icnV, info) are listed too.

Usage: apps/mac/Icon/inspect-icns.py [file.icns]
Exit status is 1 if the declared length differs from the file size or the
chunks do not tile the file exactly.
"""
import struct
import sys
from pathlib import Path

# OSType -> (slot name, pixel size or None)
TYPES = {
    "icp4": ("16x16", 16),
    "icp5": ("32x32", 32),
    "icp6": ("64x64", 64),
    "ic07": ("128x128", 128),
    "ic08": ("256x256", 256),
    "ic09": ("512x512", 512),
    "ic10": ("1024x1024 (512x512@2x)", 1024),
    "ic11": ("16x16@2x", 32),
    "ic12": ("32x32@2x", 64),
    "ic13": ("128x128@2x", 256),
    "ic14": ("256x256@2x", 512),
    "ics#": ("16x16 1-bit mask", 16),
    "is32": ("16x16 RGB", 16),
    "s8mk": ("16x16 mask", 16),
    "icl#": ("32x32 1-bit mask", 32),
    "il32": ("32x32 RGB", 32),
    "l8mk": ("32x32 mask", 32),
    "ich#": ("48x48 1-bit mask", 48),
    "ih32": ("48x48 RGB", 48),
    "h8mk": ("48x48 mask", 48),
    "it32": ("128x128 RGB", 128),
    "t8mk": ("128x128 mask", 128),
    "ic04": ("16x16 ARGB", 16),
    "ic05": ("32x32 ARGB", 32),
    "TOC ": ("table of contents", None),
    "icnV": ("generator version", None),
    "info": ("info plist", None),
}


def png_size(data):
    if data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        return struct.unpack(">II", data[16:24])
    return None


def main():
    default = Path(__file__).resolve().parent.parent / "Sources/ExeatApp/Resources/AppIcon.icns"
    path = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    data = path.read_bytes()
    actual = len(data)
    if data[:4] != b"icns":
        print(f"{path}: not an icns file (magic {data[:4]!r})")
        return 1
    declared = struct.unpack(">I", data[4:8])[0]
    ok = declared == actual
    print(f"file: {path}")
    print(f"magic: icns")
    print(f"declared length: {declared} bytes")
    print(f"actual size:     {actual} bytes")
    print(f"length check:    {'OK, declared length equals file size' if ok else 'MISMATCH'}")
    print()
    print(f"{'OSType':<7} {'chunk bytes':>11}  {'format':<5} {'decoded':<9} slot")
    off = 8
    while off < actual:
        if off + 8 > actual:
            print(f"truncated chunk header at offset {off}")
            return 1
        ostype = data[off:off + 4].decode("latin-1")
        length = struct.unpack(">I", data[off + 4:off + 8])[0]
        if length < 8 or off + length > actual:
            print(f"bad chunk length {length} for {ostype!r} at offset {off}")
            return 1
        payload = data[off + 8:off + length]
        slot, size = TYPES.get(ostype, ("unknown", None))
        dims = png_size(payload)
        if dims:
            fmt, decoded = "PNG", f"{dims[0]}x{dims[1]}"
        elif ostype in ("ic04", "ic05") or payload[:4] == b"ARGB":
            fmt = "ARGB"
            decoded = f"{size}x{size}" if size else "?"
        elif size:
            fmt, decoded = "raw", f"{size}x{size}"
        else:
            fmt, decoded = "meta", "-"
        print(f"{ostype:<7} {length:>11}  {fmt:<5} {decoded:<9} {slot}")
        off += length
    if off != actual:
        print("chunks do not end at the end of the file")
        return 1
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
