# Releasing exeat

The public repository is [github.com/shipyard-media/exeat](https://github.com/shipyard-media/exeat). The site is [exeat.dev](https://exeat.dev).

Version 0.1.0 is **unreleased**. The changelog date stays TBD until the tag is created. This document does not create a tag, a GitHub release, a Homebrew tap, a crates.io publish, or a site deploy. The steps that only Todd can do are listed at the end. Do those yourself. Do not hand the certificate, the app-specific password, or an API token to anyone else, and do not commit them.

There is no installer package. The Mac download is a signed and notarized DMG. The signing identity is `Developer ID Application: Todd Williams (5JJZ666ZG4)`, team ID `5JJZ666ZG4`. There is no Developer ID Installer certificate.

The version string lives in the workspace `Cargo.toml` (`version = "0.1.0"`). `scripts/build-dmg.sh` reads it and writes `dist/Exeat-<version>.dmg` plus `CFBundleShortVersionString` / `CFBundleVersion`. `exeat --version` prints the same Cargo package version.

## Build the disk image

Run this on the Mac that will sign the release, from a clean checkout of the commit you are about to tag.

```sh
export EXEAT_SIGN_IDENTITY="Developer ID Application: Todd Williams (5JJZ666ZG4)"
export EXEAT_NOTARY_PROFILE=exeat-notary
sh scripts/build-dmg.sh
```

`EXEAT_SIGN_IDENTITY` is the codesign identity. When it is unset, the script uses that same Developer ID string if `security find-identity -p codesigning -v` lists it. `EXEAT_NOTARY_PROFILE` is the `notarytool` keychain profile. It defaults to `exeat-notary`.

What `scripts/build-dmg.sh` does, in order:

1. `scripts/build-xcframework.sh` builds the universal `dist/libexeat_ffi.a` and `dist/ExeatFFI.xcframework` (macOS only; the script exits 2 on Linux).
2. `cargo build --release -p exeat-cli` for `aarch64-apple-darwin` and `x86_64-apple-darwin`, then `lipo` into `dist/exeat`.
3. `swift build -c release --product ExeatApp` for arm64 and x86_64. If Swift will not link x86_64, it rebuilds for the host arch and says the app in this image is Apple silicon only.
4. Stages `dist/dmg-root/Exeat.app` with `Contents/MacOS/ExeatApp`, `Contents/MacOS/exeat`, `MenuBarIcon.png`, the checked-in `AppIcon.icns` (so the 16 and 32 px slots stay the simplified drawings), an `/Applications` shortcut, and an `Info.plist` whose bundle versions are the Cargo version.
5. Signs, inside out, when the identity is available. Each `codesign` uses `--options runtime --timestamp` (hardened runtime and a secure timestamp):
   - `Contents/MacOS/exeat`
   - `Contents/MacOS/ExeatApp`
   - the `Exeat.app` bundle
6. Notarizes and staples the app when the keychain profile answers `xcrun notarytool history`:
   - `ditto -c -k --keepParent` the app to `dist/Exeat.zip`
   - `xcrun notarytool submit dist/Exeat.zip --keychain-profile "$EXEAT_NOTARY_PROFILE" --wait`
   - `xcrun stapler staple` the app
   - deletes the zip
7. Packs `dist/Exeat-<version>.dmg` with `hdiutil create -volname Exeat -srcfolder dist/dmg-root -ov -format UDZO`.
8. `codesign --force --timestamp --sign "$EXEAT_SIGN_IDENTITY"` the DMG.
9. Submits the DMG to the same notary profile with `--wait`, then `xcrun stapler staple` the DMG.

If the identity is not in the keychain, the script writes an unsigned DMG and says so. If the identity is present and the profile is missing, the DMG is signed and not notarized, and the script says the profile is missing.

After a notarized build, confirm the ticket is stapled:

```sh
xcrun stapler validate dist/Exeat-0.1.0.dmg
spctl -a -vv -t install dist/Exeat-0.1.0.dmg
```

Checksum the image you will attach. `shasum` prints the digest and the filename. The release `SHA256SUMS` file uses that same `sha256sum` layout (`digest`, two spaces, filename):

```sh
shasum -a 256 dist/Exeat-0.1.0.dmg
```

## CLI tarballs

Pushing the tag `v0.1.0` starts `.github/workflows/release.yml`. That workflow builds `exeat` for macOS arm64, macOS x86_64, Linux x86_64, and Linux arm64. Each job uploads `exeat-v0.1.0-<target>.tar.gz`. The archive contains one directory of the same name and, inside it, the `exeat` binary. The publish job writes `SHA256SUMS` from those digests and from `dist/Exeat-*.dmg`, then attaches the tarballs, the DMG, and `SHA256SUMS` to the GitHub release.

Codesign and notarization in that workflow are optional. They run only when these repository secrets are set, and they are skipped when any required one is empty:

| Secret | Used for |
| --- | --- |
| `APPLE_CERTIFICATE_P12_BASE64` | Developer ID Application `.p12`, base64 |
| `APPLE_CERTIFICATE_PASSWORD` | Password for that `.p12` |
| `APPLE_KEYCHAIN_PASSWORD` | Temporary keychain on the runner |
| `APPLE_ID` | Apple ID for `notarytool` |
| `APPLE_APP_PASSWORD` | App-specific password |

The team ID in the workflow is `5JJZ666ZG4`. A release built without those secrets is unsigned. The local `scripts/build-dmg.sh` path above is the one that produces the notarized DMG. Prefer that DMG. If the workflow attached an unsigned image, replace `Exeat-0.1.0.dmg` on the release with the stapled file and rebuild `SHA256SUMS` so the DMG line matches the file you shipped:

```sh
# On the machine that has the four tarballs and the stapled DMG.
sha256sum exeat-v0.1.0-*.tar.gz Exeat-0.1.0.dmg | sort -k2 > SHA256SUMS
```

On a Mac without `sha256sum`, `shasum -a 256` prints the same two-field lines. `install.sh` accepts either. It refuses to copy a binary whose line is missing or whose digest does not match.

`install.sh` downloads `https://github.com/shipyard-media/exeat/releases/download/v0.1.0/exeat-v0.1.0-<target>.tar.gz` and `SHA256SUMS`. The source tarball GitHub builds for the tag, which this formula does not install, is:

```text
https://github.com/shipyard-media/exeat/archive/refs/tags/v0.1.0.tar.gz
```

That digest is not in `SHA256SUMS`. After the tag exists:

```sh
curl -fsSL -o exeat-0.1.0.tar.gz https://github.com/shipyard-media/exeat/archive/refs/tags/v0.1.0.tar.gz
shasum -a 256 exeat-0.1.0.tar.gz
```

## Homebrew checksums

`github.com/shipyard-media/homebrew-exeat` does not exist yet. The formula and cask live in this repo:

- `packaging/homebrew/Formula/exeat.rb` installs the CLI from the four release tarballs.
- `packaging/homebrew/Casks/exeat.rb` installs `Exeat.app` from `Exeat-0.1.0.dmg`.

Every `sha256` is 64 zeros. That is a placeholder, not the release digest. `brew` will reject the install until the real digests are filled in. After the GitHub release exists and `SHA256SUMS` matches the attached files, one command rewrites both files from that list:

```sh
sh packaging/homebrew/fill-checksums.sh
```

A local file works too: `sh packaging/homebrew/fill-checksums.sh /path/to/SHA256SUMS`. The script reads the formula's `version`, checks it against `Cargo.toml` when that file is present, and replaces the `sha256` under each `# asset:` comment. It exits non-zero if a digest is missing or is not 64 hex characters. Commit the result, then copy the files into the tap (see below). Do not run it before the release exists.

## One-time notarization credentials

This is Todd's Mac, with the Developer ID certificate already in the login keychain. The Apple ID is his. The password is an app-specific password from appleid.apple.com, not the Apple ID password. `notarytool` prompts for it and saves the profile. Nothing from this step belongs in the repo.

```sh
xcrun notarytool store-credentials exeat-notary \
  --apple-id <id> \
  --team-id 5JJZ666ZG4
```

## Steps only Todd does

These are not done by a pull request. Each one needs Todd's account, keychain, or a publish he has not asked anyone else to perform.

1. **Developer ID certificate in his keychain.** `Developer ID Application: Todd Williams (5JJZ666ZG4)`, team `5JJZ666ZG4`. Without it, `scripts/build-dmg.sh` writes an unsigned DMG. There is no Developer ID Installer certificate and no `.pkg`.
2. **`notarytool` keychain profile `exeat-notary`.** Created with the command above, on his Mac. `EXEAT_NOTARY_PROFILE` selects it. A missing profile leaves the DMG signed and not notarized.
3. **Run signing and notarization on his Mac.** Export `EXEAT_SIGN_IDENTITY` and `EXEAT_NOTARY_PROFILE`, run `sh scripts/build-dmg.sh`, and staple. Check with `xcrun stapler validate` and `spctl -a -vv -t install` on `dist/Exeat-0.1.0.dmg`. Record the checksum with `shasum -a 256`.
4. **Set the changelog date, then create and push the `v0.1.0` tag.** `CHANGELOG.md` says "Date TBD" until he replaces it. In the same commit, delete the README sentence that says the GitHub release and the Homebrew tap are not published yet, so the tagged tree matches the live downloads. Do not tag until that date is set and the notarized DMG from step 3 exists.

   ```sh
   git tag v0.1.0
   git push origin v0.1.0
   ```

5. **Publish the GitHub release.** The tag starts `.github/workflows/release.yml`, which opens the release and attaches the four CLI tarballs, a DMG, and `SHA256SUMS`. Confirm the asset names. If the workflow's DMG is unsigned, replace it with the stapled `dist/Exeat-0.1.0.dmg` and upload a `SHA256SUMS` whose DMG line is the stapled file's digest.
6. **Create and publish the Homebrew tap** `github.com/shipyard-media/homebrew-exeat`. It does not exist. Do not publish until `sh packaging/homebrew/fill-checksums.sh` has replaced the 64-zero placeholders. Copy `packaging/homebrew/Formula/exeat.rb` to `Formula/exeat.rb` and `packaging/homebrew/Casks/exeat.rb` to `Casks/exeat.rb` in that tap. Install is `brew install shipyard-media/exeat/exeat` for the CLI and `brew install --cask shipyard-media/exeat/exeat` for the app. `brew tap shipyard-media/exeat` is the same tap.
7. **Deploy `site/` to exeat.dev.** `site/wrangler.jsonc` is a Workers static-assets site (`assets.directory` is `.`). Deploy only after the release assets exist, because the install section links to the v0.1.0 DMG and the Homebrew tap. This tree does not deploy itself.
8. **Reserve or publish the crate on crates.io.** The workspace sets `publish = false` on purpose. Reserving the name, or flipping `publish` and running `cargo publish`, is a separate decision. Do not publish from this tree as it stands.

`shipyard-media/homebrew-tap` is a different repository (the Hashmark cask). exeat does not go there.
