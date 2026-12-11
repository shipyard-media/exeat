# Releasing exeat

The public repository is [github.com/shipyard-media/exeat](https://github.com/shipyard-media/exeat). The site is [exeat.dev](https://exeat.dev). Version 0.1.0 is not tagged until the steps below are finished. There is no installer package: the Mac download is a signed and notarized DMG. The signing identity is `Developer ID Application: Todd Williams (5JJZ666ZG4)`, team ID `5JJZ666ZG4`. There is no Developer ID Installer certificate.

## One-time notarization credentials

Run this on the Mac that has the Developer ID certificate in the login keychain. The Apple ID is yours. The password is an app-specific password from appleid.apple.com, not the Apple ID password.

```sh
xcrun notarytool store-credentials exeat-notary \
  --apple-id <id> \
  --team-id 5JJZ666ZG4
```

`notarytool` prompts for the app-specific password and saves the profile `exeat-notary`.

## Build the disk image

From a clean checkout of the tag you are about to push:

```sh
sh scripts/build-dmg.sh
```

The script looks up `Developer ID Application: Todd Williams (5JJZ666ZG4)` in the keychain when `EXEAT_SIGN_IDENTITY` is unset. It builds a universal CLI (`arm64` and `x86_64`) and asks Swift for both architectures. It signs `Contents/MacOS/exeat`, `Contents/MacOS/ExeatApp`, and the app bundle. It notarizes and staples `Exeat.app` before the disk image is packed, then signs, notarizes, and staples the DMG. The image contains an `/Applications` shortcut and `AppIcon.icns`.

```sh
ditto -c -k --keepParent dist/dmg-root/Exeat.app dist/Exeat.zip
xcrun notarytool submit dist/Exeat.zip \
  --keychain-profile ${EXEAT_NOTARY_PROFILE:-exeat-notary} \
  --wait
xcrun stapler staple dist/dmg-root/Exeat.app
xcrun notarytool submit dist/Exeat-0.1.0.dmg \
  --keychain-profile ${EXEAT_NOTARY_PROFILE:-exeat-notary} \
  --wait
xcrun stapler staple dist/Exeat-0.1.0.dmg
```

If the profile is missing, the DMG is signed and not notarized, and the script says so.

## CLI tarballs

The tag `v0.1.0` starts `.github/workflows/release.yml`. That workflow builds `exeat` for macOS arm64, macOS x86_64, Linux x86_64, and Linux arm64, writes `SHA256SUMS`, and attaches `dist/Exeat-0.1.0.dmg`.

Codesign and notarization in that workflow are optional. They run only when these repository secrets are set, and they are skipped when any required one is empty:

| Secret | Used for |
| --- | --- |
| `APPLE_CERTIFICATE_P12_BASE64` | Developer ID Application `.p12`, base64 |
| `APPLE_CERTIFICATE_PASSWORD` | Password for that `.p12` |
| `APPLE_KEYCHAIN_PASSWORD` | Temporary keychain on the runner |
| `APPLE_ID` | Apple ID for `notarytool` |
| `APPLE_APP_PASSWORD` | App-specific password |

The team ID in the workflow is `5JJZ666ZG4`. A release built without those secrets is unsigned. The local `build-dmg.sh` path above is the one that produces the notarized DMG.

## Push the tag

The GitHub token available from the Origin environment does not have the `workflow` scope. The first push of this branch to `github.com/shipyard-media/exeat`, including `.github/workflows`, has to use SSH:

```sh
git remote add github git@github.com:shipyard-media/exeat.git
git push github cursor/exeat-mac-client-74ae:main
git tag v0.1.0
git push github v0.1.0
```

Do not create the tag until the changelog date is no longer TBD and the DMG above has been notarized. After the release exists, replace each `REPLACE_ON_RELEASE` in `contrib/homebrew/exeat.rb` with the matching line from `SHA256SUMS`, and copy that file to [shipyard-media/homebrew-exeat](https://github.com/shipyard-media/homebrew-exeat) as `Formula/exeat.rb`. Install is `brew install shipyard-media/exeat/exeat`.

`install.sh` downloads from `https://github.com/shipyard-media/exeat/releases` and checks `SHA256SUMS` before it copies the binary.
