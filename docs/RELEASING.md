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

`scripts/build-dmg.sh` code-signs the DMG, then notarizes and staples it. A disk image is assessed as type `open`, on its own signature. `spctl -t install` is the wrong type for a DMG.

```sh
xcrun stapler validate dist/Exeat-0.1.0.dmg
spctl -a -t open --context context:primary-signature -v dist/Exeat-0.1.0.dmg
```

Checksum the image you will attach. `shasum` prints the digest and the filename. The release `SHA256SUMS` file uses that same `sha256sum` layout (`digest`, two spaces, filename):

```sh
shasum -a 256 dist/Exeat-0.1.0.dmg
```

## CLI tarballs

Pushing the tag `v0.1.0` starts `.github/workflows/release.yml`. That workflow builds `exeat` for macOS arm64, macOS x86_64, Linux x86_64, and Linux arm64. Each job uploads `exeat-v0.1.0-<target>.tar.gz`. The archive contains one directory of the same name and, inside it, the `exeat` binary. The publish job writes `SHA256SUMS` from those digests and from `dist/Exeat-*.dmg`, then attaches the tarballs, the DMG, and `SHA256SUMS` to a **draft** GitHub release (`draft: true` on the release action). The draft is not the public download. Publish it only after the stapled DMG and `SHA256SUMS` match, as in the steps below.

Codesign and notarization in that workflow are optional. They run only when these repository secrets are set, and they are skipped when any required one is empty:

| Secret | Used for |
| --- | --- |
| `APPLE_CERTIFICATE_P12_BASE64` | Developer ID Application `.p12`, base64 |
| `APPLE_CERTIFICATE_PASSWORD` | Password for that `.p12` |
| `APPLE_KEYCHAIN_PASSWORD` | Temporary keychain on the runner |
| `APPLE_ID` | Apple ID for `notarytool` |
| `APPLE_APP_PASSWORD` | App-specific password |

The Client IDs that people sign in to GitHub and Google with go in while exeat compiles. Set them once as repository **variables** (Settings, Secrets and variables, Actions, Variables), not secrets, because they're public:

| Variable | What it is |
| --- | --- |
| `EXEAT_GITHUB_CLIENT_ID` | The GitHub App's Client ID ([GITHUB_APP.md](GITHUB_APP.md)) |
| `EXEAT_GITHUB_APP_SLUG` | The end of its public link, `https://github.com/apps/<slug>` |
| `EXEAT_GOOGLE_CLIENT_ID` | The Google client's ID ([GOOGLE_OAUTH.md](GOOGLE_OAUTH.md)) |

Without them the workflow warns, and that release says `not_set_up` for the one that's missing. For a disk image you build yourself, set the same three in the shell that runs `scripts/build-dmg.sh`.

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

Install is `brew install shipyard-media/tap/exeat` and `brew install --cask shipyard-media/tap/exeat` from [shipyard-media/homebrew-tap](https://github.com/shipyard-media/homebrew-tap).

The v0.1.0 formula and cask landed on [homebrew-tap pull request 5](https://github.com/shipyard-media/homebrew-tap/pull/5) at `1928ff5`:

- `Formula/exeat.rb`
- `Casks/exeat.rb`

`1928ff5` has the v0.1.0 digests. `packaging/homebrew/Formula/exeat.rb` and `packaging/homebrew/Casks/exeat.rb` in this repo are the copies `fill-checksums.sh` knows how to rewrite. For a later release, point the script at a checkout of the tap:

```sh
sh packaging/homebrew/fill-checksums.sh /path/to/homebrew-tap
sh packaging/homebrew/fill-checksums.sh /path/to/homebrew-tap /path/to/SHA256SUMS
```

The directory must contain `Formula/exeat.rb` and `Casks/exeat.rb`. The script reads the cask's `version` (the formula has none; Homebrew takes it from the URL), checks it against `Cargo.toml` when that file is present, and replaces the `sha256` under each `# asset:` comment. It looks up all five digests before it writes anything. A missing or non-hex row leaves both files untouched. It writes temporary copies, and moves them into place only after every replacement matches. Commit the result on the tap pull request, then merge it. Do not run it before the release exists. The public `SHA256SUMS` URL 404s while the GitHub release is still a draft, so run the script after that draft is published, or pass a local `SHA256SUMS` file.

## One-time notarization credentials

This is Todd's Mac, with the Developer ID certificate already in the login keychain. The Apple ID is his. The password is an app-specific password from appleid.apple.com, not the Apple ID password. `notarytool` prompts for it and saves the profile. Nothing from this step belongs in the repo.

```sh
xcrun notarytool store-credentials exeat-notary \
  --apple-id <id> \
  --team-id 5JJZ666ZG4
```

## Steps only Todd does

These are the remaining steps. This pull request's tree is the one to tag: it has the changelog date 2026-12-12, install wording for the v0.1.0 downloads, and `publish = true` on `exeat-core`, `exeat-daemon`, and `exeat-cli`. Tag the merge of this pull request. Do not tag an older commit. Signing and notarizing the disk image is in progress on Todd's Mac. Each remaining step needs his account, keychain, or a publish.

1. **Developer ID certificate in his keychain.** `Developer ID Application: Todd Williams (5JJZ666ZG4)`, team `5JJZ666ZG4`. Without it, `scripts/build-dmg.sh` writes an unsigned DMG. There is no Developer ID Installer certificate and no `.pkg`.
2. **`notarytool` keychain profile `exeat-notary`.** Created with the command above, on his Mac. `EXEAT_NOTARY_PROFILE` selects it. A missing profile leaves the DMG signed and not notarized.
3. **Run signing and notarization on his Mac.** Export `EXEAT_SIGN_IDENTITY` and `EXEAT_NOTARY_PROFILE`, run `sh scripts/build-dmg.sh`, and staple. On `dist/Exeat-0.1.0.dmg` run `xcrun stapler validate` and `spctl -a -t open --context context:primary-signature -v`. Record the checksum with `shasum -a 256`. Before the image is packed, the staged binaries should both be universal:

   ```sh
   lipo -archs dist/exeat
   lipo -archs dist/dmg-root/Exeat.app/Contents/MacOS/ExeatApp
   ```

   Each line should include `arm64` and `x86_64`. The cask does not declare `depends_on arch`, because the disk image is universal and a list of both architectures would match every Mac. If `ExeatApp` lists only `arm64`, Swift did not link x86_64. Rebuild so both architectures link before that image is the release DMG. The CLI `lipo` is separate: `scripts/build-dmg.sh` always builds both Rust targets for `dist/exeat`.
4. **Create and push the `v0.1.0` tag** on the merge of this pull request. The changelog date is 2026-12-12. README and `site/index.html` describe the tag, the signed and notarized disk image, `brew install shipyard-media/tap/exeat`, the cask, and `install.sh`. This command should print nothing:

   ```sh
   grep -nEi 'not published|do not resolve|does not resolve|does not exist until|once the|Once the|will be signed|until the release is published|until then' README.md site/index.html
   ```

   A broader `once` still matches README's "ready once `GET /v1/models` answers". That sentence stays. Tag only after the notarized DMG from step 3 exists.

   ```sh
   git tag v0.1.0
   git push origin v0.1.0
   ```

5. **Publish the GitHub release.** The tag starts `.github/workflows/release.yml`, which opens a **draft** release and attaches the four CLI tarballs, a DMG, and `SHA256SUMS`. The draft is not public. If the workflow's DMG is unsigned, replace it on the draft with the stapled `dist/Exeat-0.1.0.dmg` and upload a `SHA256SUMS` whose DMG line is the stapled file's digest. Publish the draft in the GitHub UI only after those files match. `install.sh` and `fill-checksums.sh` download from the public release URL, which stays empty until that publish.
6. **Homebrew.** The v0.1.0 formula and cask are on [shipyard-media/homebrew-tap](https://github.com/shipyard-media/homebrew-tap) via [pull request 5](https://github.com/shipyard-media/homebrew-tap/pull/5) at `1928ff5`. Install is `brew install shipyard-media/tap/exeat` and `brew install --cask shipyard-media/tap/exeat`. A later release updates `packaging/homebrew`, runs `sh packaging/homebrew/fill-checksums.sh /path/to/homebrew-tap` against a checkout of that tap, and opens a new pull request.
7. **Deploy `site/` to exeat.dev.** `site/wrangler.jsonc` is a Workers static-assets site (`assets.directory` is `.`). Deploying from `site/` attaches the `exeat.dev` custom domain (`routes` with `custom_domain: true`), which leaves `workers.dev` off. `site/.assetsignore` keeps `wrangler.jsonc`, `.wrangler`, and `.assetsignore` out of the public assets. Deploy only after the release assets exist, because the install section links to the v0.1.0 DMG and the Homebrew tap. This tree does not deploy itself.
8. **Publish on crates.io.** `exeat-core`, `exeat-daemon`, and `exeat-cli` 0.1.0 are already on crates.io. [Workflow run 49046355726](https://github.com/shipyard-media/exeat/actions/runs/49046355726) published them. The next publish is the next release tag. The workspace `[workspace.package] publish = false` stays, so `cargo publish` with no `-p` still refuses, and `exeat-ffi` still inherits that. This tree sets `publish = true` on `exeat-core`, `exeat-daemon`, and `exeat-cli` only.

   `cargo install exeat-cli` needs three crates, in this order. A path dependency is not enough to publish: cargo rejects it unless the dependency also has `version`. Those versions are already in the manifests (`version = "0.1.0"` next to `path`). Cargo does not invent a version from a path-only dependency. Leave `crates/exeat-ffi` inheriting `publish = false`. It is the static library the Mac app links, and the CLI does not need it. Its `exeat-core` dependency has the same `version = "0.1.0"` so a later publish of that crate does not hit the same error.

   `publish = true` is already set on these three crates. The metadata to keep is already set: `version` 0.1.0 from the workspace, `license` Apache-2.0, `authors`, `repository` `https://github.com/shipyard-media/exeat`, `homepage` `https://exeat.dev`, and the crate `description` exactly as written in that manifest.

   | Order | Crate | `Cargo.toml` | `description` in the manifest |
   | --- | --- | --- | --- |
   | 1 | `exeat-core` | `crates/exeat-core/Cargo.toml` | Policy engine, decisions, and audit types for the exeat sandbox |
   | 2 | `exeat-daemon` | `crates/exeat-daemon/Cargo.toml` | Proxy, approval broker, audit log, and container lifecycle |
   | 3 | `exeat-cli` | `crates/exeat-cli/Cargo.toml` | Command line for the exeat sandbox |

   Dispatch the workflow on the next tag, not on `v0.1.0`. That tag was cut before this workflow, and those three crates are already published. The tag must contain `.github/workflows/publish-crates.yml`. The `crates-io` environment allows the job only when the ref is a tag named `v*`. The job fails unless `github.ref_type` is `tag`. It checks that the workspace version is the tag without the leading `v`, and skips a crate whose version is already on crates.io. With `use_trusted_publishing` left at its default, GitHub OIDC mints a short-lived token. Pass `use_trusted_publishing=false` to use the `CARGO_REGISTRY_TOKEN` repository secret for one run. That secret is read only on that path. The token is not printed.

   ```sh
   gh workflow run publish-crates.yml --ref vX.Y.Z
   gh workflow run publish-crates.yml --ref vX.Y.Z -f use_trusted_publishing=false
   ```

   A dry-run of `exeat-core` can succeed before anything is on crates.io. A dry-run of `exeat-daemon` or `exeat-cli` asks crates.io for `exeat-core` 0.1.0 (and the CLI also asks for `exeat-daemon` 0.1.0). Until the previous `cargo publish` has finished, that dry-run stops with `no matching package named exeat-core` (or `exeat-daemon`). That is the registry lookup, not a missing `version` field. A dry-run does not put the crate on the index.

   ```sh
   cargo publish --dry-run -p exeat-core
   cargo publish -p exeat-core
   cargo publish --dry-run -p exeat-daemon
   cargo publish -p exeat-daemon
   cargo publish --dry-run -p exeat-cli
   cargo publish -p exeat-cli
   ```

   Publishing `exeat-cli` 0.1.0 reserved that name. Run the real `cargo publish` commands only after each dry-run succeeds. This pull request does not publish.
