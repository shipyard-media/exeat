# Registering Shipyard's GitHub App

Kip connects to GitHub through a GitHub App. The app has to be registered once, by a person who owns the GitHub account or organization it lives under. Nothing secret from it ships in Kip: the device flow and token refresh need only the public Client ID.

1. Open https://github.com/organizations/shipyard-media/settings/apps/new (or Settings, Developer settings, GitHub Apps, New GitHub App).
2. **GitHub App name:** `Kip by Shipyard` (names are unique across GitHub; any free name works). **Homepage URL:** `https://shipyard.media`.
3. Leave **Callback URL** empty. Leave **Expire user authorization tokens** on. Leave **Request user authorization (OAuth) during installation** off.
4. Tick **Enable Device Flow**.
5. Under **Webhook**, untick **Active**.
6. **Repository permissions:** Contents: Read and write. Pull requests: Read and write. Checks: Read-only. Commit statuses: Read-only. Metadata: Read-only (set for you). Leave everything else, including Workflows, at No access. No account or organization permissions.
7. **Where can this GitHub App be installed?** Any account, so every Kip user can install it. (Only on this account works for testing.)
8. Create the app. Don't generate a client secret or a private key; Kip doesn't use them.
9. Copy the **Client ID** (starts with `Iv23`) and the app's public link (`https://github.com/apps/<slug>`).

Then either build them in as the defaults (`CLIENT_ID_PLACEHOLDER` and `SLUG_PLACEHOLDER` in `crates/exeat-daemon/src/github.rs`), or, for a test on one Mac, write `~/.exeat/github-app.json`:

```json
{ "client_id": "Iv23…", "slug": "kip-by-shipyard" }
```

`EXEAT_GITHUB_CLIENT_ID` and `EXEAT_GITHUB_APP_SLUG` override both.

A push that changes files under `.github/workflows/` is refused by GitHub, because the app has no Workflows permission. That is on purpose.
