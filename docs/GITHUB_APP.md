# Registering Shipyard's GitHub App

Kip connects to GitHub through a GitHub App. The app has to be registered once, by a person who owns the GitHub account or organization it lives under. Nothing secret from it ships in Kip: the device flow and token refresh need only the public Client ID.

If you fork Kip or exeat, or build a copy for other people, register an app of your own. With somebody else's Client ID, the people who sign in to your copy would see that project's name on GitHub's page. That's why no ID is in the source.

1. Open https://github.com/organizations/shipyard-media/settings/apps/new (or Settings, Developer settings, GitHub Apps, New GitHub App).
2. **GitHub App name:** `Kip by Shipyard` (names are unique across GitHub; any free name works). **Homepage URL:** `https://shipyard.media`.
3. Leave **Callback URL** empty. Leave **Expire user authorization tokens** on. Leave **Request user authorization (OAuth) during installation** off.
4. Tick **Enable Device Flow**.
5. Under **Webhook**, untick **Active**.
6. **Repository permissions:** Contents: Read and write. Pull requests: Read and write. Checks: Read-only. Commit statuses: Read-only. Metadata: Read-only (set for you). Leave everything else, including Workflows, at No access. No account or organization permissions.
7. **Where can this GitHub App be installed?** Any account, so every Kip user can install it. (Only on this account works for testing.)
8. Create the app. Don't generate a client secret or a private key; Kip doesn't use them.
9. Copy the **Client ID** (starts with `Iv23`) and the app's public link (`https://github.com/apps/<slug>`).

Then have the build put them in, by setting both while exeat compiles:

```sh
EXEAT_GITHUB_CLIENT_ID=Iv23… EXEAT_GITHUB_APP_SLUG=kip-by-shipyard cargo build --release -p exeat-cli
```

Kip's build scripts take them from a file that git ignores (`Config/SignInIDs.local.env` in Kip's repository), and the release workflow here from two repository variables of the same names ([RELEASING.md](RELEASING.md)). A build without them works as before, and GitHub reports as `not_set_up`.

Or, for a test on one Mac with any build, write `~/.exeat/github-app.json`:

```json
{ "client_id": "Iv23…", "slug": "kip-by-shipyard" }
```

That file wins over what was built in. `EXEAT_GITHUB_CLIENT_ID` and `EXEAT_GITHUB_APP_SLUG` in the environment of the running daemon win over both.

A push that changes files under `.github/workflows/` is refused by GitHub, because the app has no Workflows permission. That is on purpose.
