# Registering the Google sign-in

The Google connection (Gmail and Google Calendar) uses a Google OAuth client. It has to be registered once, by the person who owns the Google Cloud project. Nothing secret from it ships with the app: the client is Google's "iOS" type, which has no client secret. The sign-in uses PKCE, and exeat on the Mac trades the code for tokens itself.

If you fork Kip or exeat, or build a copy for other people, register a client of your own: Google shows the project's name when somebody signs in, and only that project's test users can. That's why no ID is in the source.

1. Open https://console.cloud.google.com/projectcreate and make a project.
2. In that project, turn on the two APIs: open https://console.cloud.google.com/apis/library/gmail.googleapis.com and press **Enable**, then https://console.cloud.google.com/apis/library/calendar-json.googleapis.com and press **Enable**.
3. Open **Google Auth Platform** (https://console.cloud.google.com/auth/overview) and press **Get started**. **App name:** your app's name. **User support email:** yours. **Audience:** External. **Contact information:** your email. Finish.
4. **Audience** page: leave **Publishing status** on **Testing**. Under **Test users**, add each Google account that will connect (your own first).
5. **Data Access** page: **Add or remove scopes**, and add these four:
   - `openid`
   - `https://www.googleapis.com/auth/userinfo.email`
   - `https://www.googleapis.com/auth/gmail.modify`
   - `https://www.googleapis.com/auth/calendar.events`
   Save.
6. **Clients** page: **Create client**. **Application type:** iOS. **Name:** your app's name. **Bundle ID:** the app's bundle identifier. **Team ID:** your Apple developer team ID (optional). Create. Don't add a client secret; there isn't one for this type.
7. Copy the **Client ID**. It ends in `.apps.googleusercontent.com`. It isn't a secret.

Then have the build put it in, by setting it while exeat compiles:

```sh
EXEAT_GOOGLE_CLIENT_ID=1234567890-abc.apps.googleusercontent.com cargo build --release -p exeat-cli
```

Kip's build scripts take it from a file that git ignores (`Config/SignInIDs.local.env` in Kip's repository), and the release workflow here from a repository variable of the same name ([RELEASING.md](RELEASING.md)). A build without it works as before, and Google reports as `not_set_up`.

Or, for a test on one Mac with any build, write `~/.exeat/google-oauth.json`:

```json
{ "client_id": "1234567890-abc.apps.googleusercontent.com" }
```

That file wins over what was built in. `EXEAT_GOOGLE_CLIENT_ID` in the environment of the running daemon wins over both.

## What to expect while it's in Testing

- Only the test users from step 4 can connect, up to 100.
- Google signs a testing app out after 7 days. The connection then reports `needs_sign_in` and the app asks for a new sign-in.
- Google shows a "Google hasn't verified this app" page on sign-in. Press **Continue**.

To let anyone connect, publish the app and ask Google to verify it. Gmail access (`gmail.modify`) is a restricted scope, so verification includes a yearly security assessment by a Google-approved assessor. Calendar alone needs only the standard review.

## What the agent can and can't do with it

The agent reads mail and events, writes drafts in your mailbox, and, after the person approves each one, sends mail, moves mail to the trash, and creates, changes or deletes events. exeat refuses permanent delete, filters, forwarding, delegates, other mail settings and calendar sharing, whatever the model asks for.
