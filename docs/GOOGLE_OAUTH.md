# Registering Shipyard's Google sign-in

Kip connects to Gmail and Google Calendar through a Google OAuth client. It has to be registered once, by the person who owns the Google Cloud project. Nothing secret from it ships in Kip: the client is Google's "iOS" type, which has no client secret. The sign-in uses PKCE, and exeat on the Mac trades the code for tokens itself.

1. Open https://console.cloud.google.com/projectcreate and make a project, for example `Kip by Shipyard`.
2. In that project, turn on the two APIs: open https://console.cloud.google.com/apis/library/gmail.googleapis.com and press **Enable**, then https://console.cloud.google.com/apis/library/calendar-json.googleapis.com and press **Enable**.
3. Open **Google Auth Platform** (https://console.cloud.google.com/auth/overview) and press **Get started**. **App name:** `Kip`. **User support email:** yours. **Audience:** External. **Contact information:** your email. Finish.
4. **Audience** page: leave **Publishing status** on **Testing**. Under **Test users**, add each Google account that will connect (your own first).
5. **Data Access** page: **Add or remove scopes**, and add these four:
   - `openid`
   - `https://www.googleapis.com/auth/userinfo.email`
   - `https://www.googleapis.com/auth/gmail.modify`
   - `https://www.googleapis.com/auth/calendar.events`
   Save.
6. **Clients** page: **Create client**. **Application type:** iOS. **Name:** `Kip`. **Bundle ID:** `com.toddw.Kip`. **Team ID:** `5JJZ666ZG4` (optional). Create. Don't add a client secret; there isn't one for this type.
7. Copy the **Client ID**. It ends in `.apps.googleusercontent.com`. It isn't a secret.

Then either build it in as the default (`CLIENT_ID_PLACEHOLDER` in `crates/exeat-daemon/src/google.rs`), or, for a test on one Mac, write `~/.exeat/google-oauth.json`:

```json
{ "client_id": "1234567890-abc.apps.googleusercontent.com" }
```

`EXEAT_GOOGLE_CLIENT_ID` overrides both.

## What to expect while it's in Testing

- Only the test users from step 4 can connect, up to 100.
- Google signs a testing app out after 7 days. Kip shows **Sign in again** on the Google row when that happens.
- Google shows a "Google hasn't verified this app" page on sign-in. Press **Continue**.

To let anyone connect, publish the app and ask Google to verify it. Gmail access (`gmail.modify`) is a restricted scope, so verification includes a yearly security assessment by a Google-approved assessor. Calendar alone needs only the standard review.

## What Kip can and can't do with it

Kip reads mail and events, writes drafts in your mailbox, and, after you tap **Allow** on its card each time, sends mail, moves mail to the trash, and creates, changes or deletes events. exeat refuses permanent delete, filters, forwarding, delegates, other mail settings and calendar sharing, whatever the model asks for.
