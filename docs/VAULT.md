# The vault: passwords and keys a person hands over

A person can give the agent a secret that no policy knows about: an API key for one site, a token a deploy command needs. The agent never gets the value. It gets a name, and a stand-in that only works where the person said it may be used.

## How it works

1. The agent asks by name: `secret` for a site, or `exec` with `secrets` for one command. It says where the secret goes and why.
2. The daemon checks the request and raises an approval with a `secret` part. That part is what the card shows, and it is built by the daemon, not copied from the agent.
3. The person types the value in the app. The app seals it to a one-time key from `POST /v1/vault/key` and sends it to `POST /v1/approvals/{id}/secret`. Whatever passes the message on (planloopd, a paired phone's connection) sees only the sealed bytes.
4. **For a site**, the agent gets a placeholder. The proxy swaps it for the value only on that exact host, on port 443, in that exact header, for that person's sandboxes.
   **For a command**, the daemon runs that one command with the value in one environment variable.
5. Saved values go in the Mac's Keychain. A one-time value stays in memory and goes when the run ends, or after an hour.

A saved secret keeps working at the site it was allowed at. A new site asks again. A command asks **every** time, because a command can run code the agent wrote a minute ago.

## What could leak, and what stops it

| Where | What stops it |
|---|---|
| The model, the chat, memory | The agent's side of the API carries names, sites and placeholders. No route returns a value, to anyone. |
| planloopd, its trace and its logs | It passes on sealed bytes (X25519, HKDF-SHA256, ChaCha20-Poly1305). The key is used once and lives in the daemon's memory for ten minutes. |
| A card that says one thing and allows another | The app seals the value *together with* the name, place and header it showed. If they differ from the daemon's own ask, the value can't be opened. |
| An agent, page or file that widens where a secret goes | The allowed sites are stored inside the Keychain item, next to the value. `vault.json` lists ids only: editing it allows nothing. Only a person's answer adds a site. |
| "Always Allow", "Allow Everything", jobs that approve themselves | None of them answers an ask with a `secret` part. It needs its own answer. |
| Another site | Exact host, not the whole domain. A redirect to another host carries a placeholder, which is refused there. |
| The same site, but somewhere public | Only the one header is swapped. A placeholder in a body or an address stays a placeholder, so it can't be posted as text to the site. |
| A site that sends the value back | The answer is redacted: the value itself, and its base64, URL-encoded, hex and JSON-escaped forms. |
| A command that prints it | The same redaction, for that sandbox's output from then on, and for later sandboxes of that person when the secret is saved. |
| A command line, `ps` | The value goes in on the command's standard input and is put in the environment there. It is on no command line, on the Mac or in the sandbox. |
| Files on the Mac | Keychain only. Nothing is written to `secrets.env`, `vault.json` or the project by exeat. |
| The audit log | A line for each ask, save, use and delete, with the name and the place. The values are on the log's suppression list. |
| Another person in the family | Each item names its person. Another person's sandbox can't use the placeholder, and their app can't list it. The owner can't either. |
| Guessing | Values shorter than 8 characters are refused: redaction would tell a program that tries every one which it is. |

## What still could

These are real. They are not blocked.

1. **A command you allow can read the value.** That is what it is for. Code it runs can write it to a file in some changed form (split, encrypted), or send it to any site the sandbox may open. Prefer a site over a command whenever the secret is for a web service.
2. **What the site answers is the agent's to read.** If a site trades the secret for a new token and sends that back, the agent sees the new token.
3. **What the secret can do there, the agent can do there.** A key that may refund payments lets the agent refund payments at that site. Use a key with few rights.
4. **Changed forms get past redaction**, as with every key exeat holds.
5. **The Mac's own user is trusted.** Programs running as the same user can ask macOS for the item; macOS asks the person first when the program isn't the one that saved it. Root can read the daemon's memory.

## Typing a saved password into a website

Not offered. Decided on Dec 27, 2026: not yet. The sandbox's browser refuses password boxes (`browser_type`), and stays that way; people sign in to websites themselves: an app can hand them the page, and what they type is sealed on their device and opened by the daemon for that one box (docs/API.md, `browser/type`). It is never saved. If it is added later, it is a third kind of place next to `site` and `command`, with its own ask: filled by the daemon and not by the model, only when the page's own address is the exact host on the card, over https, in the top page and not a frame, into a box whose type is `password`. What it would add: the page's own scripts get the value, and once signed in the agent can do on that site whatever the person can.

## Where it runs

| | Mac | Linux |
|---|---|---|
| Saving | Keychain (login keychain, this Mac only, not synced) | Not available. Asks work, for one use. |
| Asks, sealing, the proxy, commands, the record | Same code | Same code, and tested there |

The daemon never lets macOS put up a Keychain dialog, since nobody may be at the Mac. If the Keychain is locked, or an item was saved by a build signed by someone else, the person is asked to type the value again.

### Trying it on a Mac

A build made with `cargo build -p exeat-cli --features test-keychain` saves only in `test.keychain-db` in its state directory, a Keychain file made for the test. It uses the same calls as a normal build. Without that file, or with a link in its place, nothing is saved: it never falls back to the person's own Keychain. `exeat --version` says when it is such a build.

It is settled when the program is built, so no setting, variable or file can point a normal build at another Keychain. With `--release` it doesn't compile, and a test checks that no release script asks for it.

## Not moved: `secrets.env`

The model, search and connector keys stay in `~/.exeat/secrets.env` (0600). Moving them means: the reads in `secrets.rs` and the writes in `signin.rs` go through `vault::Keep`; `exeat login` and `doctor` learn to look there; a file that people edit by hand still has to win; and one start of the daemon copies each key over and removes it from the file only after reading it back. It is a change of its own, with its own way back.
