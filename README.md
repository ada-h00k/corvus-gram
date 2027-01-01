# corvus-gram

Telegram backend for [Corvus](https://github.com/ada-h00k/Corvus). It is a
separate program that Corvus starts and talks to over JSON-RPC, like
`corvus-cli`, `corvus-matrix`, `corvus-irc` and `corvus-xmpp`.

## Scope

- Sign in with a QR code or a phone number, including the two-factor password.
- Direct chats, groups and channels, contacts, sending and receiving text and
  attachments, profile name and avatar.
- Editing and deleting messages and sending reactions, including changes made on other devices.
- Typing indicators (sent when enabled in Corvus and shown for incoming typing) and reply quotes.
- Telegram cloud chats are **not end-to-end encrypted**. Secret Chats are not
  supported.

## Build

```sh
cargo build --release --locked
```

The executable is `target/release/corvus-gram`. Put it on your `PATH` or
select it in Corvus under **Settings → Advanced → Choose …**.

## API credentials

Telegram requires an API ID and API hash from
<https://my.telegram.org>. `corvus-gram` reads them, in this order, from:

1. the runtime environment variables `CORVUS_GRAM_API_ID` and
   `CORVUS_GRAM_API_HASH` (the older `CORVUS_TELEGRAM_*` names still work);
2. `api.json` in the data directory (`0600`), which the Corvus login dialog
   writes after you enter the values there.

The credentials are never embedded at build time, so the API hash does not
end up in the executable. When Corvus starts `corvus-gram` it passes its unlock
secret in `CORVUS_CLI_SECRET` (and the replaced secret in
`CORVUS_CLI_SECRET_PREVIOUS` after a passphrase change); `api.json` is then
sealed with that secret like the rest of the account data. Without the secret
(a start from a terminal), `api.json` stays plaintext with mode `0600` on Unix
and encrypted data refuses to open.

If none is set, `corvus-gram login` reports `ready` with `needApi: true`
and the access points wait until the credentials are supplied.

## Data directory

The data directory follows the XDG rules: `$XDG_DATA_HOME/corvus-gram`, or
`~/.local/share/corvus-gram` when `XDG_DATA_HOME` is unset.
`CORVUS_GRAM_DATA_DIR` overrides it. An existing `corvus-telegram` data
directory from older builds is reused until a `corvus-gram` directory exists.

- `keyring.enc` – wraps a random master key with `CORVUS_CLI_SECRET` (`0600`).
- `api.json` – Telegram API credentials, sealed at rest (plaintext `0600` only
  without the secret).
- `accounts/<hash>/session.sqlite.enc` – the sealed Telegram session (the
  plaintext `session.sqlite` exists only while the daemon runs, or from an
  older version without the secret).
- `accounts/<hash>/config.json` – account id, user id, name and optional phone,
  sealed at rest.
- `accounts/<hash>/attachments/` – cached incoming attachments and metadata,
  sealed at rest.
- `login/` – temporary sessions while an interactive login is in progress.

The account id is `tg:<Telegram user id>`. Directory names are stable FNV-1a
hashes of the account id. The hash is not a secret and does not hide the id by
itself; the directory permissions and the encryption protect the data.

## Encryption at rest

Corvus unlocks its history with the system keychain or a passphrase and passes
that secret to `corvus-cli`, `corvus-matrix`, `corvus-irc` and `corvus-gram`
in `CORVUS_CLI_SECRET`. `corvus-gram` encrypts its data with the same scheme as
`corvus-cli`: `keyring.enc` wraps a random master key with a key derived from
the secret by Argon2id (64 MiB, 3 passes, 1 lane). Every sealed file is an
XChaCha20-Poly1305 frame whose purpose and file name are authenticated; each
purpose has its own subkey. Without a secret the files stay plaintext with
owner-only permissions, so a manual start from a terminal still works; a
keyring that exists without a secret is a hard error. Plaintext files from
older versions are sealed on first use.

The Telegram session is a SQLite database, which needs a real file while it is
open. `corvus-gram` decrypts it into the account directory when the daemon
starts and seals it again on a clean stop. If the process crashes, the
plaintext database stays on disk with mode `0600` inside the `0700` account
directory; the next start picks it up and seals it again. The API hash never
appears in logs.

## Command line

```sh
corvus-gram --version
corvus-gram describe
corvus-gram login
corvus-gram logout -a tg:<user id>
corvus-gram -o json listAccounts
corvus-gram -a tg:<user id> jsonRpc
```

`login` reads one JSON command per line on stdin and writes one JSON event per
line on stdout:

- Input: `{"command":"api","apiId":"...","apiHash":"..."}`,
  `{"command":"qr"}`, `{"command":"phone","phone":"+..."}`,
  `{"command":"signIn","code":"..."}`,
  `{"command":"password","password":"..."}`, `{"command":"cancel"}`.
- Events: `ready`, `apiAccepted`, `qr`, `codeSent`, `password`, `authorized`,
  `error`.

Logs go to stderr. The QR URI has the form `tg://login?token=...` and can be
shown with `qrencode` by Corvus, or copied into another client as text.

## JSON-RPC

`jsonRpc` accepts the same request framing as the other Corvus backends on
stdin and writes responses and notifications on stdout. Supported methods:

- Messages and attachments: `send` (with `editTimestamp` for an edit),
  `remoteDelete` (delete a message for everyone), `sendReaction`,
  `getAttachment` / `downloadAttachment`, `deleteAttachment`, `sendTyping`
  (`stop: true` cancels the typing indicator). JPEG, PNG and WebP images go
  out as Telegram photos, GIF files as Telegram animations, and all other
  files as documents. Several files of one message go out as a Telegram album
  and are merged again on read.
  After every successful new `send` the whole chat (direct chat, group or
  channel) is marked as read on Telegram; if the marking fails, the send still
  succeeds.
- History: `getHistory` returns the newest messages of a direct chat or group.
  `historyImportStatus`, `fetchHistoryImport` and `completeHistoryImport` page
  through every dialog once after the account is added. The completion marker is
  `accounts/<hash>/history-imported`; removing the account removes it.
- Contacts and peers: `listContacts` (contacts and private chats with their
  newest message), `resolvePeer`.
- Groups and channels: `listGroups`, `joinRoom`, `createRoom`, `leaveRoom`.
- Profile and account: `getProfile`, `updateProfile`, `getContactProfile`
  (takes `recipient` as `tg:<user id>` and returns `name`, `username`,
  `address` and `about`), `getAvatar`, `listIdentities`.
- `logout -a <account>` removes the local account directory.

Notifications: `receive` with a Signal-shaped envelope (messages with reply
quotes, edits, typing changes and reaction changes), `roomsChanged`,
`contactsChanged` and `attachmentDownloaded`.

`describe` lists the capabilities `text`, `attachments`, `groups`, `rooms`,
`profiles`, `contact_profiles`, `edits`, `deletes` and `reactions` (edits,
deletes for everyone and reactions since 1.1.0; contact profiles since 1.3.0;
typing indicators and reply quotes since 1.4.0).

## Security notes

- The session database contains the Telegram login session; keep the data
  directory private (`0700`, files `0600`). With the Corvus secret the session,
  API credentials, account configurations and attachments are encrypted at rest
  (see **Encryption at rest**).
- The backend never writes API credentials, phone numbers or login codes to
  logs. File names chosen by Telegram senders are cleaned before they are passed
  to Corvus.
- Telegram cloud traffic is transported encrypted but stored on Telegram servers
  without end-to-end encryption; Corvus history is encrypted locally.

## Tests and checks

```sh
cargo fmt --check
cargo clippy --locked --all-targets
cargo test --locked
```
