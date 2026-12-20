# corvus-gram

Telegram backend for [Corvus](../Corvus). It is a separate program that Corvus
starts and talks to over JSON-RPC, like `corvus-cli`, `corvus-matrix`,
`corvus-irc` and `corvus-xmpp`.

## Scope

- Sign in with a QR code or a phone number, including the two-factor password.
- Direct chats, groups and channels, contacts, sending and receiving text and
  attachments, profile name and avatar.
- Editing and deleting messages and sending reactions, including changes made on other devices.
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
end up in the executable.

If none is set, `corvus-gram login` reports `ready` with `needApi: true`
and the access points wait until the credentials are supplied.

## Data directory

The data directory follows the XDG rules: `$XDG_DATA_HOME/corvus-gram`, or
`~/.local/share/corvus-gram` when `XDG_DATA_HOME` is unset.
`CORVUS_GRAM_DATA_DIR` overrides it. An existing `corvus-telegram` data
directory from older builds is reused until a `corvus-gram` directory exists.

- `api.json` – Telegram API credentials (`0600`).
- `accounts/<hash>/session.sqlite` – one Telegram session per account.
- `accounts/<hash>/config.json` – account id, user id, name and optional phone.
- `accounts/<hash>/attachments/` – cached incoming attachments and metadata.
- `login/` – temporary sessions while an interactive login is in progress.

The account id is `tg:<Telegram user id>`. Directory names are opaque FNV-1a
hashes of the account id.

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
  `getAttachment` / `downloadAttachment`, `deleteAttachment`, `sendTyping`.
- History: `getHistory` returns the newest messages of a direct chat or group.
  `historyImportStatus`, `fetchHistoryImport` and `completeHistoryImport` page
  through every dialog once after the account is added. The completion marker is
  `accounts/<hash>/history-imported`; removing the account removes it.
- Contacts and peers: `listContacts` (contacts and private chats with their
  newest message), `resolvePeer`.
- Groups and channels: `listGroups`, `joinRoom`, `createRoom`, `leaveRoom`.
- Profile and account: `getProfile`, `updateProfile`, `getAvatar`,
  `listIdentities`.
- `logout -a <account>` removes the local account directory.

Notifications: `receive` with a Signal-shaped envelope (including edits and
reaction changes), `roomsChanged`, `contactsChanged` and
`attachmentDownloaded`.

`describe` lists the capabilities `text`, `attachments`, `groups`, `rooms`,
`profiles`, `edits`, `deletes` and `reactions` (edits, deletes for everyone
and reactions since 1.1.0).

## Security notes

- The session database contains the Telegram login session; keep the data
  directory private (`0700`, files `0600`).
- The backend never writes API credentials, phone numbers or login codes to
  logs.
- Corvus history is encrypted locally; Telegram cloud traffic is transported
  encrypted but stored on Telegram servers without end-to-end encryption.

## Tests and checks

```sh
cargo fmt --check
cargo clippy --locked --all-targets
cargo test --locked
```
