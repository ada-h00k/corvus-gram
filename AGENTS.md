# AGENTS.md

Instructions for contributors working on `corvus-gram`, the Telegram
backend for Corvus.

- A backend that speaks the `corvus-cli` protocol for Telegram: `--version`,
  `describe`, `login`, `logout`, `-o json listAccounts` and
  `-a <account> jsonRpc`.
- One account per Telegram user, named `tg:<user id>`. Corvus starts one
  `jsonRpc` process per account.
- `stdout` of `jsonRpc` and `login` carries protocol lines only: one JSON
  object per line, written through `src/protocol.rs` (or `println!` in
  `login`). Logs go to `stderr`.
- Corvus is the intended client. Method names, parameters and envelope fields
  are a contract with it. Unsupported methods return an error instead of a
  silent success.
- Secret Chats are out of scope. Cloud chats and groups are not end-to-end
  encrypted; do not claim otherwise in code, docs or UI text.
- Account directory names are hashes; do not put user ids or phone numbers in
  file or directory names.
- Never log API hashes, phone numbers, login codes, passwords or session
  contents. API credentials live in `api.json` (`0600`) or the
  `CORVUS_GRAM_API_*` environment variables (the older `CORVUS_TELEGRAM_API_*`
  names still work).
- Keep protocol-independent rules and message conversion pure where possible
  and unit tested (`src/envelope.rs`, `src/accounts.rs`, `src/attachments.rs`).

## Repository layout

| File | What it does |
|---|---|
| `src/main.rs` | Command line, `--version`, `describe`, `login`, `logout`, dispatch |
| `src/accounts.rs` | Data dirs, hashed account dirs, API credentials, permissions |
| `src/protocol.rs` | JSON-RPC line framing and error shape Corvus reads |
| `src/login.rs` | Interactive QR and phone/2FA login state machine |
| `src/envelope.rs` | Telegram messages to the `receive` envelope Corvus parses |
| `src/attachments.rs` | Media extraction, ids, metadata and cached downloads |
| `src/telegram.rs` | Connection, update loop, RPC methods, groups, profile |

## Checks

```sh
cargo fmt --check
cargo clippy --locked --all-targets
cargo test --locked
```

A live end-to-end check needs Telegram API credentials from
<https://my.telegram.org> and a test account; unit tests use data shapes and
never contact Telegram.
