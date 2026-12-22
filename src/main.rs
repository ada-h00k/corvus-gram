//! corvus-gram: the Telegram backend for Corvus.
//!
//! Corvus drives its backends as separate programs over a line protocol. This
//! program speaks that protocol for Telegram cloud chats and groups. Secret
//! chats are intentionally not supported: they are bound to one device and
//! cannot be read by a desktop companion. Cloud chats and groups are not
//! end-to-end encrypted.
//!
//! ```
//! corvus-gram --version
//! corvus-gram describe
//! corvus-gram login            # interactive JSON on stdin/stdout
//! corvus-gram -o json listAccounts
//! corvus-gram -a tg:123456 jsonRpc
//! ```

mod accounts;
mod attachments;
mod envelope;
mod login;
mod protocol;
mod secrets;
mod telegram;

use serde_json::json;

const NAME: &str = "corvus-gram";
const VERSION: &str = env!("CARGO_PKG_VERSION");
const PROTOCOL_VERSION: u32 = 1;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(message) = run(&args) {
        eprintln!("{NAME}: {message}");
        std::process::exit(1);
    }
}

fn run(args: &[String]) -> Result<(), String> {
    // Read Corvus's unlock secret first and remove it from the environment, so
    // no child process or environment listing can see it.
    secrets::init();
    let first = args.first().map(String::as_str).unwrap_or("");
    match first {
        "" | "--help" | "-h" => {
            help();
            Ok(())
        }
        "--version" | "-v" => {
            println!("{NAME} {VERSION}");
            Ok(())
        }
        "describe" => {
            println!(
                "{}",
                serde_json::to_string_pretty(&describe()?).expect("a JSON value")
            );
            Ok(())
        }
        "login" => {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .map_err(|e| format!("cannot start the async runtime: {e}"))?;
            runtime.block_on(login::run())
        }
        "logout" => logout(&args[1..]),
        _ => {
            if args.iter().any(|arg| arg == "listAccounts") {
                return list_accounts();
            }
            if args.iter().any(|arg| arg == "jsonRpc") {
                let account = args
                    .iter()
                    .position(|arg| arg == "-a" || arg == "--account")
                    .and_then(|index| args.get(index + 1))
                    .cloned()
                    .ok_or("jsonRpc needs an account (-a <account>)")?;
                return daemon(&account);
            }
            Err(format!(
                "unknown command \"{}\"; try --help",
                args.join(" ")
            ))
        }
    }
}

fn help() {
    println!(
        "{NAME} {VERSION} — the Telegram backend for Corvus\n\
         \n\
         usage:\n  \
         {NAME} --version\n  \
         {NAME} describe\n  \
         {NAME} login\n  \
         {NAME} logout -a <account>\n  \
         {NAME} -o json listAccounts\n  \
         {NAME} -a <account> jsonRpc\n\
         \n\
         One account is one Telegram user (tg:<user id>). No argument identifies\n\
         the account or phone number in advance: `login` is driven by Corvus over\n\
         stdin/stdout with one JSON command per line (qr, phone, signIn, password,\n\
         api, cancel). It prints one JSON event per line (ready, apiAccepted, qr,\n\
         codeSent, password, authorized, error). QR code login works like the\n\
         official client; phone login supports the login code and a two-factor\n\
         password.\n\
         \n\
         The application credentials (API ID and API hash from\n\
         https://my.telegram.org) come from CORVUS_GRAM_API_ID and\n\
         CORVUS_GRAM_API_HASH, or from api.json in the data directory, and can\n\
         also be entered in the Corvus login dialog.\n\
         \n\
         The account directory lives in $XDG_DATA_HOME/corvus-gram (falling back\n\
         to $HOME/.local/share/corvus-gram; the old corvus-telegram directory is\n\
         reused when present). CORVUS_GRAM_DATA_DIR overrides the location. When\n\
         Corvus passes its unlock secret (keychain or passphrase) in\n\
         CORVUS_CLI_SECRET, the API credentials, account data, attachments and\n\
         Telegram sessions are encrypted at rest in keyring.enc; encrypted data\n\
         without that secret is refused. Secret chats are not supported; cloud\n\
         chats and groups are not end-to-end encrypted."
    );
}

fn describe() -> Result<serde_json::Value, String> {
    Ok(json!({
        "protocol": "corvus-backend",
        "version": PROTOCOL_VERSION,
        "id": "telegram",
        "name": "Telegram",
        "program": NAME,
        "programVersion": VERSION,
        "accounts": accounts::list()?,
        "capabilities": [
            "text",
            "attachments",
            "groups",
            "rooms",
            "profiles",
            "contact_profiles",
            "edits",
            "deletes",
            "reactions"
        ]
    }))
}

fn list_accounts() -> Result<(), String> {
    let accounts: Vec<serde_json::Value> = accounts::list()?
        .iter()
        .map(|account| json!({"number": account}))
        .collect();
    println!("{}", json!(accounts));
    Ok(())
}

fn daemon(account: &str) -> Result<(), String> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the async runtime: {e}"))?;
    runtime.block_on(telegram::serve(account))
}

fn logout(args: &[String]) -> Result<(), String> {
    let mut account: Option<String> = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        match arg.split_once('=').map(|(name, _)| name).unwrap_or(arg) {
            "-a" | "--account" => {
                if let Some((_, value)) = arg.split_once('=') {
                    account = Some(value.to_owned());
                } else {
                    index += 1;
                    account = Some(
                        args.get(index)
                            .cloned()
                            .ok_or_else(|| "--account needs a value".to_string())?,
                    );
                }
            }
            other => return Err(format!("unknown option {other:?}")),
        }
        index += 1;
    }
    let account = account.ok_or("logout needs an account (-a <account>)")?;
    accounts::remove(&account)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_version_line_names_this_program() {
        assert!(format!("{NAME} {VERSION}").starts_with("corvus-gram "));
    }

    #[test]
    fn describe_declares_the_protocol_it_speaks() {
        let described = describe().expect("a description");
        assert_eq!(described["protocol"], json!("corvus-backend"));
        assert_eq!(described["version"], json!(PROTOCOL_VERSION));
        assert_eq!(described["id"], json!("telegram"));
        assert_eq!(described["name"], json!("Telegram"));
        assert_eq!(described["program"], json!("corvus-gram"));
        let capabilities = described["capabilities"].as_array().expect("a list");
        for expected in [
            "text",
            "attachments",
            "groups",
            "rooms",
            "profiles",
            "contact_profiles",
            "edits",
            "deletes",
            "reactions",
        ] {
            assert!(
                capabilities.iter().any(|capability| capability == expected),
                "missing capability {expected}"
            );
        }
        assert!(!capabilities.iter().any(|capability| capability == "omemo"));
    }

    #[test]
    fn jsonrpc_without_an_account_is_refused() {
        let args: Vec<String> = ["jsonRpc"].iter().map(|s| s.to_string()).collect();
        assert!(run(&args).is_err());
    }

    #[test]
    fn an_unknown_command_is_refused() {
        let args: Vec<String> = ["frobnicate"].iter().map(|s| s.to_string()).collect();
        assert!(run(&args).is_err());
    }

    #[test]
    fn logout_needs_an_account() {
        let args: Vec<String> = ["logout"].iter().map(|s| s.to_string()).collect();
        assert!(logout(&args[1..]).is_err());
    }
}
