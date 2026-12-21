//! Where corvus-gram keeps its accounts, sessions and API credentials.
//!
//! One account is one Telegram user, named `tg:<user id>`. Each account owns a
//! directory whose name is an opaque hash of the account id. The Telegram
//! session is `session.sqlite` in that directory. The application credentials
//! from <https://my.telegram.org> live once per installation in `api.json`.

use crate::secrets::{self, Crypto, Purpose};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// `<data>/corvus-gram`, following the XDG base directory rules.
/// `CORVUS_GRAM_DATA_DIR` overrides it.
pub fn root() -> Result<PathBuf, String> {
    if let Some(dir) =
        non_empty_env("CORVUS_GRAM_DATA_DIR").or_else(|| non_empty_env("CORVUS_TELEGRAM_DATA_DIR"))
    {
        return Ok(PathBuf::from(dir));
    }
    if let Some(data) = non_empty_env("XDG_DATA_HOME") {
        return Ok(data_dir(&PathBuf::from(data)));
    }
    if let Some(home) = non_empty_env("HOME") {
        return Ok(data_dir(&PathBuf::from(home).join(".local/share")));
    }
    Err(
        "cannot find a private data directory: set CORVUS_GRAM_DATA_DIR, XDG_DATA_HOME or HOME"
            .into(),
    )
}

fn non_empty_env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

/// Keeps accounts from older builds that stored their data under the former
/// program name, so an existing Telegram login keeps working after the rename.
fn data_dir(base: &Path) -> PathBuf {
    let current = base.join("corvus-gram");
    let legacy = base.join("corvus-telegram");
    if !current.exists() && legacy.exists() {
        legacy
    } else {
        current
    }
}

/// A stable, opaque directory name for one account id.
pub fn directory_name(account: &str) -> String {
    // FNV-1a, 64 bit: short, dependency-free and stable across releases.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in account.as_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

/// The directory of one account, whether or not it exists yet.
pub fn account_dir(account: &str) -> Result<PathBuf, String> {
    Ok(root()?.join("accounts").join(directory_name(account)))
}

/// The Telegram session database of one account.
pub fn session_path(account: &str) -> Result<PathBuf, String> {
    Ok(account_dir(account)?.join("session.sqlite"))
}

/// Directory with attachment metadata and downloaded copies of one account.
pub fn attachments_dir(account: &str) -> Result<PathBuf, String> {
    Ok(account_dir(account)?.join("attachments"))
}

/// Metadata JSON of one attachment (`attachments/<id>.json`).
/// Rejects ids that are not in the fixed `tg_<number>_<number>_<number>` form
/// so an id can never escape the attachments directory.
pub fn attachment_meta_path(account: &str, id: &str) -> Result<PathBuf, String> {
    crate::attachments::parse_attachment_id(id)?;
    Ok(attachments_dir(account)?.join(format!("{id}.json")))
}

/// Cached attachment copy (`attachments/<id>.bin`).
/// Rejects ids that are not in the fixed `tg_<number>_<number>_<number>` form.
pub fn attachment_cache_path(account: &str, id: &str) -> Result<PathBuf, String> {
    crate::attachments::parse_attachment_id(id)?;
    Ok(attachments_dir(account)?.join(format!("{id}.bin")))
}

/// Marker written after the full Telegram chat history was imported once.
pub fn history_import_done_path(account: &str) -> Result<PathBuf, String> {
    Ok(account_dir(account)?.join("history-imported"))
}

pub fn history_import_completed(account: &str) -> bool {
    history_import_done_path(account)
        .map(|path| path.exists())
        .unwrap_or(false)
}

pub fn mark_history_import_completed(account: &str) -> Result<(), String> {
    let path = history_import_done_path(account)?;
    write_private(&path, b"{\"completed\":true}\n")
        .map_err(|e| format!("cannot write the history import state: {e}"))
}

/// Creates the data directory with owner-only permissions, so the keyring and
/// the accounts stay private. An existing directory made by an older version
/// may still be readable by others; tighten it here as well.
pub(crate) fn ensure_root() -> Result<PathBuf, String> {
    let root = root()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&root)
            .map_err(|e| format!("cannot create the data directory: {e}"))?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("cannot protect the data directory: {e}"))?;
    }
    #[cfg(not(unix))]
    fs::create_dir_all(&root).map_err(|e| format!("cannot create the data directory: {e}"))?;
    Ok(root)
}

/// Temporary directory for an interactive login session.
pub fn login_dir() -> Result<PathBuf, String> {
    Ok(root()?.join("login"))
}

/// Removes leftover login session files that are older than one day, e.g.
/// after a crashed or cancelled login. Fresh files of a running login stay.
pub fn cleanup_stale_login_sessions() {
    let Ok(dir) = login_dir() else {
        return;
    };
    let Ok(entries) = fs::read_dir(&dir) else {
        return;
    };
    let now = std::time::SystemTime::now();
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let is_session = path
            .file_name()
            .and_then(|name| name.to_str())
            .map(|name| {
                name.ends_with(".sqlite")
                    || name.ends_with(".sqlite-wal")
                    || name.ends_with(".sqlite-shm")
            })
            .unwrap_or(false);
        if !is_session {
            continue;
        }
        let stale = entry
            .metadata()
            .ok()
            .and_then(|metadata| metadata.modified().ok())
            .and_then(|modified| now.duration_since(modified).ok())
            .map(|age| age.as_secs() >= 24 * 60 * 60)
            .unwrap_or(false);
        if stale {
            let _ = fs::remove_file(&path);
        }
    }
}

#[cfg(unix)]
pub fn create_login_dir() -> Result<PathBuf, String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    ensure_root()?;
    let dir = login_dir()?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("cannot create the login directory: {e}"))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("cannot protect the login directory: {e}"))?;
    Ok(dir)
}

#[cfg(not(unix))]
pub fn create_login_dir() -> Result<PathBuf, String> {
    ensure_root()?;
    let dir = login_dir()?;
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create the login directory: {e}"))?;
    Ok(dir)
}

#[cfg(unix)]
pub fn create_account_dir(account: &str) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    ensure_root()?;
    let dir = account_dir(account)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("cannot create the account directory: {e}"))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("cannot protect the account directory: {e}"))
}

#[cfg(not(unix))]
pub fn create_account_dir(account: &str) -> Result<(), String> {
    ensure_root()?;
    let dir = account_dir(account)?;
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create the account directory: {e}"))
}

#[cfg(unix)]
pub fn create_attachments_dir(account: &str) -> Result<PathBuf, String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    create_account_dir(account)?;
    let dir = attachments_dir(account)?;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| format!("cannot create the attachment directory: {e}"))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("cannot protect the attachment directory: {e}"))?;
    Ok(dir)
}

#[cfg(not(unix))]
pub fn create_attachments_dir(account: &str) -> Result<PathBuf, String> {
    create_account_dir(account)?;
    let dir = attachments_dir(account)?;
    fs::create_dir_all(&dir).map_err(|e| format!("cannot create the attachment directory: {e}"))?;
    Ok(dir)
}

/// Atomic write, owner-only on Unix. The config holds the session location and
/// API credentials, so other local users must not be able to read it.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_atomic(path, bytes)
}

/// The temporary file next to `path`: the full file name with `.tmp`
/// appended, so `session.sqlite` and `session.sqlite-wal` never share one.
fn temp_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".tmp");
    PathBuf::from(name)
}

#[cfg(unix)]
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let tmp = temp_path(path);
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)
}

#[cfg(not(unix))]
fn write_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let tmp = temp_path(path);
    match fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)
}

/// What one local account remembers outside the Telegram session database.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AccountConfig {
    pub account: String,
    #[serde(rename = "userId")]
    pub user_id: i64,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phone: Option<String>,
}

pub fn load_config(account: &str) -> Result<AccountConfig, String> {
    let crypto = secrets::crypto()?;
    let path = account_dir(account)?.join("config.json");
    let bytes = secrets::read_file(&path, Purpose::Config, &directory_name(account), crypto)
        .map_err(|e| format!("cannot read the account configuration {account:?}: {e}"))?
        .ok_or_else(|| {
            format!("cannot read the account configuration {account:?}: no such file")
        })?;
    serde_json::from_slice(&bytes)
        .map_err(|e| format!("cannot parse the account configuration {account:?}: {e}"))
}

pub fn save_config(config: &AccountConfig) -> Result<(), String> {
    create_account_dir(&config.account)?;
    let crypto = secrets::crypto()?;
    let path = account_dir(&config.account)?.join("config.json");
    let bytes =
        serde_json::to_vec_pretty(config).map_err(|e| format!("cannot encode config: {e}"))?;
    secrets::write_file(
        &path,
        Purpose::Config,
        &directory_name(&config.account),
        &bytes,
        crypto,
    )
    .map_err(|e| format!("cannot write the account configuration: {e}"))
}

fn account_of(dir: &Path, crypto: Option<&Crypto>) -> Option<String> {
    let name = dir.file_name()?.to_str()?;
    let bytes = secrets::read_file(&dir.join("config.json"), Purpose::Config, name, crypto)
        .ok()
        .flatten()?;
    let config: AccountConfig = serde_json::from_slice(&bytes).ok()?;
    let id = config.account.strip_prefix("tg:")?;
    if id.is_empty() || !id.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some(config.account)
}

/// Encrypts plaintext files an older version left behind in the data directory
/// and the account directories (API credentials and account configurations).
/// Runs once after the keyring is unlocked; cheap when there is nothing to do.
pub(crate) fn migrate_small_files(crypto: &Crypto) -> Result<(), String> {
    let root = root()?;
    let api = root.join("api.json");
    let _ = secrets::read_file(&api, Purpose::Api, "api.json", Some(crypto))?;
    let base = root.join("accounts");
    let Ok(entries) = fs::read_dir(&base) else {
        return Ok(());
    };
    for entry in entries.filter_map(Result::ok) {
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let Some(name) = dir.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let config = dir.join("config.json");
        let _ = secrets::read_file(&config, Purpose::Config, name, Some(crypto))?;
    }
    Ok(())
}

/// Every locally configured account id, sorted.
pub fn list() -> Result<Vec<String>, String> {
    let crypto = secrets::crypto()?;
    let root = root()?;
    let base = root.join("accounts");
    let Ok(entries) = fs::read_dir(&base) else {
        return Ok(Vec::new());
    };
    let mut accounts: Vec<String> = entries
        .filter_map(Result::ok)
        .filter(|entry| entry.path().is_dir())
        .filter_map(|entry| account_of(&entry.path(), crypto))
        .collect();
    accounts.sort();
    Ok(accounts)
}

/// Makes the plaintext session database of an account available for a running
/// process. The database is encrypted at rest (see `secrets.rs`); SQLite needs
/// a real file, so it is decrypted into the account directory for the run and
/// sealed again on a clean stop.
pub(crate) fn prepare_session(account: &str, crypto: Option<&Crypto>) -> Result<(), String> {
    let session = session_path(account)?;
    let wal = PathBuf::from(format!("{}-wal", session.display()));
    let main_replaced = secrets::prepare_working_file(&session, Purpose::Session, account, crypto)?;
    let wal_replaced = secrets::prepare_working_file(&wal, Purpose::SessionWal, account, crypto)?;
    if main_replaced || wal_replaced {
        let shm = PathBuf::from(format!("{}-shm", session.display()));
        let _ = fs::remove_file(shm);
    }
    Ok(())
}

/// Seals the session database of an account and removes the plaintext copy.
/// Must only run after the SQLite connection was closed.
pub(crate) fn seal_session(account: &str, crypto: Option<&Crypto>) -> Result<(), String> {
    if crypto.is_none() {
        return Ok(());
    }
    let session = session_path(account)?;
    let wal = PathBuf::from(format!("{}-wal", session.display()));
    secrets::seal_working_file(&session, Purpose::Session, account, crypto)?;
    if wal.exists() {
        secrets::seal_working_file(&wal, Purpose::SessionWal, account, crypto)?;
    } else {
        secrets::discard_encrypted(&wal);
    }
    let shm = PathBuf::from(format!("{}-shm", session.display()));
    let _ = fs::remove_file(shm);
    Ok(())
}

/// Stores a fresh login session from the temporary login directory into the
/// account. With a secret the session database is sealed; without one it is
/// written plaintext with owner-only permissions, like the other backends do
/// for a login from a terminal.
pub(crate) fn store_login_session(
    account: &str,
    temp_file: &Path,
    crypto: Option<&Crypto>,
) -> Result<(), String> {
    let bytes =
        fs::read(temp_file).map_err(|e| format!("cannot store the Telegram session: {e}"))?;
    if !bytes.starts_with(b"SQLite format 3\0") {
        return Err("the login session is not a Telegram session database".into());
    }
    let temp_wal = PathBuf::from(format!("{}-wal", temp_file.display()));
    let wal_bytes = if temp_wal.exists() {
        Some(
            fs::read(&temp_wal)
                .map_err(|e| format!("cannot store the Telegram session log: {e}"))?,
        )
    } else {
        None
    };
    let destination = session_path(account)?;
    let destination_wal = PathBuf::from(format!("{}-wal", destination.display()));
    let destination_shm = PathBuf::from(format!("{}-shm", destination.display()));
    match crypto {
        Some(crypto) => {
            let frame = crypto
                .seal(Purpose::Session, account, &bytes)
                .map_err(|e| format!("cannot store the Telegram session: {e}"))?;
            write_private(&secrets::enc_path(&destination), &frame)
                .map_err(|e| format!("cannot store the Telegram session: {e}"))?;
            match wal_bytes {
                Some(wal) => {
                    let frame = crypto
                        .seal(Purpose::SessionWal, account, &wal)
                        .map_err(|e| format!("cannot store the Telegram session log: {e}"))?;
                    write_private(&secrets::enc_path(&destination_wal), &frame)
                        .map_err(|e| format!("cannot store the Telegram session log: {e}"))?;
                }
                None => secrets::discard_encrypted(&destination_wal),
            }
            // Remove plaintext files an older version may have left behind.
            let _ = fs::remove_file(&destination);
            let _ = fs::remove_file(&destination_wal);
            let _ = fs::remove_file(&destination_shm);
        }
        None => {
            write_private(&destination, &bytes)
                .map_err(|e| format!("cannot store the Telegram session: {e}"))?;
            match wal_bytes {
                Some(wal) => write_private(&destination_wal, &wal)
                    .map_err(|e| format!("cannot store the Telegram session log: {e}"))?,
                None => {
                    let _ = fs::remove_file(&destination_wal);
                }
            }
            let _ = fs::remove_file(&destination_shm);
        }
    }
    Ok(())
}

/// Removes the local account and its session. It does not log the device out
/// on Telegram.
pub fn remove(account: &str) -> Result<(), String> {
    let dir = account_dir(account)?;
    if !dir.exists() {
        return Err(format!("no such account: {account}"));
    }
    fs::remove_dir_all(&dir).map_err(|e| format!("cannot remove the account {account:?}: {e}"))
}

/// Application credentials from <https://my.telegram.org>.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ApiCredentials {
    #[serde(rename = "apiId")]
    pub api_id: i32,
    #[serde(rename = "apiHash")]
    pub api_hash: String,
}

pub fn api_config_path() -> Result<PathBuf, String> {
    Ok(root()?.join("api.json"))
}

/// Checks a user-entered API ID: a positive decimal number that fits an i32.
pub fn validate_api_id(raw: &str) -> Result<i32, String> {
    let text = raw.trim();
    if text.is_empty() {
        return Err("the API ID is empty".into());
    }
    let parsed: i32 = text
        .parse()
        .map_err(|_| "the API ID must be a positive number".to_string())?;
    if parsed <= 0 {
        return Err("the API ID must be a positive number".into());
    }
    Ok(parsed)
}

/// Checks a user-entered API hash: the 32 hexadecimal characters Telegram issues.
pub fn validate_api_hash(raw: &str) -> Result<String, String> {
    let text = raw.trim();
    if text.len() != 32 || !text.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("the API hash must be 32 hexadecimal characters".into());
    }
    Ok(text.to_ascii_lowercase())
}

/// Loads the credentials from the environment or `api.json`. They are never
/// embedded at build time, so the API hash does not end up inside the binary.
/// `api.json` is sealed with the Corvus secret when one is available. Missing
/// credentials are not an error here: the login UI asks the user for them.
pub fn load_api_credentials() -> Result<Option<ApiCredentials>, String> {
    let crypto = secrets::crypto()?;
    if let (Some(id), Some(hash)) = (
        non_empty_env("CORVUS_GRAM_API_ID").or_else(|| non_empty_env("CORVUS_TELEGRAM_API_ID")),
        non_empty_env("CORVUS_GRAM_API_HASH").or_else(|| non_empty_env("CORVUS_TELEGRAM_API_HASH")),
    ) {
        let id = validate_api_id(&id).map_err(|e| format!("CORVUS_GRAM_API_ID: {e}"))?;
        let hash = validate_api_hash(&hash).map_err(|e| format!("CORVUS_GRAM_API_HASH: {e}"))?;
        return Ok(Some(ApiCredentials {
            api_id: id,
            api_hash: hash,
        }));
    }
    let path = api_config_path()?;
    let bytes = secrets::read_file(&path, Purpose::Api, "api.json", crypto)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let Some(bytes) = bytes else {
        return Ok(None);
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("cannot parse {}: not UTF-8", path.display()))?;
    let saved: ApiCredentials =
        serde_json::from_str(&text).map_err(|e| format!("cannot parse {}: {e}", path.display()))?;
    let api_id = validate_api_id(&saved.api_id.to_string())?;
    let api_hash = validate_api_hash(&saved.api_hash)?;
    Ok(Some(ApiCredentials { api_id, api_hash }))
}

/// Stores API credentials in `api.json`, sealed with the Corvus secret when one
/// is available and readable only by the current user.
pub fn save_api_credentials(credentials: &ApiCredentials) -> Result<(), String> {
    let id = validate_api_id(&credentials.api_id.to_string())?;
    let hash = validate_api_hash(&credentials.api_hash)?;
    ensure_root()?;
    let crypto = secrets::crypto()?;
    let path = api_config_path()?;
    let value = serde_json::json!({"apiId": id, "apiHash": hash});
    let bytes =
        serde_json::to_vec_pretty(&value).map_err(|e| format!("cannot encode credentials: {e}"))?;
    secrets::write_file(&path, Purpose::Api, "api.json", &bytes, crypto)
        .map_err(|e| format!("cannot write {}: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_directory_name_hides_the_account_and_is_stable() {
        let a = directory_name("tg:123456");
        let b = directory_name("tg:123456");
        let c = directory_name("tg:654321");
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!(a.len(), 16);
        assert!(!a.contains("123456"));
    }

    #[test]
    fn api_ids_must_be_positive_numbers() {
        assert_eq!(validate_api_id(" 12345 ").expect("valid"), 12345);
        assert!(validate_api_id("").is_err());
        assert!(validate_api_id("0").is_err());
        assert!(validate_api_id("-5").is_err());
        assert!(validate_api_id("abc").is_err());
    }

    #[test]
    fn attachment_paths_reject_traversal_ids() {
        for bad in [
            "../../etc/passwd",
            "../other/config",
            "/etc/passwd",
            "tg_1_2_3/../../x",
            "tg_1_2_3\n",
            "",
        ] {
            assert!(
                attachment_cache_path("tg:1", bad).is_err(),
                "{bad:?} must be rejected"
            );
            assert!(
                attachment_meta_path("tg:1", bad).is_err(),
                "{bad:?} must be rejected"
            );
        }
    }

    #[test]
    fn api_hashes_must_be_32_hex_characters() {
        let hash = "0123456789abcdef0123456789ABCDEF";
        assert_eq!(
            validate_api_hash(hash).expect("valid"),
            "0123456789abcdef0123456789abcdef"
        );
        assert!(validate_api_hash("short").is_err());
        assert!(validate_api_hash(&"z".repeat(32)).is_err());
    }
}
