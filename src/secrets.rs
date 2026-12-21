//! Encryption of the saved credentials and login data at rest.
//!
//! Corvus unlocks its chat history with a secret (the keychain entry or the
//! user's passphrase) and passes the same secret to every backend in
//! `CORVUS_CLI_SECRET`; after a passphrase change it also passes the replaced
//! secret in `CORVUS_CLI_SECRET_PREVIOUS`. This module uses that secret the
//! same way `corvus-cli`, `corvus-matrix` and `corvus-irc` do:
//! `<data dir>/keyring.enc` wraps a random master key with a key derived from
//! the secret by Argon2id, and the API credentials, the account configuration,
//! the attachments and the Telegram session are XChaCha20-Poly1305 frames with
//! their own subkey per use.
//!
//! Layout (all integers little endian), the same as the GUI's history file and
//! `corvus-cli`:
//!
//! * `keyring.enc` (105 bytes):
//!
//!   ```text
//!   header (33 bytes)
//!     "CVKR" | version u8 | argon2 m_kib u32 | t u32 | p u32 | salt[16]   <- authenticated (AAD)
//!     wrap_nonce[24] | wrapped_master[32 + 16 tag]
//!   ```
//!
//!   The master key is wrapped with a key derived from the secret via Argon2id,
//!   so changing the secret re-wraps the header and nothing else.
//!
//! * a sealed file:
//!
//!   ```text
//!   "CVFR" | version u8 | purpose u8 | nonce[24] | ciphertext + tag
//!   ```
//!
//!   The purpose and the file name are authenticated with the ciphertext, so a
//!   frame cannot be moved to another use or another account. Every purpose
//!   gets its own subkey, derived from the master key with XChaCha20 in stream
//!   mode over a fixed domain nonce.
//!
//! Without a secret (a manual start from a terminal) the files stay plaintext
//! with owner-only permissions, like `corvus-cli`, `corvus-matrix` and
//! `corvus-irc` do. When a secret is available, plaintext files from before are
//! sealed on first use. A keyring that exists without a secret is a hard error.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::{Zeroize, Zeroizing};

use crate::accounts;

/// The unlock secret Corvus passes to its backends.
pub const SECRET_ENV: &str = "CORVUS_CLI_SECRET";
/// The secret that was replaced after a passphrase change in Corvus.
pub const PREVIOUS_SECRET_ENV: &str = "CORVUS_CLI_SECRET_PREVIOUS";

const KEYRING_NAME: &str = "keyring.enc";
const KEYRING_MAGIC: &[u8; 4] = b"CVKR";
const FRAME_MAGIC: &[u8; 4] = b"CVFR";
const VERSION: u8 = 1;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const KEY_LEN: usize = 32;
const TAG_LEN: usize = 16;
const KEYRING_AAD_LEN: usize = 4 + 1 + 12 + SALT_LEN;
const KEYRING_LEN: usize = KEYRING_AAD_LEN + NONCE_LEN + KEY_LEN + TAG_LEN;
const FRAME_HEADER_LEN: usize = 4 + 1 + 1 + NONCE_LEN;

/// What a frame is used for; authenticated with the ciphertext and the
/// subkey's domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Purpose {
    Api = 1,
    Config = 2,
    Session = 3,
    SessionWal = 4,
    AttachmentMeta = 5,
    Attachment = 6,
}

impl Purpose {
    fn byte(self) -> u8 {
        self as u8
    }

    fn domain(self) -> &'static [u8; 24] {
        match self {
            Purpose::Api => DOMAIN_API,
            Purpose::Config => DOMAIN_CONFIG,
            Purpose::Session => DOMAIN_SESSION,
            Purpose::SessionWal => DOMAIN_SESSION_WAL,
            Purpose::AttachmentMeta => DOMAIN_ATTACHMENT_META,
            Purpose::Attachment => DOMAIN_ATTACHMENT,
        }
    }
}

/// Fixed 24-byte domain nonces for the XChaCha20 subkey derivation.
const DOMAIN_API: &[u8; 24] = b"corvus-gram/api.json\0\0\0\0";
const DOMAIN_CONFIG: &[u8; 24] = b"corvus-gram/config\0\0\0\0\0\0";
const DOMAIN_SESSION: &[u8; 24] = b"corvus-gram/session\0\0\0\0\0";
const DOMAIN_SESSION_WAL: &[u8; 24] = b"corvus-gram/session-wal\0";
const DOMAIN_ATTACHMENT_META: &[u8; 24] = b"corvus-gram/attach-meta\0";
const DOMAIN_ATTACHMENT: &[u8; 24] = b"corvus-gram/attach\0\0\0\0\0\0";

/// Argon2id cost parameters; the same values the GUI's history file and
/// corvus-cli use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct KdfParams {
    m_kib: u32,
    t: u32,
    p: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        // 64 MiB, 3 passes, 1 lane: well above the OWASP minimum for Argon2id.
        KdfParams {
            m_kib: 64 * 1024,
            t: 3,
            p: 1,
        }
    }
}

/// The master key, wiped when the last clone is gone.
struct MasterKey([u8; KEY_LEN]);

impl Drop for MasterKey {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Holds the unwrapped master key of a data directory. Cheap to clone (the key
/// lives in an Arc); the secret it was unlocked with is not kept.
#[derive(Clone)]
pub(crate) struct Crypto {
    master: Arc<MasterKey>,
    keyring: PathBuf,
}

impl std::fmt::Debug for Crypto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The key must not end up in logs.
        f.debug_struct("Crypto")
            .field("keyring", &self.keyring)
            .finish_non_exhaustive()
    }
}

struct Secrets {
    current: Option<String>,
    previous: Option<String>,
}

static ENV_SECRETS: OnceLock<Secrets> = OnceLock::new();
static UNLOCKED: OnceLock<Result<Option<Crypto>, String>> = OnceLock::new();

/// Reads the unlock secrets from the environment once and removes the
/// variables, so the long-running process does not keep them in its
/// environment. Called first thing in `run`; the functions below also call it
/// on first use.
pub fn init() {
    let _ = env_secrets();
}

fn env_secrets() -> &'static Secrets {
    ENV_SECRETS.get_or_init(|| Secrets {
        current: take_env(SECRET_ENV),
        previous: take_env(PREVIOUS_SECRET_ENV),
    })
}

fn take_env(name: &str) -> Option<String> {
    let value = std::env::var(name).ok().filter(|value| !value.is_empty());
    std::env::remove_var(name);
    // remove_var keeps the original environment block intact: /proc/<pid>/environ
    // would show the secret for the life of the process. The value bytes are
    // zeroed in place, too.
    scrub_environ(name);
    value
}

/// Overwrites `bytes` with zeros in a way the optimizer cannot elide.
fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Overwrites the value of `name` in the process's original environment block
/// on Unix, so /proc/<pid>/environ no longer shows the secret. On Windows
/// there is no readable original block shared the same way; the variable is
/// only removed there.
fn scrub_environ(name: &str) {
    #[cfg(unix)]
    {
        use std::ffi::c_char;
        extern "C" {
            static mut environ: *mut *mut c_char;
        }
        let prefix = format!("{name}=");
        unsafe {
            if environ.is_null() {
                return;
            }
            let mut slot = environ;
            while !(*slot).is_null() {
                let entry = *slot;
                let mut len = 0usize;
                while *entry.add(len) != 0 {
                    len += 1;
                }
                let bytes = std::slice::from_raw_parts(entry as *const u8, len);
                if bytes.starts_with(prefix.as_bytes()) {
                    let tail = std::slice::from_raw_parts_mut(
                        entry.add(prefix.len()) as *mut u8,
                        len - prefix.len(),
                    );
                    wipe(tail);
                }
                slot = slot.add(1);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = name;
}

/// The unlocked keyring of this process, `None` when no secret was given and
/// nothing is encrypted yet, or the error that prevented unlocking it.
pub(crate) fn crypto() -> Result<Option<&'static Crypto>, String> {
    let state = UNLOCKED.get_or_init(|| {
        let secrets = env_secrets();
        let root = accounts::root()?;
        match secrets.current.as_deref() {
            Some(secret) => {
                accounts::ensure_root()?;
                let crypto = unlock(&root, secret, secrets.previous.as_deref())?;
                accounts::migrate_small_files(&crypto)?;
                Ok(Some(crypto))
            }
            None => {
                if root.join(KEYRING_NAME).exists() {
                    Err(format!(
                        "this data is encrypted, but no secret was given ({SECRET_ENV} is not set); start through Corvus"
                    ))
                } else {
                    Ok(None)
                }
            }
        }
    });
    match state {
        Ok(crypto) => Ok(crypto.as_ref()),
        Err(message) => Err(message.clone()),
    }
}

/// Unlocks (or creates) the keyring of `root` with `secret`. A keyring that
/// only opens with `previous` (the secret that was just replaced, passed by
/// Corvus after a passphrase change) is re-wrapped with `secret`, so one run
/// self-heals the changed secret.
fn unlock(root: &Path, secret: &str, previous: Option<&str>) -> Result<Crypto, String> {
    let keyring = root.join(KEYRING_NAME);
    if !keyring.exists() {
        let master = random_bytes::<KEY_LEN>()?;
        let header = KeyringHeader::new_wrapped(secret, &master, KdfParams::default())?.to_bytes();
        accounts::write_private(&keyring, &header)
            .map_err(|error| format!("cannot write {}: {error}", keyring.display()))?;
        return Ok(Crypto {
            master: Arc::new(MasterKey(master)),
            keyring,
        });
    }
    match open_keyring(&keyring, secret) {
        Ok(master) => Ok(Crypto {
            master: Arc::new(MasterKey(master)),
            keyring,
        }),
        Err(_) => {
            let Some(previous) = previous else {
                return Err(format!(
                    "this data is encrypted and {SECRET_ENV} does not open it (wrong passphrase or keychain entry)"
                ));
            };
            let master = open_keyring(&keyring, previous).map_err(|_| {
                format!("neither {SECRET_ENV} nor its previous value opens the keyring")
            })?;
            let crypto = Crypto {
                master: Arc::new(MasterKey(master)),
                keyring,
            };
            crypto.rewrap(secret)?;
            Ok(crypto)
        }
    }
}

impl Crypto {
    /// The subkey of a purpose, derived from the master key with a fixed
    /// domain nonce.
    fn subkey(&self, domain: &[u8; 24]) -> Zeroizing<[u8; KEY_LEN]> {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        let mut stream = chacha20::XChaCha20::new((&self.master.0).into(), domain.into());
        stream.apply_keystream(&mut key[..]);
        key
    }

    fn cipher(&self, purpose: Purpose) -> XChaCha20Poly1305 {
        let key = self.subkey(purpose.domain());
        XChaCha20Poly1305::new((&*key).into())
    }

    /// Encrypts `plaintext` as one frame of `purpose`. `name` is bound into the
    /// authentication, so a frame only opens at the place it was written for.
    pub(crate) fn seal(
        &self,
        purpose: Purpose,
        name: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, String> {
        let cipher = self.cipher(purpose);
        let nonce = random_bytes::<NONCE_LEN>()?;
        let mut aad = Vec::with_capacity(FRAME_HEADER_LEN + name.len());
        aad.extend_from_slice(FRAME_MAGIC);
        aad.push(VERSION);
        aad.push(purpose.byte());
        aad.extend_from_slice(name.as_bytes());
        let ciphertext = cipher
            .encrypt(
                nonce_ref(&nonce)?,
                Payload {
                    msg: plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| "encryption failed".to_owned())?;
        let mut out = Vec::with_capacity(FRAME_HEADER_LEN + ciphertext.len());
        out.extend_from_slice(FRAME_MAGIC);
        out.push(VERSION);
        out.push(purpose.byte());
        out.extend_from_slice(&nonce);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts a frame made by `seal`.
    pub(crate) fn open(
        &self,
        purpose: Purpose,
        name: &str,
        frame: &[u8],
    ) -> Result<Vec<u8>, String> {
        if frame.len() < FRAME_HEADER_LEN + TAG_LEN
            || &frame[..4] != FRAME_MAGIC
            || frame[4] != VERSION
        {
            return Err("not an encrypted corvus-gram file".to_owned());
        }
        if frame[5] != purpose.byte() {
            return Err("this encrypted file belongs to another use".to_owned());
        }
        let cipher = self.cipher(purpose);
        let nonce: [u8; NONCE_LEN] = frame[6..6 + NONCE_LEN]
            .try_into()
            .expect("length checked above");
        let mut aad = Vec::with_capacity(FRAME_HEADER_LEN + name.len());
        aad.extend_from_slice(&frame[..6]);
        aad.extend_from_slice(name.as_bytes());
        cipher
            .decrypt(
                nonce_ref(&nonce)?,
                Payload {
                    msg: &frame[FRAME_HEADER_LEN..],
                    aad: &aad,
                },
            )
            .map_err(|_| {
                "this file does not open with the given secret (or was modified)".to_owned()
            })
    }

    /// Re-wraps the master key under a new secret; all data stays encrypted as
    /// it is.
    fn rewrap(&self, secret: &str) -> Result<(), String> {
        let header =
            KeyringHeader::new_wrapped(secret, &self.master.0, KdfParams::default())?.to_bytes();
        accounts::write_private(&self.keyring, &header)
            .map_err(|error| format!("cannot write {}: {error}", self.keyring.display()))
    }
}

/// True when `data` starts like a frame.
pub(crate) fn is_frame(data: &[u8]) -> bool {
    data.len() >= FRAME_HEADER_LEN + TAG_LEN && &data[..4] == FRAME_MAGIC && data[4] == VERSION
}

/// The encrypted companion of a working file (`session.sqlite` ->
/// `session.sqlite.enc`).
pub(crate) fn enc_path(plain: &Path) -> PathBuf {
    let mut name = plain.as_os_str().to_os_string();
    name.push(".enc");
    PathBuf::from(name)
}

/// Removes the encrypted companion of a working file, if present.
pub(crate) fn discard_encrypted(plain: &Path) {
    let _ = fs::remove_file(enc_path(plain));
}

/// Reads a small file that holds a secret: a frame is opened with `crypto`; a
/// plaintext file (from an older version or a start from a terminal) is
/// returned as it is and sealed in place when `crypto` is available.
pub(crate) fn read_file(
    path: &Path,
    purpose: Purpose,
    name: &str,
    crypto: Option<&Crypto>,
) -> Result<Option<Vec<u8>>, String> {
    let data = match fs::read(path) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot read {}: {error}", path.display())),
    };
    if is_frame(&data) {
        let Some(crypto) = crypto else {
            return Err(format!(
                "the saved data is encrypted, but no secret was given ({SECRET_ENV} is not set); start through Corvus"
            ));
        };
        return crypto.open(purpose, name, &data).map(Some);
    }
    if let Some(crypto) = crypto {
        write_file(path, purpose, name, &data, Some(crypto))?;
    }
    Ok(Some(data))
}

/// Writes a small file that holds a secret: sealed as a frame when `crypto` is
/// available, plaintext otherwise. The write is atomic and owner-only on Unix.
pub(crate) fn write_file(
    path: &Path,
    purpose: Purpose,
    name: &str,
    bytes: &[u8],
    crypto: Option<&Crypto>,
) -> Result<(), String> {
    let stored = match crypto {
        Some(crypto) => crypto.seal(purpose, name, bytes)?,
        None => bytes.to_vec(),
    };
    accounts::write_private(path, &stored)
        .map_err(|error| format!("cannot write {}: {error}", path.display()))
}

/// Makes the plaintext working copy of a file that is encrypted at rest (such
/// as the SQLite session) available for a process. When the plaintext copy is
/// newer than the encrypted one (a crashed run), the plaintext is kept and the
/// stale encrypted copy is removed; otherwise the encrypted file is decrypted
/// over it. Returns true when the plaintext was (re)written from the encrypted
/// copy.
pub(crate) fn prepare_working_file(
    plain: &Path,
    purpose: Purpose,
    name: &str,
    crypto: Option<&Crypto>,
) -> Result<bool, String> {
    let encrypted = enc_path(plain);
    let Some(crypto) = crypto else {
        if !plain.exists() && encrypted.exists() {
            return Err(format!(
                "the saved data is encrypted, but no secret was given ({SECRET_ENV} is not set); start through Corvus"
            ));
        }
        return Ok(false);
    };
    if plain.exists() {
        let use_encrypted = if encrypted.exists() {
            match (
                fs::metadata(&encrypted).and_then(|meta| meta.modified()),
                fs::metadata(plain).and_then(|meta| meta.modified()),
            ) {
                (Ok(encrypted_time), Ok(plain_time)) => encrypted_time > plain_time,
                _ => false,
            }
        } else {
            false
        };
        if !use_encrypted {
            let _ = fs::remove_file(&encrypted);
            return Ok(false);
        }
        let data = fs::read(&encrypted)
            .map_err(|error| format!("cannot read {}: {error}", encrypted.display()))?;
        let opened = crypto.open(purpose, name, &data)?;
        let _ = fs::remove_file(plain);
        accounts::write_private(plain, &opened)
            .map_err(|error| format!("cannot write {}: {error}", plain.display()))?;
        return Ok(true);
    }
    if !encrypted.exists() {
        return Ok(false);
    }
    let data = fs::read(&encrypted)
        .map_err(|error| format!("cannot read {}: {error}", encrypted.display()))?;
    let opened = crypto.open(purpose, name, &data)?;
    accounts::write_private(plain, &opened)
        .map_err(|error| format!("cannot write {}: {error}", plain.display()))?;
    Ok(true)
}

/// Seals the plaintext working copy of a file into its encrypted companion
/// and removes the plaintext afterwards. With no secret the file stays as it
/// is. A missing plaintext leaves an existing encrypted copy untouched.
pub(crate) fn seal_working_file(
    plain: &Path,
    purpose: Purpose,
    name: &str,
    crypto: Option<&Crypto>,
) -> Result<(), String> {
    let Some(crypto) = crypto else {
        return Ok(());
    };
    let encrypted = enc_path(plain);
    let data = match fs::read(plain) {
        Ok(data) => data,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(format!("cannot read {}: {error}", plain.display())),
    };
    let frame = crypto.seal(purpose, name, &data)?;
    accounts::write_private(&encrypted, &frame)
        .map_err(|error| format!("cannot write {}: {error}", encrypted.display()))?;
    let _ = fs::remove_file(plain);
    Ok(())
}

#[derive(Clone, Copy)]
struct KeyringHeader {
    params: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
    wrapped: [u8; KEY_LEN + TAG_LEN],
}

impl KeyringHeader {
    fn aad(&self) -> [u8; KEYRING_AAD_LEN] {
        let mut aad = [0u8; KEYRING_AAD_LEN];
        aad[..4].copy_from_slice(KEYRING_MAGIC);
        aad[4] = VERSION;
        aad[5..9].copy_from_slice(&self.params.m_kib.to_le_bytes());
        aad[9..13].copy_from_slice(&self.params.t.to_le_bytes());
        aad[13..17].copy_from_slice(&self.params.p.to_le_bytes());
        aad[17..].copy_from_slice(&self.salt);
        aad
    }

    fn to_bytes(self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(KEYRING_LEN);
        bytes.extend_from_slice(&self.aad());
        bytes.extend_from_slice(&self.nonce);
        bytes.extend_from_slice(&self.wrapped);
        bytes
    }

    fn parse(buf: &[u8]) -> Result<KeyringHeader, String> {
        if buf.len() < KEYRING_LEN || &buf[..4] != KEYRING_MAGIC {
            return Err("not a corvus-gram keyring".to_owned());
        }
        if buf[4] != VERSION {
            return Err(format!("unsupported keyring version {}", buf[4]));
        }
        let read_u32 = |offset: usize| {
            u32::from_le_bytes(
                buf[offset..offset + 4]
                    .try_into()
                    .expect("length checked above"),
            )
        };
        let params = KdfParams {
            m_kib: read_u32(5),
            t: read_u32(9),
            p: read_u32(13),
        };
        // Guard against absurd values in a crafted file.
        if params.m_kib > 1 << 20
            || params.t == 0
            || params.t > 64
            || params.p == 0
            || params.p > 16
        {
            return Err("implausible KDF parameters in the keyring".to_owned());
        }
        // The KEYRING_LEN check above guarantees every slice has the right length.
        let salt: [u8; SALT_LEN] = buf[17..17 + SALT_LEN]
            .try_into()
            .expect("length checked above");
        let nonce: [u8; NONCE_LEN] = buf[KEYRING_AAD_LEN..KEYRING_AAD_LEN + NONCE_LEN]
            .try_into()
            .expect("length checked above");
        let wrapped: [u8; KEY_LEN + TAG_LEN] = buf[KEYRING_AAD_LEN + NONCE_LEN..KEYRING_LEN]
            .try_into()
            .expect("length checked above");
        Ok(KeyringHeader {
            params,
            salt,
            nonce,
            wrapped,
        })
    }

    /// A fresh header that wraps `master` under a key derived from `secret`.
    fn new_wrapped(
        secret: &str,
        master: &[u8; KEY_LEN],
        params: KdfParams,
    ) -> Result<KeyringHeader, String> {
        let salt = random_bytes::<SALT_LEN>()?;
        let nonce = random_bytes::<NONCE_LEN>()?;
        let header = KeyringHeader {
            params,
            salt,
            nonce,
            wrapped: [0; KEY_LEN + TAG_LEN],
        };
        let kek = derive_kek(secret, &header.salt, params)?;
        let cipher = XChaCha20Poly1305::new((&*kek).into());
        let aad = header.aad();
        let ciphertext = cipher
            .encrypt(
                nonce_ref(&header.nonce)?,
                Payload {
                    msg: master,
                    aad: &aad,
                },
            )
            .map_err(|_| "key wrapping failed".to_owned())?;
        let mut wrapped = [0u8; KEY_LEN + TAG_LEN];
        wrapped.copy_from_slice(&ciphertext);
        Ok(KeyringHeader {
            params,
            salt,
            nonce,
            wrapped,
        })
    }

    fn unwrap_master(&self, secret: &str) -> Result<[u8; KEY_LEN], String> {
        let kek = derive_kek(secret, &self.salt, self.params)?;
        let cipher = XChaCha20Poly1305::new((&*kek).into());
        let aad = self.aad();
        let pt = cipher
            .decrypt(
                nonce_ref(&self.nonce)?,
                Payload {
                    msg: &self.wrapped,
                    aad: &aad,
                },
            )
            .map_err(|_| "wrong secret".to_owned())?;
        if pt.len() != KEY_LEN {
            return Err("bad key length in the keyring".to_owned());
        }
        let mut out = [0u8; KEY_LEN];
        out.copy_from_slice(&pt);
        let mut pt = pt;
        pt.zeroize();
        Ok(out)
    }
}

fn open_keyring(keyring: &Path, secret: &str) -> Result<[u8; KEY_LEN], String> {
    let buf =
        fs::read(keyring).map_err(|error| format!("cannot read {}: {error}", keyring.display()))?;
    KeyringHeader::parse(&buf)?.unwrap_master(secret)
}

/// Argon2id with the passphrase into a 32-byte key.
fn derive_kek(
    secret: &str,
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    let params = Params::new(params.m_kib, params.t, params.p, Some(KEY_LEN))
        .map_err(|error| format!("key derivation parameters: {error}"))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(secret.as_bytes(), salt, &mut out[..])
        .map_err(|error| format!("key derivation failed: {error}"))?;
    Ok(out)
}

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes)
        .map_err(|_| "no randomness from the operating system".to_owned())?;
    Ok(bytes)
}

fn nonce_ref(bytes: &[u8]) -> Result<&XNonce, String> {
    <&XNonce>::try_from(bytes).map_err(|_| "bad nonce length".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("corvus-gram-secrets-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("a temporary directory");
        dir
    }

    #[test]
    fn keyring_round_trips_and_wrong_secret_is_refused() {
        let dir = temp_dir("keyring");
        let crypto = unlock(&dir, "right", None).expect("a new keyring");
        assert!(dir.join(KEYRING_NAME).is_file());
        // A wrong secret with no previous one must fail clearly.
        assert!(unlock(&dir, "wrong", None).is_err());
        let frame = crypto
            .seal(Purpose::Config, "tg:1", b"hello")
            .expect("seal");
        let again = unlock(&dir, "right", None).expect("the same keyring");
        assert_eq!(
            again.open(Purpose::Config, "tg:1", &frame).expect("open"),
            b"hello"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_secret_rewraps_and_the_previous_one_still_opens() {
        let dir = temp_dir("rewrap");
        unlock(&dir, "old", None).expect("a new keyring");
        // First start after the change: the new secret fails, the previous one opens and the
        // keyring is re-wrapped under the new secret.
        let crypto = unlock(&dir, "new", Some("old")).expect("the changed secret");
        let frame = crypto.seal(Purpose::Api, "api.json", b"api").expect("seal");
        // From now on only the new secret works.
        assert!(unlock(&dir, "old", None).is_err());
        let again = unlock(&dir, "new", None).expect("the new secret");
        assert_eq!(
            again.open(Purpose::Api, "api.json", &frame).expect("open"),
            b"api"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn frames_do_not_open_in_another_place() {
        let dir = temp_dir("frames");
        let crypto = unlock(&dir, "pw", None).expect("a keyring");
        let data = b"secret";
        let frame = crypto
            .seal(Purpose::Attachment, "tg:1/tg_1_2_0.bin", data)
            .expect("seal");
        assert_eq!(
            crypto
                .open(Purpose::Attachment, "tg:1/tg_1_2_0.bin", &frame)
                .expect("open"),
            data
        );
        // Another account, another purpose, another keyring: none of them open it.
        assert!(crypto
            .open(Purpose::Attachment, "tg:2/tg_1_2_0.bin", &frame)
            .is_err());
        assert!(crypto
            .open(Purpose::AttachmentMeta, "tg:1/tg_1_2_0.bin", &frame)
            .is_err());
        let other = unlock(&temp_dir("frames-other"), "pw", None).expect("another keyring");
        assert!(other
            .open(Purpose::Attachment, "tg:1/tg_1_2_0.bin", &frame)
            .is_err());
        // A flipped byte and a moved purpose byte are rejected by the authentication.
        let mut tampered = frame.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(crypto
            .open(Purpose::Attachment, "tg:1/tg_1_2_0.bin", &tampered)
            .is_err());
        let mut moved = frame.clone();
        moved[5] = Purpose::AttachmentMeta.byte();
        assert!(crypto
            .open(Purpose::AttachmentMeta, "tg:1/tg_1_2_0.bin", &moved)
            .is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_plaintext_file_is_sealed_when_a_secret_becomes_available() {
        let dir = temp_dir("migrate");
        let crypto = unlock(&dir, "secret", None).expect("a keyring");
        let path = dir.join("api.json");
        fs::write(&path, b"{\"apiHash\":\"abc\"}").expect("write plaintext");
        let read = read_file(&path, Purpose::Api, "api.json", Some(&crypto))
            .expect("read")
            .expect("a file");
        assert_eq!(read, b"{\"apiHash\":\"abc\"}");
        let stored = fs::read(&path).expect("read stored");
        assert!(is_frame(&stored));
        assert!(!stored.windows(3).any(|window| window == b"abc"));
        assert!(!dir.join("api.json.tmp").exists());
        assert_eq!(
            read_file(&path, Purpose::Api, "api.json", Some(&crypto))
                .expect("read again")
                .expect("a file"),
            read
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn without_a_secret_files_stay_plaintext_and_frames_are_refused() {
        let dir = temp_dir("plain");
        let path = dir.join("config.json");
        write_file(&path, Purpose::Config, "tg:1", b"plain", None).expect("write");
        assert_eq!(fs::read(&path).expect("stored"), b"plain");
        assert_eq!(
            read_file(&path, Purpose::Config, "tg:1", None)
                .expect("read")
                .expect("a file"),
            b"plain"
        );
        let crypto = unlock(&dir, "secret", None).expect("a keyring");
        write_file(&path, Purpose::Config, "tg:1", b"plain", Some(&crypto)).expect("write sealed");
        let error = read_file(&path, Purpose::Config, "tg:1", None).expect_err("needs a secret");
        assert!(error.contains("encrypted"));
        let wrong = unlock(&temp_dir("plain-other"), "other", None).expect("another keyring");
        assert!(read_file(&path, Purpose::Config, "tg:1", Some(&wrong)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn working_files_round_trip_and_remove_plaintext() {
        let dir = temp_dir("working");
        let crypto = unlock(&dir, "secret", None).expect("a keyring");
        let plain = dir.join("session.sqlite");
        fs::write(&plain, b"SQLite format 3\0data").expect("write plaintext");
        seal_working_file(&plain, Purpose::Session, "tg:1", Some(&crypto)).expect("seal");
        assert!(!plain.exists());
        assert!(is_frame(&fs::read(enc_path(&plain)).expect("encrypted")));
        assert!(
            prepare_working_file(&plain, Purpose::Session, "tg:1", Some(&crypto)).expect("prepare")
        );
        assert_eq!(
            fs::read(&plain).expect("plaintext"),
            b"SQLite format 3\0data"
        );

        // A crashed run leaves a newer plaintext next to an older encrypted copy: the
        // plaintext wins and the stale encrypted copy is removed.
        let enc = enc_path(&plain);
        let frame = crypto
            .seal(Purpose::Session, "tg:1", b"older encrypted")
            .expect("seal");
        fs::write(&enc, &frame).expect("write encrypted");
        std::thread::sleep(std::time::Duration::from_millis(20));
        fs::write(&plain, b"newer plaintext").expect("write newer");
        assert!(
            !prepare_working_file(&plain, Purpose::Session, "tg:1", Some(&crypto))
                .expect("prepare")
        );
        assert_eq!(fs::read(&plain).expect("plaintext"), b"newer plaintext");
        assert!(!enc.exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn keyring_and_sealed_files_are_owner_only_on_unix() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir = temp_dir("mode");
            let crypto = unlock(&dir, "secret", None).expect("a keyring");
            let keyring_mode = fs::metadata(dir.join(KEYRING_NAME))
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(keyring_mode, 0o600);
            let path = dir.join("api.json");
            write_file(&path, Purpose::Api, "api.json", b"key", Some(&crypto)).expect("write");
            let file_mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(file_mode, 0o600);
            let _ = fs::remove_dir_all(&dir);
        }
    }
}
