//! Attachment metadata, stable ids and the local file cache.
//!
//! Telegram has no per-file id like Signal: a file is addressed by the chat,
//! the message and the media inside it. The id Corvus stores is therefore
//! `tg_<dialog id>_<message id>_<index>`; the bytes are downloaded on demand
//! and cached under `attachments/` inside the account directory.

use crate::secrets::{self, Crypto, Purpose};
use grammers_client::media::{Media, PhotoSize};
use grammers_client::message::Message;
use serde_json::{json, Value};
use std::path::Path;

/// Largest attachment corvus-gram downloads and returns to Corvus. Corvus
/// applies the same 100 MB limit to attachments.
pub const MAX_ATTACHMENT_BYTES: u64 = 100 * 1024 * 1024;

/// Stable attachment id: chat, message and media index.
pub fn attachment_id(peer_dialog_id: i64, message_id: i32, index: usize) -> String {
    format!("tg_{peer_dialog_id}_{message_id}_{index}")
}

/// Splits an attachment id back into its three parts.
pub fn parse_attachment_id(id: &str) -> Result<(i64, i32, usize), String> {
    let rest = id
        .strip_prefix("tg_")
        .ok_or_else(|| format!("not a Telegram attachment id: {id:?}"))?;
    let mut parts = rest.splitn(3, '_');
    let peer = parts
        .next()
        .and_then(|part| part.parse::<i64>().ok())
        .ok_or_else(|| format!("not a Telegram attachment id: {id:?}"))?;
    let message = parts
        .next()
        .and_then(|part| part.parse::<i32>().ok())
        .ok_or_else(|| format!("not a Telegram attachment id: {id:?}"))?;
    let index = parts
        .next()
        .and_then(|part| part.parse::<usize>().ok())
        .ok_or_else(|| format!("not a Telegram attachment id: {id:?}"))?;
    Ok((peer, message, index))
}

fn photo_dimensions(photo: &grammers_client::media::Photo) -> (i32, i32) {
    let sizes = photo.thumbs();
    let best = sizes.iter().max_by_key(|size| size.size());
    match best {
        Some(PhotoSize::Size(size)) => (size.width, size.height),
        Some(PhotoSize::Cached(size)) => (size.width, size.height),
        _ => (0, 0),
    }
}

fn fallback_name(prefix: &str, message_id: i32, content_type: &str) -> String {
    let ext = mime_guess::get_mime_extensions_str(content_type)
        .and_then(|exts| exts.first())
        .copied()
        .unwrap_or("bin");
    format!("{prefix}_{message_id}.{ext}")
}

/// Cleans a file name chosen by a Telegram sender. The name is only displayed
/// and passed on to Corvus, never used as a local path, but Corvus may save a
/// file under it: path separators, control characters and the characters
/// Windows forbids must not survive.
pub fn sanitize_filename(raw: &str) -> Option<String> {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let cleaned: String = base
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*') {
                '_'
            } else {
                c
            }
        })
        .collect();
    let cleaned = cleaned.trim().trim_start_matches('.').trim();
    let cleaned: String = cleaned.chars().take(200).collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

/// The name bound into the authentication of an attachment file. It names the
/// account and the file, so a frame cannot be moved to another attachment or
/// account.
fn attachment_name(account: &str, id: &str, extension: &str) -> String {
    format!("{account}/{id}{extension}")
}

/// Returns the displayable attachment of one message and the media to download.
///
/// Telegram puts at most one media in a message. Unsupported media kinds
/// (polls, locations, contacts, web pages) return `None` so they do not turn
/// into empty attachments.
pub fn extract_attachment(message: &Message, peer_dialog_id: i64) -> Option<(Value, Media)> {
    let media = message.media()?;
    let message_id = message.id();
    let index = 0usize;
    let id = attachment_id(peer_dialog_id, message_id, index);
    let item = match &media {
        Media::Photo(photo) => {
            let (width, height) = photo_dimensions(photo);
            let mut value = json!({
                "id": id,
                "contentType": "image/jpeg",
                "filename": format!("photo_{message_id}.jpg"),
                "size": photo.size().unwrap_or(0),
            });
            if width > 0 && height > 0 {
                value["width"] = json!(width);
                value["height"] = json!(height);
            }
            value
        }
        Media::Document(document) => {
            let content_type = document
                .mime_type()
                .unwrap_or("application/octet-stream")
                .to_string();
            let filename = document
                .name()
                .and_then(sanitize_filename)
                .unwrap_or_else(|| fallback_name("file", message_id, &content_type));
            let mut value = json!({
                "id": id,
                "contentType": content_type,
                "filename": filename,
                "size": document.size().unwrap_or(0),
            });
            if let Some((width, height)) = document.resolution() {
                if width > 0 && height > 0 {
                    value["width"] = json!(width);
                    value["height"] = json!(height);
                }
            }
            value
        }
        Media::Sticker(sticker) => {
            let document = &sticker.document;
            let content_type = document.mime_type().unwrap_or("image/webp").to_string();
            let filename = document
                .name()
                .and_then(sanitize_filename)
                .unwrap_or_else(|| fallback_name("sticker", message_id, &content_type));
            let mut value = json!({
                "id": id,
                "contentType": content_type,
                "filename": filename,
                "size": document.size().unwrap_or(0),
            });
            if let Some((width, height)) = document.resolution() {
                if width > 0 && height > 0 {
                    value["width"] = json!(width);
                    value["height"] = json!(height);
                }
            }
            value
        }
        _ => return None,
    };
    Some((item, media))
}

/// Writes the small metadata JSON next to the cached file, sealed with the
/// Corvus secret when one is available.
pub fn store_meta(account: &str, id: &str, meta: &Value) {
    let Ok(crypto) = secrets::crypto() else {
        return;
    };
    if let Ok(path) = crate::accounts::attachment_meta_path(account, id) {
        if let Ok(bytes) = serde_json::to_vec_pretty(meta) {
            let _ = crate::accounts::create_attachments_dir(account);
            let _ = secrets::write_file(
                &path,
                Purpose::AttachmentMeta,
                &attachment_name(account, id, ".json"),
                &bytes,
                crypto,
            );
        }
    }
}

/// Removes the cached copy and metadata of one attachment, if present.
pub fn delete_cached(account: &str, id: &str) {
    if let Ok(path) = crate::accounts::attachment_cache_path(account, id) {
        let _ = std::fs::remove_file(path);
    }
    if let Ok(path) = crate::accounts::attachment_meta_path(account, id) {
        let _ = std::fs::remove_file(path);
    }
}

/// Encrypts plaintext attachments an older version left behind. Runs once when
/// the daemon starts with an unlocked keyring.
pub fn migrate_plaintext(account: &str, crypto: Option<&Crypto>) -> Result<(), String> {
    let Some(crypto) = crypto else {
        return Ok(());
    };
    let dir = crate::accounts::attachments_dir(account)?;
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return Ok(());
    };
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let (id, purpose, extension) = if let Some(id) = name.strip_suffix(".json") {
            (id, Purpose::AttachmentMeta, ".json")
        } else if let Some(id) = name.strip_suffix(".bin") {
            (id, Purpose::Attachment, ".bin")
        } else {
            continue;
        };
        if parse_attachment_id(id).is_err() {
            continue;
        }
        let data =
            std::fs::read(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        if secrets::is_frame(&data) {
            continue;
        }
        let frame = crypto.seal(purpose, &attachment_name(account, id, extension), &data)?;
        crate::accounts::write_private(&path, &frame)
            .map_err(|e| format!("cannot encrypt {}: {e}", path.display()))?;
    }
    Ok(())
}

/// Reads the cached bytes, if they were downloaded before. An encrypted copy is
/// opened with the Corvus secret; a plaintext copy from an older version is
/// returned and sealed in place.
pub fn read_cached(account: &str, id: &str) -> Result<Option<Vec<u8>>, String> {
    let crypto = secrets::crypto()?;
    let path = crate::accounts::attachment_cache_path(account, id)?;
    let metadata = match std::fs::metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(format!("cannot read the cached attachment: {error}")),
    };
    // A sealed file carries a 45-byte header and tag on top of the data.
    if metadata.len() > MAX_ATTACHMENT_BYTES + 1024 {
        return Ok(None);
    }
    secrets::read_file(
        &path,
        Purpose::Attachment,
        &attachment_name(account, id, ".bin"),
        crypto,
    )
}

/// Where a download is staged before it is moved into place.
pub fn temp_path(account: &str, id: &str) -> Result<std::path::PathBuf, String> {
    parse_attachment_id(id)?;
    let dir = crate::accounts::create_attachments_dir(account)?;
    Ok(dir.join(format!("{id}.tmp")))
}

/// Moves a finished download from its staging file into the cache. The cached
/// file is sealed with the Corvus secret when one is available and is written
/// atomically with owner-only permissions.
pub fn commit_download(account: &str, id: &str, staged: &Path) -> Result<Vec<u8>, String> {
    let crypto = secrets::crypto()?;
    let metadata = std::fs::metadata(staged)
        .map_err(|e| format!("cannot read the downloaded attachment: {e}"))?;
    if metadata.len() > MAX_ATTACHMENT_BYTES {
        let _ = std::fs::remove_file(staged);
        return Err("the attachment is too large".into());
    }
    let bytes =
        std::fs::read(staged).map_err(|e| format!("cannot read the downloaded attachment: {e}"))?;
    let target = crate::accounts::attachment_cache_path(account, id)?;
    let name = attachment_name(account, id, ".bin");
    let result = match crypto {
        Some(crypto) => {
            let frame = crypto.seal(Purpose::Attachment, &name, &bytes)?;
            crate::accounts::write_private(&target, &frame)
                .map_err(|e| format!("cannot store the downloaded attachment: {e}"))
        }
        None => crate::accounts::write_private(&target, &bytes)
            .map_err(|e| format!("cannot store the downloaded attachment: {e}")),
    };
    let _ = std::fs::remove_file(staged);
    result?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attachment_ids_round_trip() {
        assert_eq!(attachment_id(123, 45, 0), "tg_123_45_0");
        assert_eq!(attachment_id(-100123, 9, 2), "tg_-100123_9_2");
        assert_eq!(parse_attachment_id("tg_123_45_0").unwrap(), (123, 45, 0));
        assert_eq!(
            parse_attachment_id("tg_-100123_9_2").unwrap(),
            (-100123, 9, 2)
        );
    }

    #[test]
    fn malformed_ids_are_rejected() {
        assert!(parse_attachment_id("xmpp_123").is_err());
        assert!(parse_attachment_id("tg_1_x_0").is_err());
        assert!(parse_attachment_id("tg_1_2").is_err());
    }

    #[test]
    fn sender_file_names_are_cleaned() {
        assert_eq!(
            sanitize_filename("holiday.jpg").as_deref(),
            Some("holiday.jpg")
        );
        assert_eq!(
            sanitize_filename("../../etc/passwd").as_deref(),
            Some("passwd")
        );
        assert_eq!(
            sanitize_filename("..\\windows\\system32\\evil.exe").as_deref(),
            Some("evil.exe")
        );
        assert_eq!(
            sanitize_filename(".hidden\n.txt").as_deref(),
            Some("hidden_.txt")
        );
        assert_eq!(
            sanitize_filename("a:b?c*d.txt").as_deref(),
            Some("a_b_c_d.txt")
        );
        assert_eq!(sanitize_filename(".."), None);
        assert_eq!(sanitize_filename("   "), None);
        assert_eq!(sanitize_filename(""), None);
        let long = "x".repeat(300);
        assert_eq!(sanitize_filename(&long).map(|name| name.len()), Some(200));
    }

    #[test]
    fn path_traversal_ids_are_rejected() {
        for bad in [
            "tg_1_2_3/../../x",
            "tg_1_2_3.json",
            "../tg_1_2_3",
            "/tmp/tg_1_2_3",
            "tg_1_2_3\\..\\x",
            "tg_1_2_3\0",
        ] {
            assert!(parse_attachment_id(bad).is_err(), "{bad:?} must fail");
        }
    }
}
