//! Turns Telegram messages into the envelope shape Corvus reads.
//!
//! The envelope is the same Signal-shaped object the other backends emit:
//! `sourceUuid`, `sourceName`, `timestamp`, `encrypted` and a `dataMessage`
//! with text, attachments and optional group info.

use grammers_client::message::Message;
use grammers_client::session::types::PeerKind;
use serde_json::{json, Value};

/// Local direct chat key of a Telegram user, `tg:<user id>`.
pub fn direct_key(user_id: i64) -> String {
    format!("tg:{user_id}")
}

/// Milliseconds since the Unix epoch.
pub fn now_ms() -> i64 {
    jiff::Timestamp::now().as_millisecond()
}

/// Corvus keys messages by millisecond timestamps, but Telegram stores only
/// whole seconds. Adding the low digits of the per-chat message id keeps two
/// messages sent in the same second apart without moving them by a second.
pub fn message_timestamp(message: &Message) -> i64 {
    let base = message.date().as_millisecond();
    base + i64::from(message.id().rem_euclid(1000))
}

#[derive(Clone, Debug)]
pub struct Group {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct IncomingAttachment {
    pub id: String,
    pub content_type: String,
    pub filename: String,
    pub size: u64,
    pub width: i32,
    pub height: i32,
}

#[derive(Clone, Debug)]
pub struct Incoming {
    pub sender_key: String,
    pub sender_nick: String,
    pub body: String,
    pub attachments: Vec<IncomingAttachment>,
    pub ts_ms: i64,
    pub encrypted: bool,
    pub group: Option<Group>,
}

impl Incoming {
    pub fn to_envelope(&self) -> Option<Value> {
        if self.body.trim().is_empty() && self.attachments.is_empty() {
            return None;
        }
        let mut data = json!({
            "timestamp": self.ts_ms,
            "message": self.body,
            "expiresInSeconds": 0,
        });
        if !self.attachments.is_empty() {
            let items: Vec<Value> = self
                .attachments
                .iter()
                .map(|attachment| {
                    let mut item = json!({
                        "id": attachment.id,
                        "contentType": attachment.content_type,
                        "filename": attachment.filename,
                        "size": attachment.size,
                    });
                    if attachment.width > 0 && attachment.height > 0 {
                        item["width"] = json!(attachment.width);
                        item["height"] = json!(attachment.height);
                    }
                    item
                })
                .collect();
            data["attachments"] = Value::Array(items);
        }
        if let Some(group) = &self.group {
            data["groupInfo"] = json!({"groupId": group.id, "groupName": group.name});
        }
        Some(json!({
            "sourceUuid": self.sender_key,
            "source": self.sender_key,
            "sourceName": self.sender_nick,
            "timestamp": self.ts_ms,
            "encrypted": self.encrypted,
            "dataMessage": data,
        }))
    }
}

fn build_incoming(message: &Message) -> Option<Incoming> {
    let peer_id = message.peer_id();
    let peer_dialog_id = peer_id.bot_api_dialog_id()?;
    let is_group = !matches!(peer_id.kind(), PeerKind::User);

    let body = message.text().to_string();
    let mut attachments = Vec::new();
    if let Some((value, _media)) = crate::attachments::extract_attachment(message, peer_dialog_id) {
        attachments.push(IncomingAttachment {
            id: value["id"].as_str().unwrap_or_default().to_string(),
            content_type: value["contentType"]
                .as_str()
                .unwrap_or_default()
                .to_string(),
            filename: value["filename"].as_str().unwrap_or_default().to_string(),
            size: value["size"].as_u64().unwrap_or(0),
            width: value["width"].as_i64().unwrap_or(0) as i32,
            height: value["height"].as_i64().unwrap_or(0) as i32,
        });
    }
    if body.trim().is_empty() && attachments.is_empty() {
        return None;
    }

    let sender_id = message
        .sender_id()
        .and_then(|id| id.bare_id())
        .or_else(|| peer_id.bare_id())
        .unwrap_or(0);
    let sender_key = direct_key(sender_id);
    let sender_nick = message
        .sender()
        .and_then(|peer| peer.name())
        .or_else(|| message.peer().and_then(|peer| peer.name()))
        .unwrap_or("Telegram")
        .to_string();

    let group = if is_group {
        let name = message
            .peer()
            .and_then(|peer| peer.name())
            .unwrap_or("Group")
            .to_string();
        Some(Group {
            id: format!("tg:{peer_dialog_id}"),
            name,
        })
    } else {
        None
    };

    Some(Incoming {
        sender_key,
        sender_nick,
        body,
        attachments,
        ts_ms: message_timestamp(message),
        encrypted: false,
        group,
    })
}

/// Builds the envelope data of one incoming Telegram message.
///
/// Messages sent by this account are skipped: Corvus already shows the
/// optimistic preview of what it sent and finalizes it from the RPC answer.
pub fn incoming_from_message(message: &Message) -> Option<Incoming> {
    if message.outgoing() {
        return None;
    }
    build_incoming(message)
}

/// Builds an envelope for a stored or fetched message, including messages sent
/// by this account. Own messages use the Signal-shaped `syncMessage.sentMessage`
/// form so Corvus adds them as outgoing history without a pending preview.
pub fn envelope_from_message(message: &Message, own_user_id: i64) -> Option<Value> {
    let incoming = build_incoming(message)?;
    let mut value = incoming.to_envelope()?;
    if !message.outgoing() {
        return Some(value);
    }
    let mut data = value
        .as_object_mut()
        .and_then(|object| object.remove("dataMessage"))?;
    if let Some(object) = data.as_object_mut() {
        let peer_id = message.peer_id();
        if let Some(dialog_id) = peer_id.bot_api_dialog_id() {
            object.insert(
                "destination".to_owned(),
                Value::String(direct_key(peer_id.bare_id().unwrap_or(dialog_id))),
            );
        }
    }
    Some(json!({
        "source": direct_key(own_user_id),
        "sourceUuid": direct_key(own_user_id),
        "sourceName": "",
        "timestamp": incoming.ts_ms,
        "encrypted": false,
        "syncMessage": {"sentMessage": data},
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys_name_the_backend_and_kind() {
        assert_eq!(direct_key(42), "tg:42");
    }

    #[test]
    fn an_envelope_without_content_is_dropped() {
        let incoming = Incoming {
            sender_key: "tg:1".into(),
            sender_nick: "Alice".into(),
            body: "  ".into(),
            attachments: vec![],
            ts_ms: 5,
            encrypted: false,
            group: None,
        };
        assert!(incoming.to_envelope().is_none());
    }

    #[test]
    fn group_envelopes_carry_the_group_info() {
        let incoming = Incoming {
            sender_key: "tg:1".into(),
            sender_nick: "Alice".into(),
            body: "hello".into(),
            attachments: vec![IncomingAttachment {
                id: "tg_-100_1_0".into(),
                content_type: "image/jpeg".into(),
                filename: "photo_1.jpg".into(),
                size: 123,
                width: 10,
                height: 20,
            }],
            ts_ms: 7,
            encrypted: false,
            group: Some(Group {
                id: "tg:-100".into(),
                name: "Friends".into(),
            }),
        };
        let envelope = incoming.to_envelope().expect("content");
        assert_eq!(envelope["sourceUuid"], json!("tg:1"));
        assert_eq!(envelope["timestamp"], json!(7));
        assert_eq!(envelope["encrypted"], json!(false));
        assert_eq!(envelope["dataMessage"]["message"], json!("hello"));
        assert_eq!(
            envelope["dataMessage"]["groupInfo"]["groupId"],
            json!("tg:-100")
        );
        assert_eq!(
            envelope["dataMessage"]["attachments"][0]["size"],
            json!(123)
        );
    }
}
