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

/// Revision timestamp of an edited message. Telegram stores the edit time in
/// whole seconds; the low digits of the message id keep it apart from other
/// messages of the same second, like `message_timestamp` does for sends.
/// `original_ts` is the timestamp Corvus stored for the original message.
pub fn edit_timestamp(original_ts: i64, edit_date_ms: Option<i64>, message_id: i32) -> i64 {
    let base = edit_date_ms.unwrap_or_else(now_ms) + i64::from(message_id.rem_euclid(1000));
    base.max(original_ts + 1)
}

fn message_group(message: &Message) -> Option<Group> {
    let peer_id = message.peer_id();
    if matches!(peer_id.kind(), PeerKind::User) {
        return None;
    }
    let dialog_id = peer_id.bot_api_dialog_id()?;
    let name = message
        .peer()
        .and_then(|peer| peer.name())
        .unwrap_or("Group")
        .to_string();
    Some(Group {
        id: format!("tg:{dialog_id}"),
        name,
    })
}

fn build_incoming(message: &Message) -> Option<Incoming> {
    let peer_id = message.peer_id();
    let peer_dialog_id = peer_id.bot_api_dialog_id()?;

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

    let group = message_group(message);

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
/// Messages sent by this account are skipped here; the daemon handles them
/// separately. Own messages sent over JSON-RPC were already applied from the
/// RPC answer, and own messages from another device go through
/// [`envelope_from_message`].
pub fn incoming_from_message(message: &Message) -> Option<Incoming> {
    if message.outgoing() {
        return None;
    }
    build_incoming(message)
}

fn edit_body(edit_ts: i64, text: &str, group: Option<&Group>) -> Value {
    let mut data = json!({
        "timestamp": edit_ts,
        "message": text,
        "expiresInSeconds": 0,
    });
    if let Some(group) = group {
        data["groupInfo"] = json!({"groupId": group.id, "groupName": group.name});
    }
    data
}

/// Envelope of an edit written by someone else (top-level `editMessage`).
#[allow(clippy::too_many_arguments)]
pub fn peer_edit_envelope(
    sender_key: &str,
    sender_nick: &str,
    original_ts: i64,
    edit_ts: i64,
    text: &str,
    group: Option<&Group>,
) -> Value {
    json!({
        "source": sender_key,
        "sourceUuid": sender_key,
        "sourceName": sender_nick,
        "timestamp": edit_ts,
        "encrypted": false,
        "editMessage": {
            "targetSentTimestamp": original_ts,
            "dataMessage": edit_body(edit_ts, text, group),
        },
    })
}

/// Envelope of our own edit, in the `syncMessage.sentMessage` form so Corvus
/// applies it as outgoing without a pending preview (also when it was made on
/// another device of this account).
#[allow(clippy::too_many_arguments)]
pub fn own_edit_envelope(
    own_key: &str,
    destination: &str,
    original_ts: i64,
    edit_ts: i64,
    text: &str,
    group: Option<&Group>,
) -> Value {
    json!({
        "source": own_key,
        "sourceUuid": own_key,
        "sourceName": "",
        "timestamp": edit_ts,
        "encrypted": false,
        "syncMessage": {"sentMessage": {
            "destination": destination,
            "editMessage": {
                "targetSentTimestamp": original_ts,
                "dataMessage": edit_body(edit_ts, text, group),
            },
        }},
    })
}

/// Builds the Signal-shaped edit envelope for a Telegram message whose text was
/// changed. `original_ts` is the timestamp Corvus stored for the original
/// message and `edit_ts` the revision timestamp.
pub fn edit_from_message(
    message: &Message,
    original_ts: i64,
    edit_ts: i64,
    own_user_id: i64,
) -> Option<Value> {
    let text = message.text();
    if text.trim().is_empty() {
        return None;
    }
    let peer_id = message.peer_id();
    let peer_dialog_id = peer_id.bot_api_dialog_id()?;
    let group = message_group(message);
    if message.outgoing() {
        let destination = direct_key(peer_id.bare_id().unwrap_or(peer_dialog_id));
        return Some(own_edit_envelope(
            &direct_key(own_user_id),
            &destination,
            original_ts,
            edit_ts,
            text,
            group.as_ref(),
        ));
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
        .unwrap_or("Telegram");
    Some(peer_edit_envelope(
        &sender_key,
        sender_nick,
        original_ts,
        edit_ts,
        text,
        group.as_ref(),
    ))
}

/// Envelope of one reaction change. `own` reactions use the
/// `syncMessage.sentMessage` form; reactions of others ride in a top-level
/// `dataMessage.reaction`. `emoji` is empty and `remove` true when a reaction
/// was taken back.
#[allow(clippy::too_many_arguments)]
pub fn reaction_envelope(
    reactor_key: &str,
    reactor_name: &str,
    own: bool,
    emoji: &str,
    remove: bool,
    target_ts: i64,
    target_author: &str,
    group: Option<&Group>,
    destination: &str,
    own_key: &str,
    ts_ms: i64,
) -> Value {
    let reaction = json!({
        "emoji": emoji,
        "isRemove": remove,
        "targetAuthor": target_author,
        "targetAuthorNumber": target_author,
        "targetAuthorUuid": target_author,
        "targetSentTimestamp": target_ts,
    });
    let mut data = json!({
        "timestamp": ts_ms,
        "reaction": reaction,
        "expiresInSeconds": 0,
    });
    if let Some(group) = group {
        data["groupInfo"] = json!({"groupId": group.id, "groupName": group.name});
    }
    if own {
        data["destination"] = json!(destination);
        return json!({
            "source": own_key,
            "sourceUuid": own_key,
            "sourceName": "",
            "timestamp": ts_ms,
            "encrypted": false,
            "syncMessage": {"sentMessage": data},
        });
    }
    json!({
        "source": reactor_key,
        "sourceUuid": reactor_key,
        "sourceName": reactor_name,
        "timestamp": ts_ms,
        "encrypted": false,
        "dataMessage": data,
    })
}

/// Builds the Signal-shaped `syncMessage.sentMessage` envelope for a message
/// of this account from its parsed content and the chat key of the other side.
pub fn own_message_envelope(
    incoming: &Incoming,
    destination: &str,
    own_user_id: i64,
) -> Option<Value> {
    let mut value = incoming.to_envelope()?;
    let mut data = value.as_object_mut()?.remove("dataMessage")?;
    if let Some(object) = data.as_object_mut() {
        object.insert(
            "destination".to_owned(),
            Value::String(destination.to_owned()),
        );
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

/// Builds an envelope for a stored or fetched message, including messages sent
/// by this account. Own messages use the Signal-shaped `syncMessage.sentMessage`
/// form so Corvus adds them as outgoing history without a pending preview.
pub fn envelope_from_message(message: &Message, own_user_id: i64) -> Option<Value> {
    let incoming = build_incoming(message)?;
    if !message.outgoing() {
        return incoming.to_envelope();
    }
    let peer_id = message.peer_id();
    let dialog_id = peer_id.bot_api_dialog_id()?;
    let destination = direct_key(peer_id.bare_id().unwrap_or(dialog_id));
    own_message_envelope(&incoming, &destination, own_user_id)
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
    fn edit_timestamps_are_after_the_original() {
        // Edit date in the same second as the original send: the message id's
        // low digits still keep the revision after the original.
        let original = 1_790_000_000_000i64;
        let ts = edit_timestamp(original, Some(1_790_000_000_000), 7);
        assert_eq!(ts, original + 7);
        assert!(ts > original);
        // A later edit second keeps the message id's low digits.
        let ts = edit_timestamp(original, Some(1_790_000_005_000), 1007);
        assert_eq!(ts, 1_790_000_005_007);
    }

    #[test]
    fn own_edits_use_the_sync_form_with_the_original_target() {
        let group = Group {
            id: "tg:-100".into(),
            name: "Friends".into(),
        };
        let envelope = own_edit_envelope("tg:1", "tg:2", 100, 200, "fixed", Some(&group));
        let sent = &envelope["syncMessage"]["sentMessage"];
        assert_eq!(sent["destination"], json!("tg:2"));
        assert_eq!(sent["editMessage"]["targetSentTimestamp"], json!(100));
        assert_eq!(
            sent["editMessage"]["dataMessage"]["message"],
            json!("fixed")
        );
        assert_eq!(sent["editMessage"]["dataMessage"]["timestamp"], json!(200));
        assert_eq!(
            sent["editMessage"]["dataMessage"]["groupInfo"]["groupId"],
            json!("tg:-100")
        );
        assert!(envelope.get("editMessage").is_none());
    }

    #[test]
    fn incoming_edits_use_the_top_level_edit_message() {
        let envelope = peer_edit_envelope("tg:2", "Alice", 100, 200, "fixed", None);
        assert_eq!(envelope["source"], json!("tg:2"));
        assert_eq!(envelope["sourceName"], json!("Alice"));
        assert_eq!(envelope["editMessage"]["targetSentTimestamp"], json!(100));
        assert_eq!(
            envelope["editMessage"]["dataMessage"]["message"],
            json!("fixed")
        );
        assert!(envelope.get("syncMessage").is_none());
    }

    #[test]
    fn reactions_target_the_message_author_and_timestamp() {
        let group = Group {
            id: "tg:-100".into(),
            name: "Friends".into(),
        };
        let own = reaction_envelope(
            "tg:1",
            "",
            true,
            "👍",
            false,
            500,
            "tg:2",
            Some(&group),
            "tg:-100",
            "tg:1",
            900,
        );
        let sent = &own["syncMessage"]["sentMessage"];
        assert_eq!(sent["destination"], json!("tg:-100"));
        assert_eq!(sent["reaction"]["emoji"], json!("👍"));
        assert_eq!(sent["reaction"]["isRemove"], json!(false));
        assert_eq!(sent["reaction"]["targetSentTimestamp"], json!(500));
        assert_eq!(sent["reaction"]["targetAuthor"], json!("tg:2"));
        assert_eq!(sent["groupInfo"]["groupId"], json!("tg:-100"));

        let other = reaction_envelope(
            "tg:2", "Alice", false, "", true, 500, "tg:1", None, "tg:2", "tg:1", 901,
        );
        assert_eq!(other["source"], json!("tg:2"));
        assert_eq!(other["sourceName"], json!("Alice"));
        assert_eq!(other["dataMessage"]["reaction"]["isRemove"], json!(true));
        assert_eq!(other["dataMessage"]["reaction"]["emoji"], json!(""));
        assert!(other.get("syncMessage").is_none());
    }

    #[test]
    fn own_messages_use_the_sync_form_with_the_chat_as_destination() {
        let incoming = Incoming {
            sender_key: "tg:1".into(),
            sender_nick: "Me".into(),
            body: "from my phone".into(),
            attachments: vec![IncomingAttachment {
                id: "tg_-100_1_0".into(),
                content_type: "image/jpeg".into(),
                filename: "photo_1.jpg".into(),
                size: 123,
                width: 10,
                height: 20,
            }],
            ts_ms: 77,
            encrypted: false,
            group: Some(Group {
                id: "tg:-100".into(),
                name: "Friends".into(),
            }),
        };
        let envelope = own_message_envelope(&incoming, "tg:-100", 1).expect("content");
        assert_eq!(envelope["source"], json!("tg:1"));
        assert_eq!(envelope["sourceUuid"], json!("tg:1"));
        assert_eq!(envelope["timestamp"], json!(77));
        assert!(envelope.get("dataMessage").is_none());
        let sent = &envelope["syncMessage"]["sentMessage"];
        assert_eq!(sent["destination"], json!("tg:-100"));
        assert_eq!(sent["timestamp"], json!(77));
        assert_eq!(sent["message"], json!("from my phone"));
        assert_eq!(sent["groupInfo"]["groupId"], json!("tg:-100"));
        assert_eq!(sent["groupInfo"]["groupName"], json!("Friends"));
        assert_eq!(sent["attachments"][0]["id"], json!("tg_-100_1_0"));
        assert_eq!(sent["attachments"][0]["size"], json!(123));

        // Empty content produces no envelope.
        let empty = Incoming {
            body: " ".into(),
            attachments: vec![],
            ..incoming
        };
        assert!(own_message_envelope(&empty, "tg:2", 1).is_none());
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
