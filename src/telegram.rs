//! The long-running Telegram daemon for one account.
//!
//! Corvus starts this process with `-a <account> jsonRpc` and talks to it over
//! JSON-RPC on stdin/stdout. Incoming Telegram updates are forwarded as
//! Signal-shaped envelopes; the RPC methods cover sending text and files,
//! attachment downloads, contacts, groups and the account profile.

use crate::accounts;
use crate::attachments;
use crate::envelope;
use crate::protocol;
use crate::secrets;
use base64::Engine;
use grammers_client::client::MessageIter;
use grammers_client::media::{InputMedia, Uploaded};
use grammers_client::message::{InputMessage, InputReactions};
use grammers_client::peer::Peer;
use grammers_client::sender::UpdatesConfiguration;
use grammers_client::session::types::{PeerId, PeerInfo, PeerKind, PeerRef};
use grammers_client::session::Session;
use grammers_client::tl;
use grammers_client::update::Update;
use grammers_client::{Client, SenderPool};
use grammers_session::storages::SqliteSession;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, Mutex};

const MAX_AVATAR_BYTES: usize = 5 * 1024 * 1024;
/// Telegram albums hold at most 10 items.
const MAX_ALBUM_ITEMS: usize = 10;
/// How many ids of messages sent over JSON-RPC are remembered to skip their
/// echoed updates. The echo arrives right after the send; an id that fell off
/// the list only causes a message Corvus drops by timestamp and author.
const MAX_SELF_SENT: usize = 256;

enum Command {
    Rpc(protocol::Request),
    Shutdown,
}

struct Daemon {
    account: String,
    user_id: i64,
    out: mpsc::UnboundedSender<Value>,
    history_import: Mutex<Option<HistoryImportState>>,
    /// Last revision timestamp sent for an edited message, so two edits in the
    /// same Telegram second still get increasing revisions.
    edit_revisions: Mutex<HashMap<(i64, i32), i64>>,
    /// Text and base timestamp of the last edit sent over JSON-RPC; the echoed
    /// update for that edit is skipped instead of applied a second time.
    last_self_edits: Mutex<HashMap<(i64, i32), (String, i64)>>,
    /// Known reaction state per message (`reactor -> emoji`), to derive the
    /// additions and removals from Telegram's full-state reaction updates.
    reaction_state: Mutex<HashMap<(i64, i32), BTreeMap<String, String>>>,
    /// Chat and message ids of messages sent over JSON-RPC; the echoed
    /// outgoing update for them is skipped instead of applied a second time.
    self_sent: Mutex<VecDeque<(i64, i32)>>,
}

struct ImportChat {
    peer_ref: PeerRef,
}

/// State of the one-time full history import. It walks every dialog and all of
/// its messages and is kept between the paged RPC calls. Corvus orders the
/// imported messages by their original timestamps.
struct HistoryImportState {
    chats: Vec<ImportChat>,
    next_chat: usize,
    current: Option<MessageIter>,
    done_chats: usize,
    total_chats: usize,
    done_messages: usize,
    finished: bool,
}

impl HistoryImportState {
    async fn start(client: &Client, own_user_id: i64) -> Result<Self, String> {
        let mut chats = Vec::new();
        let mut dialogs = client.iter_dialogs();
        loop {
            let dialog = match dialogs
                .next()
                .await
                .map_err(|e| format!("cannot load the Telegram chat list: {e}"))?
            {
                Some(dialog) => dialog,
                None => break,
            };
            let peer_id = dialog.peer().id();
            if matches!(peer_id.kind(), PeerKind::User) && peer_id.bare_id() == Some(own_user_id) {
                continue; // Saved Messages are not a chat with another person.
            }
            chats.push(ImportChat {
                peer_ref: dialog.peer_ref(),
            });
        }
        let total_chats = chats.len();
        Ok(Self {
            chats,
            next_chat: 0,
            current: None,
            done_chats: 0,
            total_chats,
            done_messages: 0,
            finished: false,
        })
    }
}

impl Daemon {
    fn notify(&self, method: &str, params: Value) {
        let _ = self.out.send(protocol::notification(method, params));
    }

    fn notify_receive(&self, incoming: envelope::Incoming) {
        if let Some(value) = incoming.to_envelope() {
            self.notify("receive", json!({"envelope": value}));
        }
    }
}

/// Remembers a message id sent over JSON-RPC so its outgoing update is skipped.
async fn remember_self_sent(daemon: &Daemon, dialog_id: i64, msg_id: i32) {
    let mut list = daemon.self_sent.lock().await;
    if list.len() >= MAX_SELF_SENT {
        list.pop_front();
    }
    list.push_back((dialog_id, msg_id));
}

/// Returns true when the outgoing update belongs to a message this daemon sent.
async fn take_self_sent(daemon: &Daemon, dialog_id: i64, msg_id: i32) -> bool {
    let mut list = daemon.self_sent.lock().await;
    match list.iter().position(|entry| *entry == (dialog_id, msg_id)) {
        Some(index) => {
            list.remove(index);
            true
        }
        None => false,
    }
}

pub async fn serve(account: &str) -> Result<(), String> {
    let config = accounts::load_config(account)?;
    let crypto = secrets::crypto()?;
    let credentials = accounts::load_api_credentials()?
        .ok_or_else(|| "Telegram API credentials are missing; log in again".to_string())?;
    accounts::create_account_dir(account)?;
    attachments::migrate_plaintext(account, crypto)?;
    // SQLite needs a real file: decrypt the sealed session for this run; a clean
    // stop seals it again and removes the plaintext copy.
    accounts::prepare_session(account, crypto)?;

    let session = Arc::new(
        SqliteSession::open(accounts::session_path(account)?)
            .await
            .map_err(|e| format!("cannot open the Telegram session: {e}"))?,
    );
    let SenderPool {
        runner,
        updates,
        handle,
    } = SenderPool::new(Arc::clone(&session), credentials.api_id);
    let client = Client::new(handle);
    let _pool_task = tokio::spawn(runner.run());

    if !client
        .is_authorized()
        .await
        .map_err(|e| format!("cannot check the Telegram session: {e}"))?
    {
        client.disconnect();
        return Err("the Telegram account is not logged in; log in again".into());
    }

    // Reading the dialog list once fills the session's peer cache, which the
    // update stream needs to resolve senders while catching up.
    {
        let mut dialogs = client.iter_dialogs();
        while let Some(_dialog) = dialogs
            .next()
            .await
            .map_err(|e| format!("cannot load the Telegram chat list: {e}"))?
        {}
    }

    let mut update_stream = client
        .stream_updates(updates, UpdatesConfiguration { catch_up: true })
        .await
        .map_err(|e| format!("cannot start Telegram updates: {e}"))?;

    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Value>();
    tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(value) = out_rx.recv().await {
            let mut line = value.to_string();
            line.push('\n');
            if stdout.write_all(line.as_bytes()).await.is_err() {
                break;
            }
            if stdout.flush().await.is_err() {
                break;
            }
        }
    });

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<Command>();
    let input_out = out_tx.clone();
    tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match protocol::parse_request(line) {
                Ok(request) => {
                    if cmd_tx.send(Command::Rpc(request)).is_err() {
                        return;
                    }
                }
                Err(message) => {
                    let _ = input_out.send(protocol::error(&None, message));
                }
            }
        }
        let _ = cmd_tx.send(Command::Shutdown);
    });

    let daemon = Daemon {
        account: account.to_owned(),
        user_id: config.user_id,
        out: out_tx.clone(),
        history_import: Mutex::new(None),
        edit_revisions: Mutex::new(HashMap::new()),
        last_self_edits: Mutex::new(HashMap::new()),
        reaction_state: Mutex::new(HashMap::new()),
        self_sent: Mutex::new(VecDeque::new()),
    };

    loop {
        tokio::select! {
            biased;
            cmd = cmd_rx.recv() => match cmd {
                None | Some(Command::Shutdown) => {
                    let _ = update_stream.sync_update_state().await;
                    client.disconnect();
                    drop(update_stream);
                    // Wait until the connection pool task has released its
                    // session handle, so SQLite has closed the database before
                    // the plaintext copy is sealed.
                    let deadline =
                        tokio::time::Instant::now() + std::time::Duration::from_secs(5);
                    while Arc::strong_count(&session) > 1
                        && tokio::time::Instant::now() < deadline
                    {
                        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                    }
                    let closed = Arc::strong_count(&session) <= 1;
                    drop(session);
                    if closed {
                        accounts::seal_session(account, crypto)?;
                    }
                    return Ok(());
                }
                Some(Command::Rpc(request)) => {
                    let answer = match handle_rpc(&client, &session, &daemon, request.clone()).await {
                        Ok(result) => protocol::response(&request.id, result),
                        Err(message) => protocol::error(&request.id, message),
                    };
                    let _ = daemon.out.send(answer);
                }
            },
            update = update_stream.next() => match update {
                Ok(update) => handle_update(&client, &session, &daemon, update).await,
                Err(error) => {
                    eprintln!("corvus-gram: connection lost: {error}");
                    return Err(format!("the Telegram connection was lost: {error}"));
                }
            }
        }
    }
}

async fn handle_update(
    client: &Client,
    session: &Arc<SqliteSession>,
    daemon: &Daemon,
    update: Update,
) {
    match update {
        Update::NewMessage(message) => {
            if message.outgoing() {
                let dialog_id = message.peer_id().bot_api_dialog_id().unwrap_or_default();
                // A message sent by this daemon was already applied from the
                // RPC answer; only show what another device sent.
                if take_self_sent(daemon, dialog_id, message.id()).await {
                    return;
                }
                // Saved Messages are not a chat, like in the history import.
                if message.peer_id().bare_id() == Some(daemon.user_id) {
                    return;
                }
                // An album arrives as one update per item. Send the whole album
                // once as one envelope and skip the updates of its other items.
                if let Some(grouped_id) = message.grouped_id() {
                    match album_messages(client, session, &message, grouped_id).await {
                        Ok(album) => {
                            for item in &album {
                                if item.id() != message.id() {
                                    remember_self_sent(daemon, dialog_id, item.id()).await;
                                }
                            }
                            let reply = match album.first() {
                                Some(first) => reply_for(first).await,
                                None => None,
                            };
                            if let Some(value) = envelope::envelope_from_messages(
                                &album,
                                reply.as_ref(),
                                daemon.user_id,
                            ) {
                                daemon.notify("receive", json!({"envelope": value}));
                            }
                            return;
                        }
                        Err(error) => {
                            eprintln!("corvus-gram: cannot load an album: {error}");
                        }
                    }
                }
                let reply = reply_for(&message).await;
                if let Some(value) =
                    envelope::envelope_from_message(&message, reply.as_ref(), daemon.user_id)
                {
                    daemon.notify("receive", json!({"envelope": value}));
                }
                return;
            }
            let reply = reply_for(&message).await;
            if let Some(incoming) =
                envelope::incoming_from_message(&message, reply.as_ref(), daemon.user_id)
            {
                daemon.notify_receive(incoming);
            }
        }
        Update::MessageEdited(message) => {
            handle_message_edited(daemon, message.into_inner()).await;
        }
        Update::Raw(raw) => match raw.raw {
            tl::enums::Update::MessageReactions(reactions) => {
                let tl::enums::MessageReactions::Reactions(full) = reactions.reactions;
                let peer_id = PeerId::from(reactions.peer);
                refresh_reactions(
                    client,
                    session,
                    daemon,
                    peer_id,
                    reactions.msg_id,
                    &full.results,
                )
                .await;
            }
            tl::enums::Update::UserTyping(typing) => {
                if typing.user_id != daemon.user_id {
                    let sender = envelope::direct_key(typing.user_id);
                    let value = envelope::typing_envelope(
                        &sender,
                        "",
                        typing_started(&typing.action),
                        None,
                        envelope::now_ms(),
                    );
                    daemon.notify("receive", json!({"envelope": value}));
                }
            }
            tl::enums::Update::ChatUserTyping(typing) => {
                let sender_id = PeerId::from(typing.from_id).bare_id().unwrap_or_default();
                if sender_id != daemon.user_id {
                    if let Some(group) = PeerId::chat(typing.chat_id).and_then(group_for_peer) {
                        let sender = envelope::direct_key(sender_id);
                        let value = envelope::typing_envelope(
                            &sender,
                            "",
                            typing_started(&typing.action),
                            Some(&group),
                            envelope::now_ms(),
                        );
                        daemon.notify("receive", json!({"envelope": value}));
                    }
                }
            }
            tl::enums::Update::ChannelUserTyping(typing) => {
                let sender_id = PeerId::from(typing.from_id).bare_id().unwrap_or_default();
                if sender_id != daemon.user_id {
                    if let Some(group) = PeerId::channel(typing.channel_id).and_then(group_for_peer)
                    {
                        let sender = envelope::direct_key(sender_id);
                        let value = envelope::typing_envelope(
                            &sender,
                            "",
                            typing_started(&typing.action),
                            Some(&group),
                            envelope::now_ms(),
                        );
                        daemon.notify("receive", json!({"envelope": value}));
                    }
                }
            }
            _ => {}
        },
        _ => {}
    }
}

fn edit_date_ms(message: &grammers_client::message::Message) -> Option<i64> {
    message.edit_date().map(|date| date.as_millisecond())
}

/// The edit date carried by the result of `messages.editMessage`.
fn edited_date_ms_from_updates(updates: &tl::enums::Updates) -> Option<i64> {
    let list = match updates {
        tl::enums::Updates::Updates(raw) => &raw.updates,
        tl::enums::Updates::Combined(raw) => &raw.updates,
        _ => return None,
    };
    for update in list {
        let message = match update {
            tl::enums::Update::EditMessage(raw) => &raw.message,
            tl::enums::Update::EditChannelMessage(raw) => &raw.message,
            _ => continue,
        };
        if let tl::enums::Message::Message(raw) = message {
            if let Some(date) = raw.edit_date {
                return Some(i64::from(date) * 1000);
            }
        }
    }
    None
}

async fn next_edit_timestamp(daemon: &Daemon, dialog_id: i64, msg_id: i32, base: i64) -> i64 {
    let key = (dialog_id, msg_id);
    let mut revisions = daemon.edit_revisions.lock().await;
    let next = base.max(revisions.get(&key).map_or(0, |last| last.saturating_add(1)));
    revisions.insert(key, next);
    next
}

async fn handle_message_edited(daemon: &Daemon, message: grammers_client::message::Message) {
    let original_ts = envelope::message_timestamp(&message);
    let msg_id = message.id();
    let dialog_id = message.peer_id().bot_api_dialog_id().unwrap_or_default();
    let base = envelope::edit_timestamp(original_ts, edit_date_ms(&message), msg_id);
    let text = message.text().to_string();
    if message.outgoing() {
        // Our own JSON-RPC edit was already applied from the RPC answer.
        let key = (dialog_id, msg_id);
        let echoed = daemon
            .last_self_edits
            .lock()
            .await
            .get(&key)
            .is_some_and(|(sent_text, sent_base)| *sent_text == text && *sent_base == base);
        if echoed {
            return;
        }
    }
    let edit_ts = next_edit_timestamp(daemon, dialog_id, msg_id, base).await;
    if let Some(value) = envelope::edit_from_message(&message, original_ts, edit_ts, daemon.user_id)
    {
        daemon.notify("receive", json!({"envelope": value}));
    }
}

fn reaction_emoticon(reaction: &tl::enums::Reaction) -> Option<String> {
    match reaction {
        tl::enums::Reaction::Emoji(emoji) => Some(emoji.emoticon.clone()),
        _ => None,
    }
}

/// Telegram sends the full reaction state of a message, not a delta. Compare it
/// with the state kept in the daemon and tell Corvus every add, change and
/// removal as a Signal-shaped reaction envelope.
async fn refresh_reactions(
    client: &Client,
    session: &Arc<SqliteSession>,
    daemon: &Daemon,
    peer_id: PeerId,
    msg_id: i32,
    results: &[tl::enums::ReactionCount],
) {
    let peer_ref = match peer_ref_for(client, session, peer_id).await {
        Ok(peer_ref) => peer_ref,
        Err(error) => {
            eprintln!("corvus-gram: cannot resolve the chat of a reaction: {error}");
            return;
        }
    };
    let target = match client.get_messages_by_id(peer_ref, &[msg_id]).await {
        Ok(messages) => messages.into_iter().flatten().next(),
        Err(error) => {
            eprintln!("corvus-gram: cannot load the message of a reaction: {error}");
            None
        }
    };
    let Some(target) = target else { return };
    let target_ts = envelope::message_timestamp(&target);
    let dialog_id = peer_id.bot_api_dialog_id().unwrap_or_default();
    let is_group = !matches!(peer_id.kind(), PeerKind::User);
    let group = if is_group {
        Some(envelope::Group {
            id: format!("tg:{dialog_id}"),
            name: target
                .peer()
                .and_then(|peer| peer.name())
                .unwrap_or("Group")
                .to_string(),
        })
    } else {
        None
    };
    let sender_id = target
        .sender_id()
        .and_then(|id| id.bare_id())
        .or_else(|| peer_id.bare_id())
        .unwrap_or(0);
    let target_author = envelope::direct_key(sender_id);
    let own_key = envelope::direct_key(daemon.user_id);
    let destination = envelope::direct_key(peer_id.bare_id().unwrap_or(dialog_id));

    let mut desired: BTreeMap<String, String> = BTreeMap::new();
    let mut names: BTreeMap<String, String> = BTreeMap::new();
    let mut listed = false;
    match client
        .invoke(&tl::functions::messages::GetMessageReactionsList {
            peer: peer_ref.into(),
            id: msg_id,
            reaction: None,
            offset: None,
            limit: 100,
        })
        .await
    {
        Ok(tl::enums::messages::MessageReactionsList::List(list)) => {
            for user in &list.users {
                if let tl::enums::User::User(user) = user {
                    names.insert(envelope::direct_key(user.id), name_from_raw_user(user));
                }
            }
            for entry in list.reactions {
                let tl::enums::MessagePeerReaction::Reaction(item) = entry;
                let Some(emoticon) = reaction_emoticon(&item.reaction) else {
                    continue;
                };
                let reactor_id = PeerId::from(item.peer_id).bare_id().unwrap_or_default();
                let reactor = if item.my || reactor_id == daemon.user_id {
                    own_key.clone()
                } else {
                    envelope::direct_key(reactor_id)
                };
                desired.insert(reactor, emoticon);
                listed = true;
            }
        }
        Err(error) => eprintln!("corvus-gram: cannot load the reactions of a message: {error}"),
    }
    // When Telegram hides the reactor list, keep at least our own reaction and
    // the counts of the others (as stand-in reactors) so the totals are right.
    let mut own_emoji: Option<String> = None;
    for count in results {
        let tl::enums::ReactionCount::Count(count) = count;
        if count.chosen_order.is_some() {
            if let Some(emoticon) = reaction_emoticon(&count.reaction) {
                own_emoji = Some(emoticon);
            }
        }
    }
    if let Some(emoticon) = own_emoji {
        desired.entry(own_key.clone()).or_insert(emoticon);
    }
    if !listed && !results.is_empty() {
        let mut index = 0usize;
        for count in results {
            let tl::enums::ReactionCount::Count(count) = count;
            let Some(emoticon) = reaction_emoticon(&count.reaction) else {
                continue;
            };
            let mut remaining = count.count.max(0) as usize;
            if count.chosen_order.is_some() {
                remaining = remaining.saturating_sub(1);
            }
            for _ in 0..remaining {
                desired.insert(format!("tg:reactions:{msg_id}:{index}"), emoticon.clone());
                index += 1;
            }
        }
    }

    let key = (dialog_id, msg_id);
    let previous = {
        let mut states = daemon.reaction_state.lock().await;
        let previous = states.get(&key).cloned().unwrap_or_default();
        states.insert(key, desired.clone());
        previous
    };
    let now = envelope::now_ms();
    let mut events: Vec<(String, bool, String, bool)> = Vec::new();
    for (reactor, emoji) in &desired {
        if previous.get(reactor) != Some(emoji) {
            events.push((reactor.clone(), reactor == &own_key, emoji.clone(), false));
        }
    }
    for (reactor, emoji) in &previous {
        if !desired.contains_key(reactor) {
            events.push((reactor.clone(), reactor == &own_key, emoji.clone(), true));
        }
    }
    for (reactor, own, emoji, remove) in events {
        let name = if own {
            ""
        } else {
            names.get(&reactor).map(String::as_str).unwrap_or("")
        };
        let value = envelope::reaction_envelope(
            &reactor,
            name,
            own,
            &emoji,
            remove,
            target_ts,
            &target_author,
            group.as_ref(),
            &destination,
            &own_key,
            now,
        );
        daemon.notify("receive", json!({"envelope": value}));
    }
}

/// Finds the message whose Corvus timestamp is `target_ts` in a chat's history.
async fn find_message_by_timestamp(
    client: &Client,
    peer_ref: PeerRef,
    target_ts: i64,
) -> Result<Option<grammers_client::message::Message>, String> {
    if target_ts <= 0 {
        return Ok(None);
    }
    let target_sec = target_ts.div_euclid(1000);
    // `offset_date` starts a little after the target second so messages sent in
    // that second are still part of the page; walk back until the date passes it.
    let offset = i32::try_from(target_sec + 2).unwrap_or(i32::MAX);
    let mut messages = client.iter_messages(peer_ref).offset_date(offset);
    loop {
        let Some(message) = messages
            .next()
            .await
            .map_err(|e| format!("cannot read the chat history: {e}"))?
        else {
            return Ok(None);
        };
        if message.date().as_second() < target_sec {
            return Ok(None);
        }
        if envelope::message_timestamp(&message) == target_ts {
            return Ok(Some(message));
        }
    }
}

fn numeric_param(params: &Value, key: &str) -> Option<i64> {
    match params.get(key) {
        Some(Value::Number(number)) => number.as_i64(),
        Some(Value::String(text)) => text.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn param<'a>(params: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        if let Some(value) = params.get(*key).and_then(Value::as_str) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed);
            }
        }
    }
    None
}

fn string_param<'a>(params: &'a Value, keys: &[&str]) -> Option<&'a str> {
    for key in keys {
        match params.get(*key) {
            Some(Value::String(value)) if !value.trim().is_empty() => return Some(value.trim()),
            Some(Value::Array(items)) => {
                if let Some(value) = items
                    .iter()
                    .filter_map(Value::as_str)
                    .find(|v| !v.trim().is_empty())
                {
                    return Some(value.trim());
                }
            }
            _ => {}
        }
    }
    None
}

fn parse_peer_key(raw: &str) -> Result<PeerId, String> {
    let mut text = raw.trim();
    if let Some(rest) = text.strip_prefix("g:") {
        text = rest.trim();
    }
    if let Some(rest) = text.strip_prefix("tg:") {
        text = rest.trim();
    }
    let id: i64 = text
        .parse()
        .map_err(|_| format!("not a Telegram chat id: {raw:?}"))?;
    PeerId::from_bot_api_dialog_id(id).ok_or_else(|| format!("not a Telegram chat id: {raw:?}"))
}

fn target_peer_id(params: &Value) -> Result<PeerId, String> {
    if let Some(group) = string_param(params, &["groupId", "groupIds"]) {
        return parse_peer_key(group);
    }
    let raw = string_param(params, &["recipient", "recipients"]).ok_or("no recipient given")?;
    parse_peer_key(raw)
}

async fn handle_send_typing(
    client: &Client,
    session: &Arc<SqliteSession>,
    params: &Value,
) -> Result<Value, String> {
    let peer_id = target_peer_id(params)?;
    let peer_ref = peer_ref_for(client, session, peer_id).await?;
    let stop = params.get("stop").and_then(Value::as_bool).unwrap_or(false);
    let action = if stop {
        tl::enums::SendMessageAction::SendMessageCancelAction
    } else {
        tl::enums::SendMessageAction::SendMessageTypingAction
    };
    client
        .action(peer_ref)
        .oneshot(action)
        .await
        .map_err(|e| format!("cannot send the typing status: {e}"))?;
    Ok(json!({}))
}

fn group_for_peer(peer: PeerId) -> Option<envelope::Group> {
    if matches!(peer.kind(), PeerKind::User) {
        return None;
    }
    let dialog_id = peer.bot_api_dialog_id()?;
    Some(envelope::Group {
        id: format!("tg:{dialog_id}"),
        name: String::new(),
    })
}

fn typing_started(action: &tl::enums::SendMessageAction) -> bool {
    !matches!(
        action,
        tl::enums::SendMessageAction::SendMessageCancelAction
            | tl::enums::SendMessageAction::SendMessageStopDraftAction(_)
    )
}

/// Fetches the original message of a live reply so its quote can be shown.
async fn reply_for(
    message: &grammers_client::message::Message,
) -> Option<grammers_client::message::Message> {
    message.reply_to_message_id()?;
    match message.get_reply().await {
        Ok(reply) => reply,
        Err(error) => {
            eprintln!("corvus-gram: cannot load the quoted message: {error}");
            None
        }
    }
}

/// Loads every item of the album around `message` (same `grouped_id`). The
/// album items have nearby message ids, so a small window is enough.
async fn album_messages(
    client: &Client,
    session: &Arc<SqliteSession>,
    message: &grammers_client::message::Message,
    grouped_id: i64,
) -> Result<Vec<grammers_client::message::Message>, String> {
    let peer_ref = peer_ref_for(client, session, message.peer_id()).await?;
    let span = i32::try_from(MAX_ALBUM_ITEMS).unwrap_or(10);
    let start = (message.id() - span).max(1);
    let end = message.id() + span;
    let ids: Vec<i32> = (start..=end).collect();
    let found = client
        .get_messages_by_id(peer_ref, &ids)
        .await
        .map_err(|e| format!("cannot load the album: {e}"))?;
    let mut album: Vec<_> = found
        .into_iter()
        .flatten()
        .filter(|item| item.grouped_id() == Some(grouped_id))
        .collect();
    album.sort_by_key(|item| item.id());
    if album.is_empty() {
        album.push(message.clone());
    }
    Ok(album)
}

/// Builds the envelopes of stored messages and fetches all quoted originals in
/// one request per chat, so a history page does not need one request per reply.
/// Messages of one Telegram album (same `grouped_id`) become one envelope, the
/// same way Corvus stores a send with several attachments as one message.
async fn envelopes_for_batch(
    client: &Client,
    pending: Vec<(grammers_client::message::Message, PeerRef)>,
    own_user_id: i64,
) -> Vec<Value> {
    let mut groups: Vec<(PeerRef, Vec<grammers_client::message::Message>)> = Vec::new();
    let mut albums: HashMap<(PeerRef, i64), usize> = HashMap::new();
    for (message, peer_ref) in pending {
        if let Some(grouped_id) = message.grouped_id() {
            if let Some(&index) = albums.get(&(peer_ref, grouped_id)) {
                groups[index].1.push(message);
                continue;
            }
            albums.insert((peer_ref, grouped_id), groups.len());
        }
        groups.push((peer_ref, vec![message]));
    }
    // The oldest item (lowest id) names the timestamp and the quote.
    for (_, messages) in &mut groups {
        messages.sort_by_key(|message| message.id());
    }
    let mut reply_ids: HashMap<PeerRef, Vec<i32>> = HashMap::new();
    for (peer_ref, messages) in &groups {
        if let Some(id) = messages.first().and_then(|m| m.reply_to_message_id()) {
            reply_ids.entry(*peer_ref).or_default().push(id);
        }
    }
    let mut replies: HashMap<PeerRef, HashMap<i32, grammers_client::message::Message>> =
        HashMap::new();
    for (peer_ref, mut ids) in reply_ids {
        ids.sort_unstable();
        ids.dedup();
        match client.get_messages_by_id(peer_ref, &ids).await {
            Ok(found) => {
                replies.insert(
                    peer_ref,
                    found.into_iter().flatten().map(|m| (m.id(), m)).collect(),
                );
            }
            Err(error) => {
                eprintln!("corvus-gram: cannot load quoted messages: {error}");
            }
        }
    }
    let mut envelopes = Vec::new();
    for (peer_ref, messages) in &groups {
        let reply = messages
            .first()
            .and_then(|message| message.reply_to_message_id())
            .and_then(|id| replies.get(peer_ref).and_then(|map| map.get(&id)));
        if let Some(value) = envelope::envelope_from_messages(messages, reply, own_user_id) {
            envelopes.push(value);
        }
    }
    envelopes
}

/// Marks the whole chat as read after a successful send: writing a message
/// means the earlier messages were read. Best effort: a failure is logged and
/// does not fail a send that already went out.
async fn mark_messages_read_after_send(client: &Client, peer_ref: PeerRef) -> Result<(), String> {
    client
        .mark_as_read(peer_ref)
        .await
        .map_err(|e| format!("cannot mark the chat as read: {e}"))
}

async fn peer_ref_for(
    client: &Client,
    session: &Arc<SqliteSession>,
    peer_id: PeerId,
) -> Result<PeerRef, String> {
    if let Some(found) = session
        .peer_ref(peer_id)
        .await
        .map_err(|e| format!("cannot read the Telegram session: {e}"))?
    {
        return Ok(found);
    }
    // Try the network: the peer has no cached access hash yet.
    let peer = client
        .resolve_peer(peer_id.to_ambient_ref())
        .await
        .map_err(|e| format!("cannot resolve the chat: {e}"))?;
    let _ = peer;
    session
        .peer_ref(peer_id)
        .await
        .map_err(|e| format!("cannot read the Telegram session: {e}"))?
        .ok_or_else(|| "the chat is not known to this account".to_string())
}

async fn send_text(
    client: &Client,
    peer: PeerRef,
    text: &str,
) -> Result<grammers_client::message::Message, String> {
    let input = InputMessage::new().text(text.to_owned());
    client
        .send_message(peer, input)
        .await
        .map_err(|e| format!("cannot send the message: {e}"))
}

/// Builds a Telegram animation document for a GIF. GIFs stay documents so the
/// original animated bytes survive, but the animated attribute makes Telegram
/// clients play them inline as a GIF instead of offering a generic file.
fn animation_media(uploaded: Uploaded, path: &str) -> tl::enums::InputMedia {
    let name = std::path::Path::new(path)
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("animation.gif")
        .to_string();
    tl::types::InputMediaUploadedDocument {
        nosound_video: false,
        force_file: false,
        spoiler: false,
        file: uploaded.raw,
        thumb: None,
        mime_type: "image/gif".to_owned(),
        attributes: vec![
            tl::types::DocumentAttributeFilename { file_name: name }.into(),
            tl::types::DocumentAttributeAnimated {}.into(),
        ],
        stickers: None,
        ttl_seconds: None,
        video_cover: None,
        video_timestamp: None,
    }
    .into()
}

async fn send_file(
    client: &Client,
    peer: PeerRef,
    path: &str,
    caption: &str,
) -> Result<grammers_client::message::Message, String> {
    let metadata = tokio::fs::metadata(path)
        .await
        .map_err(|e| format!("cannot read the attachment {path:?}: {e}"))?;
    if !metadata.is_file() {
        return Err(format!("the attachment {path:?} is not a file"));
    }
    if metadata.len() == 0 {
        return Err(format!("the attachment {path:?} is empty"));
    }
    let uploaded = client
        .upload_file(path)
        .await
        .map_err(|e| format!("cannot upload the attachment {path:?}: {e}"))?;
    let mime = mime_guess::from_path(path)
        .first_or_octet_stream()
        .essence_str()
        .to_owned();
    let mut input = InputMessage::new();
    if !caption.is_empty() {
        input = input.text(caption.to_owned());
    }
    // Normal photos become Telegram photos (inline preview), GIFs become
    // animations, and everything else stays a document so the file bytes survive.
    input = if matches!(mime.as_str(), "image/jpeg" | "image/png" | "image/webp") {
        input.photo(uploaded)
    } else if mime == "image/gif" {
        input.media(animation_media(uploaded, path))
    } else {
        input.file(uploaded)
    };
    client
        .send_message(peer, input)
        .await
        .map_err(|e| format!("cannot send the attachment: {e}"))
}

/// Sends several files as one Telegram album. The caption goes on the first
/// item, like Corvus attaches the text to the whole message.
async fn send_album_items(
    client: &Client,
    peer: PeerRef,
    files: &[String],
    caption: &str,
) -> Result<Vec<grammers_client::message::Message>, String> {
    let mut medias = Vec::with_capacity(files.len());
    for (index, path) in files.iter().enumerate() {
        let metadata = tokio::fs::metadata(path)
            .await
            .map_err(|e| format!("cannot read the attachment {path:?}: {e}"))?;
        if !metadata.is_file() {
            return Err(format!("the attachment {path:?} is not a file"));
        }
        if metadata.len() == 0 {
            return Err(format!("the attachment {path:?} is empty"));
        }
        let uploaded = client
            .upload_file(path)
            .await
            .map_err(|e| format!("cannot upload the attachment {path:?}: {e}"))?;
        let mime = mime_guess::from_path(path)
            .first_or_octet_stream()
            .essence_str()
            .to_owned();
        let mut media = InputMedia::new();
        if index == 0 && !caption.is_empty() {
            media = media.caption(caption.to_owned());
        }
        // Same rule as for a single file: normal photos become Telegram photos,
        // GIFs become animations, and everything else stays a document.
        media = if matches!(mime.as_str(), "image/jpeg" | "image/png" | "image/webp") {
            media.photo(uploaded)
        } else if mime == "image/gif" {
            media.media(animation_media(uploaded, path))
        } else {
            media.document(uploaded)
        };
        medias.push(media);
    }
    let sent = client
        .send_album(peer, medias)
        .await
        .map_err(|e| format!("cannot send the attachments: {e}"))?;
    Ok(sent.into_iter().flatten().collect())
}

async fn handle_send(
    client: &Client,
    session: &Arc<SqliteSession>,
    daemon: &Daemon,
    params: &Value,
) -> Result<Value, String> {
    let message = params
        .get("message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let mut files: Vec<String> = Vec::new();
    if let Some(items) = params.get("attachments").and_then(Value::as_array) {
        for item in items {
            let path = match item {
                Value::String(path) => path.clone(),
                Value::Object(object) => object
                    .get("path")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_owned(),
                _ => String::new(),
            };
            if !path.is_empty() {
                files.push(path);
            }
        }
    }
    if message.trim().is_empty() && files.is_empty() {
        return Err("the message is empty".into());
    }
    let peer_id = target_peer_id(params)?;
    let dialog_id = peer_id.bot_api_dialog_id().unwrap_or_default();
    let peer_ref = peer_ref_for(client, session, peer_id).await?;

    // An edit targets the original message, which Corvus identifies by its
    // timestamp (`editTimestamp`). Telegram has no separate edit timestamp in
    // the envelope, so the message id is looked up in the chat history.
    if let Some(target_ts) = numeric_param(params, "editTimestamp") {
        if !files.is_empty() {
            return Err("attachments cannot be edited".into());
        }
        let target = find_message_by_timestamp(client, peer_ref, target_ts)
            .await?
            .ok_or_else(|| "the message to edit was not found".to_string())?;
        if !target.outgoing() {
            return Err("only your own messages can be edited".into());
        }
        let msg_id = target.id();
        let original_ts = envelope::message_timestamp(&target);
        let updates = client
            .invoke(&tl::functions::messages::EditMessage {
                no_webpage: false,
                invert_media: false,
                peer: peer_ref.into(),
                id: msg_id,
                message: Some(message.clone()),
                media: None,
                reply_markup: None,
                entities: None,
                schedule_date: None,
                schedule_repeat_period: None,
                quick_reply_shortcut_id: None,
                rich_message: None,
            })
            .await
            .map_err(|e| format!("cannot edit the message: {e}"))?;
        let base =
            envelope::edit_timestamp(original_ts, edited_date_ms_from_updates(&updates), msg_id);
        let revision = next_edit_timestamp(daemon, dialog_id, msg_id, base).await;
        daemon
            .last_self_edits
            .lock()
            .await
            .insert((dialog_id, msg_id), (message, base));
        return Ok(json!({"timestamp": revision}));
    }

    let mut first_timestamp: Option<i64> = None;
    if files.is_empty() {
        let sent = send_text(client, peer_ref, &message).await?;
        remember_self_sent(daemon, dialog_id, sent.id()).await;
        first_timestamp = Some(envelope::message_timestamp(&sent));
    } else if files.len() == 1 {
        let sent = send_file(client, peer_ref, &files[0], message.as_str()).await?;
        remember_self_sent(daemon, dialog_id, sent.id()).await;
        first_timestamp = Some(envelope::message_timestamp(&sent));
    } else {
        // Several files in one Corvus message go out as one Telegram album.
        // Telegram still stores one message per item; the reads merge them again.
        for (chunk_index, chunk) in files.chunks(MAX_ALBUM_ITEMS).enumerate() {
            let caption = if chunk_index == 0 {
                message.as_str()
            } else {
                ""
            };
            let sent = send_album_items(client, peer_ref, chunk, caption).await?;
            for item in &sent {
                remember_self_sent(daemon, dialog_id, item.id()).await;
            }
            if first_timestamp.is_none() {
                // The oldest item (lowest id) carries the timestamp Corvus stores.
                first_timestamp = sent
                    .iter()
                    .min_by_key(|item| item.id())
                    .map(envelope::message_timestamp);
            }
        }
    }
    if let Err(error) = mark_messages_read_after_send(client, peer_ref).await {
        eprintln!("corvus-gram: {error}");
    }
    Ok(json!({
        "timestamp": first_timestamp.unwrap_or_else(envelope::now_ms),
    }))
}

async fn handle_remote_delete(
    client: &Client,
    session: &Arc<SqliteSession>,
    params: &Value,
) -> Result<Value, String> {
    let peer_id = target_peer_id(params)?;
    let peer_ref = peer_ref_for(client, session, peer_id).await?;
    let target_ts = numeric_param(params, "targetTimestamp")
        .ok_or_else(|| "no target message given".to_string())?;
    let target = find_message_by_timestamp(client, peer_ref, target_ts)
        .await?
        .ok_or_else(|| "the message to delete was not found".to_string())?;
    client
        .delete_messages(peer_ref, &[target.id()])
        .await
        .map_err(|e| format!("cannot delete the message: {e}"))?;
    Ok(json!({}))
}

async fn handle_send_reaction(
    client: &Client,
    session: &Arc<SqliteSession>,
    params: &Value,
) -> Result<Value, String> {
    let peer_id = target_peer_id(params)?;
    let peer_ref = peer_ref_for(client, session, peer_id).await?;
    let target_ts = numeric_param(params, "targetTimestamp")
        .ok_or_else(|| "no target message given".to_string())?;
    let target = find_message_by_timestamp(client, peer_ref, target_ts)
        .await?
        .ok_or_else(|| "the message for this reaction was not found".to_string())?;
    let remove = params
        .get("remove")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let emoji = params
        .get("emoji")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim();
    let reactions = if remove || emoji.is_empty() {
        InputReactions::remove()
    } else {
        InputReactions::emoticon(emoji)
    };
    client
        .send_reactions(peer_ref, target.id(), reactions)
        .await
        .map_err(|e| format!("cannot send the reaction: {e}"))?;
    Ok(json!({}))
}

async fn handle_get_attachment(
    client: &Client,
    session: &Arc<SqliteSession>,
    daemon: &Daemon,
    params: &Value,
) -> Result<Value, String> {
    let id = param(params, &["id"]).ok_or("no attachment id given")?;
    let (peer_dialog_id, message_id, index) = attachments::parse_attachment_id(id)?;
    if index != 0 {
        return Err("the attachment no longer exists".into());
    }
    if let Some(bytes) = attachments::read_cached(&daemon.account, id)? {
        return Ok(json!({
            "data": base64::engine::general_purpose::STANDARD.encode(bytes),
        }));
    }
    let peer_id = PeerId::from_bot_api_dialog_id(peer_dialog_id)
        .ok_or_else(|| "the attachment no longer exists".to_string())?;
    let peer_ref = peer_ref_for(client, session, peer_id).await?;
    let messages = client
        .get_messages_by_id(peer_ref, &[message_id])
        .await
        .map_err(|e| format!("cannot load the message for this attachment: {e}"))?;
    let message = messages
        .into_iter()
        .flatten()
        .next()
        .ok_or_else(|| "the message with this attachment was deleted".to_string())?;
    let (meta, media) = attachments::extract_attachment(&message, peer_dialog_id)
        .ok_or_else(|| "the attachment no longer exists".to_string())?;
    if let Some(size) = meta["size"].as_u64() {
        if size > attachments::MAX_ATTACHMENT_BYTES {
            return Err("the attachment is too large".into());
        }
    }
    let staged = attachments::temp_path(&daemon.account, id)?;
    let std_file = {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(&staged)
            .map_err(|e| format!("cannot create the attachment file: {e}"))?
    };
    let mut file = tokio::fs::File::from_std(std_file);
    let mut download = client.iter_download(&media);
    let mut total: u64 = 0;
    loop {
        match download.next().await {
            Ok(Some(chunk)) => {
                total = total.saturating_add(chunk.len() as u64);
                if total > attachments::MAX_ATTACHMENT_BYTES {
                    drop(file);
                    let _ = tokio::fs::remove_file(&staged).await;
                    return Err("the attachment is too large".into());
                }
                if let Err(error) = file.write_all(&chunk).await {
                    drop(file);
                    let _ = tokio::fs::remove_file(&staged).await;
                    return Err(format!("cannot store the downloaded attachment: {error}"));
                }
            }
            Ok(None) => break,
            Err(error) => {
                drop(file);
                let _ = tokio::fs::remove_file(&staged).await;
                return Err(format!("cannot download the attachment: {error}"));
            }
        }
    }
    if let Err(error) = file.flush().await {
        drop(file);
        let _ = tokio::fs::remove_file(&staged).await;
        return Err(format!("cannot store the downloaded attachment: {error}"));
    }
    drop(file);
    let bytes = attachments::commit_download(&daemon.account, id, &staged)?;
    attachments::store_meta(&daemon.account, id, &meta);
    daemon.notify("attachmentDownloaded", json!({"id": id}));
    Ok(json!({
        "data": base64::engine::general_purpose::STANDARD.encode(bytes),
    }))
}

fn handle_delete_attachment(daemon: &Daemon, params: &Value) -> Result<Value, String> {
    let id = param(params, &["id"]).ok_or("no attachment id given")?;
    attachments::parse_attachment_id(id)?;
    attachments::delete_cached(&daemon.account, id);
    Ok(json!({}))
}

fn full_name(first: &str, last: Option<&str>) -> String {
    match last.map(str::trim).filter(|value| !value.is_empty()) {
        Some(last) => format!("{} {}", first.trim(), last).trim().to_string(),
        None => first.trim().to_string(),
    }
}

async fn list_groups(client: &Client, daemon: &Daemon) -> Result<Value, String> {
    let own_key = envelope::direct_key(daemon.user_id);
    let mut groups: Vec<Value> = Vec::new();
    let mut dialogs = client.iter_dialogs();
    loop {
        let dialog = match dialogs
            .next()
            .await
            .map_err(|e| format!("cannot load the Telegram chat list: {e}"))?
        {
            Some(dialog) => dialog,
            None => break,
        };
        let peer = dialog.peer();
        if matches!(peer.id().kind(), PeerKind::User) {
            continue;
        }
        let Some(dialog_id) = peer.id().bot_api_dialog_id() else {
            continue;
        };
        let title = peer.name().unwrap_or("Group").to_string();
        let peer_ref = dialog.peer_ref();
        let mut members: Vec<Value> = Vec::new();
        let mut self_seen = false;
        let mut participants = client.iter_participants(peer_ref);
        let mut count = 0usize;
        while count < 100 {
            match participants.next().await {
                Ok(Some(participant)) => {
                    count += 1;
                    let user_id = participant.user.id().bare_id().unwrap_or_default();
                    let uuid = envelope::direct_key(user_id);
                    if uuid == own_key {
                        self_seen = true;
                    }
                    let name = participant.user.full_name();
                    let name = if name.trim().is_empty() {
                        participant
                            .user
                            .username()
                            .map(|u| format!("@{u}"))
                            .unwrap_or_else(|| uuid.clone())
                    } else {
                        name
                    };
                    let is_admin = matches!(
                        participant.role,
                        grammers_client::peer::Role::Admin(_)
                            | grammers_client::peer::Role::Creator(_)
                    );
                    members.push(json!({
                        "number": "",
                        "uuid": uuid,
                        "name": name,
                        "isAdmin": is_admin,
                    }));
                }
                Ok(None) => break,
                Err(error) => {
                    eprintln!("corvus-gram: cannot list group members: {error}");
                    break;
                }
            }
        }
        // The own member carries our display name; without it the clients only
        // know the account id (`tg:<id>`) and show that in the member list.
        if !self_seen {
            match client.get_me().await {
                Ok(me) => {
                    let name = me.full_name();
                    let name = if name.trim().is_empty() {
                        me.username()
                            .map(|u| format!("@{u}"))
                            .unwrap_or_else(|| own_key.clone())
                    } else {
                        name
                    };
                    members.push(json!({
                        "number": "",
                        "uuid": own_key,
                        "name": name,
                        "isAdmin": false,
                    }));
                }
                Err(error) => {
                    eprintln!("corvus-gram: cannot load the own member name: {error}");
                }
            }
        }
        groups.push(json!({
            "id": format!("tg:{dialog_id}"),
            "name": title,
            "description": "",
            "isMember": true,
            "isBlocked": false,
            "isArchived": false,
            "members": members,
        }));
    }
    Ok(Value::Array(groups))
}

struct Person {
    name: String,
    phone: String,
    is_contact: bool,
    is_chat: bool,
    last_message: Option<Value>,
}

async fn list_contacts(
    client: &Client,
    session: &Arc<SqliteSession>,
    daemon: &Daemon,
) -> Result<Value, String> {
    let own_id = daemon.user_id;
    let mut people: BTreeMap<i64, Person> = BTreeMap::new();

    match client
        .invoke(&tl::functions::contacts::GetContacts { hash: 0 })
        .await
    {
        Ok(tl::enums::contacts::Contacts::Contacts(contacts)) => {
            let mut infos: Vec<PeerInfo> = Vec::new();
            for user in &contacts.users {
                if let tl::enums::User::User(raw) = user {
                    if let Some(peer_id) = PeerId::user(raw.id) {
                        let _ = peer_id;
                        infos.push(PeerInfo::from(raw.clone()));
                    }
                }
            }
            if !infos.is_empty() {
                let _ = session.cache_peers(infos).await;
            }
            for user in contacts.users {
                let tl::enums::User::User(raw) = user else {
                    continue;
                };
                if raw.id == own_id {
                    continue;
                }
                let mut name = full_name(
                    raw.first_name.as_deref().unwrap_or(""),
                    raw.last_name.as_deref(),
                );
                if name.is_empty() {
                    if let Some(username) = raw.username.as_deref() {
                        name = format!("@{username}");
                    }
                }
                if name.is_empty() {
                    name = format!("tg:{}", raw.id);
                }
                let phone = raw.phone.clone().unwrap_or_default();
                people.insert(
                    raw.id,
                    Person {
                        name,
                        phone,
                        is_contact: true,
                        is_chat: false,
                        last_message: None,
                    },
                );
            }
        }
        Ok(_) => {}
        Err(error) => {
            eprintln!("corvus-gram: cannot load contacts: {error}");
        }
    }

    // Recent private chats also show up as contacts, even when the partner is
    // not in the address book. Each dialog carries its newest message so Corvus
    // can show the chat in the list without waiting for a new message to arrive.
    let mut dialogs = client.iter_dialogs();
    loop {
        let dialog = match dialogs
            .next()
            .await
            .map_err(|e| format!("cannot load the Telegram chat list: {e}"))?
        {
            Some(dialog) => dialog,
            None => break,
        };
        let peer = dialog.peer();
        let Peer::User(user) = peer else {
            continue;
        };
        let Some(user_id) = user.id().bare_id() else {
            continue;
        };
        if user_id == own_id {
            continue;
        }
        let name = user.full_name().trim().to_string();
        let name = if name.is_empty() {
            user.username()
                .map(|u| format!("@{u}"))
                .unwrap_or_else(|| envelope::direct_key(user_id))
        } else {
            name
        };
        let phone = user.phone().unwrap_or_default().to_string();
        let last_message = dialog
            .last_message
            .as_ref()
            .and_then(|message| envelope::envelope_from_message(message, None, own_id));
        let entry = people.entry(user_id).or_insert_with(|| Person {
            name: name.clone(),
            phone: phone.clone(),
            is_contact: false,
            is_chat: false,
            last_message: None,
        });
        if entry.name.is_empty() || entry.name == format!("tg:{user_id}") {
            entry.name = name;
        }
        if entry.phone.is_empty() {
            entry.phone = phone;
        }
        entry.is_chat = true;
        if last_message.is_some() {
            entry.last_message = last_message;
        }
    }

    let own_key = envelope::direct_key(own_id);
    let entries: Vec<Value> = people
        .into_iter()
        .map(|(user_id, person)| {
            let uuid = envelope::direct_key(user_id);
            let mut entry = json!({
                "number": person.phone,
                "uuid": uuid,
                "name": person.name,
                "profileName": person.name,
                "isBlocked": false,
                "isHidden": false,
                "isArchived": false,
                "isContact": person.is_contact,
                "isChat": person.is_chat,
            });
            if let Some(last_message) = person.last_message {
                entry["lastMessage"] = last_message;
            }
            entry
        })
        .filter(|entry| entry["uuid"].as_str() != Some(own_key.as_str()))
        .collect();
    Ok(Value::Array(entries))
}

async fn get_history(
    client: &Client,
    session: &Arc<SqliteSession>,
    daemon: &Daemon,
    params: &Value,
) -> Result<Value, String> {
    let peer_id = target_peer_id(params)?;
    let peer_ref = peer_ref_for(client, session, peer_id).await?;
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(50)
        .clamp(1, 100) as usize;
    let mut raw = Vec::new();
    let mut iterator = client.iter_messages(peer_ref).limit(limit);
    while let Some(message) = iterator
        .next()
        .await
        .map_err(|e| format!("cannot load the Telegram chat history: {e}"))?
    {
        raw.push(message);
    }
    // A page can end in the middle of an album. Take the rest of the album too,
    // so its items merge into one envelope with the oldest item's timestamp.
    let mut extra = 0usize;
    while let Some(group) = raw.last().and_then(|message| message.grouped_id()) {
        if extra >= MAX_ALBUM_ITEMS {
            break;
        }
        let next = iterator
            .next()
            .await
            .map_err(|e| format!("cannot load the Telegram chat history: {e}"))?;
        let Some(message) = next else { break };
        let same_album = message.grouped_id() == Some(group);
        raw.push(message);
        extra += 1;
        if !same_album {
            break;
        }
    }
    let mut messages = envelopes_for_batch(
        client,
        raw.into_iter().map(|message| (message, peer_ref)).collect(),
        daemon.user_id,
    )
    .await;
    messages.reverse();
    Ok(json!({"messages": messages}))
}

fn username_from_raw(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if let Some(pos) = trimmed.find("t.me/") {
        let mut rest = &trimmed[pos + 5..];
        rest = rest.split(['?', '#']).next().unwrap_or("");
        rest = rest.trim_start_matches("s/");
        if rest.starts_with('+') || rest.starts_with("joinchat/") {
            return Err("this is an invite link; use Join group instead".into());
        }
        let name = rest.split('/').next().unwrap_or("").trim_start_matches('@');
        if name.is_empty() {
            return Err("the Telegram link has no username".into());
        }
        return Ok(name.to_string());
    }
    let name = trimmed.trim_start_matches('@');
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return Err(format!("not a valid Telegram username: {raw:?}"));
    }
    Ok(name.to_string())
}

fn looks_like_phone(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix('+') {
        return rest
            .chars()
            .all(|c| c.is_ascii_digit() || c == ' ' || c == '-' || c == '(' || c == ')');
    }
    trimmed
        .chars()
        .all(|c| c.is_ascii_digit() || c == ' ' || c == '-' || c == '(' || c == ')')
        && trimmed.chars().filter(|c| c.is_ascii_digit()).count() >= 6
}

fn normalize_phone(raw: &str) -> Result<String, String> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 6 || digits.len() > 15 {
        return Err("not a valid phone number".into());
    }
    Ok(format!("+{digits}"))
}

fn peer_response(peer: &Peer) -> Value {
    match peer {
        Peer::User(user) => {
            let user_id = user.id().bare_id().unwrap_or_default();
            let mut name = user.full_name();
            if name.trim().is_empty() {
                name = user
                    .username()
                    .map(|u| format!("@{u}"))
                    .unwrap_or_else(|| envelope::direct_key(user_id));
            }
            json!({
                "uuid": envelope::direct_key(user_id),
                "name": name,
                "profileName": name,
            })
        }
        other => {
            let dialog_id = other.id().bot_api_dialog_id().unwrap_or_default();
            json!({
                "roomId": format!("tg:{dialog_id}"),
                "name": other.name().unwrap_or("Group"),
            })
        }
    }
}

fn name_from_raw_user(user: &tl::types::User) -> String {
    let mut name = full_name(
        user.first_name.as_deref().unwrap_or(""),
        user.last_name.as_deref(),
    );
    if name.is_empty() {
        if let Some(username) = user.username.as_deref() {
            name = format!("@{username}");
        }
    }
    if name.is_empty() {
        name = envelope::direct_key(user.id);
    }
    name
}

async fn resolve_peer_key(
    client: &Client,
    session: &Arc<SqliteSession>,
    raw: &str,
) -> Result<Value, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("no username or phone number given".into());
    }
    if trimmed.starts_with("tg:") || trimmed.starts_with("g:tg:") {
        let peer_id = parse_peer_key(trimmed)?;
        let peer_ref = peer_ref_for(client, session, peer_id).await?;
        return Ok(match peer_id.kind() {
            PeerKind::User => json!({
                "uuid": envelope::direct_key(peer_id.bare_id().unwrap_or_default()),
                "name": "",
                "profileName": "",
            }),
            _ => json!({
                "roomId": format!("tg:{}", peer_ref.id.bot_api_dialog_id().unwrap_or_default()),
                "name": "",
            }),
        });
    }
    if looks_like_phone(trimmed) {
        let phone = normalize_phone(trimmed)?;
        let resolved = client
            .invoke(&tl::functions::contacts::ResolvePhone {
                phone: phone.trim_start_matches('+').to_string(),
            })
            .await
            .map_err(|e| format!("cannot find a Telegram user with this phone number: {e}"))?;
        let tl::enums::contacts::ResolvedPeer::Peer(resolved) = resolved;
        let mut infos: Vec<PeerInfo> = Vec::new();
        for user in &resolved.users {
            infos.push(PeerInfo::from(user.clone()));
        }
        for chat in &resolved.chats {
            infos.push(PeerInfo::from(chat.clone()));
        }
        if !infos.is_empty() {
            let _ = session.cache_peers(infos).await;
        }
        return match resolved.peer {
            tl::enums::Peer::User(user) => {
                let user_id = user.user_id;
                let raw_user = resolved.users.iter().find_map(|u| match u {
                    tl::enums::User::User(raw) if raw.id == user_id => Some(raw),
                    _ => None,
                });
                let name = raw_user
                    .map(name_from_raw_user)
                    .unwrap_or_else(|| envelope::direct_key(user_id));
                Ok(json!({
                    "uuid": envelope::direct_key(user_id),
                    "name": name,
                    "profileName": name,
                }))
            }
            tl::enums::Peer::Chat(peer_chat) => {
                let chat_id = peer_chat.chat_id;
                let peer_id = PeerId::chat(chat_id)
                    .ok_or_else(|| "the phone number belongs to an invalid chat".to_string())?;
                let title = resolved
                    .chats
                    .iter()
                    .find_map(|chat| match chat {
                        tl::enums::Chat::Chat(raw) if raw.id == chat_id => Some(raw.title.clone()),
                        tl::enums::Chat::Forbidden(raw) if raw.id == chat_id => {
                            Some(raw.title.clone())
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| "Group".into());
                Ok(json!({
                    "roomId": format!("tg:{}", peer_id.bot_api_dialog_id().unwrap_or_default()),
                    "name": title,
                }))
            }
            tl::enums::Peer::Channel(peer_channel) => {
                let channel_id = peer_channel.channel_id;
                let peer_id = PeerId::channel(channel_id)
                    .ok_or_else(|| "the phone number belongs to an invalid channel".to_string())?;
                let title = resolved
                    .chats
                    .iter()
                    .find_map(|chat| match chat {
                        tl::enums::Chat::Channel(raw) if raw.id == channel_id => {
                            Some(raw.title.clone())
                        }
                        tl::enums::Chat::ChannelForbidden(raw) if raw.id == channel_id => {
                            Some(raw.title.clone())
                        }
                        _ => None,
                    })
                    .unwrap_or_else(|| "Group".into());
                Ok(json!({
                    "roomId": format!("tg:{}", peer_id.bot_api_dialog_id().unwrap_or_default()),
                    "name": title,
                }))
            }
        };
    }
    let username = username_from_raw(trimmed)?;
    let peer = client
        .resolve_username(&username)
        .await
        .map_err(|e| format!("cannot look up @{username}: {e}"))?
        .ok_or_else(|| format!("no Telegram user or group named @{username}"))?;
    Ok(peer_response(&peer))
}

async fn resolve_input_user(
    client: &Client,
    session: &Arc<SqliteSession>,
    raw: &str,
) -> Result<tl::enums::InputUser, String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix("tg:") {
        let user_id: i64 = rest
            .parse()
            .map_err(|_| format!("not a Telegram user id: {raw:?}"))?;
        let peer_id =
            PeerId::user(user_id).ok_or_else(|| format!("not a Telegram user id: {raw:?}"))?;
        let peer_ref = peer_ref_for(client, session, peer_id).await?;
        return Ok(peer_ref.into());
    }
    if looks_like_phone(trimmed) {
        let phone = normalize_phone(trimmed)?;
        let resolved = client
            .invoke(&tl::functions::contacts::ResolvePhone {
                phone: phone.trim_start_matches('+').to_string(),
            })
            .await
            .map_err(|e| format!("cannot find a Telegram user with this phone number: {e}"))?;
        let tl::enums::contacts::ResolvedPeer::Peer(resolved) = resolved;
        let mut infos: Vec<PeerInfo> = Vec::new();
        for user in &resolved.users {
            infos.push(PeerInfo::from(user.clone()));
        }
        if !infos.is_empty() {
            let _ = session.cache_peers(infos).await;
        }
        if let tl::enums::Peer::User(user) = resolved.peer {
            let peer_id =
                PeerId::user(user.user_id).ok_or_else(|| "invalid Telegram user".to_string())?;
            let peer_ref = peer_ref_for(client, session, peer_id).await?;
            return Ok(peer_ref.into());
        }
        return Err(format!("{raw:?} is not a Telegram user"));
    }
    let username = username_from_raw(trimmed)?;
    let peer = client
        .resolve_username(&username)
        .await
        .map_err(|e| format!("cannot look up @{username}: {e}"))?
        .ok_or_else(|| format!("no Telegram user named @{username}"))?;
    match peer {
        Peer::User(user) => {
            let peer_id = user.id();
            let peer_ref = peer_ref_for(client, session, peer_id).await?;
            Ok(peer_ref.into())
        }
        _ => Err(format!("@{username} is not a personal Telegram account")),
    }
}

fn chat_from_updates(updates: &tl::enums::Updates) -> Option<(i64, String)> {
    let chats: &[tl::enums::Chat] = match updates {
        tl::enums::Updates::Updates(raw) => &raw.chats,
        tl::enums::Updates::Combined(raw) => &raw.chats,
        _ => &[],
    };
    for chat in chats {
        match chat {
            tl::enums::Chat::Chat(raw) => {
                if let Some(peer_id) = PeerId::chat(raw.id) {
                    return Some((
                        peer_id.bot_api_dialog_id().unwrap_or_default(),
                        raw.title.clone(),
                    ));
                }
            }
            tl::enums::Chat::Forbidden(raw) => {
                if let Some(peer_id) = PeerId::chat(raw.id) {
                    return Some((
                        peer_id.bot_api_dialog_id().unwrap_or_default(),
                        raw.title.clone(),
                    ));
                }
            }
            tl::enums::Chat::Channel(raw) => {
                if let Some(peer_id) = PeerId::channel(raw.id) {
                    return Some((
                        peer_id.bot_api_dialog_id().unwrap_or_default(),
                        raw.title.clone(),
                    ));
                }
            }
            tl::enums::Chat::ChannelForbidden(raw) => {
                if let Some(peer_id) = PeerId::channel(raw.id) {
                    return Some((
                        peer_id.bot_api_dialog_id().unwrap_or_default(),
                        raw.title.clone(),
                    ));
                }
            }
            _ => {}
        }
    }
    None
}

async fn find_group_by_title(client: &Client, title: &str) -> Option<(i64, String)> {
    let mut dialogs = client.iter_dialogs();
    let mut found: Option<(i64, String)> = None;
    while let Ok(Some(dialog)) = dialogs.next().await {
        let peer = dialog.peer();
        if matches!(peer.id().kind(), PeerKind::User) {
            continue;
        }
        if peer.name() == Some(title) {
            if let Some(dialog_id) = peer.id().bot_api_dialog_id() {
                found = Some((dialog_id, title.to_string()));
            }
        }
    }
    found
}

async fn join_room(
    client: &Client,
    session: &Arc<SqliteSession>,
    daemon: &Daemon,
    params: &Value,
) -> Result<Value, String> {
    let raw = param(params, &["roomId", "link", "username", "room", "uri"])
        .ok_or("no group or link given")?;
    let trimmed = raw.trim();

    // An internal group id, e.g. an existing entry from the chat list.
    if trimmed.starts_with("tg:-") && trimmed[4..].chars().all(|c| c.is_ascii_digit()) {
        let peer_id = parse_peer_key(trimmed)?;
        let peer_ref = peer_ref_for(client, session, peer_id).await?;
        if matches!(peer_id.kind(), PeerKind::Channel) {
            match client.join_chat(peer_ref).await {
                Ok(_) => {}
                Err(error) if error.is("USER_ALREADY_PARTICIPANT") => {}
                Err(error) => return Err(format!("cannot join the group: {error}")),
            }
        }
        let dialog_id = peer_id.bot_api_dialog_id().unwrap_or_default();
        daemon.notify("roomsChanged", json!({}));
        return Ok(json!({
            "roomId": format!("tg:{dialog_id}"),
            "name": "",
        }));
    }

    // Invite links (`t.me/+hash`, `t.me/joinchat/hash`, `tg://join?invite=`).
    let lower = trimmed.to_ascii_lowercase();
    let invite = lower.contains("joinchat/")
        || lower.contains("t.me/+")
        || lower.contains("telegram.me/+")
        || lower.contains("tg://join");
    if invite {
        let url = if lower.starts_with("http://") || lower.starts_with("https://") {
            trimmed.to_string()
        } else if lower.starts_with("t.me/") || lower.starts_with("telegram.me/") {
            format!("https://{trimmed}")
        } else {
            trimmed.to_string()
        };
        let joined = client
            .accept_invite_link(&url)
            .await
            .map_err(|e| format!("cannot join the group by invite link: {e}"))?;
        let peer = joined.ok_or_else(|| "the invite link did not return a group".to_string())?;
        daemon.notify("roomsChanged", json!({}));
        return Ok(peer_response(&peer));
    }

    let username = username_from_raw(trimmed)?;
    let peer = client
        .resolve_username(&username)
        .await
        .map_err(|e| format!("cannot look up @{username}: {e}"))?
        .ok_or_else(|| format!("no Telegram group or user named @{username}"))?;
    if let Peer::User(_) = &peer {
        return Ok(peer_response(&peer));
    }
    let peer_id = peer.id();
    if matches!(peer_id.kind(), PeerKind::Channel) {
        let peer_ref = peer_ref_for(client, session, peer_id).await?;
        match client.join_chat(peer_ref).await {
            Ok(_) => {}
            Err(error) if error.is("USER_ALREADY_PARTICIPANT") => {}
            Err(error) => return Err(format!("cannot join the group: {error}")),
        }
    }
    daemon.notify("roomsChanged", json!({}));
    Ok(peer_response(&peer))
}

async fn create_room(
    client: &Client,
    session: &Arc<SqliteSession>,
    daemon: &Daemon,
    params: &Value,
) -> Result<Value, String> {
    let title = param(params, &["name", "title", "roomName", "subject"])
        .ok_or("a group needs a name")?
        .to_string();
    let about = param(params, &["topic", "description", "about"])
        .unwrap_or("")
        .to_string();
    let mut member_names: Vec<String> = Vec::new();
    match params
        .get("members")
        .or_else(|| params.get("recipients"))
        .or_else(|| params.get("users"))
    {
        Some(Value::Array(items)) => {
            for item in items {
                let value = match item {
                    Value::String(text) => text.trim().to_string(),
                    Value::Object(object) => object
                        .get("username")
                        .or_else(|| object.get("number"))
                        .or_else(|| object.get("uuid"))
                        .or_else(|| object.get("id"))
                        .and_then(Value::as_str)
                        .unwrap_or_default()
                        .trim()
                        .to_string(),
                    _ => String::new(),
                };
                if !value.is_empty() {
                    member_names.push(value);
                }
            }
        }
        Some(Value::String(text)) => {
            for part in text.split([',', ';', '\n']) {
                let part = part.trim();
                if !part.is_empty() {
                    member_names.push(part.to_string());
                }
            }
        }
        _ => {}
    }

    let mut input_users: Vec<tl::enums::InputUser> = Vec::new();
    for raw in &member_names {
        input_users.push(resolve_input_user(client, session, raw).await?);
    }

    let created: Option<(i64, String)> = if !input_users.is_empty() {
        let result = client
            .invoke(&tl::functions::messages::CreateChat {
                users: input_users,
                title: title.clone(),
                ttl_period: None,
            })
            .await
            .map_err(|e| format!("cannot create the group: {e}"))?;
        match result {
            tl::enums::messages::InvitedUsers::Users(users) => chat_from_updates(&users.updates),
        }
    } else {
        let updates = client
            .invoke(&tl::functions::channels::CreateChannel {
                broadcast: false,
                megagroup: true,
                for_import: false,
                forum: false,
                title: title.clone(),
                about: about.clone(),
                geo_point: None,
                address: None,
                ttl_period: None,
            })
            .await
            .map_err(|e| format!("cannot create the group: {e}"))?;
        chat_from_updates(&updates)
    };

    let (dialog_id, name) = match created {
        Some(found) => found,
        None => find_group_by_title(client, &title)
            .await
            .ok_or_else(|| "the group was created but could not be found".to_string())?,
    };
    daemon.notify("roomsChanged", json!({}));
    Ok(json!({
        "roomId": format!("tg:{dialog_id}"),
        "name": name,
    }))
}

async fn leave_room(
    client: &Client,
    session: &Arc<SqliteSession>,
    daemon: &Daemon,
    params: &Value,
) -> Result<Value, String> {
    let raw = param(params, &["roomId", "room"]).ok_or("no group given")?;
    let peer_id = parse_peer_key(raw)?;
    let peer_ref = peer_ref_for(client, session, peer_id).await?;
    client
        .delete_dialog(peer_ref)
        .await
        .map_err(|e| format!("cannot leave the group: {e}"))?;
    daemon.notify("roomsChanged", json!({}));
    Ok(json!({}))
}

async fn download_profile_photo(
    client: &Client,
    session: &Arc<SqliteSession>,
    user_id: PeerId,
) -> Result<Option<Vec<u8>>, String> {
    let Some(peer_ref) = session
        .peer_ref(user_id)
        .await
        .map_err(|e| format!("cannot read the Telegram session: {e}"))?
    else {
        return Ok(None);
    };
    let mut photos = client.iter_profile_photos(peer_ref);
    let Some(photo) = photos
        .next()
        .await
        .map_err(|e| format!("cannot load the profile photo: {e}"))?
    else {
        return Ok(None);
    };
    let mut bytes: Vec<u8> = Vec::new();
    let mut download = client.iter_download(&photo);
    while let Some(chunk) = download
        .next()
        .await
        .map_err(|e| format!("cannot download the profile photo: {e}"))?
    {
        if bytes.len() + chunk.len() > MAX_AVATAR_BYTES {
            return Err("the profile photo is too large".into());
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(Some(bytes))
}

fn contact_profile_json(
    name: &str,
    username: &str,
    phone: &str,
    user_id: i64,
    about: &str,
) -> Value {
    let phone = phone.trim();
    let address = if phone.is_empty() {
        user_id.to_string()
    } else {
        phone.to_owned()
    };
    json!({
        "name": name.trim(),
        "username": username.trim(),
        "address": address,
        "about": about.trim(),
    })
}

/// Loads a Telegram user's profile for the Corvus profile card. `recipient` is
/// a `tg:<user id>` key or a bare user id. Telegram's full user record carries
/// the about text; the basic user record carries name, username and phone.
async fn get_contact_profile(
    client: &Client,
    session: &Arc<SqliteSession>,
    params: &Value,
) -> Result<Value, String> {
    let peer_id = target_peer_id(params)?;
    if peer_id.kind() != PeerKind::User {
        return Err("contact profiles are only available for Telegram users".into());
    }
    let peer_ref = peer_ref_for(client, session, peer_id).await?;
    let response = client
        .invoke(&tl::functions::users::GetFullUser {
            id: peer_ref.into(),
        })
        .await
        .map_err(|e| format!("cannot load the Telegram profile: {e}"))?;
    let tl::enums::users::UserFull::Full(payload) = response;
    let tl::enums::UserFull::Full(full) = payload.full_user;
    let about = full.about.unwrap_or_default();
    let user = payload
        .users
        .into_iter()
        .find_map(|user| match user {
            tl::enums::User::User(raw) if raw.id == full.id => Some(raw),
            _ => None,
        })
        .ok_or("Telegram did not return the user's profile")?;
    let username = user.username.clone().unwrap_or_default();
    let phone = user.phone.clone().unwrap_or_default();
    let mut name = name_from_raw_user(&user);
    if name == envelope::direct_key(user.id) {
        name.clear();
    }
    Ok(contact_profile_json(
        &name, &username, &phone, user.id, &about,
    ))
}

async fn get_profile(
    client: &Client,
    session: &Arc<SqliteSession>,
    daemon: &Daemon,
) -> Result<Value, String> {
    let me = client
        .get_me()
        .await
        .map_err(|e| format!("cannot load the Telegram profile: {e}"))?;
    let user_id = me.id().bare_id().unwrap_or(daemon.user_id);
    let name = me.full_name();
    let mut profile = json!({
        "name": name,
        "displayName": name,
        "account": daemon.account,
    });
    match download_profile_photo(client, session, me.id()).await {
        Ok(Some(bytes)) if !bytes.is_empty() => {
            profile["avatar"] = json!(base64::engine::general_purpose::STANDARD.encode(bytes));
        }
        Ok(_) => {}
        Err(error) => eprintln!("corvus-gram: cannot read the profile photo: {error}"),
    }
    let _ = user_id;
    Ok(profile)
}

async fn update_profile(
    client: &Client,
    session: &Arc<SqliteSession>,
    params: &Value,
) -> Result<Value, String> {
    let remove = params
        .get("removeAvatar")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let display_name = params
        .get("displayName")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    let avatar = params
        .get("avatar")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned);
    if !remove && display_name.is_none() && avatar.is_none() {
        return Err("nothing to change in the profile".into());
    }

    if remove {
        let me = client
            .get_me()
            .await
            .map_err(|e| format!("cannot load the Telegram profile: {e}"))?;
        let Some(peer_ref) = session
            .peer_ref(me.id())
            .await
            .map_err(|e| format!("cannot read the Telegram session: {e}"))?
        else {
            return Ok(json!({}));
        };
        let mut photos = client.iter_profile_photos(peer_ref);
        let mut ids: Vec<tl::enums::InputPhoto> = Vec::new();
        loop {
            match photos.next().await {
                Ok(Some(photo)) => ids.push(photo.to_raw_input_photo()),
                Ok(None) => break,
                Err(error) => {
                    eprintln!("corvus-gram: cannot list profile photos: {error}");
                    break;
                }
            }
        }
        if !ids.is_empty() {
            client
                .invoke(&tl::functions::photos::DeletePhotos { id: ids })
                .await
                .map_err(|e| format!("cannot remove the profile photo: {e}"))?;
        }
    }

    if let Some(name) = display_name {
        let mut parts = name.splitn(2, char::is_whitespace);
        let first = parts.next().unwrap_or("").trim().to_string();
        if first.is_empty() {
            return Err("the display name is empty".into());
        }
        let last = parts.next().unwrap_or("").trim().to_string();
        client
            .invoke(&tl::functions::account::UpdateProfile {
                first_name: Some(first),
                last_name: Some(last),
                about: None,
            })
            .await
            .map_err(|e| format!("cannot update the display name: {e}"))?;
    }

    if let Some(path) = avatar {
        let metadata = tokio::fs::metadata(&path)
            .await
            .map_err(|e| format!("cannot read the avatar image {path:?}: {e}"))?;
        if !metadata.is_file() {
            return Err("the avatar path is not a file".into());
        }
        if metadata.len() == 0 {
            return Err("the avatar image is empty".into());
        }
        let uploaded = client
            .upload_file(&path)
            .await
            .map_err(|e| format!("cannot upload the avatar image: {e}"))?;
        client
            .invoke(&tl::functions::photos::UploadProfilePhoto {
                fallback: false,
                bot: None,
                file: Some(uploaded.raw),
                video: None,
                video_start_ts: None,
                video_emoji_markup: None,
            })
            .await
            .map_err(|e| format!("cannot set the avatar image: {e}"))?;
    }
    Ok(json!({}))
}

async fn history_import_status(client: &Client, daemon: &Daemon) -> Result<Value, String> {
    if accounts::history_import_completed(&daemon.account) {
        return Ok(json!({"available": false, "completed": true}));
    }
    let mut guard = daemon.history_import.lock().await;
    if guard.is_none() {
        *guard = Some(HistoryImportState::start(client, daemon.user_id).await?);
    }
    let state = guard.as_ref().ok_or("the history import is not ready")?;
    Ok(json!({
        "available": true,
        "completed": false,
        "totalChats": state.total_chats,
        "doneChats": state.done_chats,
        "doneMessages": state.done_messages,
        "done": state.finished,
    }))
}

async fn fetch_history_import(
    client: &Client,
    daemon: &Daemon,
    params: &Value,
) -> Result<Value, String> {
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(500)
        .clamp(1, 2000) as usize;
    let mut guard = daemon.history_import.lock().await;
    if guard.is_none() {
        *guard = Some(HistoryImportState::start(client, daemon.user_id).await?);
    }
    let state = guard.as_mut().ok_or("the history import is not ready")?;
    let mut messages = Vec::new();
    let mut pending: Vec<(grammers_client::message::Message, PeerRef)> = Vec::new();
    while messages.len() < limit && !state.finished {
        if state.current.is_none() {
            if state.next_chat >= state.chats.len() {
                state.finished = true;
                break;
            }
            let peer_ref = state.chats[state.next_chat].peer_ref;
            state.current = Some(client.iter_messages(peer_ref));
        }
        let peer_ref = state.chats[state.next_chat].peer_ref;
        let next = match state.current.as_mut() {
            Some(iterator) => iterator
                .next()
                .await
                .map_err(|e| format!("cannot load the Telegram chat history: {e}"))?,
            None => None,
        };
        match next {
            Some(message) => {
                // Read a page up to an album boundary only: an album must not be
                // split across two pages, or its items would not merge.
                let chunk = (limit - messages.len()).clamp(1, 100);
                let new_group = pending.last().is_none_or(|(last, last_peer)| {
                    *last_peer != peer_ref
                        || message.grouped_id().is_none()
                        || last.grouped_id() != message.grouped_id()
                });
                if new_group && pending.len() >= chunk {
                    let batch =
                        envelopes_for_batch(client, std::mem::take(&mut pending), daemon.user_id)
                            .await;
                    state.done_messages += batch.len();
                    messages.extend(batch);
                }
                pending.push((message, peer_ref));
            }
            None => {
                state.current = None;
                state.next_chat += 1;
                state.done_chats = state.next_chat;
                if state.next_chat >= state.chats.len() {
                    state.finished = true;
                }
            }
        }
    }
    if !pending.is_empty() {
        let batch = envelopes_for_batch(client, pending, daemon.user_id).await;
        state.done_messages += batch.len();
        messages.extend(batch);
    }
    if state.current.is_none() && state.next_chat >= state.chats.len() {
        state.finished = true;
    }
    Ok(json!({
        "messages": messages,
        "done": state.finished,
        "doneChats": state.done_chats,
        "totalChats": state.total_chats,
        "doneMessages": state.done_messages,
    }))
}

async fn complete_history_import(daemon: &Daemon) -> Result<Value, String> {
    accounts::mark_history_import_completed(&daemon.account)?;
    let mut guard = daemon.history_import.lock().await;
    *guard = None;
    Ok(json!({}))
}

async fn handle_rpc(
    client: &Client,
    session: &Arc<SqliteSession>,
    daemon: &Daemon,
    request: protocol::Request,
) -> Result<Value, String> {
    let params = &request.params;
    match request.method.as_str() {
        "send" => handle_send(client, session, daemon, params).await,
        "remoteDelete" => handle_remote_delete(client, session, params).await,
        "sendReaction" => handle_send_reaction(client, session, params).await,
        "getAttachment" | "downloadAttachment" => {
            handle_get_attachment(client, session, daemon, params).await
        }
        "deleteAttachment" => handle_delete_attachment(daemon, params),
        "listGroups" => list_groups(client, daemon).await,
        "listContacts" => list_contacts(client, session, daemon).await,
        "getHistory" => get_history(client, session, daemon, params).await,
        "historyImportStatus" => history_import_status(client, daemon).await,
        "fetchHistoryImport" => fetch_history_import(client, daemon, params).await,
        "completeHistoryImport" => complete_history_import(daemon).await,
        "resolvePeer" => {
            let raw = param(
                params,
                &["username", "recipient", "uri", "number", "peer", "address"],
            )
            .ok_or("no username or phone number given")?;
            resolve_peer_key(client, session, raw).await
        }
        "joinRoom" => join_room(client, session, daemon, params).await,
        "createRoom" => create_room(client, session, daemon, params).await,
        "leaveRoom" => leave_room(client, session, daemon, params).await,
        "getProfile" => get_profile(client, session, daemon).await,
        "getContactProfile" => get_contact_profile(client, session, params).await,
        "updateProfile" => update_profile(client, session, params).await,
        "getAvatar" => Ok(json!({})),
        "sendTyping" => handle_send_typing(client, session, params).await,
        "listIdentities" => Ok(json!([])),
        other => Err(format!(
            "method {other:?} is not supported in Telegram chats"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn target_peer_id_accepts_group_and_recipient_lists() {
        let direct = target_peer_id(&json!({"recipients": ["tg:42"]})).expect("a direct peer");
        assert_eq!(direct.bot_api_dialog_id(), Some(42));
        let group = target_peer_id(&json!({"groupIds": ["g:tg:-100123"]})).expect("a group peer");
        assert_eq!(group.bot_api_dialog_id(), Some(-100123));
    }

    #[test]
    fn contact_profile_prefers_the_phone_and_falls_back_to_the_user_id() {
        let profile = contact_profile_json("  Alice  ", "alice", " +49111 ", 42, " Hi ");
        assert_eq!(profile["name"], json!("Alice"));
        assert_eq!(profile["username"], json!("alice"));
        assert_eq!(profile["address"], json!("+49111"));
        assert_eq!(profile["about"], json!("Hi"));
        let profile = contact_profile_json("", "", "", 42, "");
        assert_eq!(profile["name"], json!(""));
        assert_eq!(profile["address"], json!("42"));
        assert_eq!(profile["about"], json!(""));
    }
}
