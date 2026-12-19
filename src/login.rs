//! Interactive login for corvus-gram.
//!
//! `corvus-gram login` is a line-oriented helper driven by Corvus over
//! stdin/stdout. The GUI sends one JSON command per line and reads JSON events:
//! QR-code login (the default of the official client) and phone-number login
//! with optional two-factor password are supported. Passwords and codes never
//! appear in log output on stderr.

use crate::accounts::{self, AccountConfig, ApiCredentials};
use base64::Engine;
use grammers_client::session::Session;
use grammers_client::tl;
use grammers_client::{Client, SenderPool, SignInError};
use grammers_session::storages::SqliteSession;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;

struct ClientState {
    client: Client,
    session: Arc<SqliteSession>,
    session_file: PathBuf,
}

fn remove_session_file(file: &Path) {
    let _ = std::fs::remove_file(file);
    let _ = std::fs::remove_file(format!("{}-wal", file.display()));
    let _ = std::fs::remove_file(format!("{}-shm", file.display()));
}

impl ClientState {
    fn shutdown(self) {
        self.client.disconnect();
        drop(self.client);
        drop(self.session);
    }

    fn shutdown_and_cleanup(self) {
        let file = self.session_file.clone();
        self.shutdown();
        remove_session_file(&file);
    }
}

enum QrMessage {
    Event(Value),
    PasswordRequired(grammers_client::client::PasswordToken),
    Authorized { user_id: i64, name: String },
}

struct Login {
    creds: Option<ApiCredentials>,
    client: Option<ClientState>,
    qr_task: Option<tokio::task::JoinHandle<()>>,
    qr_tx: mpsc::UnboundedSender<QrMessage>,
    pending_phone: Option<(String, grammers_client::client::LoginToken)>,
    pending_password: Option<grammers_client::client::PasswordToken>,
    phone_number: Option<String>,
    out: mpsc::UnboundedSender<Value>,
}

impl Login {
    fn emit(&self, event: Value) {
        let _ = self.out.send(event);
    }

    fn emit_error(&self, field: &str, message: impl Into<String>, fatal: bool) {
        self.emit(json!({
            "event": "error",
            "field": field,
            "message": message.into(),
            "fatal": fatal,
        }));
    }

    fn abort_qr(&mut self) {
        if let Some(task) = self.qr_task.take() {
            task.abort();
        }
    }

    async fn ensure_client(&mut self) -> Result<(), String> {
        if self.client.is_some() {
            return Ok(());
        }
        let creds = self
            .creds
            .clone()
            .ok_or_else(|| "Telegram API credentials are missing".to_string())?;
        let dir = accounts::create_login_dir()?;
        let session_file = dir.join(format!(
            "{}-{}.sqlite",
            std::process::id(),
            jiff::Timestamp::now().as_millisecond()
        ));
        let session = Arc::new(
            SqliteSession::open(&session_file)
                .await
                .map_err(|e| format!("cannot create the login session: {e}"))?,
        );
        let SenderPool {
            runner,
            updates: _updates,
            handle,
        } = SenderPool::new(Arc::clone(&session), creds.api_id);
        let client = Client::new(handle);
        tokio::spawn(runner.run());
        match client.is_authorized().await {
            Ok(_) => {}
            Err(error) => {
                client.disconnect();
                remove_session_file(&session_file);
                return Err(format!("cannot connect to Telegram: {error}"));
            }
        }
        self.client = Some(ClientState {
            client,
            session,
            session_file,
        });
        Ok(())
    }
}

fn value_text(value: Option<&Value>) -> String {
    match value {
        Some(Value::String(text)) => text.trim().to_string(),
        Some(Value::Number(number)) => number.to_string(),
        _ => String::new(),
    }
}

fn normalize_phone(raw: &str) -> Result<String, String> {
    let digits: String = raw.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() < 6 || digits.len() > 15 {
        return Err(
            "not a valid phone number (use the international format, e.g. +49123456789)".into(),
        );
    }
    Ok(format!("+{digits}"))
}

async fn request_qr_password(client: &Client, qr_tx: &mpsc::UnboundedSender<QrMessage>) {
    match client.invoke(&tl::functions::account::GetPassword {}).await {
        Ok(password) => {
            let password: tl::types::account::Password = password.into();
            let token = grammers_client::client::PasswordToken::new(password);
            let _ = qr_tx.send(QrMessage::PasswordRequired(token));
        }
        Err(error) => {
            let _ = qr_tx.send(QrMessage::Event(json!({
                "event": "error",
                "field": "qr",
                "message": format!("Telegram accepted the QR code, but loading the two-factor password prompt failed: {error}"),
                "fatal": false,
            })));
        }
    }
}

async fn start_qr_task(login: &mut Login) -> Result<(), String> {
    let Some(state) = login.client.as_ref() else {
        return Err("not connected to Telegram".into());
    };
    let Some(creds) = login.creds.clone() else {
        return Err("Telegram API credentials are missing".into());
    };
    let client = state.client.clone();
    let session = Arc::clone(&state.session);
    let qr_tx = login.qr_tx.clone();
    login.abort_qr();
    login.qr_task = Some(tokio::spawn(async move {
        let mut last_uri = String::new();
        loop {
            let result = client
                .invoke(&tl::functions::auth::ExportLoginToken {
                    api_id: creds.api_id,
                    api_hash: creds.api_hash.clone(),
                    except_ids: vec![],
                })
                .await;
            match result {
                Ok(tl::enums::auth::LoginToken::Token(token)) => {
                    let encoded =
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&token.token);
                    let uri = format!("tg://login?token={encoded}");
                    if uri != last_uri {
                        last_uri = uri.clone();
                        let now = jiff::Timestamp::now().as_second();
                        let expires_in = (i64::from(token.expires) - now).max(0);
                        let _ = qr_tx.send(QrMessage::Event(json!({
                            "event": "qr",
                            "uri": uri,
                            "expires": token.expires,
                            "expiresIn": expires_in,
                        })));
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
                Ok(tl::enums::auth::LoginToken::MigrateTo(migrate)) => {
                    let imported = client
                        .invoke_in_dc(
                            migrate.dc_id,
                            &tl::functions::auth::ImportLoginToken {
                                token: migrate.token,
                            },
                        )
                        .await;
                    match imported {
                        Ok(tl::enums::auth::LoginToken::Success(success)) => {
                            if let Err(error) = session.set_home_dc_id(migrate.dc_id).await {
                                let _ = qr_tx.send(QrMessage::Event(json!({
                                    "event": "error",
                                    "field": "qr",
                                    "message": format!("cannot store the Telegram datacenter: {error}"),
                                    "fatal": true,
                                })));
                                return;
                            }
                            finish_qr(&client, &qr_tx, success).await;
                            return;
                        }
                        Ok(tl::enums::auth::LoginToken::Token(token)) => {
                            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
                                .encode(&token.token);
                            let uri = format!("tg://login?token={encoded}");
                            if uri != last_uri {
                                last_uri = uri.clone();
                                let now = jiff::Timestamp::now().as_second();
                                let expires_in = (i64::from(token.expires) - now).max(0);
                                let _ = qr_tx.send(QrMessage::Event(json!({
                                    "event": "qr",
                                    "uri": uri,
                                    "expires": token.expires,
                                    "expiresIn": expires_in,
                                })));
                            }
                            tokio::time::sleep(Duration::from_secs(2)).await;
                        }
                        Ok(_) => {
                            let _ = qr_tx.send(QrMessage::Event(json!({
                                "event": "error",
                                "field": "qr",
                                "message": "Telegram returned an unexpected login token",
                                "fatal": true,
                            })));
                            return;
                        }
                        Err(error) if error.is("SESSION_PASSWORD_NEEDED") => {
                            if let Err(error) = session.set_home_dc_id(migrate.dc_id).await {
                                let _ = qr_tx.send(QrMessage::Event(json!({
                                    "event": "error",
                                    "field": "qr",
                                    "message": format!("cannot store the Telegram datacenter: {error}"),
                                    "fatal": true,
                                })));
                                return;
                            }
                            request_qr_password(&client, &qr_tx).await;
                            return;
                        }
                        Err(error) => {
                            let _ = qr_tx.send(QrMessage::Event(json!({
                                "event": "error",
                                "field": "qr",
                                "message": format!("QR login failed: {error}"),
                                "fatal": false,
                            })));
                            tokio::time::sleep(Duration::from_secs(3)).await;
                        }
                    }
                }
                Ok(tl::enums::auth::LoginToken::Success(success)) => {
                    finish_qr(&client, &qr_tx, success).await;
                    return;
                }
                Err(error) if error.is("SESSION_PASSWORD_NEEDED") => {
                    request_qr_password(&client, &qr_tx).await;
                    return;
                }
                Err(error) => {
                    let _ = qr_tx.send(QrMessage::Event(json!({
                        "event": "error",
                        "field": "qr",
                        "message": format!("QR login failed: {error}"),
                        "fatal": false,
                    })));
                    tokio::time::sleep(Duration::from_secs(3)).await;
                }
            }
        }
    }));
    Ok(())
}

async fn finish_qr(
    client: &Client,
    qr_tx: &mpsc::UnboundedSender<QrMessage>,
    success: tl::types::auth::LoginTokenSuccess,
) {
    let _ = success;
    match client.get_me().await {
        Ok(user) => {
            let user_id = user.id().bare_id().unwrap_or_default();
            let name = user.full_name();
            let _ = qr_tx.send(QrMessage::Authorized { user_id, name });
        }
        Err(error) => {
            let _ = qr_tx.send(QrMessage::Event(json!({
                "event": "error",
                "field": "qr",
                "message": format!("Telegram accepted the QR code, but loading the account failed: {error}"),
                "fatal": true,
            })));
        }
    }
}

async fn finish_authorized(
    login: &mut Login,
    user_id: i64,
    name: String,
) -> Result<String, String> {
    let account = format!("tg:{user_id}");
    let temp = login.client.take().map(|state| {
        let file = state.session_file.clone();
        let session = Arc::clone(&state.session);
        state.shutdown();
        (file, session)
    });
    accounts::create_account_dir(&account)?;
    // Wait until the connection pool task has dropped its session handle, so
    // SQLite has closed the database before its files are copied.
    if let Some((_, session)) = temp.as_ref() {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while Arc::strong_count(session) > 1 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        if Arc::strong_count(session) > 1 {
            return Err("the login session did not close in time".into());
        }
    }

    let destination = accounts::session_path(&account)?;
    let destination_wal = PathBuf::from(format!("{}-wal", destination.display()));
    let destination_shm = PathBuf::from(format!("{}-shm", destination.display()));
    let _ = std::fs::remove_file(&destination_wal);
    let _ = std::fs::remove_file(&destination_shm);

    if let Some((temp_file, _)) = temp.as_ref() {
        let temp_wal = PathBuf::from(format!("{}-wal", temp_file.display()));
        if let Err(error) = std::fs::copy(temp_file, &destination) {
            remove_session_file(temp_file);
            return Err(format!("cannot store the Telegram session: {error}"));
        }
        if temp_wal.exists() {
            if let Err(error) = std::fs::copy(&temp_wal, &destination_wal) {
                remove_session_file(temp_file);
                let _ = std::fs::remove_file(&destination);
                return Err(format!("cannot store the Telegram session log: {error}"));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o600));
            if destination_wal.exists() {
                let _ = std::fs::set_permissions(
                    &destination_wal,
                    std::fs::Permissions::from_mode(0o600),
                );
            }
        }
        remove_session_file(temp_file);
    } else {
        return Err("the login session disappeared before it could be saved".into());
    }

    let config = AccountConfig {
        account: account.clone(),
        user_id,
        name: name.clone(),
        phone: login.phone_number.clone(),
    };
    accounts::save_config(&config)?;
    Ok(account)
}

pub async fn run() -> Result<(), String> {
    accounts::cleanup_stale_login_sessions();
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

    let creds = match accounts::load_api_credentials() {
        Ok(creds) => creds,
        Err(error) => {
            let _ = out_tx.send(json!({
                "event": "error",
                "field": "api",
                "message": error,
                "fatal": true,
            }));
            return Ok(());
        }
    };
    let _ = out_tx.send(json!({
        "event": "ready",
        "needApi": creds.is_none(),
    }));

    let (qr_tx, mut qr_rx) = mpsc::unbounded_channel::<QrMessage>();
    let mut login = Login {
        creds,
        client: None,
        qr_task: None,
        qr_tx,
        pending_phone: None,
        pending_password: None,
        phone_number: None,
        out: out_tx,
    };

    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<Option<Value>>();
    tokio::spawn(async move {
        let mut lines = BufReader::new(tokio::io::stdin()).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            match serde_json::from_str::<Value>(line) {
                Ok(value) => {
                    if cmd_tx.send(Some(value)).is_err() {
                        return;
                    }
                }
                Err(error) => {
                    let _ = cmd_tx.send(Some(json!({
                        "command": "invalid",
                        "message": format!("not JSON: {error}"),
                    })));
                }
            }
        }
        let _ = cmd_tx.send(None);
    });

    loop {
        tokio::select! {
            biased;
            cmd = cmd_rx.recv() => {
                let value = match cmd {
                    Some(Some(value)) => value,
                    _ => {
                        login.abort_qr();
                        if let Some(state) = login.client.take() {
                            state.shutdown_and_cleanup();
                        }
                        return Ok(());
                    }
                };
                let command = value
                    .get("command")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string();
                match command.as_str() {
                    "cancel" => {
                        login.abort_qr();
                        if let Some(state) = login.client.take() {
                            state.shutdown_and_cleanup();
                        }
                        return Ok(());
                    }
                    "api" => {
                        let api_id_raw = value_text(value.get("apiId").or_else(|| value.get("api_id")));
                        let api_hash_raw = value
                            .get("apiHash")
                            .or_else(|| value.get("api_hash"))
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .trim()
                            .to_string();
                        let api_id = match accounts::validate_api_id(&api_id_raw) {
                            Ok(id) => id,
                            Err(error) => {
                                login.emit_error("apiId", error, false);
                                continue;
                            }
                        };
                        let api_hash = match accounts::validate_api_hash(&api_hash_raw) {
                            Ok(hash) => hash,
                            Err(error) => {
                                login.emit_error("apiHash", error, false);
                                continue;
                            }
                        };
                        let credentials = ApiCredentials { api_id, api_hash };
                        if let Err(error) = accounts::save_api_credentials(&credentials) {
                            login.emit_error("api", error, false);
                            continue;
                        }
                        let changed = login
                            .creds
                            .as_ref()
                            .map(|old| old.api_id != api_id || old.api_hash != credentials.api_hash)
                            .unwrap_or(true);
                        login.creds = Some(credentials);
                        if changed && login.client.is_some() {
                            login.abort_qr();
                            if let Some(state) = login.client.take() {
                                state.shutdown_and_cleanup();
                            }
                        }
                        login.pending_phone = None;
                        login.pending_password = None;
                        login.emit(json!({"event": "apiAccepted"}));
                        if let Err(error) = login.ensure_client().await {
                            login.emit_error("general", error, false);
                        }
                    }
                    "qr" => {
                        if login.creds.is_none() {
                            login.emit_error("api", "Enter your Telegram API ID and API hash first.", false);
                            continue;
                        }
                        if let Err(error) = login.ensure_client().await {
                            login.emit_error("general", error, false);
                            continue;
                        }
                        login.pending_phone = None;
                        login.pending_password = None;
                        login.phone_number = None;
                        if let Err(error) = start_qr_task(&mut login).await {
                            login.emit_error("qr", error, false);
                        }
                    }
                    "phone" => {
                        if login.creds.is_none() {
                            login.emit_error("api", "Enter your Telegram API ID and API hash first.", false);
                            continue;
                        }
                        let raw_phone = value
                            .get("phone")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        let phone = match normalize_phone(&raw_phone) {
                            Ok(phone) => phone,
                            Err(error) => {
                                login.emit_error("phone", error, false);
                                continue;
                            }
                        };
                        if let Err(error) = login.ensure_client().await {
                            login.emit_error("general", error, false);
                            continue;
                        }
                        login.abort_qr();
                        login.pending_password = None;
                        let Some(state) = login.client.as_ref() else {
                            login.emit_error("general", "not connected to Telegram", true);
                            continue;
                        };
                        let Some(creds) = login.creds.clone() else {
                            login.emit_error("api", "Telegram API credentials are missing", true);
                            continue;
                        };
                        match state.client.request_login_code(&phone, &creds.api_hash).await {
                            Ok(token) => {
                                login.pending_phone = Some((phone.clone(), token));
                                login.phone_number = Some(phone.clone());
                                login.emit(json!({"event": "codeSent", "phone": phone}));
                            }
                            Err(error) => {
                                login.emit_error(
                                    "phone",
                                    format!("Telegram did not send a login code: {error}"),
                                    false,
                                );
                            }
                        }
                    }
                    "signIn" => {
                        let code = value
                            .get("code")
                            .and_then(Value::as_str)
                            .map(|value| value.trim().replace(' ', ""))
                            .unwrap_or_default();
                        if code.is_empty() {
                            login.emit_error("code", "Enter the login code from Telegram.", false);
                            continue;
                        }
                        let Some((_, token)) = login.pending_phone.as_ref() else {
                            login.emit_error("phone", "Request a login code first.", false);
                            continue;
                        };
                        let Some(state) = login.client.as_ref() else {
                            login.emit_error("general", "not connected to Telegram", true);
                            continue;
                        };
                        match state.client.sign_in(token, &code).await {
                            Ok(user) => {
                                let user_id = user.id().bare_id().unwrap_or_default();
                                let name = user.full_name();
                                let _ = login.qr_tx.send(QrMessage::Authorized { user_id, name });
                            }
                            Err(SignInError::PasswordRequired(password_token)) => {
                                let hint = password_token.hint().unwrap_or("").to_string();
                                login.pending_password = Some(password_token);
                                login.emit(json!({"event": "password", "hint": hint}));
                            }
                            Err(SignInError::InvalidCode) => {
                                login.emit_error("code", "The login code is wrong or expired.", false);
                            }
                            Err(SignInError::SignUpRequired) => {
                                login.emit_error(
                                    "phone",
                                    "This phone number has no Telegram account. Create one in the official app first.",
                                    true,
                                );
                            }
                            Err(SignInError::InvalidPassword(_)) => {
                                login.emit_error("password", "The password is wrong.", false);
                            }
                            Err(SignInError::Other(error)) => {
                                login.emit_error("code", format!("Telegram refused the login code: {error}"), false);
                            }
                        }
                    }
                    "password" => {
                        let password = value
                            .get("password")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_string();
                        if password.is_empty() {
                            login.emit_error("password", "Enter your Telegram two-factor password.", false);
                            continue;
                        }
                        let Some(token) = login.pending_password.take() else {
                            login.emit_error(
                                "password",
                                "Request a login code or scan the QR code first.",
                                false,
                            );
                            continue;
                        };
                        let Some(state) = login.client.as_ref() else {
                            login.pending_password = Some(token);
                            login.emit_error("general", "not connected to Telegram", true);
                            continue;
                        };
                        match state.client.check_password(token, password).await {
                            Ok(user) => {
                                let user_id = user.id().bare_id().unwrap_or_default();
                                let name = user.full_name();
                                let _ = login.qr_tx.send(QrMessage::Authorized { user_id, name });
                            }
                            Err(SignInError::InvalidPassword(token)) => {
                                let hint = token.hint().unwrap_or("").to_string();
                                login.pending_password = Some(token);
                                login.emit_error("password", "The password is wrong.", false);
                                login.emit(json!({"event": "password", "hint": hint}));
                            }
                            Err(SignInError::PasswordRequired(token)) => {
                                login.pending_password = Some(token);
                                login.emit_error("password", "The password is required.", false);
                            }
                            Err(other) => {
                                login.emit_error(
                                    "password",
                                    format!("Telegram refused the password: {other}"),
                                    false,
                                );
                            }
                        }
                    }
                    "invalid" => {
                        let message = value
                            .get("message")
                            .and_then(Value::as_str)
                            .unwrap_or("not a JSON command");
                        login.emit_error("general", message, false);
                    }
                    _ => {
                        login.emit_error("general", format!("unknown login command {command:?}"), false);
                    }
                }
            }
            message = qr_rx.recv() => match message {
                Some(QrMessage::Event(event)) => login.emit(event),
                Some(QrMessage::PasswordRequired(token)) => {
                    login.abort_qr();
                    login.pending_phone = None;
                    let hint = token.hint().unwrap_or("").to_string();
                    login.pending_password = Some(token);
                    login.emit(json!({"event": "password", "hint": hint}));
                }
                Some(QrMessage::Authorized { user_id, name }) => {
                    login.abort_qr();
                    match finish_authorized(&mut login, user_id, name.clone()).await {
                        Ok(account) => {
                            login.emit(json!({
                                "event": "authorized",
                                "account": account,
                                "userId": user_id,
                                "name": name,
                            }));
                        }
                        Err(error) => {
                            login.emit_error("general", error, true);
                        }
                    }
                    return Ok(());
                }
                None => {
                    login.abort_qr();
                    if let Some(state) = login.client.take() {
                        state.shutdown_and_cleanup();
                    }
                    return Ok(());
                }
            },
        }
    }
}
