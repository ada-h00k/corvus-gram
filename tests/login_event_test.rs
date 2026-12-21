use std::process::Command;

// The login dialog waits for protocol events on stdout. The last event before
// the process exits must reach the pipe; a broken api.json makes the process
// exit right after reporting the error, without touching the network.
#[test]
fn login_reports_a_broken_api_file_before_exiting() {
    let dir = std::env::temp_dir().join(format!("corvus-gram-login-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    std::fs::write(dir.join("api.json"), "not json").expect("write fixture");

    let output = Command::new(env!("CARGO_BIN_EXE_corvus-gram"))
        .arg("login")
        .env("CORVUS_GRAM_DATA_DIR", &dir)
        .env_remove("CORVUS_GRAM_API_ID")
        .env_remove("CORVUS_GRAM_API_HASH")
        .env_remove("CORVUS_TELEGRAM_API_ID")
        .env_remove("CORVUS_TELEGRAM_API_HASH")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run corvus-gram login");
    let _ = std::fs::remove_dir_all(&dir);

    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout.lines().next().expect("an event line on stdout");
    let event: serde_json::Value = serde_json::from_str(line).expect("valid JSON event");
    assert_eq!(event["event"], "error");
    assert_eq!(event["field"], "api");
    assert_eq!(event["fatal"], true);
}

#[test]
fn login_seals_the_api_file_with_the_corvus_secret() {
    let dir = std::env::temp_dir().join(format!("corvus-gram-login-seal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    let hash = "0123456789abcdef0123456789abcdef";
    std::fs::write(
        dir.join("api.json"),
        format!("{{\"apiId\": 1, \"apiHash\": \"{hash}\"}}\n"),
    )
    .expect("write fixture");

    let output = Command::new(env!("CARGO_BIN_EXE_corvus-gram"))
        .arg("login")
        .env("CORVUS_GRAM_DATA_DIR", &dir)
        .env("CORVUS_CLI_SECRET", "test-secret")
        .env_remove("CORVUS_CLI_SECRET_PREVIOUS")
        .env_remove("CORVUS_GRAM_API_ID")
        .env_remove("CORVUS_GRAM_API_HASH")
        .env_remove("CORVUS_TELEGRAM_API_ID")
        .env_remove("CORVUS_TELEGRAM_API_HASH")
        .stdin(std::process::Stdio::null())
        .output()
        .expect("run corvus-gram login");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let line = stdout.lines().next().expect("an event line on stdout");
    let event: serde_json::Value = serde_json::from_str(line).expect("valid JSON event");
    assert_eq!(event["event"], "ready");
    assert_eq!(event["needApi"], false);

    // The API hash must not stay on disk in plaintext, and the keyring wraps
    // the master key with the Corvus secret.
    let stored = std::fs::read(dir.join("api.json")).expect("read stored api.json");
    assert!(stored.starts_with(b"CVFR"), "api.json must be sealed");
    assert!(!stored
        .windows(hash.len())
        .any(|window| window == hash.as_bytes()));
    let keyring = std::fs::read(dir.join("keyring.enc")).expect("read keyring");
    assert!(keyring.starts_with(b"CVKR"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn encrypted_data_without_a_secret_is_refused() {
    let dir = std::env::temp_dir().join(format!("corvus-gram-locked-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    std::fs::write(
        dir.join("api.json"),
        "{\"apiId\": 1, \"apiHash\": \"0123456789abcdef0123456789abcdef\"}\n",
    )
    .expect("write fixture");

    // First run with the Corvus secret creates the keyring and seals api.json.
    let first = Command::new(env!("CARGO_BIN_EXE_corvus-gram"))
        .arg("describe")
        .env("CORVUS_GRAM_DATA_DIR", &dir)
        .env("CORVUS_CLI_SECRET", "test-secret")
        .env_remove("CORVUS_CLI_SECRET_PREVIOUS")
        .output()
        .expect("run corvus-gram describe");
    assert!(first.status.success(), "describe with the secret works");

    // Without the secret the encrypted data must not be silently treated as empty.
    let second = Command::new(env!("CARGO_BIN_EXE_corvus-gram"))
        .arg("describe")
        .env("CORVUS_GRAM_DATA_DIR", &dir)
        .env_remove("CORVUS_CLI_SECRET")
        .env_remove("CORVUS_CLI_SECRET_PREVIOUS")
        .output()
        .expect("run corvus-gram describe");
    assert!(
        !second.status.success(),
        "describe without the secret fails"
    );
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(
        stderr.contains("encrypted"),
        "stderr explains the refusal: {stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
