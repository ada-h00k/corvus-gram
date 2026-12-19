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
