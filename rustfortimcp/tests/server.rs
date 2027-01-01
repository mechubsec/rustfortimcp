//! The real binary over HTTP: tokens, tool and device scopes, and a read
//! against a TLS mock device. No real FortiGate is involved.
#![allow(clippy::unwrap_used)]

#[path = "../../rustfortimcp-core/tests/common/mod.rs"]
mod common;

use rmcp::ServiceExt as _;
use rmcp::model::CallToolRequestParams;
use rmcp::transport::StreamableHttpClientTransport;
use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

const BINARY: &str = env!("CARGO_BIN_EXE_rustfortimcp");

fn private_file(directory: &Path, name: &str, contents: &str) -> PathBuf {
    let path = directory.join(name);
    std::fs::write(&path, contents).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    path
}

fn inventory(directory: &Path, endpoint: &str, ca_pem: &str) -> PathBuf {
    let token = private_file(directory, "api.token", common::TOKEN);
    let ca = private_file(directory, "ca.pem", ca_pem);
    let device = serde_json::json!({
        "endpoint": endpoint, "api_token_file": token, "ca_pem_path": ca,
    });
    let document = serde_json::json!({"version": 1, "devices": {"fw1": device, "fw2": device}});
    private_file(directory, "devices.json", &document.to_string())
}

/// Kills the server when the test ends.
struct Server(std::process::Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

async fn call(
    client: &rmcp::service::RunningService<rmcp::RoleClient, ()>,
    tool: &'static str,
    arguments: serde_json::Value,
) -> String {
    let request =
        CallToolRequestParams::new(tool).with_arguments(arguments.as_object().unwrap().clone());
    match client.call_tool(request).await {
        Ok(result) => serde_json::to_string(&result).unwrap(),
        Err(error) => format!("ERROR {error}"),
    }
}

#[tokio::test]
async fn tokens_limit_tools_and_devices() {
    let device = common::mock(
        "200 OK",
        r#"{"status":"success","results":{"hostname":"lab","psksecret":"FAKEpsk"}}"#,
    )
    .await;
    let directory = tempfile::tempdir().unwrap();
    let devices = inventory(directory.path(), &device.endpoint, &device.ca_pem);
    let tokens = directory.path().join("tokens.json");

    let added = Command::new(BINARY)
        .args(["token", "add", "--name", "reader", "--devices", "fw1"])
        .args(["--tools", "list_devices,get_fortios_system_status"])
        .arg("--tokens-file")
        .arg(&tokens)
        .output()
        .unwrap();
    assert!(added.status.success(), "{added:?}");
    let secret = String::from_utf8(added.stdout)
        .unwrap()
        .split_whitespace()
        .last()
        .unwrap()
        .to_owned();

    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let _server = Server(
        Command::new(BINARY)
            .args(["-t", "streamable-http", "-p", &port.to_string()])
            .arg("-f")
            .arg(&devices)
            .arg("--tokens-file")
            .arg(&tokens)
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut listening = false;
    for _ in 0..100 {
        listening = std::net::TcpStream::connect(("127.0.0.1", port)).is_ok();
        if listening {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(listening, "server did not start");
    let url = format!("http://127.0.0.1:{port}/mcp");

    let anonymous = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(url.clone()),
    );
    assert!(().serve(anonymous).await.is_err(), "no token was accepted");

    let transport = StreamableHttpClientTransport::from_config(
        StreamableHttpClientTransportConfig::with_uri(url).auth_header(secret),
    );
    let client = ().serve(transport).await.unwrap();

    let mut listed: Vec<String> = client
        .list_all_tools()
        .await
        .unwrap()
        .into_iter()
        .map(|tool| tool.name.to_string())
        .collect();
    listed.sort();
    assert_eq!(listed, ["get_fortios_system_status", "list_devices"]);

    let names = call(&client, "list_devices", serde_json::json!({})).await;
    assert!(names.contains("fw1") && !names.contains("fw2"), "{names}");

    let other_device = serde_json::json!({"device": "fw2"});
    let refused = call(&client, "get_fortios_system_status", other_device).await;
    assert!(
        refused.contains("ERROR") || refused.contains("isError\":true"),
        "{refused}"
    );
    let other_tool = serde_json::json!({"device": "fw1"});
    let refused = call(&client, "list_fortios_routes", other_tool).await;
    assert!(
        refused.contains("ERROR") || refused.contains("isError\":true"),
        "{refused}"
    );
    assert!(
        device.seen.lock().unwrap().is_empty(),
        "a refused call reached the device"
    );

    let allowed = serde_json::json!({"device": "fw1"});
    let reply = call(&client, "get_fortios_system_status", allowed).await;
    assert!(reply.contains("untrusted-device-content"), "{reply}");
    assert!(reply.contains("lab") && !reply.contains("FAKE"), "{reply}");
    assert_eq!(device.seen.lock().unwrap().len(), 1);
}

#[test]
fn http_refuses_to_start_without_tokens() {
    for extra in [&[][..], &["--allow-no-auth"][..]] {
        let directory = tempfile::tempdir().unwrap();
        let output = Command::new(BINARY)
            .args(["-t", "streamable-http", "-p", "0"])
            .args(extra)
            .current_dir(directory.path())
            .output()
            .unwrap();
        assert!(!output.status.success(), "{extra:?} started");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains("tokens-file"), "{extra:?}: {stderr}");
    }
}
