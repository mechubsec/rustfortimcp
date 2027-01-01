//! The client against a TLS mock device. No real FortiGate is involved.
#![allow(clippy::unwrap_used)]

mod common;

use common::{TOKEN, client, mock, token};
use rustfortimcp_core::client::{FortiClient, FortiError};
use tokio_rustls::rustls;

const POLICY: &str = "/api/v2/cmdb/firewall/policy";

#[tokio::test]
async fn sends_bearer_token_and_vdom_and_redacts_the_reply() {
    let mock = mock(
        "200 OK",
        r#"{"status":"success","results":[{"name":"vpn","psksecret":"FAKEpsk"}]}"#,
    )
    .await;
    let reply = client(&mock, Some("root"))
        .get(
            "/api/v2/cmdb/firewall/address/{name}",
            &[("name", "lan net")],
            &[("format", "name&x")],
        )
        .await
        .unwrap();
    assert_eq!(reply["results"][0]["name"], "vpn");
    assert_eq!(reply["results"][0]["psksecret"], "[REDACTED]");

    let head = mock.seen.lock().unwrap()[0].clone();
    assert!(
        head.starts_with(
            "GET /api/v2/cmdb/firewall/address/lan%20net?vdom=root&format=name%26x HTTP/1.1"
        ),
        "{head}"
    );
    assert!(head.contains(&format!("authorization: Bearer {TOKEN}")));
}

#[tokio::test]
async fn failures_name_the_status_only_and_redirects_are_not_followed() {
    for (status, body, expected) in [
        ("302 Found", "", 302),
        ("401 Unauthorized", r#"{"echo":"FAKEtoken0123456789"}"#, 401),
        ("200 OK", r#"{"status":"error","http_status":424}"#, 424),
    ] {
        let mock = mock(status, body).await;
        let error = client(&mock, None).get(POLICY, &[], &[]).await.unwrap_err();
        assert!(matches!(error, FortiError::Upstream(code) if code == expected));
        assert!(!format!("{error} {error:?}").contains("FAKE"));
        assert_eq!(mock.seen.lock().unwrap().len(), 1);
    }
}

#[tokio::test]
async fn a_reply_that_is_not_json_is_not_quoted() {
    let mock = mock("200 OK", "password=FAKEhunter2").await;
    let error = client(&mock, None).get(POLICY, &[], &[]).await.unwrap_err();
    assert!(matches!(error, FortiError::Malformed));
    assert!(!format!("{error} {error:?}").contains("FAKE"));
}

#[tokio::test]
async fn an_untrusted_certificate_is_refused_and_no_token_is_sent() {
    let mock = mock("200 OK", "{}").await;
    let client = FortiClient::new(&mock.endpoint, token(), None, None).unwrap();
    let error = client.get(POLICY, &[], &[]).await.unwrap_err();
    assert!(matches!(error, FortiError::Http(_)), "{error}");
    assert!(!format!("{error} {error:?}").contains("FAKE"));
    assert!(mock.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn only_a_bare_https_endpoint_is_accepted() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    for endpoint in [
        "http://fw.example.com",
        "https://fw.example.com/api",
        "https://fw.example.com/?access_token=FAKEq",
    ] {
        let error = FortiClient::new(endpoint, token(), None, None)
            .err()
            .unwrap();
        assert!(!format!("{error} {error:?}").contains("FAKE"), "{error}");
    }
}
