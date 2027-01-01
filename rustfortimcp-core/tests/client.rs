//! The client against a TLS mock device. No real FortiGate is involved.
#![allow(clippy::unwrap_used)]

use mecmcp_secret::{OutboundSecret, SecretLimits, load_from_file};
use rustfortimcp_core::client::{FortiClient, FortiError};
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, rustls};

const TOKEN: &str = "FAKEtoken0123456789";

struct Mock {
    endpoint: String,
    ca_pem: String,
    seen: Arc<Mutex<Vec<String>>>,
}

/// Serve the same status line and body to every request, recording its head.
async fn mock(status: &'static str, body: &'static str) -> Mock {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let key_pair = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .self_signed(&key_pair)
        .unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pair.serialize_der());
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key.into())
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let endpoint = format!(
        "https://localhost:{}",
        listener.local_addr().unwrap().port()
    );
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    let log = Arc::clone(&seen);
    let acceptor = TlsAcceptor::from(Arc::new(config));
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let Ok(mut tls) = acceptor.accept(stream).await else {
                continue;
            };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && tls.read_exact(&mut byte).await.is_ok() {
                head.push(byte[0]);
            }
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&head).into_owned());
            let reply = format!(
                "HTTP/1.1 {status}\r\nLocation: /elsewhere\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = tls.write_all(reply.as_bytes()).await;
            let _ = tls.shutdown().await;
        }
    });
    Mock {
        endpoint,
        ca_pem: cert.pem(),
        seen,
    }
}

fn token() -> OutboundSecret {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(TOKEN.as_bytes()).unwrap();
    load_from_file(file.path(), SecretLimits::default()).unwrap()
}

fn client(mock: &Mock, vdom: Option<&str>) -> FortiClient {
    let ca = Some(mock.ca_pem.clone());
    FortiClient::new(&mock.endpoint, token(), vdom.map(str::to_owned), ca).unwrap()
}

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
