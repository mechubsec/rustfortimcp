//! A TLS mock device shared by the tests. No real FortiGate is involved.
#![allow(clippy::unwrap_used, dead_code)]

use mecmcp_secret::{OutboundSecret, SecretLimits, load_from_file};
use rustfortimcp_core::client::FortiClient;
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, rustls};

pub const TOKEN: &str = "FAKEtoken0123456789";

pub struct Mock {
    pub endpoint: String,
    pub ca_pem: String,
    pub seen: Arc<Mutex<Vec<String>>>,
}

/// Serve the same status line and body to every request, recording its head.
pub async fn mock(status: &'static str, body: &'static str) -> Mock {
    mock_routes(vec![("", status, body)]).await
}

/// Answer with the first route whose text appears in the request line.
pub async fn mock_routes(routes: Vec<(&'static str, &'static str, &'static str)>) -> Mock {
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
            let head = String::from_utf8_lossy(&head).into_owned();
            let line = head.lines().next().unwrap_or_default();
            let (status, body) = routes
                .iter()
                .find(|(path, ..)| line.contains(path))
                .map_or(("404 Not Found", "{}"), |(_, status, body)| {
                    (*status, *body)
                });
            log.lock().unwrap().push(head);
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

pub fn token() -> OutboundSecret {
    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(TOKEN.as_bytes()).unwrap();
    load_from_file(file.path(), SecretLimits::default()).unwrap()
}

pub fn client(mock: &Mock, vdom: Option<&str>) -> FortiClient {
    let ca = Some(mock.ca_pem.clone());
    FortiClient::new(&mock.endpoint, token(), vdom.map(str::to_owned), ca).unwrap()
}
