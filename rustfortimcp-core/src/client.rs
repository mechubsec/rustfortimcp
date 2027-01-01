//! Read-only FortiOS REST API v2 client, one per device, over [`mecmcp_http`].
//!
//! HTTPS only, certificate verification cannot be turned off, redirects are
//! not followed, and proxy environment variables are ignored. The API token is
//! sent as a bearer header and never appears in an error. Every reply is
//! redacted before it is returned, and an error never quotes a reply body.
//!
//! Only GET exists here: there is no way to change a device through this type.
//!
//! The request shapes (bearer header, `/api/v2/{cmdb,monitor}` paths, the
//! `vdom` query parameter, the `status`/`http_status` envelope) follow
//! <https://github.com/paoloamato2/fortinet-mcp-server>, MIT licensed,
//! Copyright (c) 2026 Paolo Amato. See `THIRD_PARTY_NOTICES.md`.

use crate::redact::redact;
use mecmcp_http::{HttpClient, HttpClientConfig, HttpError, HttpRequest, Method};
use mecmcp_openapi::{PathError, expand_path};
use mecmcp_secret::OutboundSecret;
use serde_json::Value;
use url::Url;

/// Why a FortiOS read failed.
#[derive(Debug, thiserror::Error)]
pub enum FortiError {
    /// The endpoint or request could not be built, or the transport failed.
    #[error(transparent)]
    Http(#[from] HttpError),
    /// A path parameter was unusable.
    #[error(transparent)]
    Path(#[from] PathError),
    /// The device refused the request, or redirected it.
    #[error("FortiOS answered with status {0}")]
    Upstream(u16),
    /// The reply was not JSON.
    #[error("FortiOS reply is not valid JSON")]
    Malformed,
}

/// A client bound to one FortiGate.
pub struct FortiClient {
    base: Url,
    vdom: Option<String>,
    token: OutboundSecret,
    http: HttpClient,
}

impl FortiClient {
    /// Build a client for `endpoint` (`https://host[:port]`, no path).
    ///
    /// `ca_pem` is a PEM certificate for a device with a private or
    /// self-signed CA; when given, it *replaces* the public roots. The binary
    /// must have installed a rustls crypto provider.
    ///
    /// # Errors
    ///
    /// Returns [`FortiError::Http`] for an endpoint that is not plain HTTPS
    /// `host[:port]`, an unusable certificate, or a client that cannot start.
    pub fn new(
        endpoint: &str,
        token: OutboundSecret,
        vdom: Option<String>,
        ca_pem: Option<String>,
    ) -> Result<Self, FortiError> {
        // Refuses non-HTTPS, userinfo, path, query and fragment.
        HttpRequest::with_base_and_path(Method::Get, endpoint, &expand_path("/", &[])?)?;
        let base = Url::parse(endpoint).map_err(|_| HttpError::ConfigValidation {
            field: "endpoint".to_owned(),
            detail: "not a URL".to_owned(),
        })?;
        let http = HttpClient::new(HttpClientConfig {
            user_agent: concat!("rustfortimcp/", env!("CARGO_PKG_VERSION")).to_owned(),
            extra_root_certificates: ca_pem.into_iter().collect(),
            ..HttpClientConfig::default()
        })?;
        Ok(Self {
            base,
            vdom,
            token,
            http,
        })
    }

    /// GET `template` (for example `/api/v2/cmdb/firewall/address/{name}`),
    /// filling `params` as single path segments, and return the redacted reply.
    ///
    /// # Errors
    ///
    /// Returns [`FortiError`] for an unusable parameter, a transport failure, a
    /// non-success status (including any redirect) or a reply that is not JSON.
    pub async fn get(
        &self,
        template: &str,
        params: &[(&str, &str)],
        query: &[(&str, &str)],
    ) -> Result<Value, FortiError> {
        let mut url = self.base.clone();
        url.set_path(expand_path(template, params)?.as_str());
        let vdom = self.vdom.iter().map(|vdom| ("vdom", vdom.as_str()));
        let pairs: Vec<_> = vdom.chain(query.iter().copied()).collect();
        if !pairs.is_empty() {
            url.query_pairs_mut().extend_pairs(pairs);
        }

        // `absolute-url` is needed only because `mecmcp-http` cannot add a
        // query. Host and scheme come from the validated base and the path
        // from `expand_path`, so no argument can redirect the token.
        let request = HttpRequest::from_absolute_url(Method::Get, url.as_str())?
            .header("Accept", "application/json")?
            .bearer_auth(&self.token)?;
        let response = self.http.send(request).await?;
        if !(200..300).contains(&response.status()) {
            return Err(FortiError::Upstream(response.status()));
        }

        let mut body: Value =
            serde_json::from_slice(response.body()).map_err(|_| FortiError::Malformed)?;
        // FortiOS can report a failure inside a 200 reply.
        let inner = body.get("http_status").and_then(Value::as_u64);
        let failed = body.get("status").and_then(Value::as_str) == Some("error");
        if failed || inner.is_some_and(|status| status >= 400) {
            let status = inner.and_then(|status| u16::try_from(status).ok());
            return Err(FortiError::Upstream(status.unwrap_or(response.status())));
        }
        redact(&mut body);
        Ok(body)
    }
}
