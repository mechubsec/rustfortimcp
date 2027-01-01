//! Which mecfeedmcp feeds a FortiGate subscribes to, as external threat feeds.
//!
//! **Untested on a real FortiGate.** The `cmdb/system/external-resource`
//! fields are those of Fortinet's Ansible collection. The reply of
//! `monitor/system/external-resource/entry-list` comes from third-party
//! clients only, so a field the device does not send is `null`, and its values
//! are passed through without interpretation.

use crate::client::{FortiClient, FortiError};
use serde_json::{Value, json};
use url::Url;

/// The path every mecfeed-serve FortiGate document lives under.
const FEED_PATH_PREFIX: &str = "/feeds/fortigate-threat-feed/";

/// What the issue asks for that no known FortiOS reply carries.
const UNAVAILABLE: [&str; 3] = ["etag", "version", "fetch_error"];

/// The feed kind and the URL without userinfo, query or fragment, when
/// `resource` is a mecfeed-serve FortiGate feed.
fn mecfeed_url(resource: &str) -> Option<(String, String)> {
    let mut url = Url::parse(resource.trim()).ok()?;
    let kind = url.path().strip_prefix(FEED_PATH_PREFIX)?.to_owned();
    if !matches!(kind.as_str(), "address" | "prefix" | "domain")
        || !matches!(url.scheme(), "http" | "https")
    {
        return None;
    }
    url.set_username("").ok()?;
    url.set_password(None).ok()?;
    url.set_query(None);
    url.set_fragment(None);
    Some((kind, url.to_string()))
}

/// The device's mecfeedmcp subscriptions and what it says about each.
///
/// Only named fields are copied out, so the feed's credentials are never
/// returned. A refused or unreadable status read is reported on its feed.
///
/// # Errors
///
/// As [`FortiClient::get`] for the configuration read; [`FortiError::Malformed`]
/// when it has no result list, so that is never read as "not subscribed"; and
/// [`FortiError::Http`] when a status read cannot be transported.
pub async fn feed_status(client: &FortiClient) -> Result<Value, FortiError> {
    let config = client
        .get("/api/v2/cmdb/system/external-resource", &[], &[])
        .await?;
    let rows = config["results"].as_array().ok_or(FortiError::Malformed)?;
    let mut feeds = Vec::new();
    for row in rows {
        let Some((kind, url)) = row["resource"].as_str().and_then(mecfeed_url) else {
            continue;
        };
        let name = row["name"].as_str().ok_or(FortiError::Malformed)?;
        let reply = client
            .get(
                "/api/v2/monitor/system/external-resource/entry-list",
                &[],
                &[("mkey", name)],
            )
            .await;
        let (status, status_error) = match reply {
            Ok(mut reply) => (reply["results"].take(), None),
            Err(error @ FortiError::Http(_)) => return Err(error),
            Err(error) => (Value::Null, Some(error.to_string())),
        };
        let entries = status["entries"].as_array();
        feeds.push(json!({
            "name": name,
            "kind": kind,
            "url": url,
            "resource_type": row["type"],
            "enabled": row["status"].as_str().map(|state| state == "enable"),
            "refresh_rate_minutes": row["refresh-rate"],
            "resource_file_status": status["resource_file_status"],
            "last_content_update_time": status["last_content_update_time"],
            "last_connection_attempt_time": status["conn_attempt_time"],
            "entry_count": entries.map(Vec::len),
            "invalid_entry_count": entries
                .map(|list| list.iter().filter(|entry| entry["valid"] == false).count()),
            "overflow": status["overflow"],
            "status_error": status_error,
        }));
    }
    Ok(json!({
        "subscribed": !feeds.is_empty(),
        "unavailable": UNAVAILABLE,
        "feeds": feeds,
    }))
}
