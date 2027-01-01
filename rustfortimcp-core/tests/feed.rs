//! Feed status against a mock device. The reply shapes are unverified.
#![allow(clippy::unwrap_used)]

mod common;

use common::{client, mock, mock_routes};
use rustfortimcp_core::client::FortiError;
use rustfortimcp_core::feed::feed_status;
use serde_json::json;

const CONFIG: &str = r#"{"status":"success","results":[
  {"name":"blocked ips","type":"address","status":"enable","refresh-rate":5,
   "username":"FAKEuser","password":"ENC FAKEFAKEFAKE==",
   "resource":"https://FAKEuser:FAKEpass@feed.example.net:8443/feeds/fortigate-threat-feed/address?t=FAKE#FAKE"},
  {"name":"bad-domains","type":"domain","status":"disable",
   "resource":"https://feed.example.net/feeds/fortigate-threat-feed/domain"},
  {"name":"other","type":"address","resource":"https://example.org/list.txt"},
  {"name":"panos","type":"address","resource":"https://feed.example.net/feeds/panos-edl/address"}
]}"#;

const ENTRIES: &str = r#"{"status":"success","results":{"status":"enable",
  "resource_file_status":"download_success","conn_attempt_time":1700000100,
  "last_content_update_time":1700000000,"overflow":false,
  "entries":[{"entry":"192.0.2.1","valid":true},{"entry":"nonsense","valid":false}]}}"#;

#[tokio::test]
async fn reports_only_mecfeed_subscriptions_without_credentials() {
    let device = mock_routes(vec![
        ("mkey=blocked+ips", "200 OK", ENTRIES),
        ("mkey=bad-domains", "403 Forbidden", "{}"),
        ("cmdb/system/external-resource?", "200 OK", CONFIG),
    ])
    .await;
    let result = feed_status(&client(&device, Some("root"))).await.unwrap();
    assert!(!result.to_string().contains("FAKE"), "{result}");
    assert_eq!(
        result,
        json!({
            "subscribed": true,
            "unavailable": ["etag", "version", "fetch_error"],
            "feeds": [{
                "name": "blocked ips",
                "kind": "address",
                "url": "https://feed.example.net:8443/feeds/fortigate-threat-feed/address",
                "resource_type": "address",
                "enabled": true,
                "refresh_rate_minutes": 5,
                "resource_file_status": "download_success",
                "last_content_update_time": 1_700_000_000,
                "last_connection_attempt_time": 1_700_000_100,
                "entry_count": 2,
                "invalid_entry_count": 1,
                "overflow": false,
                "status_error": null,
            }, {
                "name": "bad-domains",
                "kind": "domain",
                "url": "https://feed.example.net/feeds/fortigate-threat-feed/domain",
                "resource_type": "domain",
                "enabled": false,
                "refresh_rate_minutes": null,
                "resource_file_status": null,
                "last_content_update_time": null,
                "last_connection_attempt_time": null,
                "entry_count": null,
                "invalid_entry_count": null,
                "overflow": null,
                "status_error": "FortiOS answered with status 403",
            }],
        })
    );
    assert_eq!(device.seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn no_subscription_and_unreadable_config_differ() {
    let none = mock("200 OK", r#"{"status":"success","results":[]}"#).await;
    let result = feed_status(&client(&none, None)).await.unwrap();
    assert_eq!(result["subscribed"], json!(false));

    let odd = mock("200 OK", r#"{"status":"success"}"#).await;
    let result = feed_status(&client(&odd, None)).await;
    assert!(matches!(result, Err(FortiError::Malformed)), "{result:?}");
}
