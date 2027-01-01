//! Each read sends the expected GET to a mock device.
#![allow(clippy::unwrap_used)]

mod common;

use common::{client, mock};
use rustfortimcp_core::client::FortiError;
use rustfortimcp_core::tools::{
    AddressKind, IpFamily, ServiceKind, SessionFilter, address_objects, firewall_policies, routes,
    service_objects, sessions, system_status,
};

#[tokio::test]
async fn each_read_gets_its_path() {
    let mock = mock("200 OK", r#"{"status":"success"}"#).await;
    let fw = client(&mock, Some("root"));
    let filter = SessionFilter {
        count: Some(5000),
        srcaddr: Some("10.0.0.1".parse().unwrap()),
        dstport: Some(443),
        protocol: Some(6),
        ..SessionFilter::default()
    };

    system_status(&fw).await.unwrap();
    firewall_policies(&fw, None).await.unwrap();
    firewall_policies(&fw, Some(7)).await.unwrap();
    address_objects(&fw, AddressKind::Address, Some("web server"))
        .await
        .unwrap();
    address_objects(&fw, AddressKind::Group, None)
        .await
        .unwrap();
    service_objects(&fw, ServiceKind::Custom, None)
        .await
        .unwrap();
    service_objects(&fw, ServiceKind::Group, Some("Web"))
        .await
        .unwrap();
    routes(&fw, IpFamily::V4).await.unwrap();
    routes(&fw, IpFamily::V6).await.unwrap();
    sessions(&fw, SessionFilter::default()).await.unwrap();
    sessions(&fw, filter).await.unwrap();

    let lines: Vec<String> = mock
        .seen
        .lock()
        .unwrap()
        .iter()
        .map(|head| head.lines().next().unwrap().replace(" HTTP/1.1", ""))
        .collect();
    let expected = [
        "monitor/system/status?vdom=root",
        "cmdb/firewall/policy?vdom=root",
        "cmdb/firewall/policy/7?vdom=root",
        "cmdb/firewall/address/web%20server?vdom=root",
        "cmdb/firewall/addrgrp?vdom=root",
        "cmdb/firewall.service/custom?vdom=root",
        "cmdb/firewall.service/group/Web?vdom=root",
        "monitor/router/ipv4?vdom=root",
        "monitor/router/ipv6?vdom=root",
        "monitor/firewall/session?vdom=root&count=100",
        "monitor/firewall/session?vdom=root&count=1000&srcaddr=10.0.0.1&dstport=443&proto=6",
    ]
    .map(|path| format!("GET /api/v2/{path}"));
    assert_eq!(lines, expected);
}

#[tokio::test]
async fn a_name_cannot_leave_its_path_segment() {
    let mock = mock("200 OK", "{}").await;
    let fw = client(&mock, None);
    for name in ["..", "a/b", "x?vdom=*", "y#z"] {
        let result = address_objects(&fw, AddressKind::Address, Some(name)).await;
        assert!(matches!(result, Err(FortiError::Path(_))), "{name}");
    }
    assert!(mock.seen.lock().unwrap().is_empty());
}
