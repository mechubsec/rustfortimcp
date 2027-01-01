//! The phase 1a reads: status, policies, address and service objects, routes
//! and sessions. Each is one GET; replies come back redacted by
//! [`FortiClient`].
//!
//! Endpoint paths and the session filter names follow
//! <https://github.com/paoloamato2/fortinet-mcp-server> (MIT, Copyright (c)
//! 2026 Paolo Amato; see `THIRD_PARTY_NOTICES.md`). None of them has been
//! checked against a real FortiGate.

use crate::client::{FortiClient, FortiError};
use serde_json::Value;
use std::net::Ipv4Addr;

/// Most sessions one call may ask for.
pub const MAX_SESSIONS: u32 = 1000;
/// Sessions returned when the caller does not say.
pub const DEFAULT_SESSIONS: u32 = 100;

/// Which kind of address object to read.
#[derive(Debug, Clone, Copy)]
pub enum AddressKind {
    /// A single address.
    Address,
    /// A group of addresses.
    Group,
}

/// Which kind of service object to read.
#[derive(Debug, Clone, Copy)]
pub enum ServiceKind {
    /// A service definition.
    Custom,
    /// A group of services.
    Group,
}

/// Which routing table to read.
#[derive(Debug, Clone, Copy)]
pub enum IpFamily {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// Filters for [`sessions`]. Every field is optional.
#[derive(Debug, Clone, Copy, Default)]
pub struct SessionFilter {
    /// Sessions to return: 1 to [`MAX_SESSIONS`], default [`DEFAULT_SESSIONS`].
    pub count: Option<u32>,
    /// Source address.
    pub srcaddr: Option<Ipv4Addr>,
    /// Destination address.
    pub dstaddr: Option<Ipv4Addr>,
    /// Source port.
    pub srcport: Option<u16>,
    /// Destination port.
    pub dstport: Option<u16>,
    /// IP protocol number.
    pub protocol: Option<u8>,
}

/// System status: model, version, serial and hostname.
///
/// # Errors
///
/// As [`FortiClient::get`]. The same applies to every function here.
pub async fn system_status(client: &FortiClient) -> Result<Value, FortiError> {
    client.get("/api/v2/monitor/system/status", &[], &[]).await
}

/// All IPv4 firewall policies, or the one with `id`.
pub async fn firewall_policies(client: &FortiClient, id: Option<u32>) -> Result<Value, FortiError> {
    let id = id.map(|id| id.to_string());
    object(client, "/api/v2/cmdb/firewall/policy", id.as_deref()).await
}

/// All address objects or groups, or the one called `name`.
pub async fn address_objects(
    client: &FortiClient,
    kind: AddressKind,
    name: Option<&str>,
) -> Result<Value, FortiError> {
    let collection = match kind {
        AddressKind::Address => "/api/v2/cmdb/firewall/address",
        AddressKind::Group => "/api/v2/cmdb/firewall/addrgrp",
    };
    object(client, collection, name).await
}

/// All service definitions or groups, or the one called `name`.
pub async fn service_objects(
    client: &FortiClient,
    kind: ServiceKind,
    name: Option<&str>,
) -> Result<Value, FortiError> {
    let collection = match kind {
        ServiceKind::Custom => "/api/v2/cmdb/firewall.service/custom",
        ServiceKind::Group => "/api/v2/cmdb/firewall.service/group",
    };
    object(client, collection, name).await
}

/// The active routing table.
pub async fn routes(client: &FortiClient, family: IpFamily) -> Result<Value, FortiError> {
    let path = match family {
        IpFamily::V4 => "/api/v2/monitor/router/ipv4",
        IpFamily::V6 => "/api/v2/monitor/router/ipv6",
    };
    client.get(path, &[], &[]).await
}

/// Active IPv4 sessions. `count` is clamped to 1..=[`MAX_SESSIONS`].
pub async fn sessions(client: &FortiClient, filter: SessionFilter) -> Result<Value, FortiError> {
    let count = filter.count.unwrap_or(DEFAULT_SESSIONS);
    let optional = [
        ("srcaddr", filter.srcaddr.map(|v| v.to_string())),
        ("dstaddr", filter.dstaddr.map(|v| v.to_string())),
        ("srcport", filter.srcport.map(|v| v.to_string())),
        ("dstport", filter.dstport.map(|v| v.to_string())),
        ("proto", filter.protocol.map(|v| v.to_string())),
    ];
    let count = count.clamp(1, MAX_SESSIONS).to_string();
    let mut query = vec![("count", count.as_str())];
    query.extend(
        optional
            .iter()
            .filter_map(|(key, value)| Some((*key, value.as_deref()?))),
    );
    client
        .get("/api/v2/monitor/firewall/session", &[], &query)
        .await
}

/// A whole cmdb table, or one entry of it.
///
/// shortcut: a name holding `/`, `\`, `?` or `#` is refused by
/// `expand_path`; list the table instead. Switch to a `filter=` query if that
/// bites on a real device.
async fn object(
    client: &FortiClient,
    collection: &str,
    key: Option<&str>,
) -> Result<Value, FortiError> {
    match key {
        None => client.get(collection, &[], &[]).await,
        Some(key) => {
            let template = format!("{collection}/{{key}}");
            client.get(&template, &[("key", key)], &[]).await
        }
    }
}
