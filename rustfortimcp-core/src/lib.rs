//! FortiOS client and tool logic for rustfortimcp.
//!
//! Read-only, and **never tested against a real FortiGate**: endpoint and
//! response shapes are unverified. The MCP server is the `rustfortimcp` crate.

pub mod client;
pub mod feed;
pub mod inventory;
pub mod redact;
pub mod tools;
