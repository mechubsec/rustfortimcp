//! FortiOS client and tool logic for rustfortimcp.
//!
//! Read-only, and **never tested against a real FortiGate**: endpoint and
//! response shapes are unverified. There is no MCP server yet.

pub mod client;
pub mod redact;
pub mod tools;
