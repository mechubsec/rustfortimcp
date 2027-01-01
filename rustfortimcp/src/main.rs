//! rustfortimcp: MCP server for Fortinet FortiGate firewalls.

use std::process::ExitCode;

/// Scaffold: refuses to run, so nobody mistakes it for a working server.
fn main() -> ExitCode {
    eprintln!(
        "rustfortimcp {}: scaffold only, there is no server yet",
        env!("CARGO_PKG_VERSION")
    );
    ExitCode::FAILURE
}
