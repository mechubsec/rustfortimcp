# Changelog

## Unreleased

No releases yet. Nothing has been tested on a real FortiGate.

- Rust workspace scaffold (`rustfortimcp`, `rustfortimcp-core`) with build, test, lint and supply-chain CI.
- FortiOS read-only REST client (API token, TLS always verified, no redirects) and redaction profile, tested against a mock. Request shapes follow [fortinet-mcp-server](https://github.com/paoloamato2/fortinet-mcp-server); see [third-party notices](THIRD_PARTY_NOTICES.md).
- Read functions (library only) for system status, firewall policies, address and service objects, routing tables and sessions.
- `get_fortios_feed_status`: which mecfeedmcp external threat feeds a FortiGate subscribes to, with their status, and [manual subscription steps](docs/reference.md#mecfeedmcp-feed-status). ETag, version and fetch error text are not available. Tested against a mock only.
- Read-only MCP server over stdio or HTTP: bearer tokens with tool and device scopes, an audit record per call, TLS, and device output redacted and marked untrusted. HTTP cannot run without tokens.

- Planned scope and the redaction design (all device and API output to go through `mecmcp-redact`).
- [Agent-guided install guide](guides/agent-install.md), written ahead of the code.
