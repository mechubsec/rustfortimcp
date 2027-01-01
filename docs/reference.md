# rustfortimcp reference

[Back to the README](../README.md)

Everything here describes a plan except the library crate `rustfortimcp-core`:
the FortiOS read client, its redaction profile and the read functions below.
There is no MCP server yet, so there is nothing to call them through.

| Read | FortiOS path |
|---|---|
| System status | `monitor/system/status` |
| Firewall policies, all or by ID | `cmdb/firewall/policy` |
| Addresses and address groups | `cmdb/firewall/address`, `cmdb/firewall/addrgrp` |
| Services and service groups | `cmdb/firewall.service/custom`, `.../group` |
| IPv4 or IPv6 routing table | `monitor/router/ipv4`, `.../ipv6` |
| IPv4 sessions, filtered, at most 1000 | `monitor/firewall/session` |

An object whose name holds `/`, `\`, `?` or `#` cannot be read by name; list
the table instead.

**Nothing has been tested on a real device.** No FortiGate lab firewall is
available, so phase 1 reads are built and tested against mocked HTTP responses.
Endpoint paths and response shapes are unverified.

## Planned scope

Planned: a curated, scoped, audited MCP surface over FortiOS (and later
FortiManager), built on [`mecmcp`](https://github.com/mechubsec/mecmcp) like
[`rustjunosmcp`](https://github.com/mechubsec/rustjunosmcp) and
[`rustpanosmcp`](https://github.com/mechubsec/rustpanosmcp).

- **Phase 1** (reads first; writes wait for mecmcp approval tiers): FortiOS REST v2 (`/api/v2/cmdb`, `/api/v2/monitor`) with API
  tokens only. Reads for system status, policies, address and service objects,
  routes and sessions; writes limited to firewall policy and address objects
  through mecmcp change sets (plan, digest, human approval, apply).
- **Phase 2:** FortiManager JSON-RPC — ADOMs, policy packages,
  install-to-device.

Design and scope: [mecmcp#423](https://github.com/mechubsec/mecmcp/issues/423).

## Agent-guided install

There is no working server and no release, and [the guide](../guides/agent-install.md)
stops when it finds no release. It is here so it ships with the first release.

**Do not use this yet.** This will be the prompt at the first release, to paste
into Claude Code, Codex, Hermes or another coding agent. It will follow
[guides/agent-install.md](../guides/agent-install.md) from the latest release
tag, verify what it can, and ask before it runs anything:

```text
Install rustfortimcp from https://github.com/mechubsec/rustfortimcp by following guides/agent-install.md in its latest release tag. Verify the release before installing, ask me where to run it, which FortiGate firewalls it can reach and what access it gets, and show me every command before you run it.
```

The agent never needs a secret in chat: you write the inventory and the
FortiOS API-token files yourself.

## Redaction

This server **must** route all device and API output, including error text, through [`mecmcp-redact`](https://github.com/mechubsec/mecmcp/tree/main/crates/mecmcp-redact) via `redact_json_value_with_profile`, using a FortiOS `Profile` hook declared in this crate. The generic value-shape scan already catches `ENC`-prefixed ciphertext, PEM material and password hashes. The FortiOS profile adds wholesale withholding for vendor-rendered bodies and any key exemptions. No tool may return raw device config or API payloads.

Redaction is applied at the boundary between the vendor read API and the tool result, not in the tool logic: the client redacts every reply before returning it, and its errors carry a status code, never a reply body. The profile was written from FortiOS field names, not from captured device output.

See [`mecmcp-redact`](https://github.com/mechubsec/mecmcp/tree/main/crates/mecmcp-redact) for the complete redaction policy, denylist, and value-shape catch-alls.
