> [!WARNING]
> 🚧 **Under construction — not operational.** `rustfortimcp` has no working code yet; it is on hold until a FortiGate lab device is available. Nothing here is ready for use.

<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">rustfortimcp</h1>

<p align="center">a mechub project — planned enterprise MCP server for Fortinet FortiGate — curated tools, scoped access, audited change control</p>

> **Unofficial / community project.** This is an independent community project and does not claim affiliation with or endorsement by Fortinet, Inc. Product names and trademarks are used only to identify the systems with which the software interoperates.

---

`rustfortimcp` will be the Fortinet member of the mechub MCP server family: a
curated, scoped, audited MCP surface over FortiOS (and later FortiManager),
built **mecmcp-native** on [`mecmcp`](https://github.com/mechubsec/mecmcp)
like [`rustjunosmcp`](https://github.com/mechubsec/rustjunosmcp) and
[`rustpanosmcp`](https://github.com/mechubsec/rustpanosmcp).

## Status

**Planned — on hold until a FortiGate lab device is available.** No code yet.

- **Phase 1:** FortiOS REST v2 (`/api/v2/cmdb`, `/api/v2/monitor`) with API
  tokens only. Reads for system status, policies, address and service objects,
  routes and sessions; writes limited to firewall policy and address objects
  through mecmcp change sets (plan, digest, human approval, apply).
- **Phase 2:** FortiManager JSON-RPC — ADOMs, policy packages,
  install-to-device.

Design and scope: [mecmcp#423](https://github.com/mechubsec/mecmcp/issues/423).

## Install with your agent

> Nothing to install yet: there is no code and no release, and the guide below
> stops when it finds none. It is here so it ships with the first release.

Paste this into Claude Code, Codex, Hermes or another coding agent. It follows
[guides/agent-install.md](guides/agent-install.md) from the latest release tag
(or, with no release, a user-approved commit built from source), verifies what
it can, and asks before it runs anything:

```text
Install rustfortimcp from https://github.com/mechubsec/rustfortimcp by following guides/agent-install.md in its latest release tag. Verify the release before installing, ask me where to run it, which FortiGate firewalls it can reach and what access it gets, and show me every command before you run it.
```

The agent never needs a secret in chat: you write the inventory and the
FortiOS API-token files yourself.

## Redaction

When implemented, this server **must** route all device and API output, including error text, through [`mecmcp-redact`](https://github.com/mechubsec/mecmcp/tree/main/crates/mecmcp-redact) via `redact_json_value_with_profile`, using a FortiOS `Profile` hook declared in this crate. The generic value-shape scan already catches `ENC`-prefixed ciphertext, PEM material and password hashes. The FortiOS profile adds wholesale withholding for vendor-rendered bodies and any key exemptions. No tool may return raw device config or API payloads.

Redaction must be applied at the boundary between the vendor read API and the tool result, not in the tool logic itself.

See [`mecmcp-redact`](https://github.com/mechubsec/mecmcp/tree/main/crates/mecmcp-redact) for the complete redaction policy, denylist, and value-shape catch-alls.

---

## License

Licensed under [MIT](LICENSE).
