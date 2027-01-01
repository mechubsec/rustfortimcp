# rustfortimcp reference

[Back to the README](../README.md)

The server is read-only. Writes and FortiManager are still plans.

## Tools

| Tool | Reads (`/api/v2/...`) |
|---|---|
| `list_devices` | the device file; only names the token may read |
| `get_fortios_system_status` | `monitor/system/status` |
| `list_fortios_firewall_policies` | `cmdb/firewall/policy`, all or by `policy_id` |
| `list_fortios_address_objects` | `cmdb/firewall/address` or `addrgrp` (`kind`) |
| `list_fortios_service_objects` | `cmdb/firewall.service/custom` or `group` (`kind`) |
| `list_fortios_routes` | `monitor/router/ipv4` or `ipv6` (`family`) |
| `list_fortios_sessions` | `monitor/firewall/session`, IPv4, filtered, at most 1000 |
| `get_fortios_feed_status` | `cmdb/system/external-resource`, then `monitor/system/external-resource/entry-list` per [mecfeedmcp feed](#mecfeedmcp-feed-status) |

Limits:

- A result over 512 KiB is refused, and there is no paging yet, so a very large
  table cannot be listed.
- An object whose name holds `/`, `\`, `?` or `#` cannot be read by name; list
  the table instead.

## mecfeedmcp feed status

`get_fortios_feed_status` reports whether a FortiGate subscribes to a
[`mecfeedmcp`](https://github.com/mechubsec/mecfeedmcp) feed: an external threat
feed whose URL path is `/feeds/fortigate-threat-feed/address`, `prefix` or
`domain`. **It is untested on a real FortiGate**, only against a mock.

For each such feed it returns the name, kind, URL (without user name, password,
query or fragment), type, whether it is enabled, refresh rate, and from the
status read: file status, last content update, last connection attempt (both as
FortiOS sends them), entry count, invalid entry count and overflow. A value the
device does not send is `null`. If the status read is refused, the feed carries
`status_error`.

Not available: the feed's ETag, its version and the text of a fetch error. No
FortiOS field for them is known, so look at `resource_file_status` and the times.
The status reply's shape comes from third-party clients, not Fortinet
documentation. Only feeds the device's `vdom` can read are listed.

### Subscribing a FortiGate (once, by hand)

This server has no change-set flow yet and no write tool, so an administrator
applies this on the FortiGate. It has not been run on a device.

First import the CA that signed the feed server's certificate, and give the
FortiGate a client name and password from `mecfeed-serve`'s client list. Its
address must be in `mecfeed-serve`'s `--allow-cidr`. Then, for each kind wanted
(`type address` for `address` and `prefix`, `type domain` for `domain`):

```
config system external-resource
    edit "mecfeed-address"
        set type address
        set resource "https://feeds.example.net:<port>/feeds/fortigate-threat-feed/address"
        set username "<client name>"
        set password <client password>
        set server-identity-check full
        set refresh-rate 5
    next
end
```

The feed blocks nothing until a policy or profile uses it.

## Running the server

Create a REST API administrator on the FortiGate with a read-only profile, and
put its token in a file only the server's user can read (mode `0600`). Then
write `devices.json`, also mode `0600`:

```json
{
  "version": 1,
  "devices": {
    "fw1": {
      "endpoint": "https://fw1.example.net",
      "api_token_file": "/etc/rustfortimcp/fw1.token",
      "vdom": "root",
      "ca_pem_path": "/etc/rustfortimcp/fw1-ca.pem"
    }
  }
}
```

`api_token_env` can replace `api_token_file`. `vdom` and `ca_pem_path` are
optional. Certificates are always verified: for a self-signed or private CA
certificate, give `ca_pem_path`.

Over stdio (the default) there is no listener and no bearer token; whoever
starts the process may read every device in the file:

```sh
rustfortimcp -f /etc/rustfortimcp/devices.json
```

Over HTTP a token file is always required. Mint a token limited to the devices
and tools it needs (the secret is printed once), then start the server:

```sh
rustfortimcp token add --tokens-file /etc/rustfortimcp/tokens.json --name reader \
  --devices fw1 --tools list_devices,get_fortios_system_status
rustfortimcp -t streamable-http -f /etc/rustfortimcp/devices.json \
  --tokens-file /etc/rustfortimcp/tokens.json
```

It listens on `127.0.0.1:30030` at `/mcp`. Another address needs
`--allowed-host`, `--allowed-origin` and `--tls-cert` with `--tls-key` (or
`--allow-insecure-bind`, which sends tokens in clear text). `--allow-no-auth` is
refused. SIGHUP reloads the device file, tokens and TLS certificate.

Every tool call writes an audit record; `--audit-log-file` also appends them to
a file.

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

There is no release, and [the guide](../guides/agent-install.md)
stops when it finds none. It is here so it ships with the first release.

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
