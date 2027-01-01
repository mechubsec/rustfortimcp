<p align="center"><img src="docs/assets/mechub-mark.svg" width="64" alt="mechub mark"></p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/core-axiom.svg">
    <img src="docs/assets/core-axiom-light.svg" width="604" alt="Core axiom: Deterministic decides. The model explains. A human approves.">
  </picture>
</p>

<h1 align="center">rustfortimcp</h1>

<p align="center">
  <a href="CHANGELOG.md"><img alt="rustfortimcp version" src="https://img.shields.io/badge/rustfortimcp-v0.0.1_experimental-BA3909"></a>
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-393834.svg"></a>
</p>

An MCP server for Fortinet FortiGate firewalls (FortiManager later), built on [mecmcp](https://github.com/mechubsec/mecmcp). It is read-only: system status, firewall policies, address and service objects, routes and sessions. **v0.0.1 is an experimental, source-only release that has never run against a real FortiGate**, only against mocked responses. Its status is in the [server list](https://github.com/mechubsec/mecmcp/blob/main/docs/reference.md#servers-built-on-mecmcp).

## How to install

### Manual

There are no binaries or images, so build the release tag from source with Rust 1.89 or newer and a C compiler:

```sh
git clone --branch v0.0.1 https://github.com/mechubsec/rustfortimcp.git
cd rustfortimcp
cargo build --release --locked
```

The binary is `target/release/rustfortimcp`.

### With an AI agent

Paste the prompt from the [reference](docs/reference.md#agent-guided-install) into your coding agent; it follows the [agent install guide](guides/agent-install.md).

## How to use

Write a device file and a token, then point your MCP client at the server. The [reference](docs/reference.md#running-the-server) has the steps, the tools and the redaction design. Expect to find mistakes in endpoint paths or redaction until someone has run it against a real device.

## Security

Report vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/mechubsec/rustfortimcp/security/advisories/new), not in a public issue; see the [security policy](https://github.com/mechubsec/.github/blob/main/SECURITY.md).

## Version history

Versions and the features added in each one are in [CHANGELOG.md](CHANGELOG.md).

---

> **Unofficial / community project.** This is an independent project. It is not affiliated with, endorsed by, sponsored by or supported by Fortinet. Product names and trademarks belong to their owners and are used only to say what this software works with. For product support and licensing, contact the vendor.

<p align="center"><sub>a mechub project · <a href="https://github.com/mechubsec">github.com/mechubsec</a></sub></p>
