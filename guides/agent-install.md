# Agent-guided install

[Back to the README](../README.md)

These are instructions for an AI agent installing rustfortimcp from
https://github.com/mechubsec/rustfortimcp on a user's behalf. Follow the steps
in order and stop for the user's answer where a step says so. Show every command
before you run it.

> **Status gate.** v0.0.1 is an **experimental, source-only release that has
> never run against a real FortiGate**. Tell the user this and get their
> agreement before you go on. Step 2 reads the real state at run time.

## Rules that always apply

- **Never print, log or paste a token, API key, password or private key**, in
  chat or in a command line. Refer to secret files by path. Never ask the user
  to paste a secret into the chat; the user writes secret files themselves.
- Credential and token files must be mode `0600`. If one is wider, stop and
  tell the user. Do not continue until it is fixed.
- Keep secrets out of the client's MCP config. Use a file path or an
  environment-variable reference instead.
- Never use `main`, `:latest` or any unpinned tag or branch. Never pipe `curl`
  into a shell.
- Stop on any failed check and tell the user. Do not work around it.
- Test only against FortiGates the user names. Never run writes or
  `--lab-mode` against production.

## Project facts

Check these against the release's own README and files, and report any
difference to the user.

| | |
|---|---|
| Repository | `mechubsec/rustfortimcp` |
| Release tag format | `vX.Y.Z` |
| Release assets and image names | none in v0.0.1: source only |
| Signing | none in v0.0.1 |
| Endpoint and port | `127.0.0.1:30030`, path `/mcp` (HTTP); stdio is the default |
| Config and token paths, service user | no packaged service; [the reference](../docs/reference.md#running-the-server) uses `/etc/rustfortimcp/` |
| Scope | Read-only: FortiOS REST v2 with API tokens. No write tools exist; writes and FortiManager are plans |
| FortiGate credentials | A FortiOS REST API token per device, from the user's own admin profile. Never in chat |

## 1. Detect your environment

Tell the user which agent you are (Claude Code, Codex, Hermes or other), the
host OS, and where the agent's MCP config lives. Check which of `gh`,
`git`, `curl`, `sha256sum` and `cargo` are present. If you cannot run
shell commands, say so and print the commands for the user to run instead.

## 2. Pin the latest release

Resolve the newest release tag at run time. Do not use a version from memory or
from this file:

```sh
# `release list` also shows a release marked as a pre-release.
tag=$(gh release list --repo mechubsec/rustfortimcp --limit 1 --json tagName --jq '.[0].tagName' 2>/dev/null)
# without gh:
# git ls-remote --tags --refs https://github.com/mechubsec/rustfortimcp.git 'v*' \
#   | sed 's#.*refs/tags/##' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1
echo "${tag:-no release}"
```

**If there is no release, stop and tell the user.**

**If the release has no assets** (v0.0.1), build its tag from source:

```sh
git clone --branch "$tag" --depth 1 https://github.com/mechubsec/rustfortimcp.git && cd rustfortimcp
git log -1 --show-signature          # report whether the commit is signed and by whom
cargo build --release --locked       # uses rust-toolchain.toml
sha256sum target/release/rustfortimcp
```

Report the tag, commit, whether it is signed, and the binary's sha256. A source
build carries no release signature, so say that plainly: the user is trusting
the tag, not a signed artifact.

**If a later release has assets,** stop: this guide does not yet say how to
verify them. Use the guide at that release's own tag.

## 3. Security review, reported before anything is installed

Read, without running anything, and report:

- Any install script or packaging the release or repo ships (`packaging/`,
  `install.sh`, systemd units): what users, directories, units and listening
  ports it creates, and whether it makes network calls.
- The redaction section of `docs/reference.md` and any
  `THREAT_MODEL`/`SECURITY` document. That section commits to routing all device and API output through `mecmcp-redact`;
  check that the shipped tool surface says the same and report any gap.
- The token scope you intend to mint (see step 4).

If any check fails or anything looks wrong, stop and tell the user. Do not
install.

## 4. Ask the user

Ask once, with a recommended default for each:

1. **Deployment.**
   - *Local stdio* for one user: no token, no listening port. Stdio carries no
     caller context, so token scopes do not apply to it; the launcher can use
     every device in the inventory.
   - *HTTP service*, run by the user (v0.0.1 has no packaging).

   Recommend HTTP with a read-only token when the user wants the server limited
   to read-only tools, because only HTTP can enforce that.
2. **Where to run it**, and the install paths.
3. **Which FortiGate firewalls to add**: name and management address, and
   where each REST API token comes from. The user creates a dedicated
   read-only FortiOS admin profile and REST API admin on the device and writes
   the token to a `0600` file themselves; you never see it. State each
   device's TLS trust back to the user; do not disable certificate
   verification.
4. **Access.** Name the devices and tools the token needs (`--devices`,
   `--tools`). Every tool is read-only.

Safety defaults you must keep and state to the user:

- The server has no write tools. The FortiOS REST API token should still use a
  read-only admin profile.
- Never make a configuration change as part of the install.

## 5. Confirm

Show every command and every file you will write, with secrets as placeholders
(`<token>`, `<fortios-api-token>`), and wait for the user's approval. Then check
the modes of the files the user wrote (`stat -c '%a %n'`); the inventory, every
API-token file and `tokens.json` must be `600`.

## 6. Install and register

Copy the binary to a user-owned path
with mode 0755. Check the flags with `--help` before
registering. Mint the token with the server's own `token add`, redirecting
stdout to a `0600` file (`umask 077`) so the secret never enters your context;
do not read that file, and tell the user its path. The user copies the secret
into their client's secret store or an environment variable.

Register with the client, using an environment-variable reference for the
token (the user exports `FORTIMCP_TOKEN`; you never write its value):

- Claude Code: `.mcp.json` or `claude mcp add`, with `"type": "http"`, the
  server's `/mcp` URL and
  `"headers": {"Authorization": "Bearer ${FORTIMCP_TOKEN}"}`.
- Codex: `~/.codex/config.toml`, section `[mcp_servers.fortigate]`, with `url`
  and `bearer_token_env_var = "FORTIMCP_TOKEN"`. Do not set
  `default_tools_approval_mode = "approve"` unless the user asks.
- Stdio clients: a `command` of the binary path with the arguments the user
  approved.

Restart or reload the client. Keep any HTTP listener on a loopback address; for
remote clients use TLS or an SSH tunnel, never `--allow-no-auth`.

## 7. Verify and report

- Call `list_devices`, then `get_fortios_system_status` against **one**
  FortiGate the user named. The endpoint paths are untested on real devices, so
  report any error as it is.
- Without a client yet, send an unauthenticated `POST` to the `/mcp` URL with
  `curl -s -o /dev/null -w '%{http_code}\n' -X POST <url> -H 'content-type:
  application/json' -d '{}'`. The sibling servers print `401` (up, rejecting
  unauthenticated callers); `000` means nothing is listening and `421` means
  the allowed-host list is wrong.
- Re-check that the inventory, every API-token file and `tokens.json` are mode
  `600`.
- Report what was installed and where, the tag, commit and binary sha256, and that it
  is unsigned,
  the token's name and scope, the safety mode, and how to uninstall: stop and
  remove the server and its state, delete the client config
  entry and the binary. Tell the user the FortiOS REST API admin they created
  is theirs to revoke.

Never use production firewalls, real customer configs or real credentials to
test the install.
