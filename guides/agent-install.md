# Agent-guided install

[Back to the README](../README.md)

These are instructions for an AI agent installing rustfortimcp from
https://github.com/mechubsec/rustfortimcp on a user's behalf. Follow the steps
in order and stop for the user's answer where a step says so. Show every command
before you run it.

> **Status gate.** rustfortimcp has no working server and no release yet, and
> nothing in it has been tested on a real FortiGate, so there is nothing to
> install. This guide is the shape the install will take; it is written ahead of
> the code so it ships with the first release. Step 2 reads the real state at
> run time. If the repository has no release, **stop and tell the user**. Do not
> build the scaffold from `main`, and do not invent steps for code that does not
> exist.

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

Nothing below can be read from a release yet. When a release exists, replace
each "not yet determined" from the release's own README, `packaging/` and
workflows, and report any difference from the plan to the user.

| | |
|---|---|
| Repository | `mechubsec/rustfortimcp` |
| Release tag format | `vX.Y.Z` (expected, like the sibling servers) |
| Release assets and image names | not yet determined; read the release's asset list and `.github/workflows/` |
| Signing workflow and OIDC issuer | expected to be mecmcp's reusable workflows with issuer `https://token.actions.githubusercontent.com`, as in the sibling servers; read the release workflow to get the exact identity and trigger |
| Endpoint, port, config and token paths, service user | not yet determined |
| Planned scope | Phase 1: FortiOS REST v2 (`/api/v2/cmdb`, `/api/v2/monitor`) with API tokens only; reads, plus writes to firewall policy and address objects through change sets. Phase 2: FortiManager JSON-RPC |
| FortiGate credentials | A FortiOS REST API token per device, from the user's own admin profile. Never in chat |

## 1. Detect your environment

Tell the user which agent you are (Claude Code, Codex, Hermes or other), the
host OS, and where the agent's MCP config lives. Check which of `gh`, `cosign`,
`git`, `curl`, `sha256sum`, `cargo` and `docker` are present. If you cannot run
shell commands, say so and print the commands for the user to run instead.

## 2. Pin the latest release, or build from source

Resolve the newest release tag at run time. Do not use a version from memory or
from this file:

```sh
tag=$(gh release view --repo mechubsec/rustfortimcp --json tagName --jq .tagName 2>/dev/null)
# without gh:
# git ls-remote --tags --refs https://github.com/mechubsec/rustfortimcp.git 'v*' \
#   | sed 's#.*refs/tags/##' | grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' | sort -V | tail -1
echo "${tag:-no release}"
```

**If there is a release,** download only that tag's assets into a new, empty
directory and verify the checksum and the cosign signature with the identity
the release's own workflow produces (the sibling servers use
`cosign verify-blob --certificate-identity-regexp
'^https://github\.com/mechubsec/mecmcp/\.github/workflows/reusable-sign-release-tarball\.yml@'
--certificate-oidc-issuer https://token.actions.githubusercontent.com
--certificate-github-workflow-repository mechubsec/rustfortimcp
--certificate-github-workflow-trigger release
--certificate-github-workflow-ref "refs/tags/$tag" --bundle <asset>.cosign.bundle <asset>`).
Confirm against `.github/workflows/` at that tag before using it. Both the
checksum and the signature must pass. For Docker, resolve the image digest for
that version, `cosign verify` it, and run it by digest. If `cosign` or `docker`
reports `DENIED` for a public image, a stale registry login is the usual cause:
run `docker logout ghcr.io` or point `DOCKER_CONFIG` at an empty directory.

**If there is no release,** the only supported path is a source build, and only
once the repository has a working server. Check, then stop if the README says
there is none (a scaffold with a `Cargo.toml` is not a server):

```sh
git clone https://github.com/mechubsec/rustfortimcp.git && cd rustfortimcp
grep -q 'no working server' README.md && echo "no working server yet: stop"
```

Ask the user which commit to build and confirm they have reviewed it; never
build `main` as it moves. Check out that exact commit and build locked, with
the toolchain the repo pins:

```sh
git checkout --detach <commit-the-user-approved>
git log -1 --show-signature          # report whether the commit is signed and by whom
cargo build --release --locked       # uses rust-toolchain.toml if present
sha256sum target/release/rustfortimcp
```

Report the commit, whether it is signed, and the binary's sha256 to the user.
A source build carries no release signature, so say that plainly: the user is
trusting the commit they approved, not a signed release.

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
   - *HTTP service* (as the first release packages it: LXC, Docker, or both).

   Recommend HTTP with a read-only token when the user wants the server limited
   to read-only tools, because only HTTP can enforce that.
2. **Where to run it**, and the install paths or container host.
3. **Which FortiGate firewalls to add**: name and management address, and
   where each REST API token comes from. The user creates a dedicated
   read-only FortiOS admin profile and REST API admin on the device and writes
   the token to a `0600` file themselves; you never see it. State each
   device's TLS trust back to the user; do not disable certificate
   verification.
4. **Access.** Start with a read-only token (`--tools '*'` is read-only in the
   sibling servers; confirm against `--help` in this one). Name write tools
   explicitly only if the user asks. Never enable `--lab-mode` against
   production firewalls.

Safety defaults you must keep and state to the user:

- Writes go through change sets: plan, digest, human approval, apply. Do not
  pass `--lab-mode` or any flag that waives approval or allows direct commits.
- Never make a configuration change as part of the install.

## 5. Confirm

Show every command and every file you will write, with secrets as placeholders
(`<token>`, `<fortios-api-token>`), and wait for the user's approval. Then check
the modes of the files the user wrote (`stat -c '%a %n'`); the inventory, every
API-token file and `tokens.json` must be `600`.

## 6. Install and register

Run the user-approved path from the release's own documentation: its installer
or container run, or, for a source build, copy the binary to a user-owned path
with mode 0755 and run it over stdio. Check the flags with `--help` before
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

- Call the server's status or device-list tool, then one read-only tool such as
  system status against **one** FortiGate the user named.
- Without a client yet, send an unauthenticated `POST` to the `/mcp` URL with
  `curl -s -o /dev/null -w '%{http_code}\n' -X POST <url> -H 'content-type:
  application/json' -d '{}'`. The sibling servers print `401` (up, rejecting
  unauthenticated callers); `000` means nothing is listening and `421` means
  the allowed-host list is wrong.
- Re-check that the inventory, every API-token file and `tokens.json` are mode
  `600`.
- Report what was installed and where, the version and digest or checksum (or
  the commit and binary sha256 for a source build, and that it is unsigned),
  the token's name and scope, the safety mode, and how to uninstall: stop and
  remove the service or container and its state, delete the client config
  entry and the binary. Tell the user the FortiOS REST API admin they created
  is theirs to revoke.

Never use production firewalls, real customer configs or real credentials to
test the install.
