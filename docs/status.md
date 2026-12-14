# Status

One page for what is live, what is a preview and what is gated. It records state
and links to the owner of each fact; it does not replace
[release gates](./security/release-gates.md) (the go/no-go contract) or the
[runbooks](./operations/runbooks.md). Recheck live state before relying on a row:
this page is a record of the repository at the commit you are reading, not a
live probe.

**Nothing here is generally available.** Do not store production credentials in
sync, the dashboard or remote MCP. Where a row says "live" or "on in production", that is an
owner decision taken before the gate passed, not a review sign-off
([owner waivers](./security/release-gates.md#owner-waivers)); the owner's review is
not an independent third-party review.

## Surfaces

| Surface | State | Who can reach it | Gate |
|---|---|---|---|
| Local vault (`ak secrets`, no sync) | Available in the released CLI. Works offline; with sync off it makes zero network requests. | Anyone with the CLI | None of this repository's gates; owned by [bestagentkits/agentkit](https://github.com/bestagentkits/agentkit) |
| Sync (`ak secrets sync`, Worker sync API) | **Preview.** The Worker is live in production (`VAULT_SYNC_ENABLED=true`). The CLI commands are hidden and unsupported in the released `ak` 3.0.0 ([agentkit#2626](https://github.com/bestagentkits/agentkit/issues/2626)); removal and recovery need `v3.0.0-beta.31` or later. | A logged-in user who runs the hidden commands | [Release gates](./security/release-gates.md), issue [#8](https://github.com/bestagentkits/ak-vault/issues/8). Open: red-team scenario 13 follow-ups and the other items listed there. |
| Browser dashboard (`/app`) | **Pre-release.** On in production since 2026-11-01 by owner decision, before its gate ([#203](https://github.com/bestagentkits/ak-vault/issues/203)). The browser is an enrolled device and decrypts with its own keys. | A vault owner who enrolls the browser as a device | [Remote access gates](./security/release-gates.md#remote-access-gates), issue [#101](https://github.com/bestagentkits/ak-vault/issues/101) |
| Remote MCP (`/mcp`) and device relay | **Pre-release.** Same flag and decision as the dashboard. Reads and `run` need an online device whose `ak` has relay support; it ships hidden, under the same `ak secrets sync` commands as the sync row, in `v3.0.0-beta.36` and later (including `v3.0.0`), and is unsupported. With no device online, a set or delete is sealed and queued only when an owner device has published the seal key (see the [guide](../worker/public/guide/index.md)). | An authorized MCP client of an enrolled account | Same as the dashboard |
| Device-sealed input requests (`/input`) | **Pre-release.** On in production on top of remote access ([ADR 0004](./adr/0004-device-sealed-input-requests.md)). | The requesting account, recorded device only | No release-gate item covers input requests yet; they are on in production under the same decision as the dashboard |
| Sandbox secret leases (`…/leases`) | **Pre-release.** On in staging and production since 2026-12-01 on top of remote access ([ADR 0007](./adr/0007-sandbox-secret-leases.md), accepted 2026-11-26). | A sandbox holding an ephemeral key, approved by a vault member | No release-gate item covers leases yet; enabled by owner decision on [#8](https://github.com/bestagentkits/ak-vault/issues/8) |
| Recovery kit email backup | Design accepted ([ADR 0005](./adr/0005-client-encrypted-recovery-kit-email-backup.md)). This repository's half is done: the file format ([spec §3.12](./protocol/v1/spec.md#312-recovery-kit-backup-client-encrypted-email-backup)), TypeScript and Go implementations and `kit-backup.json` vectors; no Worker route. The CLI ([agentkit#2921](https://github.com/bestagentkits/agentkit/issues/2921)) and mail delivery ([ak-web#742](https://github.com/bestagentkits/ak-web/issues/742)) are open. | Not available | Gate items [proposed](./security/release-gates.md#recovery-kit-email-backup-gates-proposed), pending the owner's decision |
| Member invitations | Design accepted 2026-12-14 ([ADR 0003](./adr/0003-owner-signed-member-invitations.md)). The protocol half is specified with vectors in TypeScript and Go ([spec §3.15](./protocol/v1/spec.md#315-member-invitations)); the Worker routes ([#128](https://github.com/bestagentkits/ak-vault/issues/128)) and the dashboard's read-only list ([#137](https://github.com/bestagentkits/ak-vault/issues/137)) are behind `VAULT_INVITATIONS_ENABLED`; no CLI command exists yet ([agentkit#2730](https://github.com/bestagentkits/agentkit/issues/2730)). | Not available | None |

The flags that switch each surface are owned by `worker/wrangler.jsonc`,
`worker/src/env.ts` and the [remote access runbook](./operations/runbooks.md#remote-access);
read them, not this table, to learn what a given deploy serves. Sync can be turned
off with the [kill switch](./operations/runbooks.md#emergency-kill-switch); remote
access can be turned off on its own with
[remote access off](./operations/runbooks.md#remote-access-off).

## Remote MCP plaintext boundary

The zero-knowledge claim covers sync: the server stores ciphertext, wrapped keys and the
metadata listed in [data classification](./security/data-classification.md), and holds no key that opens them. **It does not cover remote MCP in transit.**
Remote MCP is a hosted endpoint, so TLS ends at the Worker and plaintext passes
through Worker memory during a call
([ADR 0002](./adr/0002-browser-device-relay-and-remote-mcp.md) D7):

| Plaintext in Worker memory | For how long |
|---|---|
| MCP tool arguments, including the value a set sends | Until the Worker seals it or relays it to your device |
| The name and purpose of a `secrets_prepare_write` or `secrets_request_input` request | Until the Worker seals them or relays them to the issuing device |
| Names, metadata and redacted `run` output a device returns | On their way to the AI tool |

The complete inventory is owned by
[data classification](./security/data-classification.md); if it differs from this
table, it wins.

What holds regardless: the Worker holds no vault key; it never logs, stores or
puts this plaintext in an error ([data classification](./security/data-classification.md));
no tool returns a stored secret value. What does not: `run` output is redacted literally, so a command that prints a value encoded, split or in part still sends it to the AI tool; an MCP client does not verify
device signatures, so it trusts the Worker for what a result says, and a Worker
compromise during a call could read the values above. Do not describe remote MCP as
end-to-end or zero-knowledge in transit. For a secret an AI must not see, use
`secrets_prepare_write` and type the value in an enrolled browser, never in chat.
The attack analysis is in the [threat model](./security/threat-model.md).

## Releases

This repository publishes Go module tags (`go/v*`); the CLI that users run is
released from [bestagentkits/agentkit](https://github.com/bestagentkits/agentkit).
The [Release Go module](../.github/workflows/release-go.yml) workflow publishes a
GitHub release for each `go/vX.Y.Z` tag whose commit is on `main`: pushing a tag
releases it, and a manual run releases one named tag or, with no tag given, every
`go/vX.Y.Z` tag that has none (tags pushed before the workflow existed are released
that way). GitHub starts no run for a push of more than three tags at once or for a
tag created with the workflow token, so if a pushed tag got no release, run the
workflow manually. Each release is a
pre-release while sync is not GA, links this page and lists the commits under
`go/` since the previous tag. Agent sessions cannot create releases themselves
([#220](https://github.com/bestagentkits/ak-vault/issues/220)); they push the tag
and the workflow does the rest. Check the repository's releases page for which
tags have one.

## Keeping this page true

Change this page in the same pull request that changes a row: a flag flipped in
`worker/wrangler.jsonc`, a gate ticked in release gates, an `ak` release that
exposes or hides a command. When it disagrees with those owners, they win and this
page is the bug. The landing page, `llms.txt` and the README link here instead of
restating the table.
