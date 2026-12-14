# ak-vault review playbook

Judgment a linter cannot make. Inline safety rules are in [AGENTS.md](./AGENTS.md);
rationale in [ADR 0001](./docs/adr/0001-opt-in-zero-knowledge-sync.md); wire
contract in the [spec](./docs/protocol/v1/spec.md); attacks and their tests in the
[threat model](./docs/security/threat-model.md).

## Product philosophy

- **Local-first.** The local vault is the product; sync is an accessory. Sync-off
  makes no network calls, and `resolve` never waits on the network.
- **Zero-knowledge by construction.** The server stores ciphertext and the metadata
  listed in [data classification](./docs/security/data-classification.md), nothing
  more. No code path may store, log or decrypt plaintext on the server. The only
  plaintext the Worker may handle is the remote-access transit in
  [ADR 0002](./docs/adr/0002-browser-device-relay-and-remote-mcp.md) D7: an MCP `set`
  value until it is sealed or relayed, a write request's name and purpose until they
  are sealed (D8), an input request's name and purpose on their way to the issuing
  device ([ADR 0004](./docs/adr/0004-device-sealed-input-requests.md); the typed value
  crosses only sealed to that device), and relayed metadata results on their way to the MCP client, held
  in memory only and never logged, stored or put in an error.
- **Honest guarantees.** State limitations as plainly as guarantees: vault-wide
  key, no clawback, withheld updates, plaintext released to `run`.
- **Fail closed.** Unknown, malformed, unverifiable or unavailable means refuse.
- **Least privilege.** Separate vaults for separate trust; reader and machine
  identities cannot write (a machine may only append its own audit entries, spec §7);
  scope never crosses vaults.
- **Opt-in.** Nothing turns sync on implicitly.
- **No claims without proof.** Every guarantee in docs has a vector or a test.
- **Boring, audited crypto.** Spec-listed primitives from audited libraries only.

## Hard rejection criteria

| Reject when | Safe alternative |
|---|---|
| A plaintext value, secret name, token, proof or key reaches a log, metric, trace, error message, fixture or dump | Log route, status, stable code, opaque IDs and sizes only |
| Any last-writer-wins or silent overwrite path | CAS on `base_revision`; `409` with a preserved branch |
| Custom or hand-rolled cryptography, or a primitive outside the spec | Spec primitives from `@noble/*` or Go `crypto`/`x/crypto` |
| A new endpoint without token, proof, live revocation and membership checks | Route through the shared auth path; only `/healthz`, `/v1/meta` and static assets are public; the ak-web revocation webhook and the operator restore route (404 unless its secret is set) are HMAC-authenticated. Standalone issuer mode ([ADR 0008](./docs/adr/0008-self-hosted-vault.md)), 404 unless `VAULT_ISSUER_MODE` is exactly `standalone`: `GET /.well-known/jwks.json` is public (public key halves only); `POST /v1/issuer/bootstrap` (404 unless `VAULT_BOOTSTRAP_SECRET` is set) needs an HMAC under that one-time secret and the enrolled key's signature, single use; `POST /v1/issuer/enrolments` and `…/revocations` need the signature of an active `human` issuer key named in the document (revocation cascades to every key the revoked key enrolled); `POST /v1/issuer/keys` needs an `issuer_list` request signed by an active `human` issuer key and answers only key metadata; `POST /v1/issuer/token` needs the key's signature and an active enrolment and mints only 120 s tokens; none adds a vault member, and the vault routes keep the full shared pipeline. Standalone verification accepts only the deployment's own keys and the `owner_key`/`machine` kinds; an external-issuer deployment refuses `owner_key`; only an `owner_key` token with `recovery_identity: true` (the bootstrap-enrolled key) may take the recovery-identity path. Remote access ([ADR 0002](./docs/adr/0002-browser-device-relay-and-remote-mcp.md)) adds exactly these: `/app` (static assets) and `/.well-known/oauth-protected-resource/mcp` (public metadata) are public; `/mcp` verifies the MCP token, live revocation by `sid` and vault membership, without a device proof; `/v1/relay`, lookup, seal-key and sealed-queue routes run the full shared pipeline; `GET`/`POST /v1/vaults/:vid/write-requests/:rid[/close]` and the item PUT with `?write_request=` run it and also require a `browser` session of the requesting account, the request ID alone authorizing nothing. Device-sealed input requests ([ADR 0004](./docs/adr/0004-device-sealed-input-requests.md)), 404 unless `VAULT_INPUT_REQUESTS_ENABLED` is also set: `GET /input` is a public redirect to `/app/` (no token, no body, no fragment reaches it); `GET`/`POST /v1/vaults/:vid/input-requests/:rid` verify an `input` session token (audience `<origin>/input`, no device key or proof), live revocation by `sid`, and that the request belongs to the token's account; the item PUT with `?input_request=` runs the full shared pipeline and also requires the recorded device and account; the Worker never stores the sealed value. Access approvals ([ADR 0006](./docs/adr/0006-remote-access-approvals.md)): `GET`/`POST /v1/vaults/:vid/approval-requests[/:rid[/decision|/cancel]]` run the full shared pipeline, serve only the token account's rows, accept a request only from its own signing device and a decision only from a human `owner`/`editor` device other than the requester, verify both signatures against current membership and accept one decision per request; the Worker never sees a secret name or value. Sandbox leases ([ADR 0007](./docs/adr/0007-sandbox-secret-leases.md)), 404 unless `VAULT_LEASES_ENABLED` is also set: `GET …/leases/seal-key`, `POST …/leases`, `GET …/leases/:lid/status` and `POST …/leases/:lid/fetch` admit the lease identity only (an `api_key_device` or `email_otp` token of an `owner`/`editor` member account whose `did` is kid(`AKV-Device-Key`) of a key that is no current or removed device, proof under that key, live revocation lookup always, per-account budget; status and fetch serve only the requesting key); `GET …/leases[/:lid]`, `POST …/leases/:lid/grant` and `…/revoke` run the full shared pipeline for a human `owner`/`editor` device of the same account, a grant only from the device whose `sign_pub` is its `approver_key`, one grant per lease, an allow released once; the Worker never sees a reference or valueRemote access ([ADR 0002](./docs/adr/0002-browser-device-relay-and-remote-mcp.md)) adds exactly these: `/app` (static assets) and `/.well-known/oauth-protected-resource/mcp` (public metadata) are public; `/mcp` verifies the MCP token, live revocation by `sid` and vault membership, without a device proof; `/v1/relay`, lookup, seal-key and sealed-queue routes run the full shared pipeline; `GET`/`POST /v1/vaults/:vid/write-requests/:rid[/close]` and the item PUT with `?write_request=` run it and also require a `browser` session of the requesting account, the request ID alone authorizing nothing. Device-sealed input requests ([ADR 0004](./docs/adr/0004-device-sealed-input-requests.md)), 404 unless `VAULT_INPUT_REQUESTS_ENABLED` is also set: `GET /input` is a public redirect to `/app/` (no token, no body, no fragment reaches it); `GET`/`POST /v1/vaults/:vid/input-requests/:rid` verify an `input` session token (audience `<origin>/input`, no device key or proof), live revocation by `sid`, and that the request belongs to the token's account; the item PUT with `?input_request=` runs the full shared pipeline and also requires the recorded device and account; the Worker never stores the sealed value. Access approvals ([ADR 0006](./docs/adr/0006-remote-access-approvals.md)): `GET`/`POST /v1/vaults/:vid/approval-requests[/:rid[/decision|/cancel]]` run the full shared pipeline, serve only the token account's rows, accept a request only from its own signing device and a decision only from a human `owner`/`editor` device other than the requester, verify both signatures against current membership and accept one decision per request; the Worker never sees a secret name or value. Sandbox leases ([ADR 0007](./docs/adr/0007-sandbox-secret-leases.md)), 404 unless `VAULT_LEASES_ENABLED` is also set: `GET …/leases/seal-key`, `POST …/leases`, `GET …/leases/:lid/status` and `POST …/leases/:lid/fetch` admit the lease identity only (an `api_key_device` or `email_otp` token of an `owner`/`editor` member account whose `did` is kid(`AKV-Device-Key`) of a key that is no current or removed device, proof under that key, live revocation lookup always, per-account budget; status and fetch serve only the requesting key); `GET …/leases[/:lid]`, `POST …/leases/:lid/grant` and `…/revoke` run the full shared pipeline for a human `owner`/`editor` device of the same account, a grant only from the device whose `sign_pub` is its `approver_key`, one grant per lease, an allow released once; the Worker never sees a reference or value. Member invitations ([ADR 0003](./docs/adr/0003-owner-signed-member-invitations.md), [spec §9.10](./docs/protocol/v1/spec.md#910-invitation-routes)), 404 unless `VAULT_INVITATIONS_ENABLED` is set: `POST …/invitations`, `GET …/invitations[/:iid]`, `POST …/invitations/:iid/cancel` and `POST …/invitations/:iid/joins/:commit/offer` and `…/accept` run the full shared pipeline for a human `owner` device (a `browser` session list and read only; offer and accept from the inviting device only); `POST …/invitations/:iid/joins`, `POST …/joins/:commit/reveal` and `GET …/joins/:commit/offer` and `…/accept` admit the invitee identity only (an `email_otp` token whose `did` is kid(`AKV-Device-Key`) of a key that is no current or removed device, of an account that is not a member, proof under that key, live revocation lookup always, per-account budgets; a join only with the secret whose hash the invitation holds, the other three only for the caller's own join, the `invite_accept` read also for that join's device once added) and answer one uniform `403 forbidden` for every unknown, wrong, expired, void or foreign case; the Worker never stores the code or its secret |
| A doc or comment widens a guarantee without vectors or tests | Add the vector/test first, or narrow the claim |
| Synced policy, profile or metadata can create or widen a grant | Policy is a maximum intersected with local grants |
| Any server-side decryption, server-held vault key, or web decryption | Client-side crypto only. The one web exception ([ADR 0002](./docs/adr/0002-browser-device-relay-and-remote-mcp.md)): the dashboard at `/app` decrypts as an enrolled akv1 device with its own keys, from static assets under a strict CSP (`script-src 'self'`, SRI, no third-party code), with `browser` session-kind restrictions |
| Server can add a device, member or recipient | Owner-signed membership events only |
| A Worker route, log or store that receives a kit backup file, backup passphrase or plaintext kit | The backup file is a client-side format ([ADR 0005](./docs/adr/0005-client-encrypted-recovery-kit-email-backup.md) D1, [spec §3.12](./docs/protocol/v1/spec.md#312-recovery-kit-backup-client-encrypted-email-backup)): encrypt on the trusted device and deliver through the mail path outside the Worker; recovery uses the existing recovery routes only |
| Unknown version/algorithm accepted or silently downgraded | Closed sets; new identifier means new protocol version |
| Wire change without regenerated vectors and green Go **and** TS | Follow the spec-change procedure in AGENTS.md |
| A tombstone can be removed or bypassed | Keep tombstones for the vault's life |
| Audit history deleted or rewritten by the Worker on its own, or by any request but an owner prune | Only `POST /v1/vaults/:vid/audit-prune` ([spec §7](./docs/protocol/v1/spec.md#7-encrypted-audit-stream), [#37](https://github.com/bestagentkits/ak-vault/issues/37)): full shared pipeline, a human `owner` device in an `email_otp` or `api_key_device` session (`browser` and `machine` sessions refused), and a prune signed by the caller over its own stored audit checkpoint; entries below it only |
| Production config shares a key with ak-web's CLI signer or with staging | Separate secrets per environment |
| A rollback or incident step deletes users' local caches or vaults | Leave local state alone; local resolve is the safe state |

## Review checklist

**Protocol and crypto**

- [ ] Signing contexts and AAD objects match the spec exactly; AAD is rebuilt from
      authenticated context, never taken from the wire.
- [ ] Nonces come from a CSPRNG; only vectors inject fixed nonces.
- [ ] Canonical JSON and base64url rules enforced on decode, not only on encode.
- [ ] Rejection paths have vectors, not just success paths.

**Worker**

- [ ] Every mutation runs inside the vault's Durable Object, serialized.
- [ ] Token, proof, revocation and membership checks pass before any item data is read or written.
- [ ] Revocation lookup failure returns `503`, not success.
- [ ] Errors use stable codes and echo nothing from the request.
- [ ] Limits come from the single limits owner and are published by `/v1/meta`.
- [ ] Tests include the negative case for each new check.

**Data and logs**

- [ ] New fields are classified in [data classification](./docs/security/data-classification.md).
- [ ] Dump/log scan still finds no planted plaintext or names.

**Operations**

- [ ] Config changes respect the kill switch default and environment separation.
- [ ] Runbooks still match the deployed behavior.

**Docs**

- [ ] Docs explain why and point to owners; no copied limits, inventories or
      command tables that will drift.
- [ ] Limitations stay stated wherever guarantees are stated.

## Test expectations

| Change | Minimum evidence |
|---|---|
| Spec or wire format | Regenerated vectors; TS and Go both green; threat model updated if guarantees moved |
| Protocol library (TS or Go) | Full vector suite in that language, plus the other language if shared behavior changed |
| Worker auth, storage or routes | `worker/test/` integration tests including negative cases; typecheck |
| Landing page | Build and visual check at desktop, tablet and mobile; no console errors |
| CI/CD or deploy config | Staging run; production still gated by the Environment reviewer |
| Docs | Links resolve; claims checked against source, tests, vectors or live state |

Evidence must be from the exact head under review. Cancelled or skipped checks are
not evidence.
