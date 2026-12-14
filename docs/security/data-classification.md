# Data classification

What the sync server can and cannot see. Field formats are owned by the
[spec](../protocol/v1/spec.md); this page owns the classification and the handling
rules. Rationale is in [ADR 0001](../adr/0001-opt-in-zero-knowledge-sync.md) and, for
the browser device, relay and remote MCP, [ADR 0002](../adr/0002-browser-device-relay-and-remote-mcp.md).

## Encrypted (server never stores plaintext; with remote access off it never sees any)

| Data | Protection |
|---|---|
| Secret value | Inside item ciphertext ([spec §3.2](../protocol/v1/spec.md#32-item-payload)) |
| Secret name | Inside item ciphertext; IDs are random and never derived from names |
| Description, tags, profile fields (`when_to_use`, URLs, provider, …) | Inside item `meta` ciphertext |
| Rotation interval, rotation workflow state and dates (`rotate_ttl_days`, `rotated_ms`, `rotation`) | Inside item `meta` ciphertext |
| Sensitivity class | Inside item ciphertext |
| Portable policy | Encrypted item with `meta.kind = "policy"` |
| Private audit entries | Encrypted audit stream ([spec §7](../protocol/v1/spec.md#7-encrypted-audit-stream)) |
| Vault keys | Wrapped to devices, password KEK and recovery KEK only |
| Recovery bundle contents (vault keys, owner anchor, checkpoint) | AEAD under password and recovery KEKs |
| Sealed operation contents (`op`, name, value, sensitivity) at rest | Sealed to the epoch's `seal_pub`; only member devices derive `SealSK[e]` ([spec §3.6](../protocol/v1/spec.md#36-seal-key-and-sealed-operations)). The Worker saw them in plaintext before sealing ([transit table](#transits-worker-memory-never-stored-or-logged-remote-access-only)) |
| Write intent contents (requested name, purpose, sensitivity) at rest | Sealed to the epoch's `seal_pub` under its own context; carries no value; cleared when the request closes, or lazily after it expires ([spec §3.10](../protocol/v1/spec.md#310-write-intents-human-write-requests)). The Worker saw them in plaintext before sealing |
| Value typed into a write-request form | Encrypted and signed by the browser device as a normal item record; never in the MCP client or Worker in plaintext |
| Value typed into an input-request form | Sealed in the browser to the issuing device's one-time `input_pub` ([spec §3.11](../protocol/v1/spec.md#311-input-seals-device-sealed-input-requests)); the Worker relays the ciphertext and never stores or logs it; the device writes it as a normal item record |
| Recovery kit backup (recovery key and vault origin) | Inside the AEAD of the backup file, under a key derived from a separate backup passphrase that only the user holds ([spec §3.12](../protocol/v1/spec.md#312-recovery-kit-backup-client-encrypted-email-backup)); never sent to the Worker |
| Lease request subject (env var names, secret references, purpose) | Sealed by the sandbox to the epoch's `seal_pub` under its own context ([spec §3.14](../protocol/v1/spec.md#314-sandbox-secret-leases)); the Worker never sees it in plaintext |
| Lease grant values | Sealed by the approving device to the sandbox's one-time lease key; deleted from the server when fetched, revoked or expired |
| Audit of drained sealed operations and dropped profile fields (`sealed_applied`, `sealed_refused`, `profile_invalid`, `profile_provenance_invalid`) and of dashboard rotation state changes (`rotation_*`: type, item ID, author device, time) | Encrypted audit stream |
| Audit of secret reads (`secret_read`: item ID and revision, author device, time; never the name, value or purpose), written by human and `machine` devices | Encrypted audit stream |
| Audit of member changes (`member_add`, `role_set`, `member_remove`: the member account, its roles and its device IDs, as the membership log already names them), of remote MCP calls (`mcp_call`: client ID, relay tool and outcome code, never arguments or results), and of owner prunes (`audit_pruned`: the base `seq` and entry hash); field sets in [spec §7.1](../protocol/v1/spec.md#71-event-plaintext) | Encrypted audit stream |

## Visible operational metadata (unavoidable)

| Data | Why the server needs it |
|---|---|
| Opaque IDs: `vault_id`, `item_id`, `conflict_id`, event IDs | Routing, CAS and conflict tracking |
| Revisions, `base_revision`, change-log sequence and heads (hashes of stored record digests), cursors | CAS, incremental pull and removal fences |
| Tombstone flag | Refusing resurrection |
| `key_epoch`, `membership_epoch`, `rekey_required` | Refusing stale-epoch writes |
| Membership log in clear (signed): accounts, device IDs, device public keys, roles, device kind, `needs_rotate` item IDs, `device_remove.reason`, recovery signing public keys, removal and `role_set` `log_fence` positions and `log_head` values, `wraps_digest` values; the state derived from it and its resume facts (recovery author IDs, whether a fenced `role_set` exists), cached beside it | Enforcing membership and roles; the recovery identity may read it; verifying an append without replaying the log |
| Wrap headers: recipient device ID, ephemeral public key, Argon2id salt and `t`/`m`/`p`; which membership event each device wrap set belongs to (kept after its recipients are removed) | Delivering the right wrap to each device and serving each signed set whole |
| Checkpoint fields (sequences, digests, author, timestamp), and the audit stream base after an owner prune (the pruner's audit checkpoint and signed prune document: `seq`, entry hashes, author, timestamp) | Relayed to devices for anti-rollback; readers verify a pruned audit stream from its base |
| Attested appender of each audit entry: the `device_id` of the device whose authenticated request appended it ([spec §7](../protocol/v1/spec.md#7-encrypted-audit-stream)), the count of entries per `machine` device, and the count of pruned entries per appending device | Returned with the entry so readers can flag an entry that names another device or a machine's non-read event; enforcing `machine_audit_entries_per_device` |
| Timestamps and ciphertext sizes | Inherent to storage; sizes leak approximate value length |
| Token claims: `sub`, `sid`, `did`, `scope`, `jti`, `session_kind` (`email_otp`, `api_key_device`, `machine`, `browser`; on a standalone deployment `owner_key` or `machine`) | Authentication, authorization and revocation; `browser` restricts the dashboard device |
| MCP token claims: `sub`, `client_id`, `grant_id` (= `sid`), `scope`, `jti` | Authorizing and revoking an MCP grant |
| `name_tag` per record head (16-byte keyed tag and its `key_epoch`) | `lookup`; reveals which records share a name within an epoch, not the name ([spec §3.7](../protocol/v1/spec.md#37-name-tags-keyed-blind-index)) |
| Seal-key document (vault ID, key epoch, membership position, `seal_pub`, author, time, signature) | Serving the key the MCP handler seals to |
| Sealed operation envelope: `sealed_id`, key epoch, queue position, `origin` (`account`, `client_id`, `grant_id`), time, ciphertext size, the `iat` of the MCP token that queued it, and the `applied`/`refused`/`cancelled` outcome (`cancelled`: its grant was revoked) | Queueing, deduplication, expiry and audit attribution |
| Write request row: `request_id`, requesting `account`, `client_id`, `grant_id`, the MCP token's `iat`, operation (`create`/`replace`), state, closed reason, opaque receipt, created, expiry and close times, intent ciphertext size; for an input request also `flow` (`device`), the issuing `device_id` and its public `input_pub` (no intent, no name, no ciphertext) | Binding the request to its account and grant, revocation re-checks, single use, expiry and status for the requesting client; routing the one submission to the device that holds the key |
| `input` session token claims: `sub`, `sid`, `session_kind` (`input`), `jti` ([spec §3.11](../protocol/v1/spec.md#input-sessions-and-routes-worker)) | Binding the input form to the requesting account and revoking it with its sign-in grant |
| Lookup requests: the requested `(key_epoch, tag)` pairs and the hits served | Answering name lookups; reveals which names a reader looks for, not the names |
| Relay connection and call metadata: device ID, vault IDs and tool names from `hello`, `call_id`, vault ID and tool of each call, caller `client_id`/`grant_id`/scopes, result `ok` and error code, timing | Routing calls to a device and enforcing scopes, deadlines and rate limits |
| Lease row: `lease_id`, account, sandbox request device ID and its public request and lease keys, key epoch, requested `ttl_s`, state, approver device ID and public key, decision, created, decided and expiry times, ciphertext sizes; the lease-identity token's `did` | Binding the lease to its account and requesting key, single use, expiry, caps and history |
| Member invitation rows ([spec §3.15](../protocol/v1/spec.md#315-member-invitations), [§9.10](../protocol/v1/spec.md#910-invitation-routes)): the owner-signed invitation (vault ID, `invite_id`, role, inviter device ID and public key, times, `secret_hash`), signed cancellations, Worker state, created, expiry and close times; per join the commit, the joiner's token `sub`, `did` and `sign_pub`, the offer (including its signed checkpoint: sequence numbers and key epoch), the reveal (the joiner's device record, `nonce_j` and its label, untrusted display text of at most 64 printable ASCII bytes) and `invite_accept` | Holding the commit-reveal exchange between an owner device and an invitee ([ADR 0003](../adr/0003-owner-signed-member-invitations.md) D4). Joins other than an accepted one are deleted when the invitation closes (accepted, cancelled, expired or void) and an unanswered join `invite_join_ttl_s` after its commit; the invitation, its cancellations and the accepted join are purged `invitation_retention_s` after it closed. The vault's Durable Object alarm runs these deletions at each due time without waiting for a request (an invitation voided by a membership change closes at the next sweep, at the latest at its expiry); lapsed rows are unreadable through the API from the due time on. The offer discloses its checkpoint to a holder of the code before membership. The invite code and its `secret` are credential-like: never stored, logged, put in a URL, fixture or error; the join body carries the secret only to be hashed and compared. Owners see the joiner's account ID and label only, no email |
| Quota and rate-limit counters | Abuse protection |
| Durable Object point-in-time bookmarks (operator restore route only) | Positions in a vault object's storage history; they carry no vault contents |
| Client IP and TLS metadata at the Cloudflare edge | Inherent to the platform |
| Standalone issuer registry (self-hosted, [spec §9.9](../protocol/v1/spec.md#99-standalone-issuer-self-hosted)): the account's `sub`, each enrolled key's device ID, Ed25519 `sign_pub`, kind (`human`/`machine`), how it was enrolled (bootstrap or by which device ID), enrolment and revocation times; used bootstrap secrets as `SHA-256` hashes under the `akv1/issuer-bootstrap-secret` tag, with their use time | Deciding who may mint, enrol and revoke; refusing a reused secret or a revoked key; cascading a revocation; answering the owner-signed key list (keys only, to an active human key; never the secret hashes). Kept in the operator's own account; no secret value, name or token |

A standalone deployment's signing key, previous signing key and bootstrap secret are
Worker secrets: they never reach a log, error, response or the registry, and
`/.well-known/jwks.json` publishes only the public coordinates of the signing keys.

`device_remove.reason` is a closed set (`lost`, `stolen`, `retired`,
`compromised`; [spec §4](../protocol/v1/spec.md#4-membership-log-owner-signed-hash-chained)),
so it carries no free text.

## Recovery kit backup (client-encrypted, delivered by ak-web)

The backup file is produced on the owner's device and emailed by ak-web
([ADR 0005](../adr/0005-client-encrypted-recovery-kit-email-backup.md)). The Worker
never receives it. What each party may see:

| Data | Who sees it | Rule |
|---|---|---|
| Backup passphrase, plaintext recovery key, plaintext kit | Only the user's trusted device while it prepares or opens the file | Never sent, logged, put in an argument, environment variable, error, metric, trace or fixture |
| File header: vault ID, account, recovery signing public key, KDF parameters, salt, nonce, ciphertext size | ak-web, the mail provider, the mailbox | Operational metadata; never logged beyond opaque IDs and sizes |
| Ciphertext | ak-web in transit to the provider, the provider, the mailbox | ak-web does not store it after the delivery attempt; no copy in logs, traces or error reports |
| Delivery status (requested, provider accepted, time, recipient binding by account) | ak-web, the dashboard | Non-sensitive metadata; never claims a completed backup |

## Transits Worker memory, never stored or logged (remote access only)

While remote access is enabled (staging and production), these cross the Worker in plaintext after TLS
termination and are held only for the request or relayed call
([ADR 0002 D7](../adr/0002-browser-device-relay-and-remote-mcp.md#decision)):

| Data | Path |
|---|---|
| MCP tool arguments, including a `set` value | MCP client → Worker → relayed to a device or sealed |
| `secrets_prepare_write` name and purpose | MCP client → Worker → sealed into a write intent |
| `secrets_request_input` name and purpose | MCP client → Worker → relayed to the issuing device (`request_input`) and placed in the form link's fragment; never stored |
| Relayed results: names, profile fields, sensitivity, timestamps, request status | Device → Worker → MCP client |
| Redacted `run` output (`stdout`, `stderr`) | Device → Worker → MCP client |

The dashboard at `/app` decrypts in the browser, so its plaintext never reaches the
Worker; its traffic is the same ciphertext and metadata as any device. Its per-item
history, restore and conflict resolution add no field and no route: they read the
change log it already verifies and write ordinary signed records. A restored value
is opened and sealed again in browser memory and is never rendered, copied or sent
in clear.

Opening a write-request link (`/app#write=<request_id>&vault=<vault_id>`) keeps the two
opaque IDs in the browser's `sessionStorage` only for the sign-in redirect, and removes
them when the callback reads them. The request ID authorizes nothing by itself. The
dashboard never stores or logs the typed value, which is cleared on submit and cancel.

The input form (`/input`, served by the same bundle) is the one place a secret
**name** sits in browser storage: the link's name and purpose wait in
`sessionStorage` across the sign-in redirect. They are deleted when the callback, a new
input link or a dashboard load in that tab reads them, or when the tab closes; a
callback more than 10 minutes after the sign-in started is refused, but a tab left on
the sign-in page keeps them until one of those happens. The typed value is cleared from the field before it is sealed
and is never stored, logged or rendered; the `input` token stays in page memory.

## Kept in the browser (dashboard device)

The dashboard at `/app` is a device ([ADR 0002](../adr/0002-browser-device-relay-and-remote-mcp.md)),
so its browser keeps device state locally. Nothing below is a token, a vault key, a
name or a value.

| Data | Where | Why |
|---|---|---|
| Device keys: Ed25519 and X25519 as non-extractable `CryptoKey` objects, join nonce, device label | IndexedDB, one entry per account | The browser is the same device across visits; script cannot export the key bytes, only use them while the page runs |
| Enrollment: vault ID, trust anchor, offer checkpoint, approving device ID, SAS | Same entry | Verifying the chain from the offer, as every device does |
| Sync position: membership and log sequence numbers and heads, key epoch | Same entry | Anti-rollback and fork detection across visits and tabs; never a server value |
| Pending sign-in: `state`, PKCE verifier, creation time, and a write-request link's request and vault IDs | `sessionStorage`, removed when the callback reads it, refused after 10 minutes | Surviving the redirect to the authorization server |
| Pending input-form sign-in: the same, plus the input link's request and vault IDs, public `input_pub`, secret **name** and purpose (from the link fragment) | `sessionStorage` under its own key, removed when the callback reads it or a dashboard page loads, refused after 10 minutes; never sent to a server | Showing the request again after the redirect and binding the seal's AAD ([spec §3.11](../protocol/v1/spec.md#input-form-browser)) |
| Tokens, vault keys, item names, values, metadata, profile fields | Page memory only | Dropped on lock, sign-out and page exit; there is **no** local cache of vault contents, so every visit verifies from the server |

Clearing site data removes the device; an owner should then remove it from the
vault. IndexedDB is readable by script running in the page, which is why the
[strict CSP](./threat-model.md) matters.

## Handling rules

**Logs, traces and metrics**

- Never record request or response bodies, ciphertext, wrap material, tokens,
  proofs, idempotency keys, recovery bundles, or any field from the encrypted table.
  The same applies to MCP request and response bodies, relay frames, sealed
  operations, `name_tag` values and everything in the transit table above, and for
  member invitations the invite code, its `secret`, the joiner's label and the
  `invite_id` and join commit (the route template stands in for the path).
  The operator restore route's signature and the `VAULT_OPERATOR_SECRET` it is keyed
  with are secrets. Its bookmarks go on the incident issue, not into logs.
- Allowed fields: route template, status, stable error code, vault ID, device ID,
  latency, sizes; for MCP and the relay also tool name, `client_id`, relay close code
  and outcome; for a membership append verified by full replay, the stable code
  `membership_resume_fallback` and its reason (`missing`, `stale`, `invalid`) and
  nothing else. Item IDs appear only where the request path already carries them.
- Client IPs are not written to application logs. If a rate limiter keys on them,
  they stay inside its counters.
- Cloudflare platform invocation logs are disabled
  (`observability.logs.invocation_logs: false` in `worker/wrangler.jsonc`) because
  they record full request URLs and request metadata outside this contract. Only
  the Worker's own operational log lines are kept.
- `wrangler tail` and Tail Workers see every request's URL, client IP and headers.
  Cloudflare redacts a header only when its name contains `auth`, `key`, `secret`,
  `token` or `jwt` (or is a cookie), and long ID-like URL segments heuristically
  ([tail events](https://developers.cloudflare.com/workers/runtime-apis/handlers/tail/)),
  so `Authorization`, `Idempotency-Key`, `AKV-Device-Key` and the renamed proof and
  webhook signature headers (`AKV-Auth-Proof`, `AKV-Webhook-Auth-Signature`, spec §9
  items 2-3) are hidden. A client that still sends the earlier names `AKV-Proof` or
  `AKV-Webhook-Signature`, which the Worker accepts during the transition, has those
  values shown
  ([#61](https://github.com/bestagentkits/ak-vault/issues/61);
  [platform log scan](./red-team-evidence.md#platform-log-scan)). `wrangler tail`
  is a live view for account members with tail access and stores nothing. A Tail
  Worker, which this project does not configure, could store what it receives and
  can read headers unredacted.
- **Exception to the rule above (owner waiver, 2026-10-16):** proofs and revocation
  webhook signatures sent under the earlier header names (`AKV-Proof`,
  `AKV-Webhook-Signature`) are visible in the live tail to account operators with
  Workers Tail permission, until those clients move to the new names and the Worker
  stops accepting the old ones
  ([#267](https://github.com/bestagentkits/ak-vault/issues/267)). This is accepted as
  account-operator access because each proof is single-use (`jti`) and bound to the
  token hash, method, URL and body within a ±60 s window, and each webhook signature
  covers one timestamped body with a single-use `event_id`
  ([decision on #8](https://github.com/bestagentkits/ak-vault/issues/8#issuecomment-6209133248)).
  Persisted logs, traces, analytics and the Durable Object dump showed none of them.
  **Complement named in the waiver:** grant Workers Tail permission on the
  production Worker's account only to the operators who need it (the production
  deploy token has none). The formerly shared token, still held by the `staging`
  environment and the operator, stays in scope: Cloudflare cannot scope it to one
  Worker. The owner confirmed on 2026-10-16 that Workers Tail access on production
  is restricted ([record on #8](https://github.com/bestagentkits/ak-vault/issues/8#issuecomment-6212137235)); agents did not inspect the account, so this
  rests on the owner's statement. Do not attach a Tail Worker or Logpush job
  that stores request headers. Renaming the headers so the platform
  redacts them remains open as hardening
  ([#61](https://github.com/bestagentkits/ak-vault/issues/61)).

**Errors**

- Responses use the stable `{"error":{"code","message"}}` shape
  ([spec §10](../protocol/v1/spec.md#10-errors-and-limits)), plus stable scalar extras
  such as `error.reason`, never request data; messages never echo bodies, tokens,
  names or item IDs beyond the path.
- Internal exceptions are mapped to a code before leaving the Worker; stack traces
  are not returned.

**Dumps, backups and exports**

- A Durable Object dump or backup is ciphertext plus the visible metadata above. It
  is still treated as confidential: it reveals membership and usage patterns.
- The release gate requires a dump/log scan with planted plaintext and names that
  finds nothing ([release gates](./release-gates.md)).

**Retention**

- Tombstones are kept for the life of the vault; deleting one would re-open
  resurrection.
- Conflict branches are kept until a record resolves them.
- A write request's intent ciphertext is cleared when it closes. Expiry and purge are
  lazy: an expired request is never served, and its ciphertext is cleared (and rows
  closed more than `write_request_retention_s` ago are purged) the next time the
  vault handles a write request
  ([`worker/src/limits.ts`](../../worker/src/limits.ts)). The row holds no name or
  value.
- Membership events are kept for the life of the vault; the chain is replayed
  from genesis or from a trusted checkpoint.
- Audit entries have no time-based retention. The Worker never deletes them on its
  own; by owner decision ([#37](https://github.com/bestagentkits/ak-vault/issues/37),
  option A) only a human `owner` device may prune the encrypted stream, below one of
  its own stored, signed audit checkpoints. The entries below it are deleted from
  the Durable Object; the pruner's checkpoint and signed prune document are kept as
  the stream base, and the count of pruned entries per appending device is kept so
  `machine_audit_entries_per_device` stays a lifetime quota
  ([spec §7](../protocol/v1/spec.md#7-encrypted-audit-stream)). Clients warn at 90% of
  `audit_entries_per_vault`.
- Change-log compaction and operational-log retention periods are not yet decided.
  Until they are, nothing is compacted and operational-log retention is whatever the
  Cloudflare account is configured for. The decision belongs in this file once made.
- Deleting a vault removes its Durable Object storage; point-in-time recovery
  bookmarks expire on the platform's schedule
  ([runbooks](../operations/runbooks.md#durable-object-backup-and-restore)).

**Fixtures and CI**

- Test vectors and fixtures use synthetic values only. No real token, key, account
  identifier or personal data is committed.
