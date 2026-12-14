# Threat model: ak-vault sync

Scope: the opt-in sync protocol ([spec](../protocol/v1/spec.md)), the Worker and
per-vault Durable Object in `worker/`, and the client obligations the spec places on
AgentKit (agentkit#2298/#2299). Decisions and rationale are in
[ADR 0001](../adr/0001-opt-in-zero-knowledge-sync.md); the browser device, relay and
remote MCP (pre-release; on in production by owner waiver) are in [ADR 0002](../adr/0002-browser-device-relay-and-remote-mcp.md).
What the server can see is in
[data classification](./data-classification.md).

## Assets

| Asset | Where it lives |
|---|---|
| Secret values, names, descriptions, tags, profiles | Plaintext only on member devices; ciphertext on the server |
| Vault keys `VK[e]` | Member devices; wrapped copies on the server |
| Device signing and key-agreement private keys | Each device only |
| Password and recovery key | The user only |
| Owner trust anchor and witnessed checkpoints | Each device; inside the encrypted recovery bundle |
| Portable policy and encrypted audit | Encrypted items / audit stream |
| Vault-resource tokens and session/device IDs | ak-web issuer, client, Worker in transit |
| Worker operational secrets (webhook HMAC key; operator restore HMAC key, set only for a restore) | Worker secret store; the operator key also on the operator's machine for the restore |
| Availability of local `resolve` | Local client; must not depend on this service |
| Browser device keys and the dashboard's decrypted view | Page memory of the enrolled browser device at `/app` |
| Seal private keys `SealSK[e]` | Derived from `VK[e]` on member devices only; the server holds only `seal_pub[e]` |
| MCP grants and tokens | ak-web authorization server, the MCP client, the Worker's `/mcp` endpoint in transit |

## Actors

| Actor | Assumed capability |
|---|---|
| Malicious or compromised server (Worker, DO, Cloudflare account) | Read/alter/drop/replay anything stored or in transit through the Worker; serve different views to different devices |
| Malicious member (shared vault) | Holds current vault key and a valid device; may later be removed |
| Stolen or lost device | Attacker holds device keys and any cached plaintext |
| Stolen token | Attacker holds a vault JWT, without the device private key |
| Compromised CI runner | Code execution inside a job holding a machine identity |
| Forked pull request | Untrusted code in CI on this repo or a consumer repo |
| Prompt-injected agent or hostile shared profile | Controls text an agent reads; may call local `ak` commands |
| Network attacker | On-path between client and edge |
| Remote MCP client (hosted agent), possibly prompt-injected | Holds an MCP grant within its scopes; controls tool arguments |
| Script injected into the dashboard (XSS, malicious dependency) | Runs in the browser device's page with its keys |

## Trust boundaries

1. **Device ↔ server.** Everything crossing it is ciphertext or signed, except the
   metadata listed in [data classification](./data-classification.md).
2. **ak-web issuer ↔ Worker.** The Worker trusts only ES256 tokens from the
   configured issuer and the HMAC-authenticated revocation webhook; it never holds a
   key that can mint CLI sessions.
3. **Owner devices ↔ other devices.** Only owner-role devices author membership.
4. **Local client ↔ agent / child process.** Device-local grants and operator
   approval gate release; `run` crosses this boundary with plaintext by design.
5. **Repository / CI ↔ production.** Production deploy is gated by a protected
   GitHub Environment reviewer; forked PRs get no secrets.
6. **Operator ↔ Worker.** The operator restore route (`POST /internal/v1/operator`)
   answers 404 unless `VAULT_OPERATOR_SECRET` is set for that environment; it is set
   only for a restore and deleted afterwards. Its holder can return one vault object
   to an earlier point. That is no more than the "malicious server" actor above
   already has, and it is detected the same way: only by devices that witnessed a
   newer checkpoint (T5).
7. **MCP client ↔ Worker ↔ relayed device.** An MCP call crosses the Worker, which
   relays it to an opted-in device or seals a write. Plaintext tool arguments and
   relayed metadata results are in Worker memory after TLS termination (ADR 0002 D7);
   the device applies its own grants, approvals and redaction and signs its answer.
8. **Browser device ↔ Worker.** The dashboard is a device: it decrypts in page
   memory, and its `browser` session kind is refused on genesis, membership,
   recovery, seal-key publication and the sealed queue
   ([spec §9](../protocol/v1/spec.md#9-transport-authentication-worker)).
9. **MCP client ↔ person, through a write request.** An MCP client names a secret it
   must not see; the person types the value into their own browser device, which
   writes it. The client chose the name and purpose the form shows; the value never
   crosses back to the client or through the Worker in plaintext
   ([ADR 0002 D8](../adr/0002-browser-device-relay-and-remote-mcp.md#decision)).

## Invariants

- The server never stores plaintext values, names, profiles, policy or audit, and
  never holds a key that decrypts them. It never receives them either, except, while
  remote access is enabled, the plaintext in transit through Worker memory that
  ADR 0002 D7 names (an MCP set's `value`, the name and purpose of a write request
  until they are sealed, relayed metadata results and redacted run output); that
  plaintext is never logged, stored or put into an error.
- No write is accepted unless its base revision matches (CAS); no write silently
  overwrites another.
- A write below a tombstone never becomes live.
- No recipient, device or member exists unless an owner-signed event added it, and
  no device uses a vault-key wrap that event's signed `wraps_digest` does not cover.
- No record by a removed device is accepted at a change-log position above its
  signed removal fence, and no client accepts a log prefix at or below a removal
  fence that differs from the one the removal signed.
- A client never accepts state older than, or forked from, a checkpoint it witnessed.
- Unknown version, algorithm, event type, key epoch or signature fails closed.
- A request is served only if token, proof, live revocation check and membership all
  pass; revocation lookup failure is a refusal.
- Synced data can narrow a grant, never create or widen one.
- Sync-off makes zero network requests; `resolve` never waits on the network.
- A sealed operation becomes vault state only as a normal record signed by the
  device that drained it; no relayed result carries an item value except redacted
  `run` output.

## Threats, mitigations and tests

Vector paths are under `protocol/v1/vectors/`; Worker integration tests are under
`worker/test/`. The categories below are what those suites must cover; the
directories themselves are the authority for exact file names.

| # | Threat | Actor | Mitigation | Test evidence |
|---|---|---|---|---|
| S1 | Forged record or membership event | Server | Ed25519 signatures with domain-separated contexts ([spec §2, §4, §5](../protocol/v1/spec.md#4-membership-log-owner-signed-hash-chained)), verified strictly and identically in every implementation: canonical encodings, no small-order public key or `R`, cofactorless equation ([spec §11](../protocol/v1/spec.md#11-clarifications-fixed-by-the-reference-implementation-normative)) | Vectors: invalid signature, wrong context; `edge-cases.json` `ed25519_invalid` (including `small_order_r_*`) |
| S2 | Injected recipient / added device | Server, member | Owner-signed hash-chained membership; every wrap belongs to the set an owner-signed event commits to with `wraps_digest`; no separate wrap upload ([spec §3.3, §4](../protocol/v1/spec.md#33-device-key-wrap-x25519-xc20p)) | Vectors: injected recipient, non-owner author, `device-add-wraps.json`; `worker/test/` injected-recipient rejection, digest mismatch; `authorization.test.ts` "wraps are accepted only inside a signed event" (`POST /wraps` → 404) |
| S6 | Key substitution for a joining device: the server swaps the vault key wrapped to a new device for one it knows, then reads what the device writes | Server | The joiner verifies the wrap set against the signed `wraps_digest` before unwrapping (`verifyDeviceWraps`); the full set is served per event to members, including wraps of devices removed since | Vectors: `device-add-wraps.json` injected key, dropped wrap, missing current epoch; `worker/test/signed-wrap-sets.test.ts` |
| S7 | A removed device, colluding with the server, appends records after its removal, or places them at or below the fence in place of honest records | Server + removed device | Every removal signs `log_fence` and `log_head`, the change-log head chain at the fence computed by the remover; contiguous change-log positions; `verifyLoggedRecord` refuses a record by a removed author above the fence; `verifyChangeLog` refuses a prefix whose head differs from a signed fence (substituted, dropped or reordered records, or a changed `conflict_id`), a resume past a fence without the head the client kept there, and a log behind a fence; clients derive kind, revision and resolution from their own replay, never from served feed fields; the Worker refuses records by non-current authors, stale or future fences and a `log_head` that does not match the stored log ([spec §5](../protocol/v1/spec.md#5-records-revisions-conflicts-and-tombstones)) | Vectors: `removal-fence.json` (records and log replay, including substitution at and below the fence); `worker/test/removal-fence-and-recovery-rotation.test.ts` stale/ahead fence, relayed write by a removed author; `worker/test/removal-fence-binds-log.test.ts` signed head, wrong head refused, substitution detected by a device enrolled after the removal, head backfill, stored head chain equal to the `removal-fence.json` `change_logs` heads |
| S8 | A leaked or superseded recovery key enrolls a device | Holder of an old recovery key or bundle | Owner-signed `recovery_rotate`; only the current recovery key may author, and only `device_add`; the resealed bundle lands atomically with the event; a bundle sealed before the latest rotation is refused; a client must sign the rotation on every path that issues a new recovery key, because the server cannot see which key a bundle is sealed under (the `ak` CLI does so only from the release that includes the fix for ak-vault#210; an unrotated old kit and bundle copy enroll an owner device that can rekey and remove devices); recovering devices check the bundle key against the chain ([spec §3.5](../protocol/v1/spec.md#35-owner-recovery-signing-key-and-sas-enrollment)) | Vectors: `membership.json` rotation cases, `recovery-bundle.json` rotated key, `device-add-wraps.json` recovery set without the current epoch; `worker/test/removal-fence-and-recovery-rotation.test.ts` rotation, stale-sealer refusal, stale-bundle enrollment refusal and the unrotated reseal that leaves the old key in force (the reason clients must rotate); CLI: `recovery_key_retirement_test.go` in `bestagentkits/agentkit` |
| S3 | Token replay or theft without device key | Stolen token, network | Device-signed `AKV-Auth-Proof` (spec §9 item 2) bound to method, URL, token hash and body hash; single-use `jti` window, kept in vault-object memory with a session marker in storage: a clean stop saves the live `jti`s, and after an unclean stop every proof older than the restart plus the clock skew is refused (fail closed, `503` with `Retry-After`), and that floor is saved so later restarts never move it forward | `worker/test/` replayed proof, missing proof, wrong `did`; `request-replay-state.test.ts` (replay after a clean and an unclean restart, unreadable marker) |
| S4 | Audience/issuer/alg confusion | Network, attacker | Exact `iss`/`aud`, `alg` = ES256 only, `kid` must match JWKS; production and staging use distinct audiences and distinct issuers, each with keys fetched from its own `https://` JWKS URL, never through a redirect, so the configured URL alone pins the key source (separate signing keys are ak-web's responsibility); a self-hoster may instead pin the issuer's public keys inline (`VAULT_JWKS_JSON`, [ADR 0008](../adr/0008-self-hosted-vault.md)), which fetches nothing and fails closed on unparseable keys | `worker/test/` wrong `aud`/`iss`/`alg`/`kid`, expired, `nbf` in future; `jwks-cache.test.ts` redirects to the same origin, to `http://` and to another origin refused, inline keys as a JSON string or object read without a fetch; `auth-token.test.ts` cross-environment refusal using the deployed audiences, and deployed issuer/JWKS URLs with no inline keys |
| S5 | Revoked session/device keeps access | Stolen device/token | Live revocation registry per request; fail closed on registry error. Short-lived tokens (≤ 120 s) are checked at issue by ak-web and served without a lookup only while `now < exp`, so a revocation reaches them within 120 s (owner decision on [#63](https://github.com/bestagentkits/ak-vault/issues/63)); the relay and MCP grants keep the per-request lookup | `worker/test/` revoked `sid`, revoked `did`, minimum-`iat`, registry failure → 503; `worker/test/short-lived-token.test.ts` |
| T1 | Ciphertext or AAD tampering | Server | AEAD with AAD rebuilt from authenticated context | Vectors: tamper, wrong AAD, wrong key epoch |
| T2 | Lost update via concurrent writes | Any two devices | CAS + `409` + preserved conflict branch | `worker/test/` concurrent writers, conflict preservation, resolution |
| T3 | Resurrection of deleted/revoked secret | Stale offline device | Tombstones; stale writes refused and not preserved | `worker/test/` tombstone replay, offline rejoin |
| T4 | Duplicate side effects on retry | Network | Idempotency keys; mismatched body → `422` | `worker/test/` duplicate request, idempotency mismatch |
| T5 | Rollback or fork of vault state, including a restore regrown past the witnessed position and an older policy revision re-served | Server | Client-signed checkpoints; rollback/fork alarm; `verifyChangeLog` refuses a log whose head differs from one the client kept, or that ends below it once the whole log is read; a replayed record is refused per item; a `304` to a conditional pull changes nothing the client holds, so withholding by `304` is no stronger than an unchanged `200` (freshness is not a guarantee) ([spec §5, §6](../protocol/v1/spec.md#6-checkpoints-anti-rollback)) | Vectors: `checkpoints.json` rollback, fork and the regrown view that passes the checkpoint comparison alone; `removal-fence.json` `restored_regrown_*`, `restored_log_behind_kept_head`; `records.json` `replayed_older_revision`; `red-team-replayed-policy.test.ts` / `red_team_replayed_policy_test.go`; `worker/test/` stale membership; [staging restore rehearsal](../operations/rehearsal-2026-10.md#staging-restore-2026-10-16) |
| T8 | Misuse of the operator restore route (forged, replayed or cross-environment restore, restoring the revocation registry, writes lost around a restore) | Network attacker, holder of a captured request, operator mistake | Off (404) without its secret; HMAC-SHA256 over a context-separated request carried in the body, not a header, so live tail does not show it; origin and ±60 s time bound; compare-and-swap on the vault's current bookmark (a replay is refused: on staging storage the bookmark stayed put without writes and every restore and undo checked moved it forward); one vault object per request, never the registry; every request to the vault refused from scheduling until the confirmed restart; platform errors never echoed. A restore by the secret holder is a rollback: detected only by devices that witnessed a newer checkpoint (T5), invisible to the others, and it can roll membership back to before a removal or rekey. It also rolls back the proof `jti`s accepted after the target, so a proof accepted in the last 120 s before the restore may be replayed once (as with the earlier per-request `jti` table) | `worker/test/operator-restore.test.ts`; [staging restore rehearsal](../operations/rehearsal-2026-10.md#staging-restore-2026-10-16) |
| T6 | Nonce reuse | Buggy client | Random 24-byte nonces from the platform CSPRNG; only vectors inject fixed nonces | Vectors: duplicate nonce |
| T7 | Weak password parameters downgrade | Server | Argon2id minimums enforced by verifiers; re-wrap upgrade | Vectors: below-minimum parameters |
| R1 | Undetected audit drop/reorder, audit entries forged by a removed device, or audit history deleted without the owner | Server, removed device, non-owner member | Hash-chained encrypted audit + audit checkpoints; a per-epoch audit key derived from `VK[e]`, so a removed device cannot write entries at an epoch it never held; epochs never decrease along the chain; the Worker accepts only the current epoch; the rekeying device MUST append at the new epoch; verifiers require the current epoch's key. The Worker never deletes audit entries on its own: only a human `owner` device in a CLI session (`email_otp` or `api_key_device`) may prune, only below its own stored audit checkpoint and with a prune it signed (`akv1/audit-prune`); readers verify the served base `{checkpoint, prune}` (owner author, same author and position in both, signatures) and the chain from it, and a removed owner's base is accepted only at or below the key epoch it held when removed ([#37](https://github.com/bestagentkits/ak-vault/issues/37), [spec §7](../protocol/v1/spec.md#7-encrypted-audit-stream)) | Vectors: `audit.json` reorder/drop/relabel across a rekey, refusal without the current key; `audit.json` `prune` (non-owner, removed non-owner, machine or stranger pruner, prune on another device's checkpoint, prune matching no checkpoint, bad signatures, chain not starting at the base, removed owner past its epoch); `worker/test/checkpoints-audit.test.ts`; `worker/test/audit-prune.test.ts` (editor, reader, machine device, browser and machine sessions refused, the sessions before their proof is checked; unanchored or other-vault prune refused; checkpoints below the base not served) |
| I1 | Plaintext or name in logs, errors, dumps, metrics | Server operator, log reader | Names/values only inside ciphertext; stable error codes never echo bodies | `worker/test/` full DO dump and log scan for planted plaintext and names |
| I2 | Cross-tenant read | Malicious account | Scope ∩ membership; DO per vault | `worker/test/` cross-vault access |
| I3 | Removed member reads new material | Malicious member | `device_remove`/`member_remove` → `rekey_required` → rekey; `needs_rotate`; new devices receive keys only through signed wrap sets | `worker/test/` writes refused while rekey required; vectors: removed recipient |
| D1 | Server outage blocks local use | Server, network | `resolve` reads local backend only | agentkit#2298 regression (owned there) |
| D2 | Abuse / quota exhaustion, including a stolen token used to exhaust its device's rate budget | Any client, stolen token | Rate limits and quotas published by `/v1/meta`; an account may create at most `vaults_per_account` vaults (default 3; the value in force, set per deployment by `VAULT_VAULTS_PER_ACCOUNT`, is published at `/v1/meta`), checked at genesis only so it never blocks a rekey or recovery, which bounds the exempt wrap-set growth per account; concurrent geneses of one vault ID are serialized so a refused one never frees the slot of one that stores the vault ([#25](https://github.com/bestagentkits/ak-vault/issues/25), [cost model](../operations/cost-model.md#wrap-storage-bound-25); `worker/test/vaults-per-account.test.ts`, including the concurrent-genesis case); requests the vault's Durable Object refuses at authorization of an existing vault (for example no valid proof, not a member, wrong scope, role or session kind, malformed body or Idempotency-Key) count against a separate per-device refused budget (refusals in the stateless Worker, such as a bad token or a missing Idempotency-Key, and requests for a vault that does not exist write no counter), so only the holder of the device key spends the per-device budget for authorized requests. Requests on the recovery-identity path whose proof verifies also count against a per-account budget in the vault, because their device IDs are the caller's choice. Limits: the refused budget is shared with whoever presents the device's token, so during a flood the device's own refusals also answer `rate_limited`; the recovery-identity budget is shared by every holder of a live owner-account session, which can mint tokens for keys of its own, so such a holder can keep the owner's recovery path answering `rate_limited` in each vault until its sessions are revoked; each request the Durable Object refuses costs its authorization work (proof check, and event verification for membership appends: one signature plus a validation of the cached state that is linear in its devices and removals (JSON checks and one SHA-256 each, no stored event read), not constant, but independent of the chain's length because the Worker resumes from its stored state; a vault without usable resume facts replays its chain once, when its object starts and outside any request, [spec §4](../protocol/v1/spec.md#4-membership-log-owner-signed-hash-chained)); a seal-key document signed below the chain head is checked against a replay of the stored prefix up to its `membership_seq`, O(`membership_seq`) signatures before the document's own signature is checked, so an authenticated owner device can spend close to a full replay per request within its rate budget, while a document at the head costs one signature); volumetric flooding is left to the platform; membership quotas never block the rekey a removal requires, nor recovery enrollment | `worker/test/` rate-limit and quota responses (`rate-limit.test.ts`: stolen-token flood leaves the device's budget whole); `vault-storage-limits.test.ts` boundary cases; `membership-resume.test.ts` (an append reads no stored event; missing resume facts are backfilled by one replay at object start, so refused appends replay nothing; missing or mismatched facts otherwise fall back to a full replay and log `membership_resume_fallback`) |
| E1 | Reader or machine identity writes, or an editor keeps writing after its demotion, alone or with a colluding server | Member, CI, server + demoted or read-only device | The Worker refuses writes by `reader` roles and `machine` devices, except one: a `machine` device may append audit entries (its reads), at the current key epoch, without an audit checkpoint and within `machine_audit_entries_per_device` over the vault's life ([#14](https://github.com/bestagentkits/ak-vault/issues/14), [spec §7](../protocol/v1/spec.md#7-encrypted-audit-stream)). The Worker attests the appending device of every entry, and readers flag an entry whose event names another device (`device_id_mismatch`) or a non-human device's entry that is not a read event (`machine_non_read_event`); the attestation is the server's word, so a colluding server can still forge it (limitation "Audit attestation is server-asserted"). A human `reader` stays refused on audit appends. Every `role_set` signs `log_fence` and `log_head` like a removal, and the Worker stores it only at the current change-log head with the stored head there. Clients check every logged record against the role and device kind its author had at that position (`verifyLoggedRecord`: a `reader`, a `machine` device or an editor demoted at or below the position is refused; unknown roles and kinds fail closed), refuse a record `key_epoch` above the verified state's, and replay role fences like removal fences (`verifyChangeLog`). A legacy `role_set` without a fence still verifies; around it any role the author held counts (Worker-only trust for that span, a stated limitation). The Worker accepts a new one only during the transition window (`VAULT_REFUSE_LEGACY_ROLE_SET`), and never after a fenced one ([spec §5](../protocol/v1/spec.md#5-records-revisions-conflicts-and-tombstones)) | Vectors: `role-history.json` (reader before promotion, machine device, demoted editor after and before its demotion, re-promoted editor, record epoch above the state, substitution below a role fence, legacy demotion and promotion spans, a removed and re-added device); `audit.json` `attestation`; `worker/test/` reader write denied, machine write denied (`red-team-tenant-and-role-isolation.test.ts`: every write route but the machine audit append); `checkpoints-audit.test.ts` "machine appends and attestation" (attested device, no machine checkpoint, current epoch only, per-device quota); `worker/test/role-fence.test.ts` stale, future and wrong-head role fences, demoted editor refused by the Worker and the verifier, legacy role_set accepted during the transition and refused after a fenced one or with the setting on |
| E2 | Synced policy or profile elevates a grant | Hostile profile, injected agent | Policy is a maximum; profile text is untrusted data; project IDs only narrow the device-local grant; a policy item does not open in another vault ([spec §8](../protocol/v1/spec.md#8-portable-policy-restrictive-only)). A policy names the items it governs by item ID inside its ciphertext; several policies combine by intersection and can only raise sensitivity; an unopenable record or malformed binding anywhere in the vault, a malformed governing policy, or a governing policy in an unresolved conflict refuses release rather than falling back to the local grant alone ([spec §8.1](../protocol/v1/spec.md#81-policy-binding)). Limits: a device that never received a policy is subject to the withholding limitation (T5); any vault member can edit or delete a policy, as it can read every item; a policy covers only the item IDs it lists (no vault-wide default, a re-created secret under a new ID is ungoverned); an unopenable record or malformed binding refuses every item of the vault (availability, not confidentiality) | Vectors: `policy.json` (including `foreign_project_ids_grant_nothing`), `policy-binding.json`, `item.json` `moved_to_other_vault`; red-team hostile policy tests; `vectors-policy-binding.test.ts` / `vectors_policy_binding_test.go` (binding only narrows); agentkit#2299 / #7 negative tests (owned client-side) |
| E3 | Unsupported version accepted | Server, attacker | Closed identifier sets; fail closed | Vectors: unsupported version, unknown algorithm |
| C1 | Forked PR reaches secrets or deploys | Forked PR | No secrets to fork workflows; production Environment reviewer | Workflow config in `.github/`; red-team scenario in [release gates](./release-gates.md) |
| I4 | Offline guessing of the recovery bundle; recovery identity reading beyond its need | Holder of an owner-account token (stolen session) | Bundle and the read-only membership log are released only to the owner account with a device-key proof; every other route refuses the recovery identity; removed device IDs refused; the recovery identity spends a per-account budget in each vault (`recovery_identity_requests_per_window`), so fresh device IDs do not get fresh budgets; Argon2id minimums and a 256-bit recovery key; owner revokes sessions after a loss | `worker/test/recovery-fetch.test.ts` wrong account, removed device, key/did mismatch; `worker/test/recovery-identity-rate-limit.test.ts` fresh device IDs share the account budget, refused proofs do not spend it, storage error fails closed; `worker/test/removal-fence-and-recovery-rotation.test.ts` route refusals |
| C2 | Compromised CI runner reads beyond scope | CI runner | Dedicated CI vault, machine read-only identity, revocable; the machine records its reads as `secret_read` audit entries the owner decrypts, each attested by the Worker to the appending device, so the owner's client sees which machine read what, and flags any other event type a machine writes, once the CLI writes and checks them ([agentkit#4444](https://github.com/bestagentkits/agentkit/issues/4444); until then the stream holds no machine reads) ([#14](https://github.com/bestagentkits/ak-vault/issues/14), [spec §7.1](../protocol/v1/spec.md#71-event-plaintext)); the append needs `vault:write`, so the machine's token must request it (ak-web grants the vault scopes a device's token request names, whatever its session kind), and a machine holding a `vault:read`-only token cannot record its reads; a compromised runner can skip the append, so the stream shows the reads a machine reports, and the operational log still records every request; the Worker refuses the recovery-identity path for `session_kind` `machine` ([#42](https://github.com/bestagentkits/ak-vault/issues/42)) and every recovery operation but the genesis seal (`GET /recovery`, a replacing `PUT /recovery`, recovery-key rotation) for a `machine` session even on an owner-role device ([#90](https://github.com/bestagentkits/ak-vault/issues/90)); incomplete until ak-web marks machine sessions with the claim ([ak-web#578](https://github.com/bestagentkits/ak-web/issues/578), required before #6 ships) | #6 tests (post-MVP); `red-team-tenant-and-role-isolation.test.ts` (marked machine refused, unmarked token refused `401`); `recovery-fetch.test.ts` "recovery operations by members" and "genesis seal" |
| I5 | Stolen or leaked AgentKit API key used to sync ([#74](https://github.com/bestagentkits/ak-vault/issues/74)) | Holder of an API key | The key never mints vault tokens. Through [ak-web#583](https://github.com/bestagentkits/ak-web/issues/583) (live in staging and production) it is exchanged for a revocable `api_key_device` session bound to a device key (ak-web). The Worker refuses that session on the recovery bundle, the membership read by a non-member and recovery enrollment, so the key alone cannot collect bundles for offline guessing. Joining an existing vault needs a `device_add` signed by an existing owner device; creating a new vault is allowed. Revoking the key revokes derived sessions through the revocation webhook. Per-key device cap (5), enrolment email notice and per-key opt-in are ak-web controls (ak-web#583). Residual: a leaked key with opt-in can create vaults and devices up to the cap, and an owner who approves an unknown device enrols it. Decision (owner-delegated, recorded by an agent on the owner's behalf on [#90](https://github.com/bestagentkits/ak-vault/issues/90); it answers [#74](https://github.com/bestagentkits/ak-vault/issues/74)): approved `api_key_device` devices keep member access to items but are refused all recovery operations (`GET /recovery`, `PUT /recovery`, recovery-key rotation), even with an owner role. Amended by [#152](https://github.com/bestagentkits/ak-vault/pull/152) (agent-directed, then confirmed by the owner on 2026-10-27, relayed from chat and recorded by an agent on the owner's behalf on [#149](https://github.com/bestagentkits/ak-vault/issues/149#issuecomment-6435157779)): the first `PUT /recovery` of a vault without a bundle (genesis seal) is allowed, because the CLI seals right after an API-key genesis. The Worker enforces it ([#90](https://github.com/bestagentkits/ak-vault/issues/90)): an `api_key_device` or `machine` session gets `403 forbidden` on a bundle read, a `PUT /recovery` that would replace a stored bundle, and a rotation, whatever the device's role; it may store only the genesis seal of a vault that has no bundle, so an API-key-created vault is recoverable ([spec §9 item 4](../protocol/v1/spec.md#9-transport-authentication-worker)). Residual: the Worker trusts the `session_kind` ak-web sets; a token without it is refused (`401`, [#88](https://github.com/bestagentkits/ak-vault/issues/88)), but one ak-web mislabels as `email_otp` is not; a rekey from such a session leaves the bundle stale until an email-OTP owner device reseals it (limitation "Only an email-OTP owner session can reseal a bundle"). Revocation of derived sessions is an ak-web control; the Worker checks revoked `sid` per request | `worker/test/recovery-fetch.test.ts` "human email-OTP sessions only", "recovery operations by members" and "genesis seal"; `worker/test/auth-token.test.ts` session kinds |
| X1 | Forged or replayed relayed result, or a result from another device | Network, another device, a Worker bug | `hello` and every `result` signed by the device key (`akv1/relay`, `akv1/relay-result`); `device_id` = token `did` and the upgrade key; one answer per `call_id`, late or unknown results dropped ([spec §9.7](../protocol/v1/spec.md#97-relay)) | Vectors: `relay-frames.json` bad signature, other device's signature; relay Worker tests |
| X2 | A revoked or removed device, or a revoked grant, keeps relaying or calling | Stolen device, removed device, revoked MCP client | Revocation and vault membership checked before every relayed call (`sid`, `did`, minimum `iat`; `did` still a current human device of the vault); `reauth` before token expiry or close 4401; MCP tokens live at most 600 s and `sid` = `grant_id` reuses the revocation webhook | Relay and MCP Worker tests: revoked `did` mid-connection, revoked grant |
| X3 | Prompt-injected MCP client exfiltrates values or escalates | Remote MCP client | No reveal tool; results never carry values except `run` output after device-side redaction; scopes map to tools (`vault-mcp:read`/`write`/`use`); the device applies its own grants, `run` needs a pinned `exec` grant and never prompts from the relay | Vectors: `relay-frames.json`; device-side tests (agentkit) |
| X4 | Tampered, replayed or cross-account sealed operation, or one applied twice | Storage reader, replay of queued data, another account's MCP client | AEAD with AAD over vault, ID, epoch, origin (including the requesting account) and time; sealing only for an `owner`/`editor` account with `vault-mcp:write` and never while `rekey_required` is set; queue served only to the requesting account's devices, which refuse another account; a pending operation of a revoked MCP grant or token age is cancelled before the queue is served (the registry failing closes `503`; one already served to a device, or queued in the instant of a drain, is not recalled); draining devices dedupe `sealed_id`, enforce TTL and time bounds, and write a normal signed record audited `sealed_applied` / `sealed_refused`. A live compromised Worker can still seal what it likes (limitation below) ([spec §3.6](../protocol/v1/spec.md#36-seal-key-and-sealed-operations)) | Vectors: `seal-key.json`; `sealed-op.json` tampered AAD, wrong epoch, and drain admission (`checkSealedDrain`): replayed `sealed_id` (also after its TTL), another account, expired and too-far-future `ts`; Worker sealed-inbox tests: revoked grant and minimum `iat` cancel pending operations, registry failure `503`; device drain tests (agentkit) |
| X5 | Substituted seal key, so a later reader of stored queue entries can open them | Storage or document substitution | Seal-key document signed by an owner device current at its `membership_seq`; devices holding `VK[e]` recompute `seal_pub[e]` and refuse a mismatch; the MCP handler seals only to the current-epoch document | Vectors: `seal-key.json` non-owner author, wrong `seal_pub`, untrusted anchor, forked or longer witnessed checkpoint |
| X6 | Name-tag lookup misleads a reader into acting on the wrong item | Server | Tags are unsigned hints: a reader decrypts and compares the name before acting; a tag must match the record's `key_epoch`; tombstones carry none ([spec §3.7](../protocol/v1/spec.md#37-name-tags-keyed-blind-index)) | Vectors: `name-tag.json`; lookup Worker tests |
| X7 | Browser session changes membership or reads recovery | XSS in `/app`, stolen browser token | `browser` session kind refused (`403`) on genesis, every membership POST, recovery bundle and identity routes, seal-key PUT and the sealed queue; strict CSP, SRI, no third-party code; sync token TTL 300 s | Worker tests: browser session refusals; CSP header test |
| X8 | Synced profile field forged in another device's name | Malicious member, server relaying old fields | Per-field provenance: changed fields carry the record author and time, unchanged fields keep prior provenance; violating fields dropped and audited `profile_provenance_invalid`; another device's field shown as `sync`; the own label is transitive and comes only from this device's own write history, so a field kept without a held base revision stays `sync` while carried, even through the device's own later records ([spec §5.1](../protocol/v1/spec.md#51-profile-layout)) | Vectors: `profile.json` cases and `chains` (`forged_without_prev_never_becomes_own`); `red-team-profile-provenance.test.ts` / `red_team_profile_provenance_test.go` |
| X9 | Malformed or substituted enrollment code joins the wrong device | Network, phishing | Closed key set, exact contexts, version and size checks; owner role and `human` kind required; SAS confirmation on approval ([spec §3.8](../protocol/v1/spec.md#38-enrollment-codes)). Committed codes (`akj2-`/`ako2-`/`akr2-`, [spec §3.9](../protocol/v1/spec.md#39-committed-enrollment-codes)) bind the SAS to a prior commitment, so, when a joiner creates each join only on explicit human action, accepts one offer per join and counts every reveal not followed by its own `device_add`, and an owner draws a fresh `nonce_i` per commitment, holds at most one pending enrollment that expires after 10 minutes, issues each offer only on explicit human action and counts abandoned offers, and both keep their counts across restarts and stop after three, a forged code matches with probability 10^-6 per enrollment attempt, counted on both devices. The stop limit is per device: each owner device of an account counts separately, so k owner devices allow up to 3k owner-side attempts. The uncommitted `akj1-`/`ako1-` SAS does not: an attacker who can alter the codes finds a matching nonce in about 10^6 hashes, so those codes must travel over an authentic channel, see the limitation "Uncommitted enrollment SAS" below | Vectors: `enroll-codes.json`, `enroll-commit.json` (ground nonce refused); dashboard joiner: `packages/vault-app/test/dashboard-flow.test.ts` (enrollment: one offer per join, committed digest over origin and anchor, attempt stop) |
| X10 | Relay or MCP flood exhausts an account | MCP client, stolen token | Per-client and per-account MCP rate limits, per-device in-flight cap, per-account connection cap, sealed queue cap with `sealed_queue_full`; for write requests a per-client `secrets_prepare_write` rate, a per-client open cap and per-account caps (open and retained, per vault) with `too_many_requests` ([spec §10](../protocol/v1/spec.md#10-errors-and-limits)) | Relay and MCP rate-limit tests; `write-request.test.ts` rate limit |
| X11 | Server shows a browser device two histories, rolls its log back, or serves a removed device's later records through an incremental pull | Compromised or restored server, a second tab with older state | The verified position is merged and saved in one transaction (each component only moves forward); a counter reached again with another head, from the store or another tab, is refused as `fork` or `rollback` and nothing is written; each pull first adopts the newest stored position. Within a visit the dashboard fetches only entries after its own verified cursor. Any removal it had not seen that is fenced below the cursor, any mismatch with the server's claimed tip (a cheap consistency check, not a guarantee: a lying server only forces a full replay) and any verification failure repeat the full replay, whose verdict is final. A clock more than 60 s off the vault's `Date` header is reported as such instead of looping the sign-in. A server that keeps serving one consistent history, including one that withholds updates, is not detectable (limitation in [ADR 0001](../adr/0001-opt-in-zero-knowledge-sync.md)). The IndexedDB transaction itself is not covered by an automated test | `packages/vault-app/test/dashboard-flow.test.ts` (shrunk log, stale tab, fork alarm, incremental cursor, removal at a seen fence, clock skew, lock during a pull); `test/units.test.ts` (merge and compare-and-save rule) |
| X12 | Dashboard history or restore used to bypass CAS, a tombstone, a removal fence or key rotation, or to reveal a value | Hostile server, concurrent device, XSS in `/app` | History is projected only from the log the browser verified (a gap, a forged record, a relabelled branch and a withheld entry are refused before any history shows); entries are metadata and never carry a payload. Restore and resolve write a new record under the current key epoch at the verified head by CAS, so a concurrent write becomes a preserved branch and the Worker still refuses a non-current epoch, a removed author or a pending rekey; a deletion, a deleted item, a branch, an unreadable revision, a value from before the item's latest deletion and a value a removed device wrote or could hold cannot be restored; resolving is refused while any open branch is a deletion or unreadable; both need an explicit confirmation. Limits: restore opens the old value in browser memory (the same trust as every head the dashboard opens, ADR 0002) and a script running in `/app` could therefore read it, which the strict CSP, SRI and Trusted Types are there to prevent; restoring an old credential does not make it valid at its provider; history older than 200 entries per item is in the signed log but not listed | `packages/vault-app/test/dashboard-history.test.ts`, `packages/vault-app/test/history.test.ts` |
| X13 | A write request is read, completed or replayed by someone other than the person who owns it: a phished or leaked link, another account's device, a non-browser session, a second completion, a request outliving its grant, or a completion that overwrites another secret | Phishing, another member, stolen token, revoked MCP client | The request ID authorizes nothing: every route needs a `browser` session of the requesting account with a device proof; another account's or an unknown request is `not_found`; completion is single-use and in the same transaction as the item PUT; the server checks the operation against the target item and expiry, re-checks the requesting grant's revocation before serving or completing it and fails closed; a stale base revision closes it as `conflict` with a preserved branch, never an overwrite; the browser device resolves the name before writing ([spec §3.10](../protocol/v1/spec.md#310-write-intents-human-write-requests)) | `write-request.test.ts`: account, vault and session-kind binding, single use, operation mismatch, conflict, revoked grant, malformed parameter |
| X14 | Write-request target tampered or exposed: the stored name read from a dump, an intent swapped between requests or vaults, or opened as a sealed operation | Storage reader, server | The name and purpose are stored only inside the write intent, sealed to the current epoch's `seal_pub` with AAD over vault, request ID, epoch, origin, operation and times under its own context `akv1/write-intent`; ciphertext cleared on close or expiry; the MCP tool takes no value and never echoes an argument | Vectors: `write-intent.json`; `write-request.test.ts` storage dump and log scan for the planted name and value, refused `value` argument |
| X15 | An input-request link is used by someone other than the requesting account, submitted twice, or its value planted after expiry ([ADR 0004](../adr/0004-device-sealed-input-requests.md)) | Phishing, leaked link, another account, stolen token | The link carries a public key and opaque IDs, never a capability: both input-request routes need an `input` session token of the requesting account (its own audience `<origin>/input`, so no sync, relay or MCP route accepts it) and re-check grant revocation by `sid`, failing closed; another account's request is `not_found`; the submission is claimed `submitted` in one transaction before relay, so a second one is refused; expiry is checked at claim and again in the item PUT, which also requires the recorded device and account and completes the request in the same transaction; the routes are off unless `VAULT_INPUT_REQUESTS_ENABLED` is set | Worker input-request tests: token matrix, account binding, single use, expiry, device offline, revoked grant, PUT device/account binding |
| X16 | An input seal opened by anyone but the one device, moved to another request, device, account or name, or opened as a write intent or sealed operation | Storage reader, server relaying ciphertext, edited fragment | Sealed to a per-request X25519 key the device holds in memory only; AAD over request ID, vault, account, device, name, purpose, operation and expiry, rebuilt by the device from what it recorded; own HKDF `info` and AAD `ctx` `akv1/input-seal`; the Worker relays the ciphertext and never stores it; the device drops the key before writing ([spec §3.11](../protocol/v1/spec.md#311-input-seals-device-sealed-input-requests)) | Vectors: `input-seal.json` (each AAD field changed, wrong key, context separation); device tests (agentkit) |
| K1 | Mailbox or mail-provider compromise yields the backup file | Mailbox holder, mail provider | The file holds only ciphertext under a key derived by Argon2id (`t>=3`, `m>=64 MiB`, default 256 MiB) from a separate passphrase; the generated passphrase has 160 bits; header fields and parameters are authenticated, so a file with a relabelled header field or parameter fails to open. Residual: offline guessing of a weak chosen passphrase, and a mailbox holder can also sign in by email OTP, so the passphrase is the second factor ([ADR 0005](../adr/0005-client-encrypted-recovery-kit-email-backup.md#residual-risks-state-them-wherever-the-feature-is-described)) | Vectors: `kit-backup.json` wrong passphrase, header and parameter relabel, ciphertext, nonce and salt tamper, below-minimum parameters |
| K2 | A file for another account, vault or an obsolete recovery key is opened and trusted, or a hostile file exhausts the client | Attacker supplying a file, stale mailbox copy | The opener supplies the expected account (and vault, recovery signing key) and refuses a mismatch before any key derivation; recovery still checks the bundle key against the membership chain; Argon2id bounds `t<=10`, `m<=512 MiB`, `p<=4`, a 4096-byte file cap and a 1280-byte ciphertext cap are checked first. Residual: an obsolete file still opens any copy of the bundle it was sealed with and yields the vault keys that bundle held, and enrollment by it is refused only after `recovery_rotate` ([ADR 0005](../adr/0005-client-encrypted-recovery-kit-email-backup.md#residual-risks-state-them-wherever-the-feature-is-described)) | Vectors: `kit-backup.json` wrong account, vault and recovery key, `m` above maximum, oversize file |
| K3 | The passphrase or kit leaks through the delivery path, a log or an agent transcript | ak-web, log pipeline, prompt-injected agent | Encryption happens on the trusted device before upload; ak-web validates structure only and stores nothing after the attempt; clients read the passphrase only from the user ([spec §3.12](../protocol/v1/spec.md#312-recovery-kit-backup-client-encrypted-email-backup)); delivery tests inspect payloads for seeded synthetic secrets in ak-web and agentkit | Unit test: ciphertext carries neither key nor origin (TypeScript); payload and log inspection tests in agentkit and ak-web, tracked on [#209](https://github.com/bestagentkits/ak-vault/issues/209) |
| A1 | A forged, upgraded or replayed approval lets an agent use a secret | Server, network, MCP client | Decisions are Ed25519-signed by an enrolled human `owner`/`editor` device under `akv1/approval-decision`, bound by `request_digest` to one request, device and vault, and so to its sealed subject, `exec` included. Writing a grant of that same scope only (an exec-scope allow only for that program, hash and variable, an ordinary allow never an exec scope) is a requester obligation in §3.13 that this repository's vectors and tests do not prove; its tests belong to the `ak` CLI (bestagentkits/agentkit#4441, not yet shipped); the requester re-verifies against its own membership view and accepts one decision per open request; the server refuses a second decision (`409`) ([spec §3.13](../protocol/v1/spec.md#313-access-approvals-remote-approval-of-a-secret-use)) | Vectors: `approval.json`; `worker/test/approval-request.test.ts` (replay, self-approval, machine approver, cross-account); `packages/vault-app/test/dashboard-approval.test.ts` |
| A2 | The approval channel leaks which secret, agent, project or exec program is in use, or a value | Server, network | The subject is sealed under HKDF(VK[e]); the server stores ciphertext plus account, device, epoch, state and times; no value is ever part of a request or decision | Vectors: approval AEAD; dashboard test asserts the subject never crosses the wire in the clear |
| A3 | A remote MCP client or prompt-injected agent approves its own request | Agent, MCP client | MCP can only list metadata and deny; `secrets_approvals_allow` returns a dashboard link where an enrolled browser device signs; the requesting device cannot approve itself | `worker/test/approval-request.test.ts` (MCP tools) |
| A5 | An MCP client of the account denies every pending request | MCP client | Accepted: a deny only refuses access and is recorded with the client ID; disconnect the client | `worker/test/approval-request.test.ts` |
| A6 | A request whose subject renders as something other than its real text misleads the approver | Member device, prompt-injected agent | The displayed subject text (`secret`, `project`, `purpose`, `reason`, `exec.path`) refuses every code point the §5.1 text rules forbid (controls, bidi marks, embeddings, overrides and isolates, the zero-width space, line and paragraph separators, the byte order mark); `agent` is printable ASCII. An approver refuses such a subject as `bad_request` and never shows it ([spec §3.13](../protocol/v1/spec.md#313-access-approvals-remote-approval-of-a-secret-use)). Limit: visually confusable but allowed characters (homoglyphs from other scripts) are not refused | Vectors: `approval.json` `secret_*`, `project_*`, `purpose_*`, `reason_*`, `exec_*_path` refusals and `text_joiners` |
| L1 | A fabricated or swapped lease request gets values sealed to an attacker's lease key | Server, leaked API key, network | The request is self-signed, so the approving device opens and grants only a request whose full digest equals the lease code the person entered from the sandbox (`forbidden` otherwise); the code is 32 bytes, never truncated ([spec §3.14](../protocol/v1/spec.md#314-sandbox-secret-leases)) | Vectors: `lease.json` (`wrong_lease_code`, `swapped_lease_pub_same_code`, `resigned_swapped_lease_pub`) |
| L2 | The lease channel leaks which secrets a sandbox asked for, or a value | Server, network | References are sealed to `seal_pub[e]`, values to the one-time lease key; the server stores ciphertext plus account, request device ID, approver, decision, state and times | Vectors: `lease.json` AEAD; `worker/test/` lease tests (no reference or value in any response or log) |
| L3 | A grant is replayed, moved to another lease, outlives its TTL, or carries a var the person did not approve | Server, network | Grant AAD and signature bind lease ID, account, requester, lease key and request digest; expiry ≤ `ts + ttl_s`; the sandbox refuses a var it did not request; the server releases an allow once (`fetch` in the vault transaction) and only while its approver is still a current human writer with the same key and the key epoch is unchanged | Vectors: `lease.json` (`replay_on_other_request`, `expired`, `ttl_overrun`, `non_approved_var`); worker lease tests (second fetch `409`) |
| L4 | An agent or non-human device approves a lease | Agent, machine device | Grants are signed by a human `owner`/`editor` device whose current `sign_pub` is `approver_key`; machine and reader devices are refused; the CLI applies its agent-ancestor guard; a requester never grants itself | Vectors: `lease.json` (`self_grant`); worker lease tests (machine, reader, wrong key) |
| L5 | A sandbox token or non-member key reaches other vault data | Leaked API key, sandbox | The lease identity reaches only its four routes, needs a member account's `api_key_device`/`email_otp` token, a key that is not a current or removed device, a proof, a live revocation lookup and a per-account budget; status and fetch answer only the requesting key | Worker lease tests (auth, isolation, budget) |
| A4 | Request flooding or stale requests | Member device | Per-device, per-account and retained caps, 60 s..24 h lifetime, sweep to `expired`; a withheld decision fails closed | `worker/test/approval-request.test.ts` (caps, expiry) |
| H1 | Someone other than the operator bootstraps a standalone issuer, or a bootstrap is replayed | Network, a reader of an old secret | Bootstrap is `404` unless the operator set the one-time secret; the request carries an HMAC under it (constant-time check) and the key's own signature, `ts` within ±60 s; a used secret is remembered by a domain-tagged hash and refused (`409`), so a leaked secret after use enrols nothing; a used or revoked key never re-enrols ([spec §9.9](../protocol/v1/spec.md#99-standalone-issuer-self-hosted)) | Vectors: `issuer.json` `bootstrap_invalid`; `worker/test/standalone-issuer.test.ts` bootstrap refusals, reuse, reset |
| H2 | A standalone token minted for a key nobody enrolled, a revoked key, another enrolment, or with a widened kind | Network, revoked device, attacker key | Mint requires the key's signature over `aud`, `scope`, `sid` (= device ID) and `ts`, then an active enrolment; unknown and revoked keys get one answer (`403`); every token is short-lived (120 s), so revocation is enforced at mint; standalone verification accepts only the deployment's own keys and only `owner_key`/`machine`, external deployments refuse `owner_key` | Vectors: `issuer.json` `token_request_invalid`; `worker/test/standalone-issuer.test.ts` mint refusals, foreign-key and kind refusals, rotation |
| H3 | A machine, unknown or revoked key enrols, revokes or lists keys, an enrolment document is forged or replayed late, or a stolen human device enrols a key of the attacker's | Machine device, attacker key, thief of a human device | Only an active `human` key may sign `issuer_enroll`/`issuer_revoke`/`issuer_list`; `by` must be the signer's device ID; documents live at most 600 s (list requests ±60 s); a key cannot enrol itself and enrols once; revocation cascades to every key the revoked key enrolled, transitively, and the owner-signed key list shows every key with its enroller; a key enrolled by an owner key cannot take the recovery-identity path (only the bootstrap key's `owner_key` tokens carry `recovery_identity: true`), so it cannot fetch the sealed recovery bundle unless it is a vault member. Limit: per-key revocation only covers keys the owner knows were exposed; **after a suspected compromise of a human key the remedy is a bootstrap reset**, which revokes every key at once | Vectors: `issuer.json` `enroll_invalid`, `revoke_invalid`, `list_invalid`, `session_claims`; `worker/test/standalone-issuer.test.ts` enrolment, revocation and list refusals, cascade, recovery identity for the bootstrap key only |
| H4 | A misconfigured standalone deployment (issuer not the audience, missing or mismatched signing key) serves tokens or enrols keys | Operator error | Fail closed: every verification, mint, enrolment, bootstrap and JWKS answer `503`; the JWKS publishes public halves only. If a human key, the signing key or the Cloudflare account may have been exposed, the remedy is to rotate the signing key and run a bootstrap reset with a new secret, which revokes every enrolled key | `worker/test/standalone-issuer.test.ts` configuration refusals, bootstrap reset |
| H5 | Flooding the unauthenticated issuer routes blocks minting for the whole deployment, or probing them learns which device IDs are enrolled | Any client on the network | Availability only: every issuer route reaches the one `issuer:<audience>` registry object and carries no in-Worker request budget, so the self-host guide recommends a Cloudflare rate-limiting rule on `/v1/issuer/*` (volumetric flooding is left to the platform, as in D2). Bodies are capped at 4096 bytes; bootstrap checks its 256-bit secret's MAC before any registry call; the token and key-list requests verify their signature before the registry lookup; enrolment and revocation answer an unknown signer and a bad signature alike (`403`), so they are no oracle for enrolled device IDs, and the token route gives unknown and revoked keys one answer. Nothing is disclosed by flooding | `worker/test/standalone-issuer.test.ts` forged enrolment and revocation answered like an unknown signer |
| M1 | A relay (the Worker) grinds the invitation SAS and enrolls its own device in a shared vault | Server | Commit-reveal ([spec §3.15](../protocol/v1/spec.md#315-member-invitations)): the joiner's join carries only `commit` over its device record, `nonce_j` and label; the inviter device signs an offer over that commit and its fresh `nonce_i` only after a human selects the join; the joiner reveals only after verifying the offer under `inviter_sign_pub` from the code (never a key from the Worker), accepts one offer per commit, and the inviter checks the reveal against the commit before showing a digit. The SAS covers the full device record. **Bound (analysis, not a vector):** the inviter device signs at most `a` = 5 offers per invitation, so the chance that a malicious Worker enrolls its own device is at most 5 x 10^-6 per invitation and N x 5 x 10^-6 over N invitations; the inviter device enforces it, not a Worker limit. The third wrong SAS entry cancels the invitation, which is stricter than `a` and does not change the bound | Vectors: `invite.json` (reveal not matching its commit or with a substituted `kx_pub`, nonce or label; nonce sent in the join; offer over a foreign commit; second offer for a revealed commit; attempt above `a`; flows `attempt_above_a`, `third_wrong_sas_cancels_invitation`) |
| M2 | A forged, re-scoped or stale invitation document makes an outsider an owner, a member of another vault, or a member after expiry | Server, network | Invitations are signed under `akv1/invite` by a human owner device current when verified (removal voids its invitations); role only `editor` or `reader`; `exp - iat` at most 72 h; `secret_hash` binds the code's secret; only `shared` vaults; the joiner checks vault, invitation ID, signer `kid(inviter_sign_pub)`, role, secret hash and `exp`, and a reader marks a document that fails as unverifiable | Vectors: `invite.json` `verify_invitation` (expired, non-owner, removed owner, outsider, other key, wrong vault, personal vault), `invalid_invitation` (owner role, extra key, lifetime), `verify_offer` (wrong secret, wrong role, expired, other inviter) |
| M3 | An offer, `invite_accept` or checkpoint signed by another owner device, or a server showing the joiner an older chain prefix | Server, another owner device | The offer, its checkpoint and `invite_accept` are accepted only from `initiator` = `kid(inviter_sign_pub)`; after the `member_add` the joiner verifies the chain from `trust_anchor` with the offer's checkpoint as witnessed (`rollback` on an older prefix), and that the inviter added exactly its own device record with the invited role | Vectors: `invite.json` `verify_offer` (signed by another owner device, checkpoint of another author), `verify_accept`, `membership` (`old_checkpoint`, other role, other `kx_pub`, extra device, other trust anchor) |
| M4 | Someone who saw a code locks the invitee out by joining first, or a cancellation forged by a non-owner ends an invitation | Holder of a leaked code, member | A join does not use up the invitation and gives no priority; the owner selects which join to answer; only a cancellation of scope `invitation` signed by a current human owner device, acceptance or expiry ends it | Vectors: `invite.json` flows `second_join_does_not_void`, `status` (`second_join_does_not_void`, `join_cancel_keeps_invitation`), `verify_cancel` (editor and removed-owner authors) |
| M5 | An outsider uses the invitation path to read vault data, probe which vaults and invitations exist, or exhaust the vault | Holder of a leaked code, any signed-in account | The invitee identity ([spec §9.10](../protocol/v1/spec.md#910-invitation-routes)) reaches only join, reveal and the offer and `invite_accept` of its own join (same `sub`, `did`, key and commit); it needs an `email_otp` session, a key that is no current or removed device of a non-member account, a proof and a live revocation lookup. Unknown vault, unknown invitation, wrong secret, expired, void, cancelled and accepted invitations, an expired join and another caller's join answer one `403 forbidden` after the same lookups; budgets and refusals are counted per account, not per device ID; open invitations are capped per vault and a join expires 15 minutes after its commit. Limit: there is no per-invitation join cap (D4), so availability against many signed-in accounts rests on the per-account budget and the join expiry | `worker/test/invitation-invitee.test.ts` (each D4 refusal, same lookups, budgets), `worker/test/invitation-routes.test.ts` (D9 refusals, second join does not void), `worker/test/red-team-disclosure-scan.test.ts` (no secret or code in a response, log or dump) |

Rows X1–X16 cover remote access (ADR 0002, ADR 0004); their vectors and tests land
with the implementation, before the feature leaves staging. Rows K1–K3 cover the
recovery kit email backup (ADR 0005). Rows M1–M5 cover member invitations
(ADR 0003); the protocol vectors ship with spec §3.15 and the Worker routes (§9.10) with
their negative tests.

## When the operator is the user (self-hosted)

A self-hosted Worker ([ADR 0008](../adr/0008-self-hosted-vault.md)) moves the server
operator role from AgentKit to the person. What changes:

- **Operator and user coincide.** The metadata the Worker sees (vault IDs, sizes, times,
  device public keys, and in standalone mode the enrolled issuer keys and their times)
  stays in the person's own Cloudflare account. Cloudflare still hosts the data and sees
  what the Worker sees.
- **Root of trust in standalone mode.** Control of the Cloudflare account replaces
  control of an email inbox: whoever holds it can set a bootstrap secret, reset the
  issuer to a key of their choosing and mint tokens for it (rows H1–H4). They still
  cannot read a secret or join a vault without an owner device's signature or the
  recovery kit and password, because the issuer never adds a member, device or
  recipient. They can fetch the sealed recovery bundle through the recovery identity
  and guess the vault password offline, as a holder of an `email_otp` session can on
  the hosted service (row I4). The account needs strong second-factor sign-in.
- **Upgrades are the person's job.** A self-hosted Worker can lag behind clients; the
  `/v1/meta` version checks keep that safe but can stop sync until it is upgraded.
- **A hostile server.** A person persuaded to pin an attacker's server would upload a
  new vault's sealed recovery bundle there (offline guessing of the vault password).
  The CLI's explicit server pin (ADR 0008 D5, agentkit) bounds that; it is not built yet.
- **Unchanged.** A compromised self-hosted Worker has the powers of a compromised hosted
  Worker: refuse, delay, roll back (detected by checkpoints), see ciphertext and
  metadata, and no more.

## Explicit limitations

These are accepted and must be stated wherever the guarantees are described:

- **Member invitations ([ADR 0003](../adr/0003-owner-signed-member-invitations.md#limits-stated-plainly)).**
  The Worker can withhold, delay or drop an invitation, a join or an offer
  (availability, not confidentiality). The six digits prove only that the owner compared
  them with whoever read them out: the account ID the owner sees is asserted through the
  Worker and the label is the joiner's own text, so the owner MUST compare the digits over
  a channel that already authenticates the invitee and is not the one that carried the
  code; an owner who does not can enroll a stranger who holds a leaked code. A leaked code
  lets a stranger spend attempts and the three wrong entries, and so block the invitee
  until the owner cancels and reissues; the code itself never suffices for membership.
  The offer discloses its checkpoint (sequence numbers and key epoch) to a holder of the
  code before membership. A browser device is a human owner device, so a compromised
  dashboard origin could sign invitation documents that another channel delivers. A new
  member holds the vault-wide key from the epochs it was given (by default the current
  epoch only) and keeps what it read after removal. An invited editor or reader cannot
  enroll a second device in v1. The `a` x 10^-6 bound holds only while the inviter
  device keeps its attempt count; it is per invitation, not per vault.

- **Sandbox leases hand plaintext to the sandbox.** Every approved value is readable by
  the sandbox and its agent until the lease expires, and there is no clawback after the
  fetch. The sandbox cannot verify the vault's membership: unless it pins the approver
  device IDs, a hostile Worker can seal values of its own choosing to the lease key (it
  never learns a vault value), and a substituted seal key exposes the requested
  references, not values ([ADR 0007](../adr/0007-sandbox-secret-leases.md#honest-boundary)).

- **Input requests and a live compromised Worker.** A Worker under attacker control
  can put its own public key in an input-request link or serve a hostile form, and
  then read the typed value. This is the D7 boundary of ADR 0002, not a new one; the
  form cannot check the device's signature because it holds no vault chain. Input
  requests protect the value from the AI context, storage dumps and leaked links,
  and the device must stay online from the request to the submission
  ([ADR 0004](../adr/0004-device-sealed-input-requests.md#residual-risks)).

- **Uncommitted enrollment SAS.** Shipped CLIs still produce and answer only the
  `akj1-`/`ako1-` codes of spec §3.8; the dashboard prints committed `akj2-` codes by
  default and keeps `akj1-` as a labelled, warned fallback for those CLIs, so a browser
  enrolled with today's CLI still uses the uncommitted form. The `akj1-`/`ako1-`
  six-digit SAS can be ground by an attacker who alters the code channel ([spec §3.5](../protocol/v1/spec.md#35-owner-recovery-signing-key-and-sas-enrollment)).
  Until every client uses the committed codes of spec §3.9 and the owner device
  refuses the uncommitted form, enrollment of a device that uses the uncommitted form
  authenticates only against an attacker who cannot alter the codes. A committed
  joiner is not weakened by swapping its join for an uncommitted one.
  The uncommitted codes therefore need an authentic channel: the user moves them
  between their own devices, and no flow may relay them through the Worker or another
  service; a relayed flow needs the committed codes on both sides
  ([spec §3.8](../protocol/v1/spec.md#38-enrollment-codes)).
- **Passwords chosen before the Unicode pin.** A client checks a password or backup
  passphrase the user chooses and refuses a code point unassigned in Unicode 15.0, so a
  newly chosen password opens on every client. The check runs at password entry, not
  inside sealing. A reseal or re-wrap with the password already in use (the recovery
  bundle reseal that ends every removal, a parameter upgrade) must keep working, or a
  removal would stop halfway with a bundle that cannot enroll a device. So a password
  chosen earlier with such a code point (for example a Unicode 16.0 emoji) keeps
  sealing and opening. It opens only on clients whose NFC tables agree with the sealing
  client's, until the user changes it. A client that skips the check at entry gets no
  portability guarantee for that password
  ([spec §11](../protocol/v1/spec.md#11-clarifications-fixed-by-the-reference-implementation-normative);
  vectors: `edge-cases.json` `password_unicode.legacy_wrap_opens`).
- Recovery kit email backup (ADR 0005): the file is only as strong as the backup
  passphrase, since anyone who obtains the file can guess it offline. A mailbox
  holder can also sign in by email OTP, so a weak passphrase turns the mailbox into
  account and vault access. Forgetting the passphrase makes the file useless and the
  service cannot help. Disabling the backup cannot erase delivered mail, and a file
  made for an earlier recovery key still opens to that key and the vault keys its
  bundle held. The format has had no independent review.
- **CI bundle.** The [CI bundle](../ci-bundle.md) is outside sync and protocol v1: a
  file of selected values sealed with age to one dedicated key. The CI provider holds
  that key, the runner and child process see plaintext, a compromised job can exfiltrate
  it, a copy of a bundle cannot be revoked remotely, and refresh and rotation are an
  operator action. It has no agent or grant check: it must feed only reviewed code,
  never a step that runs a coding agent. It is not workload-side zero knowledge.
- **Withholding never-seen updates.** A malicious server can freeze a new or
  long-offline device at any state it has not yet witnessed. Detection needs a
  second channel (another device's checkpoint, SAS transfer, or the recovery
  bundle). No transparency log or gossip in v1.
- **A device resuming from its cursor does not see a restore below it.** A device
  that only reads positions above its own cursor cannot compare heads at a
  restored position. Comparing the served current head catches an operational
  restore, not a server that serves the head the device expects. The device keeps
  the records it holds (a re-served older revision is refused as a replay), but
  records members wrote on the restored line still apply by compare-and-swap.
  Reading the log again with the kept head at the witnessed position, or comparing
  its own state digest with another device's checkpoint at that checkpoint's
  position, detects it ([spec §6](../protocol/v1/spec.md#6-checkpoints-anti-rollback)).
- **Vault-wide key.** Any member device can decrypt every item in the vault. Roles
  do not create per-secret read boundaries.
- **No clawback.** Values already decrypted by a removed member or a lost device
  remain exposed. Rekey protects only new material; affected items become
  `needs-rotate` and must be rotated at the provider.
- **`run` releases plaintext.** `run --env` hands the value to a child process;
  from there the v1 limits (post-inject exposure, transcripts, memory) apply.
- **Compromised local client.** Malware running as the user, or a modified `ak`,
  sees plaintext and keys. The protocol does not defend the endpoint.
- **Recovery bundle ciphertext.** Anyone holding a live owner-account session can
  download the encrypted recovery bundle and guess the password offline. A weak
  password is the residual exposure; revoking the owner's sessions after a loss
  closes the path. The per-account recovery-identity budget is kept in each vault,
  so it slows repeated reads and membership scraping of one vault but not one fetch
  per vault across an account's vaults. This includes **machine identities on the
  owner account**: a machine or CI device signed in to the owner account can take the
  recovery-identity path on any other vault of that account in which it is not
  enrolled, fetching that vault's encrypted bundle and read-only membership log.
  The owner decided to fix this rather than accept it
  ([#42](https://github.com/bestagentkits/ak-vault/issues/42)). The Worker now refuses
  the recovery-identity path, and recovery enrollment, for sessions whose token carries
  `session_kind` `machine` or `api_key_device`, and fails closed on an absent or unknown value
  ([spec §9.1](../protocol/v1/spec.md#9-transport-authentication-worker)). The refusal is
  only as good as the claim ak-web puts in the token, and it does not yet cover any
  machine identity that exists today. The claim is mandatory: a token without it is
  refused (`401`), so a token ak-web forgets to mark fails closed
  ([#88](https://github.com/bestagentkits/ak-vault/issues/88)), but a token ak-web marks
  with the wrong kind is believed. ak-web has no machine sign-in and mints no `machine`
  vault token, so a machine or CI device
  provisioned by signing in to the owner account with email OTP is an `email_otp`
  session and still takes the path. Until machine
  identities get their own sign-in that ak-web marks `session_kind: machine`
  ([ak-web#578](https://github.com/bestagentkits/ak-web/issues/578),
  [#6](https://github.com/bestagentkits/ak-vault/issues/6)), the only way to prevent the
  fetch is not signing a CI runner in to the owner account. Marking sessions is a
  prerequisite for shipping machine identities and API-key device sessions
  ([ak-web#583](https://github.com/bestagentkits/ak-web/issues/583)).
- **Audit entries are not signed per author.** Any device that held `VK[e]` can
  write audit entries at epoch `e`, including a device removed later. With a
  colluding server it can keep doing so after the rekey until the first entry at a
  later epoch is in the chain; the rekeying device MUST append one right away
  (spec §7), which closes the window. Entries at an epoch older than the reader's
  minimum epoch, whose key it lacks, are opaque: chained and epoch-checked, but
  their content is unverified. A reader without the current epoch's key is refused.
  A reader with it can still receive a chain the server truncated before the first
  entry at its minimum epoch, which is entirely opaque and passes; only a witnessed
  audit checkpoint bounds that, and clients must not present it as verified.
- **A pruned audit stream starts at an owner's checkpoint.** After an owner prune the
  cloud stream holds only the entries from the base on; history below it survives
  only in each device's local audit. A reader whose witnessed audit checkpoint lies
  below the base relies on the pruning owner's signed checkpoint for that span. A
  removed owner device's key, with a colluding server, can still present a base at or
  below the key epoch it held at removal. It never hides history written after the
  rekey that follows its removal, but entries appended between its removal and that
  rekey are still at its epoch (the Worker accepts appends while the rekey is
  pending), and it can hide them. The rekeying device closes the window by rekeying
  and appending a later-epoch entry right away (spec §7). Demoting the account that authored the current base makes readers
  refuse the stream until another owner device prunes again. Readers released before
  the prune existed refuse a pruned stream.
- **Audit attestation is server-asserted.** The appending `device_id` the Worker
  returns with each audit entry is outside the AEAD and the chain hash. It catches a
  member device writing in another device's name, or a machine device writing
  anything but its reads, while the server is honest; a compromised or colluding
  server can attest any device. Machine read entries are reported by the machine
  itself: a compromised runner can read without appending, and the stream then
  shows only what it chose to report (the operational log still has every request).
  A machine device has a lifetime quota of `machine_audit_entries_per_device` audit
  entries per vault; once spent, its reads stop being recorded until it is replaced
  by a new device. Up to `devices_per_vault` machine devices, each with its own
  quota, can together still fill `audit_entries_per_vault`; adding a device needs
  an owner-signed event.
- **The removal fence binds the log as its remover verified it.** A device that
  first reads the log after a removal detects any record substituted, dropped or
  reordered, or any `conflict_id` changed, at or below the fence. The fence cannot vouch for what the remover
  itself was shown: records the removed device got accepted before its removal
  stay valid, including any written after it was compromised but before it was
  removed. Positions above the latest fence are covered only by checkpoints and
  the withholding limitation above. A client that passed a fence before it
  learned of the removal must compare a head it kept or replay the log from the
  start.
- **Live tail shows proofs and webhook signatures sent under the old names.** The
  proof and webhook signature headers are now `AKV-Auth-Proof` and
  `AKV-Webhook-Auth-Signature`, which `wrangler tail` redacts like `Authorization`,
  `Idempotency-Key` and `AKV-Device-Key`. During the transition the Worker still
  accepts `AKV-Proof` and `AKV-Webhook-Signature`, and account members with Workers
  Tail permission see those values, along with URLs, client IPs and other headers, for
  every client that has not moved to the new names. Accepted by owner waiver as account-operator access
  ([data classification](./data-classification.md#handling-rules),
  [#61](https://github.com/bestagentkits/ak-vault/issues/61)); removing the old names is
  [#267](https://github.com/bestagentkits/ak-vault/issues/267).
- **No independent third-party review.** By owner decision on 2026-10-16
  ([record on #8](https://github.com/bestagentkits/ak-vault/issues/8#issuecomment-6212137235)) the review gate is a review by the project owner, who
  directs the implementing agents. No reviewer outside the project has reviewed the
  protocol or the Worker, and none is required for GA
  ([release gates](./release-gates.md#review-by-the-owner)). The owner accepted
  the review gate on 2026-10-16 by instruction in chat, recorded by an agent, with
  no written findings ([record on #8](https://github.com/bestagentkits/ak-vault/issues/8#issuecomment-6212706397)).
- **Production sync went live before the review.** By owner decision on
  [#8](https://github.com/bestagentkits/ak-vault/issues/8) (2026-10-16) production
  sync is live, with ak-web minting production vault tokens, before the
  owner's review and with other release gates open
  ([release gates](./release-gates.md#owner-waivers)). It is pre-release and not
  yet recommended for production credentials. Clients released up to
  `v3.0.0-beta.30` also predate the removal-fence client, which first shipped in
  `v3.0.0-beta.31` ([agentkit#2469](https://github.com/bestagentkits/agentkit/issues/2469)):
  their removals and recovery are refused, a lost device is revoked through ak-web
  instead, and they do not check change-log contents against removal fences, so
  the fence guarantee above holds only for clients that include it.
- **A live device can stall its own removal.** The fence must equal the current
  log head, so a device that keeps writing keeps the fence stale. Revoke it first;
  live revocation stops its requests.
- **Role history binds only clients that check it.** A client that verifies logged
  records with `verifyLoggedRecord` refuses records by a `reader`, a `machine` device
  or an editor demoted at or below the record's position
  ([#22](https://github.com/bestagentkits/ak-vault/issues/22)); a client that predates
  it relies on the Worker alone. Records an editor got accepted before its demotion
  stay valid, a writing editor can keep its own demotion's fence stale (revoke it
  first, as for a removal), and a client whose membership is behind a demotion it has
  not received accepts the demoted editor's records until it does (the
  withheld-updates limitation of spec §6).
- **A legacy role change has no position.** A `role_set` signed before role fences
  existed carries none and still verifies. Between the fenced changes around one, a
  record is accepted if its author was a writer under any role it held there, so for
  that span clients rely on the Worker alone, as before this revision: after a legacy
  demotion, a demoted editor with a colluding server can still place records in the
  span, up to the next fenced change of that account. An owner bounds the span with a
  fenced `role_set`, which may re-affirm the current role. Clients refuse a legacy
  `role_set` placed after a fenced one, so once a vault holds a fenced `role_set` no
  new span can open, even through a colluding server. Machine devices and roles
  outside the closed set are refused in the span too.
- **Transition window for legacy role changes.** Until the operator turns on
  `VAULT_REFUSE_LEGACY_ROLE_SET` (normally after a CLI that signs role fences has
  replaced older ones), the Worker still accepts a new `role_set` without a fence, so an owner
  on an older CLI keeps opening legacy spans in vaults that hold no fenced
  `role_set` yet. Each one has the Worker-only trust above. The setting is read fail
  closed: any value other than exactly `"false"` refuses. The owner turned it on for
  production and staging on 2026-10-29, which closes the window while it stays on.
- **Recovery bundle contents are not server-checked.** The server cannot open the
  bundle. It refuses a `PUT /recovery` whose declared sealing position predates the
  latest `recovery_rotate`, which stops an honest but stale owner device from
  replacing a fresh bundle; it cannot stop an owner device that declares a current
  position yet seals the wrong key. Recovering devices detect the mismatch
  (`forbidden`) instead of trusting it.
- **A stopped removal can strand the recovery bundle.** Every device-adding
  event, recovery included, must deliver the current key epoch, so a bundle sealed
  before the latest rekey cannot enroll a device. A removal whose author stopped
  after its rekey and before it resealed the bundle therefore makes the bundle
  unusable until a device that still syncs reseals it; if no such device remains,
  that bundle cannot recover the vault
  ([#36](https://github.com/bestagentkits/ak-vault/issues/36)).
- **Only an email-OTP owner session can reseal a bundle.** `api_key_device` and
  `machine` sessions may store only the genesis seal (the first bundle of a vault
  that has none); they are refused reading, replacing and rotating it. An
  owner-role device in such a session may still remove devices and rekey, and each
  rekey it makes leaves the stored bundle unable to enroll a device until an owner
  device in an `email_otp` session reseals it. With no such device, the vault cannot
  be recovered after that rekey. The genesis seal also lets a leaked key on an
  owner-role device of a vault without a bundle plant one first. Unlike a rekey or
  removal it leaves no signed membership event, the server cannot check it holds
  the chain's recovery key, and the honest seal that follows is refused, so the
  vault looks sealed but may not recover; this stays undetected until an
  `email_otp` owner device reads the bundle. For the same reason a non-human client
  whose seal answer was lost cannot read the bundle to check: it must retry with
  the same `Idempotency-Key` within its lifetime ([spec §5](../protocol/v1/spec.md)), and treats a `403` on the
  seal as "a bundle exists, confirm from an email-OTP device"
  ([agentkit#2744](https://github.com/bestagentkits/agentkit/issues/2744)). Refusing
  before the proof also tells a holder of the device's token, without its key,
  whether a bundle exists (`403` versus `401`)
  ([#90](https://github.com/bestagentkits/ak-vault/issues/90),
  [#149](https://github.com/bestagentkits/ak-vault/issues/149)).
- **Wraps of older epochs are optional.** A device enrolled without a wrap for an
  older epoch cannot read items still at that epoch; they are rotated forward by a
  device that can, never delivered by an unsigned late wrap.
- **Remote access puts plaintext in Worker memory** (ADR 0002 D7). While remote access
  is enabled, an MCP set's `value`, the name and purpose of a write request, relayed
  names and profile fields, and redacted run output pass through the Worker after TLS termination on their way to or from a
  device. A compromised Worker sees them; it still stores none and holds no key.
- **A compromised Worker can forge relay calls and sealed operations** for devices that
  opted in, within any MCP scope it claims. Devices apply their own grants and
  approvals, and every drained operation is a signed, audited record, but devices do
  not verify the MCP token themselves.
- **The browser device holds an owner-role key.** Script running in the dashboard can
  decrypt every item and could sign a membership event offline that another channel
  delivers; the `browser` session kind only stops the Worker from accepting it.
  Removing the browser device and rekeying is the response.
- **`run` redaction is literal.** The device removes exact released values from
  relayed `run` output; output a command encoded, split or truncated still leaks.
- **MCP clients trust the Worker for results.** They do not verify device
  signatures; only the Worker checks them, so a compromised Worker can answer an MCP
  client with anything.
- **Old writers drop synced profiles.** A client that predates the profile layout
  does not carry `meta.profile` forward, so its edit removes the item's profile.
- **A write request shows what the AI chose.** The name, purpose and operation on the
  form come from the MCP client, so a prompt-injected client can ask the person to
  store a value under a misleading name. The form shows the requesting client;
  `create` never overwrites an existing name, but the person decides what to type.
  The binding of the typed value to the requested name is enforced by the browser
  device only: the server cannot read names (ADR 0002 D8).
- **Write-request spam is bounded, not prevented.** The retained-row cap counts closed
  requests until they are purged, per account, so a runaway client can lock only its own
  account out of new write requests for up to the retention period
  ([`worker/src/limits.ts`](../../worker/src/limits.ts)).
- **`secrets_set` exposes the value to the AI.** The value is in the MCP client's
  context and tool call before the Worker sees it. A secret the AI must not see goes
  through `secrets_prepare_write` instead.
- **Offline MCP cannot read.** With no opted-in device online, MCP reads answer
  `no_device_online`; only sealed writes work (ADR 0002 D3).
- **Name tags leak name equality** within a key epoch, across that epoch's revisions.
- **Metadata.** Item counts, sizes, timing, revisions, membership and device
  public keys are visible to the server
  ([data classification](./data-classification.md)).
