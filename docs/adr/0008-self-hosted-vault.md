# ADR 0008: Self-hosted vault

- **Status:** Accepted
- **Proposed:** 2026-12-12, drafted by an agent on the owner's request
  ([#236](https://github.com/bestagentkits/ak-vault/issues/236)).
- **Accepted:** 2026-12-14, owner decision given in chat and recorded on
  [#236](https://github.com/bestagentkits/ak-vault/issues/236) by an agent on the owner's
  behalf. This is an owner decision, not a review. The answers to the open questions are
  in [Owner decisions](#owner-decisions-2026-12-14).
- **Amends:** nothing in force today. On implementation, standalone mode
  ([D3](#decision)) **widens** the new-endpoint row of the [REVIEW.md](../../REVIEW.md)
  hard rejection criteria, the remote-access route list in
  [AGENTS.md](../../AGENTS.md#security-rules-non-negotiable) and the session kinds of
  [spec §9 item 1](../protocol/v1/spec.md#9-transport-authentication-worker). Those change
  in the implementation pull requests, not here. Bring-your-own issuer ([D2](#decision))
  changes no wire behavior.
- **Tracking:** [#236](https://github.com/bestagentkits/ak-vault/issues/236); cost and
  pricing [#63](https://github.com/bestagentkits/ak-vault/issues/63); release gates
  [#8](https://github.com/bestagentkits/ak-vault/issues/8). The CLI half (server pinning,
  `ak secrets server set|show|reset`) needs an agentkit issue.
- **Wire contract:** D3 is specified in
  [spec §9.9](../protocol/v1/spec.md#99-standalone-issuer-self-hosted) with vectors in
  `protocol/v1/vectors/issuer.json`. D2 changes no wire behavior.
- **Rollout:** D2 is usable today as a preview through the
  [self-host guide](../operations/self-host.md). D3 is built now that this ADR is
  accepted, behind `VAULT_ISSUER_MODE`, off by default and set in no AgentKit
  environment; it is not usable until the CLI (agentkit) ships the bootstrap,
  enrolment and server commands.

## Context

The Worker trusts exactly one token issuer, read from configuration
([`worker/src/env.ts`](../../worker/src/env.ts)): `VAULT_ISSUER` (exact `iss`),
`VAULT_AUDIENCE` (exact `aud`, the deployment's own origin), and the issuer's public
keys from `VAULT_JWKS_URL` (an `https://` URL, redirects refused) or, inline,
`VAULT_JWKS_JSON` (documented for tests only when this ADR was proposed). Production and staging point these at ak-web. A person who wants to
run their own vault on their own Cloudflare account has two gaps:

1. **No issuer.** ak-web mints vault tokens only for its own deployments' audiences, so a
   self-hosted Worker has nobody to mint its tokens.
2. **No client setting.** The `ak` CLI derives the issuer from its registry URL
   (`AGENTKIT_REGISTRY_URL`, which also drives sign-in and kit installs) and the vault
   origin from a fixed table of two registries; any other origin needs the hidden,
   test-only `--vault-origin` flag of `ak secrets sync enable`
   (agentkit `apps/cli/internal/runtime/secretsync/akvhttp/vault_origin.go` and
   `apps/cli/internal/commands/secretscmd/sync_enable.go`, read on 2026-12-12).

Repository precedent: a new trust model is implemented only after the owner accepts its
ADR (ADR 0003 stayed Proposed and its protocol and Worker issues waited). This ADR
splits self-hosting into the part that needs no new trust model (D2) and the part that
does (D3).

### What already works (verified 2026-12-12)

- The token verifier takes issuer, audience and keys only from env, with no ak-web
  constant in the Worker source (`worker/src/auth/jwt-verify.ts`,
  `worker/src/auth/jwks.ts`). `pnpm --filter ak-vault-worker exec vitest run
  test/auth-token.test.ts test/jwks-cache.test.ts test/app-csp-headers.test.ts` passed
  (3 files, 57 tests) at `9fe1cec`.
- The [Docker two-device e2e](../../e2e/docker/README.md) already runs the real CLI
  against this Worker with a non-ak-web issuer (`fake-akweb`) configured only through
  `VAULT_ISSUER`, `VAULT_AUDIENCE` and `VAULT_JWKS_JSON`, including the kill switch and
  the signed revocation webhook. That is evidence that the Worker side of D2 works; it is
  not evidence that a person can follow a guide end to end, because `fake-akweb` is a test
  double with test hooks and must never run in front of real data.
- Revocation is env-configured too: the registry is fed by
  `POST /internal/v1/revocations` under `REVOCATION_WEBHOOK_SECRET`, and short-lived
  tokens (at most 120 s) skip the lookup because the issuer refuses to mint them for a
  revoked subject ([spec §9 item 3](../protocol/v1/spec.md#9-transport-authentication-worker)).

What does **not** work without ak-web: the CLI's sign-in and token mint call ak-web's
account API (`/api/agentkit/auth/*`, `POST /api/agentkit/vault/token` with a request
signed under context `akv1/vault-token-request`). That contract is ak-web's and is not
specified in this repository; `fake-akweb` is the only other implementation. The
dashboard (`/app`), remote MCP and input requests additionally need the issuer to be an
OAuth authorization server.

## Decision

1. **D1: Two issuer modes, one verifier.** A self-hosted Worker runs in exactly one mode:
   **external issuer** (D2, today's code) or **standalone** (D3). Both feed the same
   §9 verifier, the same revocation checks and the same vault object; the mode changes
   who signs tokens, never what a token must contain or what the Worker does with it.
2. **D2: Bring your own issuer, through the existing env vars only.** Any issuer that
   (a) publishes P-256 ES256 keys with a `kid` at an `https://` JWKS URL that answers
   `200` without a redirect, (b) mints §9.1 tokens with exact `iss`/`aud`, every
   required claim and a `session_kind`, (c) refuses to mint short-lived tokens for a
   revoked session, device or account, and (d) for longer-lived tokens, posts the signed
   revocation webhook, is a valid issuer for a self-hosted Worker. Nothing in the Worker
   changes. Remote access, input requests and leases stay **off**
   (`VAULT_REMOTE_ACCESS_ENABLED` unset) unless that issuer is also the OAuth
   authorization server those routes name. D2 is supported as a **preview** for
   operators who already run such an issuer; the guide says so plainly.
3. **D3: Standalone issuer mode, with no account system.** For a person with no issuer,
   the Worker issues its own tokens. Accepted shape, written into the spec by the
   implementation issue:
   - **Flag.** `VAULT_ISSUER_MODE`: exactly `standalone` selects it; anything else,
     or unset, is external mode (fail closed: standalone routes answer `404`). In
     standalone mode `VAULT_ISSUER` MUST equal `VAULT_AUDIENCE` or the Worker refuses
     every authenticated request with `503`, and the remote-access flags are ignored
     (treated as off).
   - **Signing key.** A P-256 private JWK in a Worker secret
     (`VAULT_ISSUER_SIGNING_KEY`, set with `wrangler secret put`, never in config).
     The Worker publishes its public half at `/.well-known/jwks.json` and verifies with
     it in-process, through the unchanged §9 verifier. Key rotation keeps the previous
     key in a second secret during an overlap, like the webhook secret.
   - **One account.** A standalone deployment serves one account. Its `sub` is fixed
     when the deployment is bootstrapped (a CSPRNG value stored by the issuer object).
     Shared vaults with other accounts are out of scope for v1 standalone.
   - **Owner device-key enrolment, no passwords, no email.** The issuer keeps a registry
     of device signing keys allowed to mint (a new SQLite Durable Object, or a table in
     the revocation registry object; the implementation chooses). Keys enter it in two
     ways only:
     1. **Bootstrap.** The operator sets a one-time `VAULT_BOOTSTRAP_SECRET` (at least
        32 random bytes) with `wrangler secret put`. The first device posts its
        `sign_pub` with an HMAC of the request under that secret and a signature by the
        device key. The Worker records the key as a human owner key, marks the secret's
        hash as used (a second use is `409`), and the operator deletes the secret. Control
        of the Cloudflare account is therefore the account's root of trust, the role an
        email inbox plays for ak-web.
     2. **Owner-signed enrolment.** A key already enrolled as a human owner key signs an
        `akv1/issuer-enroll` document naming the new `sign_pub`, its kind (`human` or
        `machine`), `iat` and `exp`. The CLI produces it in the same step as the SAS
        approval it already performs for `device_add` (spec §3.5), so the joiner can mint
        a token before the owner signs the membership event. The Worker never enrols a
        key on its own.
   - **Token mint.** `POST /v1/issuer/token` takes the same signed body the CLI already
     sends ak-web (`sign_pub`, `scope`, `ts`, `sig` under `akv1/vault-token-request`, with
     the session ID replaced by the enrolment ID). The Worker mints only **short-lived**
     tokens (`exp - iat` at most 120 s) with `did = kid(sign_pub)`, `sid` = the enrolment
     ID, and `session_kind` `machine` for machine keys and the new human kind
     `owner_key` for human keys ([owner decisions](#owner-decisions-2026-12-14)). Because every token is short-lived, revocation is
     enforced at mint time and the existing short-lived-token rule of §9 item 3 applies
     unchanged; the revocation webhook is not used.
   - **Revocation source.** An owner-signed `akv1/issuer-revoke` document removes an
     enrolment; the bootstrap path can also revoke every enrolment at once (a new
     bootstrap secret resets the registry to the new key). A revoked key cannot mint, so
     its access ends within 120 s. Revocation cascades to every key the revoked key
     enrolled, transitively, and an owner-signed list request shows every enrolled key
     (implementation decision, see
     [implementation decisions](#implementation-decisions-2026-12-14)).
     Removing a device from a vault's membership keeps working as today, independently
     of the issuer.
   - **Recovery.** A person who loses every device sets a new bootstrap secret (they
     control the Cloudflare account), enrols a fresh human key and runs the existing
     `recover` flow with the recovery kit and password. The bootstrap-enrolled key is the
     only standalone key allowed to take the recovery-identity path, as `email_otp` is
     today. As implemented, every `human` key mints `owner_key` sessions with
     `email_otp`'s recovery operations as a vault member, and only the bootstrap key's
     tokens may take the recovery-identity path (see
     [implementation decisions](#implementation-decisions-2026-12-14)).
   - **New routes**, all under the standalone flag: `POST /v1/issuer/bootstrap`,
     `POST /v1/issuer/token`, `POST /v1/issuer/enrolments`,
     `POST /v1/issuer/revocations`, `POST /v1/issuer/keys` (implementation decision, see
     [implementation decisions](#implementation-decisions-2026-12-14)),
     `GET /.well-known/jwks.json`. They widen the REVIEW.md
     endpoint row and need the same review as any new authentication route.
4. **D4: What stays identical in both modes.**
   - **Zero knowledge.** The Worker still stores only ciphertext and the metadata
     [data classification](../security/data-classification.md) lists, never decrypts and
     never learns a name or value. Standalone mode adds device public keys and enrolment
     times to what the operator can see; it adds no secret material.
   - **Wire protocol.** Vault, membership, item, checkpoint and proof formats are
     unchanged. D2 changes nothing on the wire. D3 adds issuer routes and one session
     kind; it does not change a vault request.
   - **Revocation.** Every request is checked as in §9 item 3: short-lived tokens by
     their lifetime, others against the registry. Membership removal and rekey are
     unchanged.
   - **Fail closed.** Unknown issuer, audience, key, algorithm, session kind, mode value
     or a JWKS that cannot load is a refusal, exactly as today.
   - **Kill switch and flags.** `VAULT_SYNC_ENABLED` and every feature flag behave the
     same, on the operator's own deployment.
   - **Owner-signed membership.** The issuer authenticates a device to the transport; it
     never adds a member, device or recipient. A compromised standalone issuer can mint
     tokens for a key it chooses but cannot get that key into a vault without an owner
     device's signature or the recovery kit and password.
5. **D5: The client pins a server, and the default stays `vault.agentkit.best`.** The
   CLI gets an explicit server setting that pins the vault origin and its issuer, kept
   apart from `AGENTKIT_REGISTRY_URL` so a self-hosted vault does not move sign-in or
   kit installs. The issue proposes `ak secrets remote set <url>`, but
   `ak secrets remote` already names the relay commands (`remote login`, `remote run`)
   in agentkit, so the CLI uses **`ak secrets server set <origin>`**,
   **`server show`** and **`server reset`** (accepted by the owner on 2026-12-14). `set` fetches `/v1/meta`, shows the origin,
   issuer and mode, and records them only on the person's explicit confirmation (never
   from a join code, offer or other input); after that every token's `iss` and every
   meta answer must match the pin, or the client refuses. A vault enabled against one
   server cannot be moved by changing the setting: `set` and `reset` refuse while sync is
   enabled for another origin, and name the command that disables it. Join codes already
   refuse a `vault_origin` other than the configured one (the joiner takes its origin
   from its own environment, never from an offer, and refuses an offer naming another:
   agentkit `apps/cli/internal/runtime/secretsync/enroll_joiner.go`, `dev` at `c72eb466`,
   read on 2026-12-12), so the pin also stops a code from pointing a device elsewhere.
6. **D6: Cloudflare plan.** From the per-request figures measured so far, one person's
   vault is expected to fit the Workers Free plan, but nothing has been measured on a Free
   account; the guide says so and states two caveats. Read from
   Cloudflare's documentation on 2026-12-12
   ([Durable Objects pricing](https://developers.cloudflare.com/durable-objects/platform/pricing/),
   [Durable Objects limits](https://developers.cloudflare.com/durable-objects/platform/limits/),
   [Workers limits](https://developers.cloudflare.com/workers/platform/limits/)):
   SQLite-backed Durable Objects are available on Free (the only backend Free can use),
   with 100,000 Durable Object requests, 13,000 GB-s of duration, 5 million rows read and
   100,000 rows written a day and 5 GB stored per account; Workers Free allows 100,000
   requests a day and 10 ms of CPU per request.
   Against the [cost model](../operations/cost-model.md#measured-2026-11-04-conditional-pulls)
   (per no-op pull: about 2.4 Durable Object requests, 0.016 GB-s, 0.05 rows written),
   three devices polling every 60 s make about 4,300 Worker requests, 10,500 Durable
   Object requests, 70 GB-s and a few hundred rows written a day, each under 11 % of
   its Free limit. Caveats:
   - **CPU.** Measured Worker CPU is about 2 to 3 ms a call, but one run's p99 was
     9.8 ms ([measured 2026-10-15](../operations/cost-model.md#measured-2026-10-15)),
     close to the 10 ms Free limit. A request over the limit fails; the client retries.
     This needs a measurement on a Free account before the guide calls Free supported.
   - **Restore.** The [restore runbook](../operations/runbooks.md#durable-object-backup-and-restore)
     relies on SQLite point-in-time recovery. Cloudflare's storage API page does not say
     whether Free accounts get it; until that is verified the guide says backup and
     restore are verified only on Workers Paid.

## Threat model when the operator is the user

The [threat model](../security/threat-model.md) changes in the implementation pull
request, not here. What changes:

- **Operator and user coincide.** The server operator, who today is AgentKit, is the
  person. The metadata the Worker sees (vault IDs, sizes, times, device public keys) stays
  in their own account. Cloudflare still hosts the data and sees what the Worker sees.
- **New root of trust (D3).** Control of the Cloudflare account replaces control of the
  email inbox: whoever holds it can bootstrap a key and mint tokens. They still cannot
  read a secret without the recovery kit and password or an owner device's signature.
  The guide must tell the person to protect that account with strong second-factor
  sign-in.
- **Upgrades are the person's job.** A self-hosted Worker can lag behind clients. The
  client's version and protocol checks (`/v1/meta`, unsupported versions refused) keep
  that safe but can stop sync until the person upgrades.
- **A hostile server.** A person persuaded to pin an attacker's server would upload a
  new vault's sealed recovery bundle there, which allows offline guessing against the
  vault password. D5's explicit confirmation and the refusal to move an enabled vault
  bound that; existing vaults are not exposed by a changed setting.
- **Unchanged.** A compromised self-hosted Worker has the powers of a compromised hosted
  Worker: refuse, delay, roll back (detected by checkpoints), and see ciphertext and
  metadata, and no more.

## Alternatives rejected

- **Reuse ak-web as the issuer for self-hosted Workers** (ak-web mints tokens for any
  registered origin). Keeps the lock-in the issue wants removed, and every self-hosted
  vault would depend on ak-web availability.
- **No tokens in standalone mode** (the Worker checks device signatures directly).
  Saves a mint call but forks the §9 verifier into two auth paths; one verifier with a
  local issuer keeps every route's checks identical.
- **Passwords or TOTP for standalone sign-in.** Adds an account system the Worker would
  have to store and protect. Device keys plus the Cloudflare account already exist.
- **Ship standalone mode now, document later.** Contrary to the precedent above and to
  the REVIEW.md rule that new authentication routes need their decision first.

## Consequences

- D2 is documented now in the [self-host guide](../operations/self-host.md) as a preview;
  the client side still relies on `AGENTKIT_REGISTRY_URL` and the hidden
  `--vault-origin` flag until D5 ships.
- D3 adds an issuer object, six routes, one session kind and two Worker secrets, each
  with spec text, vectors (TypeScript and Go) and threat-model rows in its pull request.
- The Docker e2e gains a standalone-mode run, as the issue requires.
- Hosted sync on `vault.agentkit.best` is unchanged; it stays the convenience option.

## Implementation decisions (2026-12-14)

Where the accepted shape left a choice, the implementation took the most conservative
option it could build without another session kind, and the spec records each:

- **Enrolment ID = device ID.** A key's enrolment ID is `kid(sign_pub)`, and a device ID
  is enrolled at most once: a revoked key never comes back, by enrolment or bootstrap.
  The CLI can therefore sign its token request (`sid` = enrolment ID) without learning
  an ID from the server.
- **Registry location.** The issuer registry is a separate instance of the existing
  revocation registry class, named `issuer:<VAULT_AUDIENCE>`, so no new Durable Object
  binding or migration (and no `wrangler.jsonc` change) is needed. Changing
  `VAULT_AUDIENCE` therefore starts an empty registry; it also invalidates every token,
  so nothing is lost that a fresh bootstrap does not restore.
- **Recovery identity for the bootstrap key only.** Implementation decision by an agent
  after the isolated review (2026-12-14), not an owner decision; the owner may overrule
  it on #236. It keeps the accepted D3 text and replaces an earlier draft that gave
  the recovery identity to every human key. Every `human` key, bootstrapped or
  owner-enrolled, mints `owner_key`, which carries `email_otp`'s recovery operations for
  a vault member. Only the bootstrap-enrolled key may take the recovery-identity path
  (the non-member bundle and membership reads, and recovery enrollment, spec §3.5): its
  tokens carry the claim `recovery_identity: true`, an owner-enrolled key's carry
  `false`, and the Worker refuses the latter there with `403`. So a key enrolled from a
  stolen device cannot fetch the sealed recovery bundle for offline guessing unless it
  is already a vault member.
- **Cascading revocation and a key list.** Revoking a key revokes every key it enrolled,
  transitively, in one transaction, and an owner-signed `POST /v1/issuer/keys` lists
  every stored key with how and by whom it was enrolled. After a suspected compromise
  of a human key the remedy is still a bootstrap reset, which revokes every key,
  including any the owner has not noticed.
- **Session kinds by mode.** A standalone deployment accepts only `owner_key` and
  `machine`; an external-issuer deployment refuses `owner_key`, so no hosted session
  widens.
- **Bootstrap off by default.** `POST /v1/issuer/bootstrap` answers `404` unless the
  bootstrap secret is set, like the operator restore route. Bootstrap, enrolment and
  mint also require a working signing key, so a misconfigured deployment enrols
  nothing.
- **Kill switch.** It refuses bootstrap, enrolment and mint, and is checked first;
  revocation, the key list and the JWKS stay available, like the revocation webhook.
- **Rate limits.** The issuer routes carry no in-Worker request budget; their abuse
  costs availability only, and the guide recommends a Cloudflare rate-limiting rule on
  `/v1/issuer/*`. Enrolment and revocation answer an unknown signer and a bad signature
  alike, so they do not reveal which device IDs are enrolled.
- **Document lifetime.** Enrolment and revocation documents are valid for at most 600 s
  with 60 s of skew; requests (bootstrap, token) carry a `ts` within ±60 s.
- **Signing key and rotation.** The `kid` is the key's RFC 7638 thumbprint. The previous
  key, in `VAULT_ISSUER_SIGNING_KEY_PREVIOUS`, verifies but never signs.
- **Staging.** The flag is not added to staging: staging verifies ak-web's tokens, and
  standalone mode requires `VAULT_ISSUER` to equal `VAULT_AUDIENCE`, so it cannot run on
  the staging Worker. Standalone mode is exercised by the Worker integration tests and,
  later, by the Docker e2e against a lab Worker (step 4).

## Implementation, in order (after acceptance)

1. Spec and vectors for D3: enrolment, revocation and token-request documents, the new
   session kind, the issuer routes (protocol issue). Done in spec §9.9.
2. Worker: issuer object, routes and flag, off by default (Worker issue). Done; see the
   staging note above.
3. CLI: `ak secrets server set|show|reset` and standalone bootstrap and enrolment
   (agentkit issue).
4. Docker e2e against a standalone Worker; Free-plan CPU measurement; guide extended to
   standalone mode; website link (ak-web issue).

## Owner decisions (2026-12-14)

The owner answered the open questions of the proposal in chat on 2026-12-14, accepting
the proposal as written; an agent recorded the answers on
[#236](https://github.com/bestagentkits/ak-vault/issues/236) on the owner's behalf.

- **Split.** Accepted: D2 is documented now as a preview, and D3 is built now that the
  ADR is accepted.
- **Standalone human sessions.** A new `session_kind`, **`owner_key`**, carries the
  recovery rights `email_otp` has today (the recovery-identity path of spec §3.5 and the
  recovery operations of §9 item 4). `email_otp` is not reused: the kind says how the
  session signed in.
- **CLI name.** `ak secrets server set|show|reset`. The CLI lives in agentkit and is out
  of this repository's scope.
- **Accounts.** One account per standalone deployment in v1. Multi-account standalone
  waits for invitations ([ADR 0003](./0003-owner-signed-member-invitations.md)).
- **`VAULT_JWKS_JSON` in production.** Allowed for self-hosters in external-issuer mode,
  documented with its cost: every issuer key rotation needs a redeploy that adds the new
  public key before the issuer signs with it, and a second one that removes the old key.
  AgentKit's own production and staging keep fetching their keys from `VAULT_JWKS_URL`.
- **Website.** Says "self-hosting is supported" only after D3 and the self-host e2e
  pass, not when D2's guide lands.
