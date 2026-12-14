# Self-host guide: bring your own issuer (preview)

> **Preview.** This guide covers only the external-issuer mode of
> [ADR 0008](../adr/0008-self-hosted-vault.md) (D2), which uses the Worker's existing
> configuration and changes no code. It is not yet the end-to-end path
> [#236](https://github.com/bestagentkits/ak-vault/issues/236) asks for: nobody has yet
> followed it to a working two-device sync on a fresh account, and the CLI side relies on
> settings meant for development. **Standalone mode** (the Worker issues its own tokens, no
> account system) is accepted in ADR 0008 D3 but is **not covered here**; it is being
> built and is not usable yet. Sync itself is pre-release ([status](../status.md)); do not keep production
> credentials in a self-hosted vault.

## Who this is for

An operator who already runs, or will build, a token issuer that implements the
contract the `ak` CLI uses with ak-web. A self-hosted Worker accepts tokens from exactly
one issuer, configured by env. That issuer must:

1. publish P-256 (`ES256`) public keys with a `kid` at an `https://` JWKS URL that
   answers `200` directly (a redirect is refused);
2. mint the vault tokens of [spec §9 item 1](../protocol/v1/spec.md#9-transport-authentication-worker):
   exact `iss` and `aud`, every required claim and a `session_kind`;
3. refuse to mint a short-lived token (at most 120 s) for a revoked session, device or
   account, and post the signed revocation webhook (§9 item 3) for anything it revokes;
4. serve the CLI's sign-in and token-mint API. That API belongs to ak-web and is not
   specified in this repository. The only other implementation is the Docker e2e's
   [`fake-akweb`](../../e2e/docker/fake-akweb/), which shows what sync uses but is a
   **test double with test hooks: never run it in front of real data**.

If you do not have such an issuer, wait for standalone mode.

## Cloudflare plan

The Workers Free plan covers SQLite-backed Durable Objects. From the per-request figures
measured so far, one person's vault is expected to stay within its daily limits, but
nothing has been measured on a Free account yet. Two things in particular are not
verified on Free: the 10 ms CPU limit against the Worker's measured p99, and
point-in-time recovery, which the restore runbook needs. The figures and sources are in
[ADR 0008 D6](../adr/0008-self-hosted-vault.md#decision) and the
[cost model](./cost-model.md). Use Workers Paid if you need restore.

## Deploy to your own Cloudflare account

You need Node 22+, pnpm, a Cloudflare account and a hostname in a zone on that account
(or a `workers.dev` subdomain). Never reuse AgentKit's credentials or hostnames.

1. Fork or clone this repository, then run `pnpm install --frozen-lockfile`.
2. Sign Wrangler in to **your** account (`pnpm --filter ak-vault-worker exec wrangler
   login`) and check `wrangler whoami` names it.
3. Copy [`worker/wrangler.jsonc`](../../worker/wrangler.jsonc) to a file of your own in
   `worker/` (for example `worker/wrangler.self-host.jsonc`; paths in it are relative to
   that directory). Keep it in your fork, never in a pull request to this repository.
   In the copy:
   - set `name` to your Worker's name and `routes` to your hostname (or set
     `workers_dev` to `true` and drop `routes`);
   - delete the `env.staging` block;
   - keep `main`, `compatibility_date`, `assets`, `durable_objects` and `migrations`
     exactly as upstream: the Durable Object migrations must never be edited or dropped;
   - keep `observability.logs.invocation_logs` `false`: platform invocation logs record
     raw vault and item IDs (see the comment in the upstream file and
     [data classification](../security/data-classification.md));
   - set `vars`, each named in [`worker/src/env.ts`](../../worker/src/env.ts):

     | Variable | Value |
     |---|---|
     | `VAULT_SYNC_ENABLED` | `"true"` to serve sync; anything else is the kill switch |
     | `VAULT_ISSUER` | your issuer's exact `iss` |
     | `VAULT_AUDIENCE` | your Worker's own origin, for example `https://vault.example.com` |
     | `VAULT_JWKS_URL` | your issuer's `https://` JWKS URL (or use `VAULT_JWKS_JSON`, below) |
     | `VAULT_REFUSE_LEGACY_ROLE_SET` | `"true"` (fail closed; see the comment in the upstream file and the note below) |

     With `VAULT_REFUSE_LEGACY_ROLE_SET` set to `"true"`, the Worker refuses every new
     `role_set` that does not sign a role fence (`log_fence` and `log_head`, spec §5)
     with `bad_request`, so changing a member's role with an `ak` CLI that does not sign
     role fences fails. Production sets `"false"` for that reason until such a CLI ships
     (see the comment in the upstream file and step 5 of the role fence rollout in the
     [Worker rollback runbook](./runbooks.md#worker-rollback)). Set `"false"` only if
     you must change roles with such a CLI, and accept the role fence risk spec §5
     describes: clients then accept that account's records under any role it held
     around the legacy change, trusting your Worker's check for that span.

     Leave `VAULT_REMOTE_ACCESS_ENABLED`, `VAULT_INPUT_REQUESTS_ENABLED` and
     `VAULT_LEASES_ENABLED` unset: the dashboard, remote MCP, input requests and leases
     need your issuer to be an OAuth authorization server, which this guide does not
     cover.

     **Inline keys instead of a JWKS URL.** You may set `VAULT_JWKS_JSON` instead of
     `VAULT_JWKS_URL` (owner decision on
     [#236](https://github.com/bestagentkits/ak-vault/issues/236)): a JWKS `{"keys":[…]}`
     holding your issuer's **public** P-256 keys, each with `kty` `EC`,
     `crv` `P-256`, a non-empty `kid`, `x` and `y`, and optionally `alg` `ES256` and
     `use` `sig` ([`worker/src/auth/jwks.ts`](../../worker/src/auth/jwks.ts)). Either form
     works in `vars`: a JSON object (`"VAULT_JWKS_JSON": {"keys": […]}`, which Wrangler
     passes to the Worker already parsed) or an escaped JSON string
     (`"VAULT_JWKS_JSON": "{\"keys\":[…]}"`). The Worker then makes no outbound fetch for
     keys. It takes precedence over `VAULT_JWKS_URL`
     when both are set. Fail closed: malformed JSON refuses every token with `503`, and a
     key that does not meet those rules is skipped, so a token naming it is refused.
     Never put a private key (a JWK with `d`) there; the Worker ignores such a key, and
     `vars` are visible to anyone who can read the Worker's settings. The cost is that
     **every key rotation is a redeploy**: deploy with the new public key added next to
     the old one, only then let your issuer sign with the new key, and once the old key's
     tokens have expired deploy again without it. A compromised issuer key stays trusted
     until you redeploy without it.
4. Set the revocation webhook secret, which your issuer shares, without echoing it:
   generate at least 32 random bytes into a `0600` file outside the repository and pipe
   that file into `wrangler secret put REVOCATION_WEBHOOK_SECRET -c wrangler.self-host.jsonc`.
   Without it the webhook answers `503` and only short-lived tokens can be revoked.
5. Run the checks the repository requires (`pnpm typecheck`, `pnpm test`), then deploy
   from `worker/`: `pnpm exec wrangler deploy -c wrangler.self-host.jsonc`.
6. Check from outside: `GET <origin>/healthz` reports `sync_enabled: true`, and
   `GET <origin>/v1/meta` names your issuer and audience under `auth`.

## Point the CLI at it

The CLI has no supported server setting yet (proposed as `ak secrets server set` in
[ADR 0008 D5](../adr/0008-self-hosted-vault.md#decision)). Today it takes the issuer from
`AGENTKIT_REGISTRY_URL` and the vault origin from the hidden development flag
`--vault-origin` of `ak secrets sync enable`; the CLI pins both in its sync
configuration when sync is enabled. Setting `AGENTKIT_REGISTRY_URL` also moves sign-in
and kit installs to that host, so use a separate `AGENTKIT_HOME` for the self-hosted
vault. The flag is hidden from help and may change: it is agentkit's contract, not this
repository's, so check the agentkit source of your CLI version before relying on it.

## Operate it

The [runbooks](./runbooks.md) are written for AgentKit's deployments; apply them to your
own Worker and config file:

- **Kill switch.** Set `VAULT_SYNC_ENABLED` to `"false"` and redeploy, or deploy with
  `--var VAULT_SYNC_ENABLED:false`. Behavior and verification:
  [kill switch](./runbooks.md#kill-switch). A later deploy of your config applies its
  value again.
- **Backup and restore.** [Durable Object backup and restore](./runbooks.md#durable-object-backup-and-restore):
  point-in-time recovery for 30 days through the operator route, enabled only while
  `VAULT_OPERATOR_SECRET` is set. Read the consequences there before any restore.
- **Rollback.** [Worker rollback](./runbooks.md#worker-rollback).
- **Upgrade.** Pull upstream `main` into your fork, re-apply your config file to any new
  bindings or migrations in `worker/wrangler.jsonc`, run the checks and deploy. Clients
  refuse a server that does not speak their protocol, so upgrade the Worker before or
  with the CLI.
- **Issuer key rotation.** With `VAULT_JWKS_URL` the Worker picks up new keys within
  5 minutes (sooner for an unknown `kid`). With `VAULT_JWKS_JSON` it is the two-deploy
  rotation described in step 3.
- **Revocation.** Your issuer is the revocation source; see
  [revocation registry capacity](./runbooks.md#revocation-registry-capacity-alert) for
  what the registry holds.

Protect the Cloudflare account with strong second-factor sign-in: whoever controls it
controls your Worker's configuration and data (ciphertext and metadata only; see the
[threat model section of ADR 0008](../adr/0008-self-hosted-vault.md#threat-model-when-the-operator-is-the-user)).
