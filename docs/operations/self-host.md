# Self-host guide (preview)

> **Preview.** This guide covers the external-issuer mode of
> [ADR 0008](../adr/0008-self-hosted-vault.md) (D2), which uses the Worker's existing
> configuration and changes no code. It is not yet the end-to-end path
> [#236](https://github.com/bestagentkits/ak-vault/issues/236) asks for: nobody has yet
> followed it to a working two-device sync on a fresh account.
> **[Standalone mode](#standalone-mode)** (the Worker issues its own tokens, no account
> system, ADR 0008 D3) needs an `ak` release that has `ak secrets server`; check that
> `ak secrets --help` lists `server`. Sync itself is pre-release ([status](../status.md)); do not
> keep production credentials in a self-hosted vault.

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

With an `ak` release that has `ak secrets server`, pin the server on each device before
you set sync up:

```sh
ak secrets server set <origin>
```

The command shows the origin, who issues its tokens and its mode, and writes the setting
after you confirm. Kit installs keep using the AgentKit registry. With an external issuer,
sign in to it on each device (`AGENTKIT_REGISTRY_URL=<issuer> ak login --email <address>`).
That replaces the AgentKit sign-in of that home, so use a separate `AGENTKIT_HOME` to keep
both. `ak secrets sync disable --purge` comes first when a device already syncs elsewhere:
a vault never moves between servers. When it is still joining elsewhere, run
`ak secrets devices add --cancel` first.

An older `ak` has no supported setting. It takes the issuer from `AGENTKIT_REGISTRY_URL` and
the vault origin from the hidden development flag `--vault-origin` of
`ak secrets sync enable`; update `ak` instead of relying on that flag.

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

## Standalone mode

> **Preview.** The Worker side ([spec §9.9](../protocol/v1/spec.md#99-standalone-issuer-self-hosted))
> and the `ak` commands are tested together against a local Worker. Nobody has run this mode
> on a deployed Worker with a fresh Cloudflare account yet. Do not keep real secrets in it.

Standalone mode makes your Worker its own token issuer: no ak-web, no email, no
passwords. Your Cloudflare account is the root of trust; device keys you enrol are the
only sign-in. One deployment serves one account. The dashboard, remote MCP, input
requests and leases stay off in this mode whatever their flags say.

Follow the deployment steps above, with these differences:

1. In your config's `vars`, set `VAULT_ISSUER_MODE` to `"standalone"` and set both
   `VAULT_ISSUER` and `VAULT_AUDIENCE` to your Worker's own origin (they must be equal,
   or every authenticated request answers `503`). Leave `VAULT_JWKS_URL` and
   `VAULT_JWKS_JSON` unset; they are ignored. You need no
   `REVOCATION_WEBHOOK_SECRET`: standalone tokens live 120 s and are revoked at mint.
2. Create the token signing key, a P-256 private JWK, on a trusted machine without
   echoing it, into a `0600` file outside the repository. With Node.js 22 or later:

   ```sh
   (umask 077; node -e "crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'},true,['sign']).then((k)=>crypto.subtle.exportKey('jwk',k.privateKey)).then(({kty,crv,x,y,d})=>process.stdout.write(JSON.stringify({kty,crv,x,y,d})))" > ~/issuer-signing-key.json)
   ```

   Pipe the file into
   `wrangler secret put VAULT_ISSUER_SIGNING_KEY -c wrangler.self-host.jsonc`, then
   delete it. Without a valid key every mint, enrolment and token check answers `503`.
3. Deploy, then check that `GET <origin>/v1/meta` shows `auth.issuer_mode`
   `standalone` and `GET <origin>/.well-known/jwks.json` lists one key.
4. **Bootstrap your first device.** Generate at least 32 random bytes as base64url (43
   or more characters) into a `0600` file and pipe it into
   `wrangler secret put VAULT_BOOTSTRAP_SECRET -c wrangler.self-host.jsonc`. Then, on your
   first device, run `ak secrets server set <origin>` and
   `ak secrets sync enable --bootstrap-secret-file <file> --recovery-kit-out <kit>`, which
   enrols that device's key as your human owner key. The secret works once. **Delete it** afterwards
   (`wrangler secret delete VAULT_BOOTSTRAP_SECRET -c wrangler.self-host.jsonc`); the
   bootstrap route then answers `404`.
5. **Add devices.** On the new device run `ak secrets server set <origin>` and
   `ak secrets devices add`, which prints its public key and waits. On an enrolled device run
   `ak secrets server enroll key:<key>` and check that both show the same device ID. The new
   device then prints its join code, and you approve it as usual with
   `ak secrets devices approve`. A device still joins a
   vault only through a membership event your owner device signs. Only the device you
   bootstrapped may run recovery as a non-member (fetch the sealed recovery bundle);
   devices you enrol get the recovery operations only once they are vault members.
6. **Rate-limit the issuer routes.** They need no bearer token, and they all reach one
   registry object, so a flood of requests can stop minting for your whole deployment
   (nothing leaks; it costs availability). In the Cloudflare dashboard, under Security,
   WAF, add a rate-limiting rule for requests whose URI path starts with `/v1/issuer/`,
   counted per IP, for example 10 requests per 10 seconds, with action Block (the Free
   plan allows one such rule). Normal use makes few of these calls, because a token
   lasts 120 s. See the
   [threat model](../security/threat-model.md) row H5.

Operating it:

- **See enrolled keys** with `ak secrets server keys` on an enrolled human device (an owner-signed
  `POST /v1/issuer/keys`): every key, how and by which key it was enrolled, and when it
  was revoked.
- **Revoke a device** with `ak secrets server revoke -- <device>` on any enrolled human device. The device cannot mint
  again and loses access within 120 s, and so does every key it enrolled, transitively.
  Remove it from your vaults as usual too.
- **Suspect a device or key was compromised?** Revoking it is not enough: a thief may
  have enrolled keys you cannot tell from your own, or used another key. Run a
  **bootstrap reset** (below), which revokes every enrolled key at once; the recovery
  also removes every other device from the vault and rotates the vault key. If the
  signing key or your Cloudflare account may have leaked too, rotate the signing key
  as well.
- **Lost every device (bootstrap reset).** Set a new bootstrap secret. Bootstrapping
  with it revokes every enrolled key, enrols the new device's key and keeps your
  account. On a fresh AgentKit home run `ak secrets server set <origin>` and
  `ak secrets sync recover --bootstrap-secret-file <file> --recovery-kit <kit> --recovery-kit-out <new-kit>`.
  It asks for the vault password; without it, add `--use recovery-key`. Keys are enrolled
  once, so on each of your other devices run `ak secrets sync disable --purge`, then add it
  again as in step 5.
- **Rotate the signing key.** Put the current key into
  `VAULT_ISSUER_SIGNING_KEY_PREVIOUS`, a new key into `VAULT_ISSUER_SIGNING_KEY`, deploy,
  and delete the previous key after at least 120 s. Tokens signed by a key you removed
  stop working at once; clients mint new ones.
- **Changing the origin** (`VAULT_AUDIENCE`) starts an empty issuer registry: bootstrap
  again.
- **Who can take over.** Whoever controls your Cloudflare account can set a bootstrap
  secret and mint tokens for a key of their choosing. They still cannot read a secret
  without an owner device's signature or your recovery kit and password, but they can
  fetch the sealed recovery bundle and guess your vault password offline. Use strong
  second-factor sign-in on the account and a strong vault password (see the
  [threat model](../security/threat-model.md#when-the-operator-is-the-user-self-hosted)).
