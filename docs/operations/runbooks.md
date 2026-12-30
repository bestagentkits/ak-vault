# Operations runbooks

How to respond to incidents and operate the sync Worker. Worker configuration
(bindings, variables, secret names, environments) is owned by the Wrangler config
in `worker/`; CI/CD by `.github/workflows/`. Check `wrangler <command> --help` for
current flags before running anything below.

Ground rules for every procedure:

- Never instruct users or clients to delete local caches or local vaults. Local
  AgentKit `resolve` keeps working while the service is down; that is the safe state.
- Never paste tokens, secret values, secret names or account identifiers into
  issues, chats, plans or reports. Reference them by store and name only.
- Production changes go through the protected `production` GitHub Environment,
  except the [emergency kill switch](#emergency-kill-switch) and the emergency
  [rollback](#worker-rollback), which are then recorded on the incident issue.

## Incident response

1. **Contain.** If ciphertext integrity, auth, revocation or disclosure is in doubt,
   set the [kill switch](#kill-switch) first. Clients fall back to local-only.
2. **Open an incident issue** (no sensitive values) and link it from
   [#8](https://github.com/bestagentkits/ak-vault/issues/8) while the gate is open.
3. **Assess** using the [threat model](../security/threat-model.md): which actor,
   which asset, which invariant failed.
4. **Respond** with the matching procedure: [rollback](#worker-rollback),
   [restore](#durable-object-backup-and-restore), [key rotation](#key-rotation),
   or the client-side flows in
   [key lifecycle](../security/key-lifecycle-and-recovery.md#compromise-response).
5. **Tell users what was exposed** in terms of the
   [data classification](../security/data-classification.md): metadata exposure is
   not value exposure, and value exposure means provider rotation.
6. **Close** with a regression test or vector that reproduces the failure.

## Kill switch

`VAULT_SYNC_ENABLED` controls the sync API. When it is `false`, sync routes refuse
with the `sync_disabled` error code; the landing page, `/healthz` and `/v1/meta`
stay up. Any value other than exactly `true` disables sync (fail closed). Exact
route behavior is owned by the Worker source and its tests.

Production runs with sync **on** (`"true"` in the top-level `vars` of the Worker
configuration) since the owner's 2026-10-16 decision on
[#8](https://github.com/bestagentkits/ak-vault/issues/8), so every deploy from `main`
ships sync enabled unless that value is changed. Turning it off is the first
containment step. Agents may run the [emergency kill switch](#emergency-kill-switch)
without asking first (owner decision on
[#53](https://github.com/bestagentkits/ak-vault/issues/53)); record it on the
incident issue and notify the owner at once.

- To disable: set the variable to `false` for the production environment in the
  Worker configuration and deploy through the gated workflow. That path is a pull
  request, CI on it and on the merge (about 1 minute each in October 2026), the
  staging deploy (about 30 s) and then the production reviewer's approval; plan
  for minutes, not seconds. When that is too slow, use the
  [emergency kill switch](#emergency-kill-switch).
- To re-enable: only after the incident issue records the cause and fix, and the
  [release gates](../security/release-gates.md) relevant to the cause are green,
  through a reviewed pull request that sets `"true"` again and the gated Deploy
  workflow, approved by the owner.
- Verify from outside: `GET /healthz` reports `sync_enabled`, and any `/v1/vaults/...`
  request answers `503 sync_disabled` instead of `401`. Edge propagation is not
  atomic: in the rehearsal, requests still reached the previous version up to 12 s
  after the deploy. Keep probing until several consecutive probes agree.
  After every deploy the Deploy workflow runs this check for each environment against
  the `VAULT_SYNC_ENABLED` value in the deployed commit's Wrangler config
  ([`deploy-smoke-check.sh`](../../.github/scripts/deploy-smoke-check.sh), read-only,
  no credentials). It cannot verify an
  [emergency kill switch](#emergency-kill-switch), whose value comes from `--var`
  rather than the config, so probe that one by hand.
- The switch is a var baked into each Worker version. Every later deploy from
  `main` applies the value in the Wrangler config, and a [rollback](#worker-rollback)
  applies the value of the version it targets. Either can silently re-enable sync,
  which is why the emergency path sets the [deploy freeze](#deploy-freeze) first.

**Staging rehearsal** (direct deploy, staging only; the production rule above still
applies). Find the commit staging runs with
`pnpm --filter <worker package> exec wrangler deployments status --env staging`: the
Deploy workflow tags every version it creates with the first 12 characters of its
commit (`Tag`) and names the full commit SHA in `Message`
(`commit <sha> (Deploy run <run id>)`). A version without them either comes from a
secret or settings change (`wrangler secret put` or `secret delete`; `Source` is
`Secret Change`), which copies the code of the version live at the time and may not
copy its annotations, or predates that change. For a secret change, run
`pnpm --filter <worker package> exec wrangler versions list --env staging` and take
the commit from the newest tagged version created before it. Otherwise match its
version ID against the latest successful Deploy run's Deploy step log
("Current Version ID"). Check that commit out clean and run
`pnpm install --frozen-lockfile`. Then:

```sh
pnpm --filter <worker package> exec wrangler deployments status --env staging   # note the current version ID
pnpm --filter <worker package> exec wrangler deploy --env staging --var VAULT_SYNC_ENABLED:false --tag "$(git rev-parse --short=12 HEAD)" --message "<issue URL>"
# restore the prior value by rolling back to the version noted above
pnpm --filter <worker package> exec wrangler rollback <VERSION_ID> --name <staging worker name> --message "<issue URL>"
```

Before the rollback, run `deployments status` again. If anything other than your
kill-switch version was deployed since you noted the ID (for example a CI deploy),
do not roll back, which would downgrade the code; redeploy from the same clean
checkout without `--var` instead.

Evidence: [rehearsal log](./rehearsal-2026-10.md).

### Emergency kill switch

A direct production deploy that **only** sets `VAULT_SYNC_ENABLED=false`, skipping
the pull request and the production reviewer (owner decision on
[#53](https://github.com/bestagentkits/ak-vault/issues/53)). Use it when sync must
stop faster than the gated path allows. It needs an operator holding production
Cloudflare credentials outside GitHub: the GitHub Environment secrets used by CI
cannot be read back, so make sure such credentials exist before relying on this
path. Holder (owner decision on #53): the operator's local Cloudflare token outside
GitHub, which is the token staging and production shared during bootstrap. Since
2026-10-16 the production CI deploy uses its own production-only token, so the
local token is no longer used by production CI; staging CI still deploys with it,
an owner-accepted risk mitigated by code-owner review since 2026-10-16 (see the
[release gates](../security/release-gates.md#production-deploy-control)). Reading the production deployment status
(step 3) shows the token is live, not that it may deploy; its permissions should be
recorded on #53 by the owner, and a narrow kill-switch token is recommended. Replace
it before it is revoked: without it, turning sync off needs a pull request and the
owner's approval. Load them as `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` without
echoing them, and only after `pnpm install` (as CI does).

- **Never use this path to enable sync**, or to ship code or any other config
  change. `--var` takes only `VAULT_SYNC_ENABLED:false`. Sync comes back only
  through a reviewed pull request and the gated workflow.
- **Record it on an incident issue**: who, when (UTC), the version ID it replaced
  and the version ID it created.

1. Open the incident issue (no sensitive values).
2. **Set `DEPLOY_FREEZE=true` first** (see [deploy freeze](#deploy-freeze)), so no
   automatic or pending deploy replaces the kill-switch version. The freeze stops
   only jobs that have not started, so also clear Deploy runs already in flight:
   list them with
   `gh run list -R bestagentkits/ak-vault --workflow deploy.yml --status in_progress`
   (and again with `--status waiting`) and cancel each with `gh run cancel <run-id>`.
   If a production deploy step is already running, let it finish before step 4. Its
   smoke step may then fail because the live flag no longer matches the config; that
   is expected, so do not re-run it.
   Never approve a production deployment that is waiting for review.
3. Find the commit production runs. From `worker/` in the main checkout, run
   `pnpm exec wrangler deployments status --env=""`. The live version's `Tag` is the
   first 12 characters of its commit and, for a version the Deploy workflow created,
   `Message` names the full SHA (`commit <sha> (Deploy run <run id>)`); an earlier
   emergency deploy carries the same tag (step 4). A rollback keeps the annotations of
   the version it targets, so it still maps to that version's commit;
   `pnpm exec wrangler versions list --env=""` shows the tag and message of the
   recent versions. Resolve the 12-character `Tag` value (a commit prefix, not a git tag) with
   `git rev-parse <worker-tag>^{commit}` and check it matches the message when there
   is one. A version without a tag comes from a secret or settings change
   (`wrangler secret put` or `secret delete`; its `Source` is `Secret Change`), which
   copies the code of the version live at the time and may not copy its annotations,
   or predates this annotation. For a secret change, take the commit
   from the newest tagged version created before it in `versions list` (it shows the
   10 most recent versions). For an older version, match its version ID against the
   Deploy step log ("Current Version ID") of the latest Deploy run whose `production`
   job succeeded. If none of these maps the live version to exactly one commit, stop:
   do not deploy a commit you cannot match to the live version; escalate on the
   incident issue. Otherwise check that commit out clean and run
   `pnpm install --frozen-lockfile`. Deploying it keeps the code and every other var
   unchanged: without `--keep-vars`, Wrangler replaces all vars with the checked-out
   config plus `--var`.
4. From `worker/` in that checkout, deploy, targeting production explicitly
   (`--env=""` selects the top-level Wrangler config, which is production):

   ```sh
   pnpm exec wrangler deploy --env="" --var VAULT_SYNC_ENABLED:false --tag "$(git rev-parse --short=12 HEAD)" --message "<incident issue URL>"
   ```

5. Verify from outside as described [above](#kill-switch) until several
   consecutive probes agree, and record the result on the incident issue.
6. **The same day**, open a pull request that sets `VAULT_SYNC_ENABLED` to `"false"`
   in the top-level (production) `vars` of `worker/wrangler.jsonc`, linking the
   incident issue. If `main` already has `"false"` there, record that on the
   incident issue instead. Until that pull request merges, `main` still says
   `"true"`, so any deploy from `main` would turn sync back on; that is why the
   freeze stays set. A Deploy run after the merge refuses at the gate because of
   the freeze; that is expected.
7. **Unfreeze only after that pull request merges.** Repeat the in-flight check
   from step 2 and cancel any Deploy run still waiting for review (it carries an
   older commit), then delete the variable and run the Deploy workflow
   (`gh workflow run deploy.yml -R bestagentkits/ak-vault --ref main`) so production
   runs `main` again through the gated path, now with sync off in the config.

## Remote access

`VAULT_REMOTE_ACCESS_ENABLED` gates the vault dashboard (`/app`), remote MCP
(`/mcp` and its protected-resource metadata), the device relay (`/v1/relay`), the
lookup, seal-key, sealed-queue and write-request routes. Any value other than
exactly `true` turns them off, and each then answers `404` (an item PUT with
`?write_request=` answers `400`; the `/v1/vaults/…` ones answer
`503 sync_disabled` instead while sync is also off). It is on for staging and, by owner decision on
[#203](https://github.com/bestagentkits/ak-vault/issues/203) (2026-11-01), for production in
`worker/wrangler.jsonc`; remote access is pre-release, enabled in production before its
[release gate](../security/release-gates.md#remote-access-gates) passes. `VAULT_INPUT_REQUESTS_ENABLED` adds the device-sealed input
requests of [ADR 0004](../adr/0004-device-sealed-input-requests.md) (`/input` and the
input-request routes) on top of remote access; it is on for staging and production, and while off those routes answer `404` (an item PUT with
`?input_request=` answers `400`); its gate is tested in `worker/test/input-request.test.ts`
and `worker/test/input-form-redirect.test.ts`. `VAULT_LEASES_ENABLED` adds the sandbox secret leases of
[ADR 0007](../adr/0007-sandbox-secret-leases.md) (the `…/leases` routes) on top of remote access;
it is on for staging and production since 2026-12-01 by owner decision (pre-release, ADR accepted
2026-11-26), and while off those routes answer
`404`; its gate is tested in the Worker lease tests. `VAULT_INVITATIONS_ENABLED` serves the
member invitation routes of [ADR 0003](../adr/0003-owner-signed-member-invitations.md)
(`…/invitations`, spec §9.10), independent of remote access; it is on for staging only (smoke
tests) and unset in production, and while off those routes answer `404`; its gate is tested in
`worker/test/invitation-routes.test.ts`. The sync kill switch also stops it: with sync off, `/mcp`
answers `503 sync_disabled`. Route behavior is owned by `worker/src/index.ts`,
`worker/src/env.ts` and `worker/test/remote-access-flag.test.ts`; the design and its
plaintext-in-memory boundary by
[ADR 0002](../adr/0002-browser-device-relay-and-remote-mcp.md) D7.

### Remote access off

Use when the dashboard, relay or MCP endpoint must stop but sync may stay on. When
the cause could touch sync itself, use the [kill switch](#kill-switch) instead.

1. Open the incident issue (no sensitive values).
2. Set `VAULT_REMOTE_ACCESS_ENABLED` to `"false"` in the `vars` of the affected
   environment in `worker/wrangler.jsonc` and land it through a pull request and the
   Deploy workflow. When staging must stop faster, deploy staging directly from a clean
   checkout of the commit it runs, as in the [staging rehearsal](#kill-switch), with
   `--var VAULT_REMOTE_ACCESS_ENABLED:false` instead of the sync variable; land the
   same change in `wrangler.jsonc` the same day, so the next deploy from `main` does
   not turn it back on. Production has no direct-deploy path for this flag: when it
   must stop faster than a pull request and the Deploy workflow, use the
   [kill switch](#kill-switch), which also answers `/mcp` with `503 sync_disabled`.
3. Verify from outside until several consecutive probes agree: `/mcp`, `/app` and
   `/.well-known/oauth-protected-resource/mcp` answer `404`, and `GET /v1/meta` no
   longer lists the relay, sealed-queue and MCP limits.
4. Tell affected users: AI tools lose access, devices cannot open the relay, and
   the dashboard stops loading. Sealed operations already queued stay in the vault
   object, unserved, until they expire (`sealed_ttl_s` in
   [`worker/src/limits.ts`](../../worker/src/limits.ts)). Open write-request links stop
   working and lapse at their expiry. Local `resolve` and sync are unaffected.
5. Turn it back on only through a reviewed pull request after the incident issue
   records the cause and fix.

### Relay incident triage

Relay and MCP log lines carry only stable codes, latency and hashed tags; they
never hold arguments, results, names, values or raw IDs
(`worker/src/http/operational-logger.ts`). Read them in the Worker's logs:

- `/mcp` lines: `tool`, `outcome` (a tool error code from spec §9.8 and §10, `ok` or
  `queued`), `ms`, hashed `client` and `account`, and whether an audit row was
  written.
- `relay` lines: `event` `close` with the close code the server sent and the hashed
  `account`. Close codes are defined in [spec §9.7](../protocol/v1/spec.md#97-relay).

A rise in `device_timeout` or `no_device_online` for one account is that account's
devices, not the service. A rise across accounts, `internal` outcomes, or `503`s from
`/mcp` point to the relay or vault objects or the revocation registry: check the
[registry capacity alert](#revocation-registry-capacity-alert) first. If a relay
result could be wrong or forged, or plaintext could reach a log, a store or an error,
turn [remote access off](#remote-access-off) before investigating.

### MCP client abuse

An MCP client acting against its user (a prompt-injected agent, a leaked grant):

1. Find it by the hashed `client` and `account` tags in the `/mcp` log lines. Never
   ask for or paste raw client IDs, grant IDs or account identifiers in the issue.
2. The account owner disconnects the app in ak-web (account page, Connected apps). ak-web
   then sends the grant ID in `revoke_sids` to the revocation webhook, and the next
   `/mcp` request with that grant is refused. A write request that grant opened is
   cancelled (`grant_revoked`) when the dashboard next opens or completes it.
3. Per-client and per-account call budgets bound the damage meanwhile
   ([`worker/src/limits.ts`](../../worker/src/limits.ts)). Devices still apply their own
   grants and approvals, and `run` needs an `exec` grant pinned on the device.
4. Tell the user to rotate at the provider any secret a `run` command could have
   printed in transformed form, and to review what the client wrote: a write lands as a
   normal signed record with an audit entry.
5. If many accounts are affected or the client cannot be identified, turn
   [remote access off](#remote-access-off).

### Sealed queue full

`secrets_set` and `secrets_delete` answer `sealed_queue_full` when the vault already
holds `sealed_queue_max` sealed operations. Acknowledged operations keep their ID until
they expire, so a replay is refused, and they count toward the limit
([spec §10](../protocol/v1/spec.md#10-errors-and-limits); values in
[`worker/src/limits.ts`](../../worker/src/limits.ts)).

- Not an outage. Writes that reach an online device are relayed, not queued, so the
  user can keep a device online with relay support and write through it.
- Draining frees no slot at once: space returns as acknowledged and unclaimed
  operations reach `sealed_ttl_s`. Do not delete rows from the vault object by hand.
- A queue that refills quickly from one client is the [abuse](#mcp-client-abuse) case.

`secrets_prepare_write` answers `too_many_requests` on the same terms when an account
or one of its MCP clients has too many open write requests in a vault, or the vault holds too many, closed ones
kept until purge included (spec §10). Open requests expire within minutes; closed
rows free their slot only when purged, so do not delete them by hand either.

## Deploy freeze

The repository variable `DEPLOY_FREEZE` stops the
[Deploy workflow](../../.github/workflows/deploy.yml): while it is `true` the gate job
fails with an error and deploys neither staging nor production, and the staging and
production jobs check it again when they start (production after the reviewer's
approval), so a run already queued behind another deploy refuses too. Unset or `false` means not
frozen; any other value also refuses. Use it during an incident whenever a deploy
from `main` could undo a kill switch or a rollback. Set it at the repository level,
not on an environment.

```sh
gh variable set DEPLOY_FREEZE --body true -R bestagentkits/ak-vault   # freeze
gh variable delete DEPLOY_FREEZE -R bestagentkits/ak-vault             # unfreeze
gh variable list -R bestagentkits/ak-vault                             # check
```

Record freezing and unfreezing on the incident issue. Merges to `main` still land
while frozen; their deploys fail at the gate and are not retried, so after
unfreezing run the Deploy workflow on `main` once.

The staging job also refuses, right before it deploys, when its commit is no longer
the head of `main` (or when the head cannot be read), so a late or re-run CI run
cannot put an older commit on staging. Production needs staging, so that run's
production deploy is skipped as well. The newer commit deploys only once its own CI
is green and deploys are not frozen, and a manual run needs a green CI push run for
the head. While the head of `main` is red, no deploy goes through the workflow: land
a fix, or use the emergency kill switch or the rollback below.

The production job also refuses when its commit is no longer the head of `main`
(or when the head cannot be read). If `main` moved while a run waited for
approval, approving it fails with an error naming the newer head instead of
overwriting a newer deploy: reject that run and approve the one for the newer
commit. A red or still-running CI on the head of `main` therefore blocks
production until a fix lands; for urgent recovery use the rollback runbook below.

## Worker rollback

Use when a deploy introduced a fault and the previous version is known good.

```sh
pnpm --filter <worker package> exec wrangler deployments list --env=""   # production is the top-level Wrangler config; staging: --env staging
pnpm --filter <worker package> exec wrangler rollback <VERSION_ID> --name <production worker name> --message "<incident issue URL>"
```

The worker package name is in `worker/package.json`; the Worker names are in the
Wrangler config. Always pass `--name`: run from `worker/` without it, `wrangler
rollback` targets the top-level config, which is **production**. In a
non-interactive shell `wrangler rollback` does not prompt; it answers its own
confirmation with yes and deploys at once. Cloudflare allows rollback only to the
100 most recently published versions and refuses a rollback across a Durable Object class
migration ([Cloudflare rollbacks](https://developers.cloudflare.com/workers/configuration/versions-and-deployments/rollbacks/)).

- A rollback restores the target version's code **and its vars**, including the
  [kill switch](#kill-switch). Rolling back past a kill-switch deploy turns sync
  back on; check the target version's `VAULT_SYNC_ENABLED` first.
- Durable Object data is untouched, so a rollback past a storage schema change can
  fail at runtime. Prefer a forward fix when the schema moved. Vaults written
  under a newer protocol revision may not parse under older code.
- After every green push to `main` the Deploy workflow redeploys staging
  automatically and queues production for the reviewer. Either replaces a
  rollback: set the [deploy freeze](#deploy-freeze) (or land the fix), and do not
  approve a pending production deploy, until the incident is resolved.
- Confirm with `wrangler deployments status` (the deployment's `Source` is
  `Rollback` and its `Message` is the rollback message; the version listed under it
  keeps its own `Tag` and `Message`) and
  the staging/production smoke. On staging the rollback was live within about 6 s.

**Staging smoke.** The `smoke:staging` script in `worker/package.json` runs the sync
flow against staging with real vault tokens. It does not sign in itself: it reads a
file holding a fresh ak CLI session token from an email sign-in against ak-web
staging, and asks ak-web staging to mint each device's token, the same path a client
uses. Inputs (session token file, optional ak-web origin and device state path) are
documented in the header of `worker/scripts/staging-smoke.ts`. It prints only step
names, HTTP statuses and stable error codes.

- Use a dedicated staging test account; the vault account is that session's account.
- The smoke's two device keys are kept in a local `0600` state file outside the
  repository and reused across runs, because ak-web binds a device key to one
  account and caps live device keys per account. Each run creates a new synthetic
  vault, which is abandoned but keeps its slot under the
  [per-account vault cap](#per-account-vault-cap): with the default cap of 3 the
  smoke account's fourth run fails at genesis with `403 quota_exceeded`. The same
  holds for `worker/scripts/staging-restore-rehearsal.ts`, which also creates a vault
  per run. Raise the cap on staging (below), or run the smoke with a fresh test
  account.
- Write the session's access token (from an `ak login` email sign-in against ak-web
  staging) into a `0600` file outside the repository without echoing it, and delete
  the file after the run. On POSIX systems the smoke refuses secret files that are
  symlinks, inside the repository, or accessible to group or others.
- Do not run two smokes on the same state file at once.
- `device_revoked` or `device_conflict` from ak-web means the stored keys can no
  longer mint (revoked, or bound to another account). Delete the state file to bind
  new keys, and revoke the old ones in the ak-web account if they are still live.
  `device_limit` means the account holds too many live device keys; revoke unused
  ones there.
- A failure right after minting that the target does not trust ak-web's issuer
  means the Worker's issuer or JWKS settings do not match ak-web's staging
  deployment. Check the Wrangler config, and that no `VAULT_JWKS_JSON` secret is set
  on the environment (it would override the JWKS URL).
- Staging no longer uses a test-only issuer; delete any old staging test issuer
  private key left on operator machines.

### Per-account vault cap

The Worker refuses the genesis of a new vault once the vault's `owner_account`
already holds `vaults_per_account` vaults ([spec §10](../protocol/v1/spec.md#10-errors-and-limits),
[cost model](./cost-model.md#wrap-storage-bound-25)). The default is
`LIMITS.vaults_per_account` in `worker/src/limits.ts`. A deployment sets its own with
the `VAULT_VAULTS_PER_ACCOUNT` Worker variable (contract: `vaultsPerAccount` in
`worker/src/env.ts`): a positive decimal integer; unset or malformed means the
default, so a malformed value never lifts the cap above the default. It can still leave
an intended lower cap at the default, so after a deploy compare `/v1/meta`
`limits.vaults_per_account` with the value you meant to set.

- **Staging.** The smoke and restore-rehearsal scripts each create a vault per run
  on one test account, so staging needs a higher cap before they run more than three
  times on that account. `worker/wrangler.jsonc` is a code-owner path: the owner adds
  `VAULT_VAULTS_PER_ACCOUNT` to the staging `vars` there (a reviewed config change
  that deploys through the Deploy workflow); agents do not edit it. Until then, use a
  fresh test account per three runs.
- **Self-hosting.** Set `VAULT_VAULTS_PER_ACCOUNT` in your own Wrangler config (or as
  a dashboard variable) to the number of vaults one account may hold; each vault's
  worst-case wrap storage is in the cost model.
- **Production** keeps the default unless the owner decides otherwise; a change is a
  reviewed config PR like any other `wrangler.jsonc` change.
- Lowering the cap never removes a vault: accounts already at or above it keep their
  vaults and only new ones are refused.

**Protocol revisions without a version bump.** A revision listed under "Revisions" in
the [spec](../protocol/v1/spec.md#revisions) changes wire bodies, so a vault created
before it may no longer verify. Such vaults exist only on staging (production sync
was off until 2026-10-16, after every revision listed so far) and hold synthetic
data; abandon them and create fresh vaults rather than migrating. A future revision
that changes stored data also reaches production vaults, which hold real users'
data: plan a migration for it instead. How a
stale vault shows up depends on the revision:

- Vaults from before the signed-wrap-set / removal-fence revision: the Worker
  refuses every request with `unsupported_version` ("vault predates the current
  protocol revision"), and their old `wraps` table is no longer read.
  The [operator restore route](#durable-object-backup-and-restore) still reads
  their bookmark and restores them, on staging and production alike, so a restore
  that lands on such a state can always be undone; client requests stay refused.
- Vaults from before the removal `log_head` revision (2026-10, #21): on its first
  start under the new code each vault backfills its change-log heads, and vaults
  without removals keep working. A vault whose membership log already holds a
  `device_remove` or `member_remove` is refused on every request with
  `unsupported_version` ("vault predates the current protocol revision"), and
  clients refuse its chain with `bad_request` ("log_head is required"). Reset it:
  create a fresh vault. A backup taken after the removal is refused the same way,
  and restoring to before the removal would re-admit the removed device, so never
  do that.
- Vaults created at the intermediate revision `940c707` (2026-10, #20) that had
  already appended a `recovery_rotate`: the Worker started recording the membership
  position of the latest rotation only after that, so these vaults have none stored
  and treat the latest rotation as position 0. The stale-sealer check on
  `PUT /recovery` (a bundle sealed before the latest rotation is refused with
  `conflict`) is therefore off for them. Only local and staging test vaults were
  created at that revision. Either reset the vault, or have an owner device in an
  `email_otp` session append a fresh `recovery_rotate`, which records its position
  and turns the check back on.
- Vaults from before the role fence revision (2026-10, #22), including production
  vaults: a stored `role_set` without a fence still verifies and their change logs
  still replay, so no migration is needed. Between the fenced changes around such a
  legacy change, clients accept the affected account's records under any role it held
  there, trusting the Worker's check for that span (spec §5). An owner closes the
  span by setting the account's role again with a current client, even to the same
  role. The planned order, in which no step blocks a released CLI (see the status
  note below for where it stands):
  1. Deploy the Worker with `VAULT_REFUSE_LEGACY_ROLE_SET` `"false"`. It accepts both
     `role_set` bodies, so the released CLI keeps working unchanged, role changes
     included.
  2. The owner tags the Go module release that contains this revision. Agents never
     create ak-vault tags.
  3. agentkit bumps the module and releases through its beta train
     ([agentkit#2822](https://github.com/bestagentkits/agentkit/issues/2822)): the
     new CLI signs the fence and reads both bodies.
  4. Wait until older CLIs are gone; the owner decides when. Owners must not change
     roles with the new CLI before every member of that vault has upgraded: once a
     vault holds a fenced `role_set`, a member device on a CLI built against an
     earlier module refuses its chain and stores a membership integrity alarm that
     halts sync. Upgrading clears it only if the new release does so
     ([agentkit#2822](https://github.com/bestagentkits/agentkit/issues/2822));
     otherwise that device must purge its sync state and enroll again. A legacy
     `role_set` after a fenced one is always refused; it strands no one extra, because
     a CLI that still sends the legacy body already refuses such a chain.
  5. Flip `VAULT_REFUSE_LEGACY_ROLE_SET` to `"true"` in `wrangler.jsonc` and deploy
     (a separate change). Any value other than exactly `"false"` refuses. To undo,
     set it back to `"false"` and deploy.
  Status: the owner turned the setting on early, on 2026-10-29, for production and
  staging (only the owner used sync then), and set production back to `"false"` at
  the AgentKit v3.0.0 GO the same day, so the released CLI can change roles. Staging
  stays `"true"` to exercise step 3 before it ships. Step 5 for production follows
  the AgentKit release that contains agentkit#2822 (planned v3.0.1).
  Once any vault holds a fenced `role_set`, roll the Worker forward only: an earlier
  Worker re-verifies the stored chain on every append and refuses the fenced body, so
  a rollback blocks every membership change in that vault, removals included.

Before deploying a revision that changes stored data, write the deploy time (UTC)
and the version ID it replaces on the issue. That is the backup: point-in-time
recovery can return any vault to a moment before the deploy for 30 days (see
below), and rolling back the Worker needs the version ID.

## Durable Object backup and restore

SQLite-backed Durable Objects support point-in-time recovery to any point in the
past 30 days through the storage API
([Cloudflare SQLite storage API](https://developers.cloudflare.com/durable-objects/api/sqlite-storage-api/)).
Local development has no history: there, bookmarks are placeholders and a restore
does nothing. The Worker reaches it through the operator restore route,
`POST /internal/v1/operator` (contract in the header of
`worker/src/routes/operator-restore.ts`), which acts on one vault object and never on
the revocation registry. The route answers 404 unless the environment has the
`VAULT_OPERATOR_SECRET` Worker secret. `worker/scripts/operator-restore.ts` signs and
sends its requests; its header documents the arguments.

**Backup.** History is kept automatically; nothing has to run beforehand. For a
planned change, also record each affected vault's current bookmark with the
operator script's `bookmark` action: it is exact, while a time lookup is not (below).

**Restore**, one vault at a time:

1. Open the incident issue first; for production, the owner decides on the restore
   there.
2. Enable the route: generate a random secret of at least 32 characters into a
   `0600` file outside the repository, and set it without echoing it:
   `wrangler secret put VAULT_OPERATOR_SECRET --env staging` from `worker/`, reading
   the file on standard input. For production, use the top-level environment, and
   only on the owner's decision. `secret put` and `secret delete` each deploy a new
   version of the current Worker code with the secret changed; no code deploy is needed.
3. Get the target bookmark: the one recorded before the change, or a `bookmark`
   with a time (unix ms).
4. Read the current bookmark (`bookmark` without a time), then run
   `restore <vault_id> <target> <current>` straight away. Every client request
   moves the bookmark, so a `409` means the vault changed in between: read it again.
   On a busy vault, turn sync off first with the [kill switch](#kill-switch). A
   time-based target on a young vault can land before its genesis: a `bookmark`
   read afterwards then shows `vault_exists: false`, and the undo still works. `vault_exists`
   means a membership state is stored, even if the Worker refuses that vault to clients
   as predating the current protocol revision; the bookmark is still readable then.
5. The response holds the target and the **undo bookmark** (the moment just before
   the restore). Record both on the incident issue before going on; nothing else
   keeps them. From scheduling until the restart the vault refuses every request
   with `503` and `Retry-After`, so no write is acknowledged and then discarded.
   The route restarts the object and confirms it; the next request sees the
   restored state. `202` with `restart_confirmed: false` means the restart was not
   confirmed: send any operator request for that vault (a `bookmark` read), which
   restarts it first and answers `503` while it still cannot confirm the restart.
6. Verify with a client pull: the membership chain and the change log verify, and
   the head matches the intended point.
7. To undo, read the current bookmark and restore to the undo bookmark the same way.
8. Delete the secret (`wrangler secret delete VAULT_OPERATOR_SECRET` with the same
   environment; there is no `--force` flag, and a non-interactive shell confirms on
   its own) and the local file. Check that `wrangler secret list` no longer shows it
   and that the route answers 404 again.

What the rehearsal showed about `getBookmarkForTime`:

- It is approximate and resolved **earlier** than the requested time for recent
  points: exact for a point 5 minutes old, about 90 s early for a point 2 minutes
  old. Check the restored head before accepting a time-based restore.
- For a vault created minutes ago it fails ("This database has no history." or
  "Requested time is before this database existed.") even for times after its
  creation. Use a recorded bookmark for young vaults.

Restoring a vault is **an incident in itself**:

- Every client that witnessed a checkpoint newer than the restore point will refuse
  the restored state as a rollback. That is the protocol working, not a bug. A
  device that only witnessed older state cannot tell: the restore is invisible to it.
- The whole object is restored, including the checkpoint relay, idempotency records,
  proof `jti` replay entries and rate counters. Relayed checkpoints newer than the
  restore point are gone, and a device re-posting its newer checkpoint gets
  `400 bad_request` (ahead of the stored state). `jti` entries burned after the
  restore point are forgotten, so a captured token and proof could be replayed once
  within the `jti` window (`worker/src/limits.ts`) after the restore.
- Membership is restored too. A restore to before a `device_remove`,
  `member_remove` or rekey makes the removed device a member again on the server
  and puts the key epoch back. Compare the membership head before and after; if a
  removal was undone, the owner removes the device again and rekeys at once.
  Revocations in the registry still hold.
- The [per-account vault cap](#per-account-vault-cap) registry lives in the
  account's relay object, which the operator route cannot reach. A vault restored
  to before its genesis keeps its slot there: the account still counts it, and only
  a genesis retried with the same vault ID is admitted on that slot (fail closed).
- Revocations live in the separate revocation registry object, which the operator
  route cannot reach. Never restore it to before a revocation by any other means: it
  would un-revoke sessions and devices.
- Clients do not re-converge on their own (spec §6; a re-seed protocol is an
  [ADR 0001 open item](../adr/0001-opt-in-zero-knowledge-sync.md#open-items)).
  A device that witnessed newer state refuses the restored vault with `rollback`
  and stops syncing; its local vault and `resolve` keep working. Restore only to
  recover from server-side corruption, one vault at a time. To reconcile, either
  undo the restore, which returns those devices to what they witnessed (devices
  that wrote after the restore then refuse in turn), or have the vault owner move
  to a fresh vault from a device's local state (the client has no command for
  that yet; it is part of the re-seed open item). Never tell users to delete local
  vaults.

**Export.** A vault export is ciphertext plus visible metadata and is handled as
confidential ([data classification](../security/data-classification.md#handling-rules)).
An export procedure is owned by the Worker once implemented; R2 is not used for
backups until the [cost model](./cost-model.md) justifies it.

## Key rotation

| Key | Owner | Procedure |
|---|---|---|
| Token signing keys (JWKS) | ak-web ([ak-web#568](https://github.com/bestagentkits/ak-web/issues/568)); production config provenance in [production deploy control](../security/release-gates.md#production-deploy-control) | ak-web publishes the new key, issues with it, then retires the old one. The Worker accepts only `kid`s present in the current JWKS. Its cache (`worker/src/auth/jwks.ts`) refreshes every 5 minutes, and an unknown `kid` forces a refetch at most every 30 s, so wait at least 5 minutes after publishing before issuing with the new key. |
| Revocation webhook HMAC secret | This repo + ak-web | Generate a new secret in the approved secret store, set it on the Worker with `wrangler secret put <NAME> --env <env>` (name from the Worker config), update the ak-web sender, then verify a test revocation is accepted. The Worker accepts a current and a previous secret (both names in `worker/src/env.ts`): set the old value as the previous secret and the new value as the current one, switch the sender, verify, then delete the previous secret. |
| Cloudflare API token used by CI | Repository admin | Rotate in Cloudflare, update the GitHub Environment secret, run the staging deploy. |
| Vault keys | Clients | Not an operator action; see [key lifecycle](../security/key-lifecycle-and-recovery.md). |

## Revocation registry capacity alert

Every authenticated `/v1` request makes one call to the single `global` revocation
registry object, so its request rate is the service's capacity signal
([#65](https://github.com/bestagentkits/ak-vault/issues/65)). A lab ramp test put
its knee at about 1,000 checks a second
([cost model](./cost-model.md#revocation-registry-throughput),
[#91](https://github.com/bestagentkits/ak-vault/issues/91)). The earlier 8 to 10 a
second was derived from active time per check and was wrong. Past the knee, requests
queue and, on bursts, fail closed with `503`.

**Query (owner, read-only).** With a Cloudflare token that has analytics read access
(never paste it or the account or namespace identifiers anywhere), query the GraphQL
Analytics API for the registry namespace. Its namespace is the one bound as
`REVOCATIONS`; find the ID in the Durable Objects page of the production Worker; the query follows the shape of `USAGE_QUERY` in
`worker/scripts/cost-measurement/cost-analytics.ts`:

```graphql
query ($account: String!, $ns: String!, $from: Time!, $to: Time!) {
  viewer { accounts(filter: {accountTag: $account}) {
    durableObjectsInvocationsAdaptiveGroups(
      limit: 100
      filter: {namespaceId: $ns, datetime_geq: $from, datetime_lt: $to}
      orderBy: [datetimeFiveMinutes_ASC]
    ) {
      sum { requests errors }
      dimensions { datetimeFiveMinutes }
    }
  } }
}
```

Checks per second for a window is `sum.requests / 300` (revocation webhook writes are
included, but are negligible next to check traffic). Run it over the last hour
whenever sync usage grows, after a client release that changes the sync interval, and
on any report of `503` from sync. As a second signal, a sustained rate of `503`
responses with code `unauthorized` means the registry, or the JWKS fetch, is already
queueing or failing; check which before treating it as capacity. Read that rate from
Workers Logs, where the Worker logs status and code only, and not from `wrangler tail`,
which exposes request headers.

**Threshold.** Alert the owner when the registry sustains **500 checks a second for
15 minutes** (half the measured knee of about 1,000), and on any sustained
`503 unauthorized`. Re-run the [ramp test](../../worker/scripts/registry-load/README.md)
after any change to the registry or the request path before it, and set the threshold
to half the new knee here and in the [cost model](./cost-model.md). A scheduled check
in CI needs an analytics-read-only token, which is an owner decision; until then the
query above is the minimum and the owner runs it.

**Response.**

1. Short term: lower the client sync rate (a longer default interval in the next
   client release; adaptive polling is tracked on
   [#63](https://github.com/bestagentkits/ak-vault/issues/63)). If `503` is already
   widespread, use the [kill switch](#emergency-kill-switch) rather than let devices
   retry against a saturated registry.
2. Lasting: replicate the registry (write to all replicas, read from one, with
   `global` as coordinator) or shard it, so the guarantee that a revoked session or
   device is refused on its next request still holds. Do not add a TTL cache in front
   of the check: it weakens that guarantee to "within the TTL" and needs an owner
   decision and a spec change. The design analysis is on #65.

## Secret scanning

- Repository: GitHub secret scanning and push protection (see
  [release gates](../security/release-gates.md#production-deploy-control)).
- If a secret is committed: rotate it first, then remove it from history only if
  the owner decides to; removal does not un-leak it.
- Before sharing logs or dumps in an issue, scan them for tokens, values and
  names; prefer describing the error code and route.

## Process hygiene

Stop any local `wrangler dev` or test processes you started, and remove local
`.wrangler/` state you created, when a task ends.

### Cloud relay sign-in and scope recovery

**MCP scope recovery.** A successful metadata search proves read access and relay
connectivity. Both `secrets_request` and `secrets_run` require `vault-mcp:use`.
Discovery suggests read and use together. A refresh cannot expand a read-only
grant. If search succeeds but use fails, check the 403 Bearer challenge and
`error.required_scope`, or the [ChatGPT tool error](../protocol/v1/spec.md#98-mcp-endpoint)
with `code: "insufficient_scope"` and `retryable: false`. Stop automatic retries.

Reconnect AKVault in the host's settings once and verify that the consent page
includes permission to use secrets. If the page offers read alone, check the
connector's configured scopes and refresh its discovery metadata before
authorizing again. Keep write separate. Test with a synthetic reference and
an approved command. A subsequent `pending_approval` is a device decision.
Check the pinned exec grant and use `ak secrets approve` on the device for a
pending request. Never record tokens or command arguments.

**Executor CLI sign-in.** An online relay and an MCP connector sign-in are separate
from the executor's CLI session.

- Install the
  [AgentKit CLI](https://github.com/bestagentkits/agentkit/blob/main/INSTALL.md) on
  a fresh executor, and use its absolute path if it is outside `PATH`.
- Check `ak secrets remote run --help`, then sign the executor in with
  `ak secrets remote login`.
- The executor needs HTTPS access to the configured issuer (default
  `agentkit.best`) for discovery and device authorization, and to the resource
  (default `vault.agentkit.best`) for MCP. A proxy CONNECT refusal before discovery
  requires an executor egress change.
- When diagnosing a failure, record only the failure stage, HTTP status and scope
  names.
