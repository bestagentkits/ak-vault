/** Worker bindings. Names and values are owned by `wrangler.jsonc`. */
import { LIMITS } from './limits.js';
import type { AccountRelay } from './relay/account-relay-durable-object.js';
import type { RevocationRegistry } from './revocation/revocation-registry.js';
import type { VaultDurableObject } from './vault/vault-durable-object.js';
import type { InlineJwks } from './auth/jwks.js';

export interface Env {
  ASSETS: Fetcher;
  VAULT: DurableObjectNamespace<VaultDurableObject>;
  REVOCATIONS: DurableObjectNamespace<RevocationRegistry>;
  /** One relay object per account (`acct:<sub>`), spec §9.7. */
  RELAY: DurableObjectNamespace<AccountRelay>;
  /** Kill switch: the sync API serves only when exactly "true". */
  VAULT_SYNC_ENABLED: string;
  /**
   * Remote access (ADR 0002): `/app`, `/mcp`, protected-resource metadata, `/v1/relay`
   * and the lookup, seal-key and sealed-queue routes serve only when exactly "true".
   */
  VAULT_REMOTE_ACCESS_ENABLED?: string;
  /**
   * Device-sealed input requests (ADR 0004): the `/v1/vaults/:vid/input-requests/:rid`
   * routes, the item PUT `?input_request=` parameter and the device flow of
   * `secrets_request_input` serve only when exactly "true" and remote access is on.
   * Unset in every deployed environment until ak-web mints `input` session tokens.
   */
  VAULT_INPUT_REQUESTS_ENABLED?: string;
  /**
   * Sandbox secret leases (ADR 0007): the `/v1/vaults/:vid/leases` routes serve only when
   * exactly "true" and remote access is on. Unset (off) in every deployed environment.
   */
  VAULT_LEASES_ENABLED?: string;
  /**
   * Member invitations (ADR 0003): the `/v1/vaults/:vid/invitations` routes serve only when
   * exactly "true". Off by default and in production; staging turns it on for smoke tests.
   */
  VAULT_INVITATIONS_ENABLED?: string;
  /**
   * Refuse a new `role_set` without a signed log fence (spec §5). "false" in every
   * environment until the CLIs that sign the fence have replaced older ones; any
   * other value, or none, refuses (fail closed).
   */
  VAULT_REFUSE_LEGACY_ROLE_SET?: string;
  /**
   * Per-account vault cap (spec §10 `vaults_per_account`): a positive decimal integer
   * without sign or leading zero. Unset, or any other value, means the default
   * `LIMITS.vaults_per_account` (see `vaultsPerAccount`). Staging smoke accounts and
   * self-hosters raise it here; `/v1/meta` publishes the effective value.
   */
  VAULT_VAULTS_PER_ACCOUNT?: string;
  VAULT_ISSUER: string;
  VAULT_AUDIENCE: string;
  /** JWKS endpoint; used when `VAULT_JWKS_JSON` is unset. */
  VAULT_JWKS_URL?: string;
  /**
   * Inline public JWKS. Takes precedence over the URL. Used by tests and allowed for
   * self-hosters (ADR 0008, docs/operations/self-host.md): every key rotation is then a
   * redeploy. AgentKit's own deployments use `VAULT_JWKS_URL`. A JSON string, or the
   * object Wrangler passes for a JSON object in `vars`; `jwks.ts` reads both.
   */
  VAULT_JWKS_JSON?: InlineJwks;
  /** HMAC key for the revocation webhook (secret, never in config). */
  REVOCATION_WEBHOOK_SECRET?: string;
  /** Previous HMAC key, accepted only during a rotation overlap (secret). */
  REVOCATION_WEBHOOK_SECRET_PREVIOUS?: string;
  /**
   * HMAC key for the operator restore route (secret, never in config). Unset by
   * default: the route then answers 404. Set only for a restore, then delete.
   */
  VAULT_OPERATOR_SECRET?: string;
  /**
   * Issuer mode (ADR 0008, spec §9.9): exactly "standalone" makes this Worker its own
   * token issuer (issuer routes, `/.well-known/jwks.json`, `owner_key` sessions); anything
   * else, or unset, is external mode and those routes answer 404. Unset in every
   * AgentKit environment; only self-hosters set it.
   */
  VAULT_ISSUER_MODE?: string;
  /** Standalone mode: P-256 private JWK that signs vault tokens (secret, never in config). */
  VAULT_ISSUER_SIGNING_KEY?: string;
  /** Standalone mode: the previous signing key, still trusted for verification during a rotation overlap (secret). */
  VAULT_ISSUER_SIGNING_KEY_PREVIOUS?: string;
  /** Standalone mode: one-time bootstrap secret (at least 43 characters; secret, delete after use). */
  VAULT_BOOTSTRAP_SECRET?: string;
}

/** Whether this Worker is its own token issuer (fail closed: anything but exactly "standalone" is external mode). */
export function standaloneIssuer(env: Pick<Env, 'VAULT_ISSUER_MODE'>): boolean {
  return env.VAULT_ISSUER_MODE === 'standalone';
}

/**
 * Whether the remote-access routes serve (fail closed: anything but "true" is off).
 * Standalone issuer mode ignores the flag: those routes need an OAuth authorization
 * server, which a standalone Worker is not (ADR 0008 D3).
 */
export function remoteAccessEnabled(env: Pick<Env, 'VAULT_REMOTE_ACCESS_ENABLED' | 'VAULT_ISSUER_MODE'>): boolean {
  return env.VAULT_REMOTE_ACCESS_ENABLED === 'true' && !standaloneIssuer(env);
}

/** Whether the device-sealed input requests serve: remote access on and the input flag exactly "true" (fail closed). */
export function inputRequestsEnabled(env: Pick<Env, 'VAULT_REMOTE_ACCESS_ENABLED' | 'VAULT_ISSUER_MODE' | 'VAULT_INPUT_REQUESTS_ENABLED'>): boolean {
  return remoteAccessEnabled(env) && env.VAULT_INPUT_REQUESTS_ENABLED === 'true';
}

/** Whether the sandbox lease routes serve: remote access on and the lease flag exactly "true" (fail closed). */
export function leasesEnabled(env: Pick<Env, 'VAULT_REMOTE_ACCESS_ENABLED' | 'VAULT_ISSUER_MODE' | 'VAULT_LEASES_ENABLED'>): boolean {
  return remoteAccessEnabled(env) && env.VAULT_LEASES_ENABLED === 'true';
}

/** Whether the member invitation routes serve (fail closed: anything but exactly "true" is off). */
export function invitationsEnabled(env: Pick<Env, 'VAULT_INVITATIONS_ENABLED'>): boolean {
  return env.VAULT_INVITATIONS_ENABLED === 'true';
}

/** Whether a new unfenced `role_set` is refused (fail closed: anything but exactly "false" refuses). */
export function refuseLegacyRoleSet(env: Pick<Env, 'VAULT_REFUSE_LEGACY_ROLE_SET'>): boolean {
  return env.VAULT_REFUSE_LEGACY_ROLE_SET !== 'false';
}

/**
 * The effective per-account vault cap (spec §10). `VAULT_VAULTS_PER_ACCOUNT` when it
 * is a positive decimal integer (no sign, no leading zero, at most
 * `Number.MAX_SAFE_INTEGER`); otherwise the default. A malformed value falls back to
 * the default rather than refusing every genesis: the default is the bound the spec
 * publishes, so a malformed value never lifts the cap above the default. It can still
 * leave an intended lower cap at the default, so compare `/v1/meta` with the intent.
 */
export function vaultsPerAccount(env: Pick<Env, 'VAULT_VAULTS_PER_ACCOUNT'>): number {
  const raw = env.VAULT_VAULTS_PER_ACCOUNT;
  if (typeof raw !== 'string' || !/^[1-9][0-9]*$/.test(raw)) return LIMITS.vaults_per_account;
  const n = Number(raw);
  return Number.isSafeInteger(n) ? n : LIMITS.vaults_per_account;
}

/** The remote MCP resource, `<origin>/mcp` (spec §9.8). */
export function mcpResource(env: Pick<Env, 'VAULT_AUDIENCE'>): string {
  return `${env.VAULT_AUDIENCE}/mcp`;
}

/** The dashboard sign-in resource, `<origin>/app` (ADR 0002 D6). */
export function appResource(env: Pick<Env, 'VAULT_AUDIENCE'>): string {
  return `${env.VAULT_AUDIENCE}/app`;
}

/** The input-form session resource, `<origin>/input` (ADR 0004 D3): the audience of `input` session tokens. */
export function inputResource(env: Pick<Env, 'VAULT_AUDIENCE'>): string {
  return `${env.VAULT_AUDIENCE}/input`;
}

/** Origin of the token issuer (the authorization server the dashboard talks to). */
export function issuerOrigin(env: Pick<Env, 'VAULT_ISSUER'>): string {
  return new URL(env.VAULT_ISSUER).origin;
}

type WorkerEnv = Env;

declare global {
  namespace Cloudflare {
    // Types `env` from `cloudflare:workers` / `cloudflare:test` in tests.
    interface Env extends WorkerEnv {}
  }
}
