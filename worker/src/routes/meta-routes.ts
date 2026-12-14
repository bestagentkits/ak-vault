/** Public, unauthenticated endpoints: `/healthz` and `/v1/meta`. Both work with the kill switch on. */
import { invitationsEnabled, remoteAccessEnabled, standaloneIssuer, vaultsPerAccount, type Env } from '../env.js';
import { okResult, type ApiResult } from '../http/errors.js';
import { META_PROOF_HEADER } from '../http/renamed-header.js';
import { INVITATION_LIMITS, LIMITS, PROTOCOL_VERSIONS, REMOTE_ACCESS_LIMITS, WORKER_VERSION } from '../limits.js';

export function syncEnabled(env: Pick<Env, 'VAULT_SYNC_ENABLED'>): boolean {
  return env.VAULT_SYNC_ENABLED === 'true';
}

export function healthz(env: Env): ApiResult {
  return okResult({ ok: true, version: WORKER_VERSION, protocol: PROTOCOL_VERSIONS[0], sync_enabled: syncEnabled(env), remote_access: remoteAccessEnabled(env) });
}

export function meta(env: Env): ApiResult {
  const remote = remoteAccessEnabled(env);
  // Limits a deployment may configure are published as the value in force, not the default.
  // Invitation limits appear only where the invitation routes serve (a client keys off them).
  const limits = { ...LIMITS, vaults_per_account: vaultsPerAccount(env), ...(invitationsEnabled(env) ? INVITATION_LIMITS : {}) };
  return okResult({
    version: WORKER_VERSION,
    protocol_versions: PROTOCOL_VERSIONS,
    sync_enabled: syncEnabled(env),
    remote_access: remote,
    // Remote-access limits appear only where the routes serve (spec §3.7: writers key off `lookup_tags_max`).
    limits: remote ? { ...limits, ...REMOTE_ACCESS_LIMITS } : limits,
    auth: {
      token_alg: 'ES256',
      issuer: env.VAULT_ISSUER,
      audience: env.VAULT_AUDIENCE,
      scopes: ['vault:read', 'vault:write'],
      proof_header: META_PROOF_HEADER,
      idempotency_header: 'Idempotency-Key',
      // Present only in standalone mode (spec §9.9), so an external-mode answer is unchanged.
      ...(standaloneIssuer(env) ? { issuer_mode: 'standalone' } : {}),
    },
  });
}
