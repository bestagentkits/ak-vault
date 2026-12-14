/**
 * Integration tests run inside workerd via @cloudflare/vitest-plugin with the
 * real Worker, real Durable Objects and real SQLite storage. A fresh TEST-ONLY
 * ES256 issuer key is generated per run: its public JWKS is bound as
 * VAULT_JWKS_JSON and its private JWK as TEST_ISSUER_PRIVATE_JWK so tests can
 * mint tokens. Nothing here is a real credential.
 */
import { webcrypto } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { cloudflareTest } from '@cloudflare/vitest-plugin';
import { defineConfig } from 'vitest/config';
import { unstable_readConfig } from 'wrangler';

const TEST_KID = 'test-issuer-key-1';
const pair = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const publicJwk = await webcrypto.subtle.exportKey('jwk', pair.publicKey);
const privateJwk = await webcrypto.subtle.exportKey('jwk', pair.privateKey);

// Token settings as deployed, read from wrangler.jsonc so tests check the real configuration.
// `env: ''` selects the top level even when CLOUDFLARE_ENV is set in the shell.
const wranglerPath = fileURLToPath(new URL('./wrangler.jsonc', import.meta.url));
const deployedVars = Object.fromEntries(
  (['production', 'staging'] as const).map((name) => [name, unstable_readConfig({ config: wranglerPath, env: name === 'production' ? '' : name }, {}).vars]),
);
const pick = (key: string) => Object.fromEntries(Object.entries(deployedVars).map(([name, vars]) => [name, vars[key] ?? null]));

export default defineConfig({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: './wrangler.jsonc' },
      miniflare: {
        bindings: {
          VAULT_SYNC_ENABLED: 'true',
          VAULT_REMOTE_ACCESS_ENABLED: 'true',
          // Off in the pool whatever is deployed: input-request tests turn it on per call.
          VAULT_INPUT_REQUESTS_ENABLED: 'false',
          // Off in the pool whatever is deployed: lease tests turn it on per call.
          VAULT_LEASES_ENABLED: 'false',
          // Off in the pool whatever is deployed: invitation tests turn it on per call.
          VAULT_INVITATIONS_ENABLED: 'false',
          // Deployed environments refuse legacy role_set; the pool accepts them so the transition path stays tested.
          VAULT_REFUSE_LEGACY_ROLE_SET: 'false',
          VAULT_ISSUER: 'https://test-issuer.ak-vault.invalid',
          VAULT_AUDIENCE: 'https://vault.agentkit.best',
          VAULT_JWKS_JSON: JSON.stringify({ keys: [{ ...publicJwk, kid: TEST_KID, alg: 'ES256', use: 'sig' }] }),
          TEST_ISSUER_PRIVATE_JWK: JSON.stringify({ ...privateJwk, kid: TEST_KID }),
          TEST_DEPLOYED_AUDIENCES: JSON.stringify(pick('VAULT_AUDIENCE')),
          TEST_DEPLOYED_REMOTE_ACCESS: JSON.stringify(pick('VAULT_REMOTE_ACCESS_ENABLED')),
          TEST_DEPLOYED_INPUT_REQUESTS: JSON.stringify(pick('VAULT_INPUT_REQUESTS_ENABLED')),
          TEST_DEPLOYED_LEASES: JSON.stringify(pick('VAULT_LEASES_ENABLED')),
          TEST_DEPLOYED_INVITATIONS: JSON.stringify(pick('VAULT_INVITATIONS_ENABLED')),
          TEST_DEPLOYED_REFUSE_LEGACY_ROLE_SET: JSON.stringify(pick('VAULT_REFUSE_LEGACY_ROLE_SET')),
          TEST_DEPLOYED_ISSUER_MODE: JSON.stringify(pick('VAULT_ISSUER_MODE')),
          TEST_DEPLOYED_ISSUERS: JSON.stringify({ issuer: pick('VAULT_ISSUER'), jwksUrl: pick('VAULT_JWKS_URL'), inlineJwks: pick('VAULT_JWKS_JSON') }),
          REVOCATION_WEBHOOK_SECRET: 'test-only-webhook-secret-0123456789abcdef',
        },
      },
    }),
  ],
  test: {
    include: ['test/**/*.test.ts'],
    // Fails the run on any workerd `uncaught exception` other than the deliberate operator restart abort.
    globalSetup: ['./vitest.runtime-log-guard.ts'],
    testTimeout: 60_000,
    // The workerd runner cannot read Vitest 5's on-disk transformed-module cache.
    fsModuleCache: false,
  },
});
