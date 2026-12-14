/**
 * Standalone issuer mode (spec §9.9, ADR 0008 D3): the flag, the fail-closed
 * configuration checks, bootstrap, owner-signed enrolment and revocation, the token
 * mint, the `owner_key` session kind and its recovery rights (the recovery-identity
 * path for the bootstrap key only), cascading revocation, the owner-signed key list,
 * signing-key rotation, and a refusal for every check. Each test uses its own deployment audience, so each
 * gets its own issuer registry.
 */
import { env } from 'cloudflare:workers';
import { runInDurableObject } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import {
  b64decode,
  b64encode,
  randomBytes,
  randomId,
  signDetached,
  signIssuerBootstrap,
  signIssuerEnroll,
  signIssuerList,
  signIssuerRevoke,
  signKeyPairFromSeed,
  signVaultTokenRequest,
  utf8Decode,
  deviceIdFromSignPub,
  type IssuerKeyKind,
} from '@ak-vault/protocol';
import { clearStandaloneKeyCache, signStandaloneJwt } from '../src/auth/standalone-issuer-keys.js';
import type { Env } from '../src/env.js';
import { call, createDevice, fetchRaw, type TestDevice } from './helpers/api-client.js';
import { mintToken } from './helpers/issuer.js';
import { putTestBundle, sealTestBundle } from './helpers/recovery-bundle.js';
import { VaultFixture } from './helpers/vault-fixture.js';

declare global {
  namespace Cloudflare {
    interface Env {
      TEST_DEPLOYED_ISSUER_MODE: string;
    }
  }
}

async function newSigningKey(): Promise<string> {
  const pair = (await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])) as CryptoKeyPair;
  return JSON.stringify(await crypto.subtle.exportKey('jwk', pair.privateKey));
}

const SIGNING_KEY = await newSigningKey();
const newSecret = () => `test-bootstrap-${b64encode(randomBytes(32))}`;

interface Deployment {
  aud: string;
  secret: string;
  env: Partial<Env>;
}

/** A fresh standalone deployment: its own audience (and so its own registry) and secret. */
function deployment(extra: Partial<Env> = {}): Deployment {
  const aud = `https://vault-${randomId().replace(/[^A-Za-z0-9]/g, '').toLowerCase()}.self-host.test`;
  const secret = newSecret();
  return {
    aud,
    secret,
    env: {
      VAULT_ISSUER_MODE: 'standalone',
      VAULT_ISSUER: aud,
      VAULT_AUDIENCE: aud,
      VAULT_ISSUER_SIGNING_KEY: SIGNING_KEY,
      VAULT_BOOTSTRAP_SECRET: secret,
      // Ignored in standalone mode.
      VAULT_REMOTE_ACCESS_ENABLED: 'true',
      ...extra,
    },
  };
}

const nowS = () => Math.floor(Date.now() / 1000);

function post(d: Deployment, name: string, body: unknown, envOverride: Partial<Env> = {}): Promise<Response> {
  return fetchRaw(`/v1/issuer/${name}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }, { ...d.env, ...envOverride });
}

async function json(res: Response): Promise<{ status: number; body: any }> {
  return { status: res.status, body: await res.json() };
}

interface Key {
  seed: Uint8Array;
  pub: string;
  did: string;
}

function newKey(seed = randomBytes(32)): Key {
  const pub = b64encode(signKeyPairFromSeed(seed).publicKey);
  return { seed, pub, did: deviceIdFromSignPub(pub) };
}

const keyOf = (device: TestDevice): Key => newKey(device.keys.signSecret);

async function bootstrap(d: Deployment, key: Key, opts: { secret?: string; ts?: number } = {}) {
  return json(await post(d, 'bootstrap', signIssuerBootstrap(key.seed, opts.secret ?? d.secret, { aud: d.aud, ts: opts.ts ?? nowS() })));
}

async function enrol(d: Deployment, by: Key, key: Key, kind: IssuerKeyKind, envOverride: Partial<Env> = {}) {
  const iat = nowS();
  return json(await post(d, 'enrolments', signIssuerEnroll(by.seed, { aud: d.aud, signPub: key.pub, kind, iat, exp: iat + 300 }), envOverride));
}

async function revoke(d: Deployment, by: Key, did: string, envOverride: Partial<Env> = {}) {
  const iat = nowS();
  return json(await post(d, 'revocations', signIssuerRevoke(by.seed, { aud: d.aud, did, iat, exp: iat + 300 }), envOverride));
}

async function listKeys(d: Deployment, by: Key, envOverride: Partial<Env> = {}, opts: { ts?: number } = {}) {
  return json(await post(d, 'keys', signIssuerList(by.seed, { aud: d.aud, ts: opts.ts ?? nowS() }), envOverride));
}

async function mint(d: Deployment, key: Key, envOverride: Partial<Env> = {}, opts: { sid?: string; ts?: number } = {}) {
  return json(await post(d, 'token', signVaultTokenRequest(key.seed, { aud: d.aud, sid: opts.sid ?? key.did, scope: ['vault:read', 'vault:write'], ts: opts.ts ?? nowS() }), envOverride));
}

function claimsOf(token: string): Record<string, unknown> {
  return JSON.parse(utf8Decode(b64decode(token.split('.')[1]!))) as Record<string, unknown>;
}

async function tokenFor(d: Deployment, key: Key): Promise<string> {
  const res = await mint(d, key);
  expect(res.status).toBe(200);
  return res.body.access_token as string;
}

describe('standalone issuer: flag and configuration', () => {
  it('is not set in any deployed environment', () => {
    expect(JSON.parse(env.TEST_DEPLOYED_ISSUER_MODE)).toEqual({ production: null, staging: null });
  });

  for (const mode of [undefined, 'external', 'Standalone', 'standalone ', 'true']) {
    it(`mode ${JSON.stringify(mode)} hides every issuer route and keeps meta unchanged`, async () => {
      const d = deployment({ VAULT_ISSUER_MODE: mode as string });
      const key = newKey();
      for (const name of ['bootstrap', 'enrolments', 'revocations', 'keys', 'token', 'unknown']) {
        const res = await json(await post(d, name, {}));
        expect(res.status).toBe(404);
        expect(res.body.error.code).toBe('not_found');
      }
      expect((await fetchRaw('/.well-known/jwks.json', {}, d.env)).status).toBe(404);
      expect((await bootstrap(d, key)).status).toBe(404);
      const meta = await json(await fetchRaw('/v1/meta', {}, d.env));
      expect(meta.body.auth.issuer_mode).toBeUndefined();
    });
  }

  it('refuses an owner_key token in external mode', async () => {
    const fx = await VaultFixture.create();
    expect((await fx.get(fx.owner, '/membership')).status).toBe(200);
    const res = await fx.get(fx.owner, '/membership', { sessionKind: 'owner_key' });
    expect(res.status).toBe(401);
  });

  it('publishes the mode in meta and turns remote access off whatever its flag says', async () => {
    const d = deployment();
    const meta = await json(await fetchRaw('/v1/meta', {}, d.env));
    expect(meta.body.auth.issuer_mode).toBe('standalone');
    expect(meta.body.auth.issuer).toBe(d.aud);
    expect(meta.body.remote_access).toBe(false);
    expect((await fetchRaw('/mcp', { method: 'POST' }, d.env)).status).toBe(404);
    expect((await fetchRaw('/app/', {}, d.env)).status).toBe(404);
  });

  it('serves only public key halves at /.well-known/jwks.json, and both keys during a rotation', async () => {
    const d = deployment();
    const res = await json(await fetchRaw('/.well-known/jwks.json', {}, d.env));
    expect(res.status).toBe(200);
    expect(res.body.keys).toHaveLength(1);
    const [k] = res.body.keys;
    expect(Object.keys(k).sort()).toEqual(['alg', 'crv', 'kid', 'kty', 'use', 'x', 'y']);
    expect(JSON.stringify(res.body)).not.toContain(JSON.parse(SIGNING_KEY).d);
    const rotated = await json(await fetchRaw('/.well-known/jwks.json', {}, { ...d.env, VAULT_ISSUER_SIGNING_KEY: await newSigningKey(), VAULT_ISSUER_SIGNING_KEY_PREVIOUS: SIGNING_KEY }));
    expect(rotated.body.keys).toHaveLength(2);
    expect(rotated.body.keys[1].kid).toBe(k.kid);
    expect((await fetchRaw('/.well-known/jwks.json', { method: 'POST' }, d.env)).status).toBe(404);
  });

  it('fails closed with 503 when the issuer is not the audience', async () => {
    const d = deployment();
    const owner = newKey();
    expect((await bootstrap(d, owner)).status).toBe(200);
    const token = await tokenFor(d, owner);
    const bad = { VAULT_ISSUER: 'https://issuer.elsewhere.test' };
    expect((await fetchRaw('/.well-known/jwks.json', {}, { ...d.env, ...bad })).status).toBe(503);
    expect((await mint(d, owner, bad)).status).toBe(503);
    const fx = VaultFixture.local('personal', 'acct-x');
    const res = await call(fx.owner, 'GET', `/v1/vaults/${fx.vaultId}/membership`, undefined, { token, env: { ...d.env, ...bad } });
    expect(res.status).toBe(503);
  });

  for (const [label, key] of [
    ['missing', ''],
    ['not JSON', 'not-json'],
    ['a public key only', JSON.stringify({ ...JSON.parse(SIGNING_KEY), d: undefined })],
    ['another curve', JSON.stringify({ ...JSON.parse(SIGNING_KEY), crv: 'P-384' })],
    ['a mismatched pair', JSON.stringify({ ...JSON.parse(SIGNING_KEY), d: b64encode(randomBytes(32)) })],
  ] as const) {
    it(`fails closed with 503 when the signing key is ${label}`, async () => {
      clearStandaloneKeyCache();
      const d = deployment({ VAULT_ISSUER_SIGNING_KEY: key });
      const owner = newKey();
      const boot = await bootstrap(d, owner);
      expect(boot.status).toBe(503);
      expect(JSON.stringify(boot.body)).not.toContain(key.length > 20 ? key.slice(10, 40) : '\u0000');
      expect((await fetchRaw('/.well-known/jwks.json', {}, d.env)).status).toBe(503);
      expect((await mint(d, owner)).status).toBe(503);
    });
  }

  it('fails closed with 503 when the previous signing key is malformed', async () => {
    clearStandaloneKeyCache();
    const d = deployment({ VAULT_ISSUER_SIGNING_KEY_PREVIOUS: '{"kty":"EC"}' });
    expect((await fetchRaw('/.well-known/jwks.json', {}, d.env)).status).toBe(503);
  });
});

describe('standalone issuer: bootstrap', () => {
  it('enrols the first human key once and refuses a second use of the secret', async () => {
    const d = deployment();
    const owner = newKey();
    const res = await bootstrap(d, owner);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ did: owner.did, enrolment_id: owner.did, kind: 'human', reset: false });
    expect(typeof res.body.sub).toBe('string');
    const again = await bootstrap(d, newKey());
    expect(again.status).toBe(409);
    expect(again.body.error.code).toBe('conflict');
  });

  it('answers 404 without a configured secret, or with one too short', async () => {
    for (const secret of [undefined, '', 'x'.repeat(42)]) {
      const d = deployment({ VAULT_BOOTSTRAP_SECRET: secret as string });
      expect((await bootstrap(d, newKey(), { secret: newSecret() })).status).toBe(404);
    }
  });

  it('refuses a wrong secret, a stale or future timestamp, another audience, a bad signature and malformed bodies', async () => {
    const d = deployment();
    const owner = newKey();
    expect((await bootstrap(d, owner, { secret: newSecret() })).status).toBe(401);
    expect((await bootstrap(d, owner, { ts: nowS() - 120 })).status).toBe(401);
    expect((await bootstrap(d, owner, { ts: nowS() + 120 })).status).toBe(401);
    const otherAud = signIssuerBootstrap(owner.seed, d.secret, { aud: 'https://other.test', ts: nowS() });
    expect((await json(await post(d, 'bootstrap', otherAud))).status).toBe(400);
    const doc = signIssuerBootstrap(owner.seed, d.secret, { aud: d.aud, ts: nowS() });
    const forged = { ...doc, sig: signDetached('akv1/issuer-bootstrap', { v: 1, type: 'issuer_bootstrap', aud: d.aud, sign_pub: doc.sign_pub, ts: doc.ts }, randomBytes(32)) };
    const bad = await json(await post(d, 'bootstrap', forged));
    expect(bad.status).toBe(400);
    expect(bad.body.error.code).toBe('invalid_signature');
    expect((await json(await post(d, 'bootstrap', { ...doc, v: 2 }))).body.error.code).toBe('unsupported_version');
    expect((await json(await post(d, 'bootstrap', { ...doc, extra: 1 }))).status).toBe(400);
    const notJson = await fetchRaw('/v1/issuer/bootstrap', { method: 'POST', body: '{' }, d.env);
    expect(notJson.status).toBe(400);
    const big = await fetchRaw('/v1/issuer/bootstrap', { method: 'POST', body: 'x'.repeat(5000) }, d.env);
    expect(big.status).toBe(413);
    expect((await fetchRaw('/v1/issuer/bootstrap', {}, d.env)).status).toBe(404);
    // None of the refusals used up the secret.
    expect((await bootstrap(d, owner)).status).toBe(200);
  });

  it('is refused by the kill switch without using the secret, and then does not tell whether a secret is set', async () => {
    const d = deployment();
    const owner = newKey();
    const off = await json(await post(d, 'bootstrap', signIssuerBootstrap(owner.seed, d.secret, { aud: d.aud, ts: nowS() }), { VAULT_SYNC_ENABLED: 'false' }));
    expect(off.status).toBe(503);
    expect(off.body.error.code).toBe('sync_disabled');
    const unset = await json(await post(d, 'bootstrap', {}, { VAULT_SYNC_ENABLED: 'false', VAULT_BOOTSTRAP_SECRET: undefined as unknown as string }));
    expect(unset.status).toBe(503);
    expect(unset.body.error.code).toBe('sync_disabled');
    expect((await bootstrap(d, owner)).status).toBe(200);
  });

  it('resets with a new secret: every key revoked, the account kept, a used key never re-enrolled', async () => {
    const d = deployment();
    const owner = newKey();
    const laptop = newKey();
    const first = await bootstrap(d, owner);
    expect((await enrol(d, owner, laptop, 'human')).status).toBe(200);
    const fresh = newKey();
    const d2 = { ...d, secret: newSecret() };
    d2.env = { ...d.env, VAULT_BOOTSTRAP_SECRET: d2.secret };
    const reset = await bootstrap(d2, fresh);
    expect(reset.status).toBe(200);
    expect(reset.body).toMatchObject({ reset: true, sub: first.body.sub });
    expect((await mint(d2, owner)).status).toBe(403);
    expect((await mint(d2, laptop)).status).toBe(403);
    expect((await mint(d2, fresh)).status).toBe(200);
    const d3 = { ...d, secret: newSecret() };
    d3.env = { ...d.env, VAULT_BOOTSTRAP_SECRET: d3.secret };
    expect((await bootstrap(d3, owner)).status).toBe(409);
  });
});

describe('standalone issuer: token mint', () => {
  it('mints a short-lived owner_key token bound to the key', async () => {
    const d = deployment();
    const owner = newKey();
    const boot = await bootstrap(d, owner);
    const res = await mint(d, owner);
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ token_type: 'Bearer', expires_in: 120, did: owner.did, scope: 'vault:read vault:write' });
    const c = claimsOf(res.body.access_token);
    expect(c).toMatchObject({ iss: d.aud, aud: d.aud, sub: boot.body.sub, sid: owner.did, did: owner.did, session_kind: 'owner_key', recovery_identity: true, scope: 'vault:read vault:write' });
    expect((c['exp'] as number) - (c['iat'] as number)).toBe(120);
    expect(c['nbf']).toBe(c['iat']);
  });

  it('refuses an unknown key, a signature for another enrolment, a stale request and malformed bodies', async () => {
    const d = deployment();
    const owner = newKey();
    await bootstrap(d, owner);
    expect((await mint(d, newKey())).status).toBe(403);
    const other = await mint(d, owner, {}, { sid: newKey().did });
    expect(other.status).toBe(400);
    expect(other.body.error.code).toBe('invalid_signature');
    expect((await mint(d, owner, {}, { ts: nowS() - 120 })).status).toBe(401);
    const body = signVaultTokenRequest(owner.seed, { aud: d.aud, sid: owner.did, scope: ['vault:read'], ts: nowS() });
    expect((await json(await post(d, 'token', { ...body, scope: ['vault:admin'] }))).status).toBe(400);
    expect((await json(await post(d, 'token', { ...body, sid: owner.did }))).status).toBe(400);
    const otherAud = signVaultTokenRequest(owner.seed, { aud: 'https://other.test', sid: owner.did, scope: ['vault:read'], ts: nowS() });
    expect((await json(await post(d, 'token', otherAud))).body.error.code).toBe('invalid_signature');
    const off = await mint(d, owner, { VAULT_SYNC_ENABLED: 'false' });
    expect(off.body.error.code).toBe('sync_disabled');
  });

  it('serves vault routes with its tokens and refuses a token from any other key', async () => {
    const d = deployment();
    const fxLocal = VaultFixture.local('personal', 'pending');
    const owner = keyOf(fxLocal.owner);
    const boot = await bootstrap(d, owner);
    // The vault's owner account must be the deployment's one account.
    const fx = VaultFixture.local('personal', boot.body.sub);
    const ownerKey = keyOf(fx.owner);
    const d2 = { ...d, secret: newSecret() };
    d2.env = { ...d.env, VAULT_BOOTSTRAP_SECRET: d2.secret };
    expect((await bootstrap(d2, ownerKey)).status).toBe(200);
    const token = await tokenFor(d2, ownerKey);
    expect((await fx.putGenesis({ token, env: d2.env })).status).toBe(201);
    expect((await fx.get(fx.owner, '/membership', { token, env: d2.env })).status).toBe(200);
    // A token signed by the ak-web test issuer's key is refused here.
    const foreign = await mintToken({ sub: boot.body.sub, did: ownerKey.did, claims: { iss: d.aud, aud: d.aud, session_kind: 'owner_key' } });
    expect((await fx.get(fx.owner, '/membership', { token: foreign, env: d2.env })).status).toBe(401);
    // Only the two kinds a standalone issuer mints are accepted, even under the issuer's own key.
    const t = nowS();
    const signed = (kind: string, extra: Record<string, unknown> = {}) =>
      signStandaloneJwt(d2.env as Env, { iss: d.aud, aud: d.aud, sub: boot.body.sub, sid: ownerKey.did, did: ownerKey.did, jti: randomId(), scope: 'vault:read', session_kind: kind, iat: t, nbf: t, exp: t + 120, ...extra });
    expect((await fx.get(fx.owner, '/membership', { token: await signed('owner_key', { recovery_identity: false }), env: d2.env })).status).toBe(200);
    expect((await fx.get(fx.owner, '/membership', { token: await signed('owner_key', { recovery_identity: true }), env: d2.env })).status).toBe(200);
    expect((await fx.get(fx.owner, '/membership', { token: await signed('machine'), env: d2.env })).status).toBe(200);
    // An owner_key token must say whether it may take the recovery-identity path.
    for (const flag of [undefined, 'true', 1, null]) {
      expect((await fx.get(fx.owner, '/membership', { token: await signed('owner_key', { recovery_identity: flag }), env: d2.env })).status).toBe(401);
    }
    for (const kind of ['email_otp', 'api_key_device', 'browser', 'input', 'unknown']) {
      expect((await fx.get(fx.owner, '/membership', { token: await signed(kind), env: d2.env })).status).toBe(401);
    }
  });

  it('keeps tokens of the previous signing key valid only while it is configured', async () => {
    clearStandaloneKeyCache();
    const d = deployment();
    const fx = VaultFixture.local('personal', 'pending');
    const owner = keyOf(fx.owner);
    const boot = await bootstrap(d, owner);
    const fx2 = VaultFixture.local('personal', boot.body.sub);
    const d2 = { ...d, secret: newSecret() };
    d2.env = { ...d.env, VAULT_BOOTSTRAP_SECRET: d2.secret };
    const key2 = keyOf(fx2.owner);
    await bootstrap(d2, key2);
    const token = await tokenFor(d2, key2);
    expect((await fx2.putGenesis({ token, env: d2.env })).status).toBe(201);
    const next = await newSigningKey();
    const overlap = { ...d2.env, VAULT_ISSUER_SIGNING_KEY: next, VAULT_ISSUER_SIGNING_KEY_PREVIOUS: SIGNING_KEY };
    expect((await fx2.get(fx2.owner, '/membership', { token, env: overlap })).status).toBe(200);
    const after = { ...d2.env, VAULT_ISSUER_SIGNING_KEY: next };
    expect((await fx2.get(fx2.owner, '/membership', { token, env: after })).status).toBe(401);
  });
});

describe('standalone issuer: enrolment and revocation', () => {
  it('lets a human key enrol human and machine keys, which mint their own kinds', async () => {
    const d = deployment();
    const owner = newKey();
    const laptop = newKey();
    const ci = newKey();
    const boot = await bootstrap(d, owner);
    const e1 = await enrol(d, owner, laptop, 'human');
    expect(e1.status).toBe(200);
    expect(e1.body).toMatchObject({ did: laptop.did, enrolment_id: laptop.did, kind: 'human', sub: boot.body.sub });
    // An enrolled human key enrols too.
    expect((await enrol(d, laptop, ci, 'machine')).status).toBe(200);
    // Every human key mints owner_key; only the bootstrap key's tokens may take the recovery-identity path.
    expect(claimsOf((await mint(d, owner)).body.access_token)).toMatchObject({ session_kind: 'owner_key', recovery_identity: true });
    expect(claimsOf((await mint(d, laptop)).body.access_token)).toMatchObject({ session_kind: 'owner_key', recovery_identity: false });
    const machine = claimsOf((await mint(d, ci)).body.access_token);
    expect(machine['session_kind']).toBe('machine');
    expect(machine).not.toHaveProperty('recovery_identity');
  });

  it('refuses enrolment by a machine, unknown or revoked key, a repeat, a revoked key, an expired or forged document and the kill switch', async () => {
    const d = deployment();
    const owner = newKey();
    const ci = newKey();
    await bootstrap(d, owner);
    expect((await enrol(d, owner, ci, 'machine')).status).toBe(200);
    expect((await enrol(d, ci, newKey(), 'human')).status).toBe(403);
    expect((await enrol(d, newKey(), newKey(), 'human')).status).toBe(403);
    const again = await enrol(d, owner, ci, 'machine');
    expect(again.status).toBe(409);
    expect((await enrol(d, owner, owner, 'human')).status).toBe(400);
    const iat = nowS() - 400;
    const expired = signIssuerEnroll(owner.seed, { aud: d.aud, signPub: newKey().pub, kind: 'human', iat, exp: iat + 300 });
    expect((await json(await post(d, 'enrolments', expired))).status).toBe(401);
    const now = nowS();
    // A bad signature by a known signer gets the same answer as an unknown signer, so the
    // route does not reveal which device IDs are enrolled.
    const forged = { ...signIssuerEnroll(newKey().seed, { aud: d.aud, signPub: newKey().pub, kind: 'human', iat: now, exp: now + 60 }), by: owner.did };
    const forgedRes = await json(await post(d, 'enrolments', forged));
    const unknownRes = await enrol(d, newKey(), newKey(), 'human');
    expect(forgedRes).toEqual(unknownRes);
    expect(forgedRes.status).toBe(403);
    expect(forgedRes.body.error.code).toBe('forbidden');
    expect((await enrol(d, owner, newKey(), 'human', { VAULT_SYNC_ENABLED: 'false' })).body.error.code).toBe('sync_disabled');
    // A revoked key never comes back and can no longer enrol.
    const laptop = newKey();
    await enrol(d, owner, laptop, 'human');
    expect((await revoke(d, owner, laptop.did)).status).toBe(200);
    expect((await enrol(d, owner, laptop, 'human')).status).toBe(409);
    expect((await enrol(d, laptop, newKey(), 'human')).status).toBe(403);
  });

  it('revokes at mint time, even with the kill switch on, and refuses unauthorized revocations', async () => {
    const d = deployment();
    const owner = newKey();
    const laptop = newKey();
    const ci = newKey();
    await bootstrap(d, owner);
    await enrol(d, owner, laptop, 'human');
    await enrol(d, owner, ci, 'machine');
    expect((await mint(d, laptop)).status).toBe(200);
    expect((await revoke(d, ci, laptop.did)).status).toBe(403);
    expect((await revoke(d, newKey(), laptop.did)).status).toBe(403);
    expect((await revoke(d, owner, newKey().did)).status).toBe(404);
    const res = await revoke(d, owner, laptop.did, { VAULT_SYNC_ENABLED: 'false' });
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ did: laptop.did, revoked: true, cascaded: 0 });
    expect((await mint(d, laptop)).status).toBe(403);
    expect((await revoke(d, owner, laptop.did)).body.revoked).toBe(false);
    expect((await revoke(d, laptop, ci.did)).status).toBe(403);
    // A forged revocation by a known signer is answered like one by an unknown signer.
    const now = nowS();
    const forged = { ...signIssuerRevoke(newKey().seed, { aud: d.aud, did: ci.did, iat: now, exp: now + 60 }), by: owner.did };
    const forgedRes = await json(await post(d, 'revocations', forged));
    expect(forgedRes.status).toBe(403);
    expect(forgedRes.body.error.code).toBe('forbidden');
    // A key may revoke itself.
    expect((await revoke(d, owner, owner.did)).status).toBe(200);
    expect((await mint(d, owner)).status).toBe(403);
  });

  it('cascades a revocation to every key the revoked key enrolled, transitively', async () => {
    const d = deployment();
    const owner = newKey();
    const laptop = newKey();
    const phone = newKey();
    const attacker = newKey();
    const attackerBot = newKey();
    const ci = newKey();
    await bootstrap(d, owner);
    await enrol(d, owner, laptop, 'human');
    await enrol(d, owner, phone, 'human');
    // A stolen laptop enrols the attacker's key, which enrols a machine key of its own.
    expect((await enrol(d, laptop, attacker, 'human')).status).toBe(200);
    expect((await enrol(d, attacker, attackerBot, 'machine')).status).toBe(200);
    expect((await enrol(d, phone, ci, 'machine')).status).toBe(200);
    const res = await revoke(d, phone, laptop.did);
    expect(res.status).toBe(200);
    expect(res.body).toEqual({ did: laptop.did, revoked: true, cascaded: 2 });
    for (const k of [laptop, attacker, attackerBot]) expect((await mint(d, k)).status).toBe(403);
    for (const k of [owner, phone, ci]) expect((await mint(d, k)).status).toBe(200);
    // Repeating it changes nothing.
    expect((await revoke(d, phone, laptop.did)).body).toEqual({ did: laptop.did, revoked: false, cascaded: 0 });
    // Revoking the bootstrap key takes every key it enrolled, directly or not, with it.
    const all = await revoke(d, owner, owner.did);
    expect(all.body).toEqual({ did: owner.did, revoked: true, cascaded: 2 });
    for (const k of [owner, phone, ci]) expect((await mint(d, k)).status).toBe(403);
  });
});

describe('standalone issuer: key list', () => {
  it('lists every stored key, revoked ones included, for an active human key, even with the kill switch on', async () => {
    const d = deployment();
    const owner = newKey();
    const laptop = newKey();
    const ci = newKey();
    await bootstrap(d, owner);
    await enrol(d, owner, laptop, 'human');
    await enrol(d, laptop, ci, 'machine');
    await revoke(d, owner, ci.did);
    const res = await listKeys(d, laptop, { VAULT_SYNC_ENABLED: 'false' });
    expect(res.status).toBe(200);
    const byDid = new Map((res.body.keys as Record<string, unknown>[]).map((k) => [k['did'], k]));
    expect(byDid.size).toBe(3);
    expect(byDid.get(owner.did)).toMatchObject({ sign_pub: owner.pub, kind: 'human', via: 'bootstrap', enrolled_by: null, revoked_at: null });
    expect(byDid.get(laptop.did)).toMatchObject({ kind: 'human', via: 'enroll', enrolled_by: owner.did, revoked_at: null });
    const revoked = byDid.get(ci.did)!;
    expect(revoked).toMatchObject({ kind: 'machine', via: 'enroll', enrolled_by: laptop.did });
    expect(typeof revoked['revoked_at']).toBe('number');
    expect(Object.keys(revoked).sort()).toEqual(['created_at', 'did', 'enrolled_by', 'kind', 'revoked_at', 'sign_pub', 'via']);
  });

  it('refuses a machine, unknown or revoked key, a stale request and a forged signature', async () => {
    const d = deployment();
    const owner = newKey();
    const ci = newKey();
    const laptop = newKey();
    await bootstrap(d, owner);
    await enrol(d, owner, ci, 'machine');
    await enrol(d, owner, laptop, 'human');
    await revoke(d, owner, laptop.did);
    for (const k of [ci, newKey(), laptop]) {
      const res = await listKeys(d, k);
      expect(res.status).toBe(403);
      expect(res.body.error.code).toBe('forbidden');
    }
    expect((await listKeys(d, owner, {}, { ts: nowS() - 120 })).status).toBe(401);
    const doc = signIssuerList(owner.seed, { aud: d.aud, ts: nowS() });
    const forged = await json(await post(d, 'keys', { ...doc, sig: signIssuerList(newKey().seed, { aud: d.aud, ts: doc.ts }).sig }));
    expect(forged.status).toBe(400);
    expect(forged.body.error.code).toBe('invalid_signature');
    expect((await json(await post(d, 'keys', { ...doc, extra: 1 }))).status).toBe(400);
  });
});

describe('standalone issuer: registry storage', () => {
  it('creates no issuer tables in a registry instance that never served as an issuer', async () => {
    // Any call to the hosted registry, then a look at its tables.
    const stub = env.REVOCATIONS.get(env.REVOCATIONS.idFromName('global'));
    const tables = await runInDurableObject(stub, (_i: unknown, state: DurableObjectState) =>
      state.storage.sql.exec<{ name: string }>("SELECT name FROM sqlite_master WHERE type = 'table'").toArray().map((r) => r.name),
    );
    expect(tables.filter((t) => t.startsWith('issuer_'))).toEqual([]);
  });
});

describe('standalone issuer: owner_key recovery rights', () => {
  it('lets only the bootstrap key take the recovery-identity path; owner-enrolled and machine keys are refused', async () => {
    const d = deployment();
    const probe = newKey();
    const boot = await bootstrap(d, probe);
    const sub = boot.body.sub as string;
    const fx = VaultFixture.local('personal', sub);
    const ownerKey = keyOf(fx.owner);
    expect((await enrol(d, probe, ownerKey, 'human')).status).toBe(200);
    const ownerToken = await tokenFor(d, ownerKey);
    expect((await fx.putGenesis({ token: ownerToken, env: d.env })).status).toBe(201);
    // An owner-enrolled member device keeps the member recovery operations (spec §9 item 4).
    const put = await putTestBundle(fx, fx.owner, sealTestBundle(fx, 1), fx.state.seq, { token: await tokenFor(d, ownerKey), env: d.env });
    expect(put.status).toBe(200);

    // A fresh human key enrolled by the owner, not a vault device, mints owner_key but may
    // not take the recovery-identity path: neither the bundle nor the membership read.
    const enrolled = createDevice(sub, 'owner');
    const enrolledKey = keyOf(enrolled);
    expect((await enrol(d, ownerKey, enrolledKey, 'human')).status).toBe(200);
    const enrolledHeader = { 'AKV-Device-Key': enrolled.keys.record.sign_pub };
    const enrolledBundle = await fx.get(enrolled, '/recovery', { token: await tokenFor(d, enrolledKey), env: d.env, headers: enrolledHeader });
    expect(enrolledBundle.status).toBe(403);
    expect((await fx.get(enrolled, '/membership', { token: await tokenFor(d, enrolledKey), env: d.env, headers: enrolledHeader })).status).toBe(403);
    // Nor recovery enrollment: a recovery-signed device_add from that key is refused.
    const recoverer = { id: fx.state.recovery_author, secret: fx.recovery.secretKey };
    const attempt = fx.enrollEvent(enrolled, [1], recoverer);
    const enrolledAppend = await fx.append(attempt.event, attempt.wraps, enrolled, { token: await tokenFor(d, enrolledKey), env: d.env, headers: enrolledHeader });
    expect(enrolledAppend.status).toBe(403);

    // The person lost every device: a bootstrap reset enrols a fresh key, which may.
    const fresh = createDevice(sub, 'owner');
    const freshKey = keyOf(fresh);
    const d2 = { ...d, secret: newSecret() };
    d2.env = { ...d.env, VAULT_BOOTSTRAP_SECRET: d2.secret };
    expect((await bootstrap(d2, freshKey)).body).toMatchObject({ reset: true, sub });
    const header = { 'AKV-Device-Key': fresh.keys.record.sign_pub };
    const ok = await fx.get(fresh, '/recovery', { token: await tokenFor(d2, freshKey), env: d2.env, headers: header });
    expect(ok.status).toBe(200);
    expect((await fx.get(fresh, '/membership', { token: await tokenFor(d2, freshKey), env: d2.env, headers: header })).status).toBe(200);

    // The same path with a machine session is refused before the proof is consumed.
    const bot = createDevice(sub, 'owner', 'machine');
    const botKey = keyOf(bot);
    expect((await enrol(d2, freshKey, botKey, 'machine')).status).toBe(200);
    const refused = await fx.get(bot, '/recovery', { token: await tokenFor(d2, botKey), env: d2.env, headers: { 'AKV-Device-Key': bot.keys.record.sign_pub } });
    expect(refused.status).toBe(403);
  });
});
