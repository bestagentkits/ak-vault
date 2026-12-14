/**
 * Standalone issuer keys (spec §9.9, ADR 0008 D3). The signing key is a P-256 private
 * JWK in the Worker secret `VAULT_ISSUER_SIGNING_KEY`; during a rotation the previous
 * key stays in `VAULT_ISSUER_SIGNING_KEY_PREVIOUS`, trusted for verification only. Each
 * key's `kid` is its RFC 7638 thumbprint. The public halves are what
 * `/.well-known/jwks.json` publishes and what the unchanged §9 verifier checks against,
 * in process, with no outbound fetch.
 *
 * Fail closed: in standalone mode a missing or malformed signing key, a malformed
 * previous key, or `VAULT_ISSUER` other than `VAULT_AUDIENCE` makes every verification
 * and every mint a `503`. Key material never reaches an error, log or response; only
 * the public `x`/`y` are published.
 */
import { b64decodeLength, b64encode, p256JwkThumbprint, utf8Encode } from '@ak-vault/protocol';
import type { Env } from '../env.js';
import { ApiError } from '../http/errors.js';

export type StandaloneKeyEnv = Pick<Env, 'VAULT_ISSUER' | 'VAULT_AUDIENCE' | 'VAULT_ISSUER_SIGNING_KEY' | 'VAULT_ISSUER_SIGNING_KEY_PREVIOUS'>;

export interface PublicIssuerJwk {
  kty: 'EC';
  crv: 'P-256';
  x: string;
  y: string;
  kid: string;
  alg: 'ES256';
  use: 'sig';
}

interface LoadedKeys {
  signing: { key: CryptoKey; kid: string };
  verify: Map<string, CryptoKey>;
  jwks: PublicIssuerJwk[];
}

let cache: { source: string; keys: Promise<LoadedKeys> } | undefined;

function unavailable(): ApiError {
  return new ApiError('unauthorized', { status: 503, message: 'issuer keys unavailable', headers: { 'Retry-After': '5' } });
}

function coordinate(value: unknown): string {
  if (typeof value !== 'string') throw unavailable();
  try {
    b64decodeLength(value, 32);
  } catch {
    throw unavailable();
  }
  return value;
}

async function importPair(raw: string): Promise<{ sign: CryptoKey; verify: CryptoKey; jwk: PublicIssuerJwk }> {
  let jwk: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) throw unavailable();
    jwk = parsed as Record<string, unknown>;
  } catch {
    throw unavailable();
  }
  if (jwk['kty'] !== 'EC' || jwk['crv'] !== 'P-256') throw unavailable();
  const x = coordinate(jwk['x']);
  const y = coordinate(jwk['y']);
  const d = coordinate(jwk['d']);
  try {
    const sign = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x, y, d, ext: false }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
    const verify = await crypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x, y, ext: true }, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    // The pair must match: a probe signed with the private key verifies under the public one.
    const probe = utf8Encode('akv1/issuer-key-check');
    const sig = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, sign, probe);
    if (!(await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, verify, sig, probe))) throw unavailable();
    return { sign, verify, jwk: { kty: 'EC', crv: 'P-256', x, y, kid: p256JwkThumbprint({ x, y }), alg: 'ES256', use: 'sig' } };
  } catch {
    throw unavailable();
  }
}

async function load(current: string, previous: string | undefined): Promise<LoadedKeys> {
  const now = await importPair(current);
  const verify = new Map<string, CryptoKey>([[now.jwk.kid, now.verify]]);
  const jwks = [now.jwk];
  if (previous) {
    const old = await importPair(previous);
    if (!verify.has(old.jwk.kid)) {
      verify.set(old.jwk.kid, old.verify);
      jwks.push(old.jwk);
    }
  }
  return { signing: { key: now.sign, kid: now.jwk.kid }, verify, jwks };
}

/** The loaded keys; throws `503` on any configuration fault (fail closed). */
export async function standaloneKeys(env: StandaloneKeyEnv): Promise<LoadedKeys> {
  if (env.VAULT_ISSUER !== env.VAULT_AUDIENCE) throw unavailable();
  const current = env.VAULT_ISSUER_SIGNING_KEY;
  if (typeof current !== 'string' || current.length === 0) throw unavailable();
  const previous = env.VAULT_ISSUER_SIGNING_KEY_PREVIOUS || undefined;
  const source = `${current}\n${previous ?? ''}`;
  if (!cache || cache.source !== source) {
    const keys = load(current, previous);
    cache = { source, keys };
    keys.catch(() => {
      if (cache?.keys === keys) cache = undefined;
    });
  }
  return cache.keys;
}

/** The verification key for `kid`, or `undefined` when neither configured key has it. */
export async function standaloneVerifyKey(env: StandaloneKeyEnv, kid: string): Promise<CryptoKey | undefined> {
  return (await standaloneKeys(env)).verify.get(kid);
}

/** The JWKS document `/.well-known/jwks.json` serves: public halves only. */
export async function standaloneJwks(env: StandaloneKeyEnv): Promise<{ keys: PublicIssuerJwk[] }> {
  return { keys: (await standaloneKeys(env)).jwks };
}

const part = (value: unknown) => b64encode(utf8Encode(JSON.stringify(value)));

/** Sign `claims` as an ES256 JWT with the current signing key. */
export async function signStandaloneJwt(env: StandaloneKeyEnv, claims: Record<string, unknown>): Promise<string> {
  const { signing } = await standaloneKeys(env);
  const input = `${part({ alg: 'ES256', typ: 'JWT', kid: signing.kid })}.${part(claims)}`;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, signing.key, utf8Encode(input)));
  return `${input}.${b64encode(sig)}`;
}

/** Test hook: forget the imported keys. */
export function clearStandaloneKeyCache(): void {
  cache = undefined;
}
