/**
 * Standalone issuer routes (spec §9.9, ADR 0008 D3). All answer `404` unless
 * `VAULT_ISSUER_MODE` is exactly "standalone":
 *
 *   POST /v1/issuer/bootstrap    operator-authorized first (or reset) human key; `404`
 *                                unless `VAULT_BOOTSTRAP_SECRET` is set
 *   POST /v1/issuer/enrolments   owner-signed `issuer_enroll` document
 *   POST /v1/issuer/revocations  owner-signed `issuer_revoke` document (cascades)
 *   POST /v1/issuer/keys         owner-signed `issuer_list` request -> every stored key
 *   POST /v1/issuer/token        signed token request -> short-lived vault token
 *   GET  /.well-known/jwks.json  the public halves of the issuer keys
 *
 * Every document is self-authenticating (an HMAC under the operator's secret, or an
 * Ed25519 signature by an enrolled key), so none takes a bearer token. The kill switch
 * refuses bootstrap, enrolment and mint (`503 sync_disabled`), and is checked first;
 * revocation, the key list and the JWKS stay available, like the revocation webhook.
 * Enrolment and revocation documents name their signer by device ID, so the registry
 * lookup comes before the signature; an unknown, revoked or machine signer and a
 * signature that does not verify then get one answer (`403`), so the routes do not
 * reveal which device IDs are enrolled. The key list and the token request carry the
 * signer's public key and are verified before any registry call. The issuer never adds a vault member:
 * a token only authenticates a device to the §9 pipeline, which still requires
 * owner-signed membership. Errors carry stable codes and echo nothing.
 */
import {
  isAkvError,
  issuerBootstrapSecretHash,
  issuerSessionClaims,
  ISSUER_BOOTSTRAP_SECRET_MIN_LENGTH,
  parseIssuerEnroll,
  parseIssuerRevoke,
  parseJson,
  parseVaultTokenRequest,
  randomId,
  utf8Decode,
  VAULT_TOKEN_SHORT_MAX_SECONDS,
  verifyIssuerBootstrap,
  verifyIssuerList,
  verifyIssuerSigned,
  verifyVaultTokenRequest,
} from '@ak-vault/protocol';
import { signStandaloneJwt, standaloneJwks, standaloneKeys } from '../auth/standalone-issuer-keys.js';
import { standaloneIssuer, type Env } from '../env.js';
import { ApiError, okResult, type ApiResult } from '../http/errors.js';
import { readBodyCapped } from '../http/read-body-capped.js';
import type { RevocationRegistry } from '../revocation/revocation-registry.js';
import type { IssuerKeyListing, IssuerKeyRecord, IssuerOutcome } from '../revocation/standalone-issuer-store.js';
import type { RouteInfo } from './api-handler.js';
import { syncEnabled } from './meta-routes.js';

export const ISSUER_PATH_PREFIX = '/v1/issuer/';
export const JWKS_PATH = '/.well-known/jwks.json';
/** Every issuer document is small; anything larger is refused before parsing. */
const MAX_BODY_BYTES = 4 * 1024;
/** Lifetime of a minted token: the short-lived class of spec §9 item 3. */
export const STANDALONE_TOKEN_LIFETIME_SECONDS = VAULT_TOKEN_SHORT_MAX_SECONDS;

type IssuerEnv = Env;

function registry(env: IssuerEnv): DurableObjectStub<RevocationRegistry> {
  return env.REVOCATIONS.get(env.REVOCATIONS.idFromName(`issuer:${env.VAULT_AUDIENCE}`));
}

async function registryCall<T>(run: () => Promise<T>): Promise<T> {
  try {
    return await run();
  } catch {
    throw new ApiError('unauthorized', { status: 503, message: 'issuer registry unavailable', headers: { 'Retry-After': '5' } });
  }
}

/** Run a registry mutation and turn a refusal into its stable error. */
async function settle<T>(run: () => Promise<unknown>): Promise<T> {
  const outcome = (await registryCall(run)) as IssuerOutcome<T>;
  if (!outcome.ok) throw new ApiError(outcome.code);
  return outcome.value;
}

async function lookup(stub: DurableObjectStub<RevocationRegistry>, did: string): Promise<IssuerKeyRecord | null> {
  return (await registryCall(() => stub.issuerKey(did) as Promise<unknown>)) as IssuerKeyRecord | null;
}

async function readJson(request: Request): Promise<unknown> {
  const bytes = await readBodyCapped(request, MAX_BODY_BYTES);
  try {
    return parseJson(utf8Decode(bytes));
  } catch {
    throw new ApiError('bad_request');
  }
}

const nowSeconds = (nowMs: number) => Math.floor(nowMs / 1000);

/**
 * Look up the signer `by` of an enrolment or revocation document and verify its
 * signature. An unknown, revoked or machine signer and a bad signature are one answer
 * (`403 forbidden`), so the route is not an oracle for enrolled device IDs.
 */
async function requireHumanSigner(stub: DurableObjectStub<RevocationRegistry>, doc: Parameters<typeof verifyIssuerSigned>[0]): Promise<void> {
  const signer = await lookup(stub, doc.by);
  if (!signer || signer.kind !== 'human') throw new ApiError('forbidden');
  try {
    verifyIssuerSigned(doc, signer.sign_pub);
  } catch (err) {
    if (isAkvError(err) && err.code === 'invalid_signature') throw new ApiError('forbidden');
    throw err;
  }
}

async function bootstrap(request: Request, env: IssuerEnv, nowMs: number): Promise<ApiResult> {
  // The kill switch first, so with sync off the route does not tell whether a secret is set.
  if (!syncEnabled(env)) throw new ApiError('sync_disabled');
  const secret = env.VAULT_BOOTSTRAP_SECRET;
  // Off unless the operator set a secret: then the route cannot be told from an unknown path.
  if (typeof secret !== 'string' || secret.length < ISSUER_BOOTSTRAP_SECRET_MIN_LENGTH) throw new ApiError('not_found');
  await standaloneKeys(env); // a deployment that cannot mint enrols nothing
  const { doc, did } = verifyIssuerBootstrap(await readJson(request), secret, { aud: env.VAULT_AUDIENCE, now: nowSeconds(nowMs) });
  const stub = registry(env);
  const value = await settle<{ sub: string; reset: boolean }>(() => stub.issuerBootstrap({ secretHash: issuerBootstrapSecretHash(secret), did, signPub: doc.sign_pub, nowMs }));
  return okResult({ sub: value.sub, did, enrolment_id: did, kind: 'human', reset: value.reset });
}

async function enrol(request: Request, env: IssuerEnv, nowMs: number): Promise<ApiResult> {
  if (!syncEnabled(env)) throw new ApiError('sync_disabled');
  await standaloneKeys(env);
  const { doc, did } = parseIssuerEnroll(await readJson(request), { aud: env.VAULT_AUDIENCE, now: nowSeconds(nowMs) });
  const stub = registry(env);
  await requireHumanSigner(stub, doc);
  const value = await settle<{ sub: string }>(() => stub.issuerEnroll({ by: doc.by, did, signPub: doc.sign_pub, kind: doc.kind, nowMs }));
  return okResult({ sub: value.sub, did, enrolment_id: did, kind: doc.kind });
}

async function revoke(request: Request, env: IssuerEnv, nowMs: number): Promise<ApiResult> {
  const doc = parseIssuerRevoke(await readJson(request), { aud: env.VAULT_AUDIENCE, now: nowSeconds(nowMs) });
  const stub = registry(env);
  await requireHumanSigner(stub, doc);
  const value = await settle<{ revoked: boolean; cascaded: number }>(() => stub.issuerRevoke({ by: doc.by, did: doc.did, nowMs }));
  return okResult({ did: doc.did, revoked: value.revoked, cascaded: value.cascaded });
}

async function list(request: Request, env: IssuerEnv, nowMs: number): Promise<ApiResult> {
  // The request names its signer by public key, so the signature is checked before the registry.
  const { did } = verifyIssuerList(await readJson(request), { aud: env.VAULT_AUDIENCE, now: nowSeconds(nowMs) });
  const stub = registry(env);
  const value = await settle<{ keys: IssuerKeyListing[] }>(() => stub.issuerList({ by: did }));
  return okResult({ keys: value.keys });
}

async function mint(request: Request, env: IssuerEnv, nowMs: number): Promise<ApiResult> {
  if (!syncEnabled(env)) throw new ApiError('sync_disabled');
  await standaloneKeys(env);
  const now = nowSeconds(nowMs);
  const { body, did } = parseVaultTokenRequest(await readJson(request), { now });
  // The enrolment ID is the device ID, so the signature is checked before any lookup.
  verifyVaultTokenRequest(body, { aud: env.VAULT_AUDIENCE, sid: did });
  const stub = registry(env);
  const key = await lookup(stub, did);
  // Unknown and revoked keys get the same answer: revocation is enforced at mint time.
  if (!key) throw new ApiError('forbidden');
  const scope = [...body.scope].sort().join(' ');
  const token = await signStandaloneJwt(env, {
    iss: env.VAULT_ISSUER,
    aud: env.VAULT_AUDIENCE,
    sub: key.sub,
    sid: did,
    did,
    jti: randomId(),
    scope,
    // `owner_key` for a human key, with `recovery_identity` true only for the bootstrap key.
    ...issuerSessionClaims(key.kind, key.via),
    iat: now,
    nbf: now,
    exp: now + STANDALONE_TOKEN_LIFETIME_SECONDS,
  });
  return okResult({ access_token: token, token_type: 'Bearer', expires_in: STANDALONE_TOKEN_LIFETIME_SECONDS, did, scope });
}

const ROUTES: Record<string, (request: Request, env: IssuerEnv, nowMs: number) => Promise<ApiResult>> = {
  bootstrap,
  enrolments: enrol,
  revocations: revoke,
  keys: list,
  token: mint,
};

/** `/v1/issuer/*`: `404` outside standalone mode, for an unknown name, or for any method but POST. */
export async function handleIssuerRoute(request: Request, env: Env, info: RouteInfo, nowMs = Date.now()): Promise<ApiResult> {
  const name = new URL(request.url).pathname.slice(ISSUER_PATH_PREFIX.length);
  const handler = Object.hasOwn(ROUTES, name) ? ROUTES[name] : undefined;
  info.template = handler ? `POST /v1/issuer/${name}` : 'POST /v1/issuer/*';
  if (!standaloneIssuer(env) || !handler || request.method !== 'POST') throw new ApiError('not_found');
  return handler(request, env, nowMs);
}

/** `GET /.well-known/jwks.json`: standalone mode only; public keys only. */
export async function handleJwks(request: Request, env: Env, info: RouteInfo): Promise<ApiResult> {
  info.template = 'GET /.well-known/jwks.json';
  if (!standaloneIssuer(env) || (request.method !== 'GET' && request.method !== 'HEAD')) throw new ApiError('not_found');
  const result = okResult(await standaloneJwks(env));
  result.headers = { 'Cache-Control': 'public, max-age=300' };
  return result;
}
