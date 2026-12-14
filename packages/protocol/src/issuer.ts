/**
 * Standalone issuer documents (spec §9.9, ADR 0008 D3). A self-hosted Worker in
 * standalone mode mints its own vault tokens for device keys it has enrolled. Keys
 * enter its registry only through these signed documents:
 *
 *   bootstrap: {"v":1,"type":"issuer_bootstrap","aud","sign_pub","ts","mac","sig"}
 *     input = utf8("akv1/issuer-bootstrap") || 0x0A || cjson(doc minus sig and mac)
 *     mac   = HMAC-SHA256(utf8(bootstrap secret), input)  (proves the operator's secret)
 *     sig   = Ed25519(sign_pub's key, input)               (proves the key)
 *   enrol:     {"v":1,"type":"issuer_enroll","aud","by","sign_pub","kind","iat","exp","sig"}
 *     sig = Ed25519(enrolled human key `by`) under "akv1/issuer-enroll"
 *   revoke:    {"v":1,"type":"issuer_revoke","aud","by","did","iat","exp","sig"}
 *     sig = Ed25519(enrolled human key `by`) under "akv1/issuer-revoke"
 *   list:      {"v":1,"type":"issuer_list","aud","sign_pub","ts","sig"}
 *     sig = Ed25519(sign_pub's key) under "akv1/issuer-list"; the signer names itself by
 *     its public key, so the signature is checked before any registry lookup
 *   token request (the body the CLI already sends ak-web): {"sign_pub","scope","ts","sig"}
 *     sig = Ed25519(sign_pub's key) under "akv1/vault-token-request" over
 *           cjson({aud, scope, sid, sign_pub, ts}), sid = the key's enrolment ID
 *
 * Every parser is strict (exact keys, closed `v`, `type` and `kind`) and fails closed.
 * Shape errors are `bad_request`, an unknown `v` is `unsupported_version`, a time outside
 * the window is `unauthorized`, a bad MAC is `unauthorized` and a bad signature
 * `invalid_signature`.
 */
import { hmac } from '@noble/hashes/hmac.js';
import { sha256 } from '@noble/hashes/sha2.js';
import { b64decode, b64encode } from './base64url.js';
import { concatBytes, utf8Encode } from './bytes.js';
import { cjsonBytes } from './canonical-json.js';
import { fail } from './errors.js';
import { deviceIdFromSignPub, signDetached, signKeyPairFromSeed, signingInput, verifyDetached } from './signing.js';
import { asB64, asEnum, asId, asInt, asObject, asString, checkVersion, exactKeys, type Obj } from './validate.js';

export const ISSUER_CONTEXT = {
  bootstrap: 'akv1/issuer-bootstrap',
  enroll: 'akv1/issuer-enroll',
  revoke: 'akv1/issuer-revoke',
  list: 'akv1/issuer-list',
  tokenRequest: 'akv1/vault-token-request',
} as const;

/** Key kinds a standalone issuer enrols (closed set). */
export const ISSUER_KEY_KINDS = ['human', 'machine'] as const;
export type IssuerKeyKind = (typeof ISSUER_KEY_KINDS)[number];

/** How a key entered the registry: the operator's bootstrap or an owner-signed enrolment. */
export const ISSUER_KEY_VIAS = ['bootstrap', 'enroll'] as const;
export type IssuerKeyVia = (typeof ISSUER_KEY_VIAS)[number];

/** Scopes a token request may ask for (spec §9 item 1). */
export const ISSUER_TOKEN_SCOPES = ['vault:read', 'vault:write'] as const;
export type IssuerTokenScope = (typeof ISSUER_TOKEN_SCOPES)[number];

/** Clock skew accepted on `ts`, `iat` and `exp` (seconds). */
export const ISSUER_CLOCK_SKEW_SECONDS = 60;
/** Longest validity (`exp - iat`) of an enrolment or revocation document (seconds). */
export const ISSUER_DOC_MAX_LIFETIME_SECONDS = 600;
/** Shortest accepted bootstrap secret, in characters (43 = base64url of 32 bytes). */
export const ISSUER_BOOTSTRAP_SECRET_MIN_LENGTH = 43;
/** Longest accepted audience, in characters. */
const MAX_AUD_LENGTH = 2048;

const BOOTSTRAP_KEYS = ['v', 'type', 'aud', 'sign_pub', 'ts', 'mac', 'sig'] as const;
const ENROLL_KEYS = ['v', 'type', 'aud', 'by', 'sign_pub', 'kind', 'iat', 'exp', 'sig'] as const;
const REVOKE_KEYS = ['v', 'type', 'aud', 'by', 'did', 'iat', 'exp', 'sig'] as const;
const TOKEN_REQUEST_KEYS = ['sign_pub', 'scope', 'ts', 'sig'] as const;
const LIST_KEYS = ['v', 'type', 'aud', 'sign_pub', 'ts', 'sig'] as const;

export interface IssuerBootstrapDoc {
  v: 1;
  type: 'issuer_bootstrap';
  aud: string;
  sign_pub: string;
  ts: number;
  mac: string;
  sig: string;
}

export interface IssuerEnrollDoc {
  v: 1;
  type: 'issuer_enroll';
  aud: string;
  by: string;
  sign_pub: string;
  kind: IssuerKeyKind;
  iat: number;
  exp: number;
  sig: string;
}

export interface IssuerRevokeDoc {
  v: 1;
  type: 'issuer_revoke';
  aud: string;
  by: string;
  did: string;
  iat: number;
  exp: number;
  sig: string;
}

export interface IssuerListDoc {
  v: 1;
  type: 'issuer_list';
  aud: string;
  sign_pub: string;
  ts: number;
  sig: string;
}

export interface VaultTokenRequest {
  sign_pub: string;
  scope: IssuerTokenScope[];
  ts: number;
  sig: string;
}

function checkAud(value: unknown, expected: string, what: string): string {
  const aud = asString(value, `${what}.aud`, MAX_AUD_LENGTH, 1);
  if (aud !== expected) fail('bad_request', `${what}.aud is not this deployment`);
  return aud;
}

function checkTs(ts: number, now: number, what: string): void {
  if (Math.abs(now - ts) > ISSUER_CLOCK_SKEW_SECONDS) fail('unauthorized', `${what}.ts is outside the accepted window`);
}

/** `iat < exp <= iat + 600`, and `now` in `[iat - 60, exp)`. */
function checkWindow(iat: number, exp: number, now: number, what: string): void {
  if (exp <= iat || exp - iat > ISSUER_DOC_MAX_LIFETIME_SECONDS) fail('bad_request', `${what} validity must be 1..${ISSUER_DOC_MAX_LIFETIME_SECONDS} s`);
  if (now < iat - ISSUER_CLOCK_SKEW_SECONDS || now >= exp) fail('unauthorized', `${what} is not valid now`);
}

function keyId(value: unknown, what: string): string {
  return deviceIdFromSignPub(asB64(value, what, 32));
}

// ---------------------------------------------------------------- bootstrap

/** Bytes that both `sig` and `mac` cover: the document minus `sig` and `mac`. */
export function issuerBootstrapInput(doc: object): Uint8Array {
  const { mac: _mac, ...rest } = doc as Record<string, unknown>;
  return signingInput(ISSUER_CONTEXT.bootstrap, rest);
}

/** `HMAC-SHA256(utf8(secret), input)`, b64. */
export function issuerBootstrapMac(secret: string, doc: object): string {
  if (typeof secret !== 'string' || secret.length < ISSUER_BOOTSTRAP_SECRET_MIN_LENGTH) fail('bad_request', 'bootstrap secret too short');
  return b64encode(hmac(sha256, utf8Encode(secret), issuerBootstrapInput(doc)));
}

/** Sign a bootstrap document for the key with Ed25519 seed `seed`. */
export function signIssuerBootstrap(seed: Uint8Array, secret: string, args: { aud: string; ts: number }): IssuerBootstrapDoc {
  const signPub = b64encode(signKeyPairFromSeed(seed).publicKey);
  const unsigned = { v: 1 as const, type: 'issuer_bootstrap' as const, aud: args.aud, sign_pub: signPub, ts: args.ts };
  const mac = issuerBootstrapMac(secret, unsigned);
  const sig = signDetached(ISSUER_CONTEXT.bootstrap, unsigned, seed);
  return { ...unsigned, mac, sig };
}

/** Shape, version, type, audience and time checks of a bootstrap document. */
export function parseIssuerBootstrap(value: unknown, opts: { aud: string; now: number }): IssuerBootstrapDoc {
  const what = 'issuer_bootstrap';
  const obj: Obj = asObject(value, what);
  exactKeys(obj, BOOTSTRAP_KEYS, what);
  checkVersion(obj, what);
  if (obj['type'] !== 'issuer_bootstrap') fail('bad_request', `${what}.type is wrong`);
  const aud = checkAud(obj['aud'], opts.aud, what);
  const signPub = asB64(obj['sign_pub'], `${what}.sign_pub`, 32);
  const ts = asInt(obj['ts'], `${what}.ts`);
  const mac = asB64(obj['mac'], `${what}.mac`, 32);
  const sig = asB64(obj['sig'], `${what}.sig`, 64);
  checkTs(ts, opts.now, what);
  return { v: 1, type: 'issuer_bootstrap', aud, sign_pub: signPub, ts, mac, sig };
}

function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

/**
 * Parse and verify a bootstrap document: the MAC under `secret` first (`unauthorized`),
 * then the key's own signature (`invalid_signature`). Returns the document and the
 * key's device ID.
 */
export function verifyIssuerBootstrap(value: unknown, secret: string, opts: { aud: string; now: number }): { doc: IssuerBootstrapDoc; did: string } {
  const doc = parseIssuerBootstrap(value, opts);
  if (typeof secret !== 'string' || secret.length < ISSUER_BOOTSTRAP_SECRET_MIN_LENGTH) fail('unauthorized', 'bootstrap secret not configured');
  const expected = hmac(sha256, utf8Encode(secret), issuerBootstrapInput(doc));
  if (!constantTimeEqual(expected, b64decode(doc.mac))) fail('unauthorized', 'bootstrap MAC does not verify');
  if (!verifyDetached(ISSUER_CONTEXT.bootstrap, issuerBootstrapUnsigned(doc), doc.sig, doc.sign_pub)) fail('invalid_signature', 'issuer_bootstrap: signature verification failed');
  return { doc, did: deviceIdFromSignPub(doc.sign_pub) };
}

function issuerBootstrapUnsigned(doc: IssuerBootstrapDoc): Record<string, unknown> {
  const { mac: _mac, sig: _sig, ...rest } = doc;
  return rest;
}

/**
 * The value a Worker stores to remember a used bootstrap secret, never the secret:
 * `b64(SHA-256(utf8("akv1/issuer-bootstrap-secret") || 0x0A || utf8(secret)))`.
 */
export function issuerBootstrapSecretHash(secret: string): string {
  return b64encode(sha256(concatBytes(utf8Encode('akv1/issuer-bootstrap-secret\n'), utf8Encode(secret))));
}

// ---------------------------------------------------------------- enrol and revoke

/** Sign an enrolment document with the enrolling human key's seed. */
export function signIssuerEnroll(seed: Uint8Array, args: { aud: string; signPub: string; kind: IssuerKeyKind; iat: number; exp: number }): IssuerEnrollDoc {
  const by = deviceIdFromSignPub(signKeyPairFromSeed(seed).publicKey);
  const unsigned = { v: 1 as const, type: 'issuer_enroll' as const, aud: args.aud, by, sign_pub: args.signPub, kind: args.kind, iat: args.iat, exp: args.exp };
  return { ...unsigned, sig: signDetached(ISSUER_CONTEXT.enroll, unsigned, seed) };
}

/** Sign a revocation document with the revoking human key's seed. */
export function signIssuerRevoke(seed: Uint8Array, args: { aud: string; did: string; iat: number; exp: number }): IssuerRevokeDoc {
  const by = deviceIdFromSignPub(signKeyPairFromSeed(seed).publicKey);
  const unsigned = { v: 1 as const, type: 'issuer_revoke' as const, aud: args.aud, by, did: args.did, iat: args.iat, exp: args.exp };
  return { ...unsigned, sig: signDetached(ISSUER_CONTEXT.revoke, unsigned, seed) };
}

/**
 * Shape, version, type, audience and window checks of an enrolment document. A key
 * cannot enrol itself (`bad_request`). Returns the document and the new key's device ID.
 */
export function parseIssuerEnroll(value: unknown, opts: { aud: string; now: number }): { doc: IssuerEnrollDoc; did: string } {
  const what = 'issuer_enroll';
  const obj: Obj = asObject(value, what);
  exactKeys(obj, ENROLL_KEYS, what);
  checkVersion(obj, what);
  if (obj['type'] !== 'issuer_enroll') fail('bad_request', `${what}.type is wrong`);
  const aud = checkAud(obj['aud'], opts.aud, what);
  const by = asId(obj['by'], `${what}.by`);
  const did = keyId(obj['sign_pub'], `${what}.sign_pub`);
  const kind = asEnum(obj['kind'], ISSUER_KEY_KINDS, `${what}.kind`);
  const iat = asInt(obj['iat'], `${what}.iat`);
  const exp = asInt(obj['exp'], `${what}.exp`);
  const sig = asB64(obj['sig'], `${what}.sig`, 64);
  if (did === by) fail('bad_request', `${what}: a key cannot enrol itself`);
  checkWindow(iat, exp, opts.now, what);
  return { doc: { v: 1, type: 'issuer_enroll', aud, by, sign_pub: obj['sign_pub'] as string, kind, iat, exp, sig }, did };
}

/** Shape, version, type, audience and window checks of a revocation document. */
export function parseIssuerRevoke(value: unknown, opts: { aud: string; now: number }): IssuerRevokeDoc {
  const what = 'issuer_revoke';
  const obj: Obj = asObject(value, what);
  exactKeys(obj, REVOKE_KEYS, what);
  checkVersion(obj, what);
  if (obj['type'] !== 'issuer_revoke') fail('bad_request', `${what}.type is wrong`);
  const aud = checkAud(obj['aud'], opts.aud, what);
  const by = asId(obj['by'], `${what}.by`);
  const did = asId(obj['did'], `${what}.did`);
  const iat = asInt(obj['iat'], `${what}.iat`);
  const exp = asInt(obj['exp'], `${what}.exp`);
  const sig = asB64(obj['sig'], `${what}.sig`, 64);
  checkWindow(iat, exp, opts.now, what);
  return { v: 1, type: 'issuer_revoke', aud, by, did, iat, exp, sig };
}

/**
 * Verify an enrolment or revocation document's signature by the key `signerPub`, which
 * the caller looked up as the enrolled human key named by `by`: `kid(signerPub)` must
 * equal `by` (`bad_request`), then the signature (`invalid_signature`).
 */
export function verifyIssuerSigned(doc: IssuerEnrollDoc | IssuerRevokeDoc, signerPub: string): void {
  if (deviceIdFromSignPub(asB64(signerPub, 'signer sign_pub', 32)) !== doc.by) fail('bad_request', 'signer is not the key named by `by`');
  const context = doc.type === 'issuer_enroll' ? ISSUER_CONTEXT.enroll : ISSUER_CONTEXT.revoke;
  if (!verifyDetached(context, doc, doc.sig, signerPub)) fail('invalid_signature', `${doc.type}: signature verification failed`);
}

// ---------------------------------------------------------------- list

/** Sign a key-list request with an enrolled human key's seed. */
export function signIssuerList(seed: Uint8Array, args: { aud: string; ts: number }): IssuerListDoc {
  const signPub = b64encode(signKeyPairFromSeed(seed).publicKey);
  const unsigned = { v: 1 as const, type: 'issuer_list' as const, aud: args.aud, sign_pub: signPub, ts: args.ts };
  return { ...unsigned, sig: signDetached(ISSUER_CONTEXT.list, unsigned, seed) };
}

/**
 * Parse and verify a key-list request: shape, version, type and audience
 * (`bad_request`/`unsupported_version`), `ts` within ±60 s (`unauthorized`), then the
 * signature by `sign_pub` (`invalid_signature`). Returns the document and the signer's
 * device ID, which the caller then requires to be an active human key.
 */
export function verifyIssuerList(value: unknown, opts: { aud: string; now: number }): { doc: IssuerListDoc; did: string } {
  const what = 'issuer_list';
  const obj: Obj = asObject(value, what);
  exactKeys(obj, LIST_KEYS, what);
  checkVersion(obj, what);
  if (obj['type'] !== 'issuer_list') fail('bad_request', `${what}.type is wrong`);
  const aud = checkAud(obj['aud'], opts.aud, what);
  const did = keyId(obj['sign_pub'], `${what}.sign_pub`);
  const ts = asInt(obj['ts'], `${what}.ts`);
  const sig = asB64(obj['sig'], `${what}.sig`, 64);
  checkTs(ts, opts.now, what);
  const doc: IssuerListDoc = { v: 1, type: 'issuer_list', aud, sign_pub: obj['sign_pub'] as string, ts, sig };
  const { sig: _sig, ...unsigned } = doc;
  if (!verifyDetached(ISSUER_CONTEXT.list, unsigned, sig, doc.sign_pub)) fail('invalid_signature', `${what}: signature verification failed`);
  return { doc, did };
}

// ---------------------------------------------------------------- minted tokens

/**
 * The session claims of a token minted for a key of `kind` that entered the registry
 * by `via` (spec §9.9): a `human` key gets `owner_key` and a `recovery_identity` flag
 * that is true only for the bootstrap-enrolled key (only it may take the
 * recovery-identity path of §3.5); a `machine` key gets `machine` and no flag. A
 * `machine` key never comes from a bootstrap (`bad_request`).
 */
export function issuerSessionClaims(kind: IssuerKeyKind, via: IssuerKeyVia): { session_kind: 'owner_key'; recovery_identity: boolean } | { session_kind: 'machine' } {
  asEnum(kind, ISSUER_KEY_KINDS, 'kind');
  asEnum(via, ISSUER_KEY_VIAS, 'via');
  if (kind === 'human') return { session_kind: 'owner_key', recovery_identity: via === 'bootstrap' };
  if (via === 'bootstrap') fail('bad_request', 'a bootstrap key is always human');
  return { session_kind: 'machine' };
}

// ---------------------------------------------------------------- token request

/** The object a token request signs; `sid` is the key's enrolment ID. */
export function vaultTokenRequestSigned(body: VaultTokenRequest, args: { aud: string; sid: string }): Record<string, unknown> {
  return { aud: args.aud, scope: body.scope, sid: args.sid, sign_pub: body.sign_pub, ts: body.ts };
}

/** Sign a token request with the device key's seed. */
export function signVaultTokenRequest(seed: Uint8Array, args: { aud: string; sid: string; scope: IssuerTokenScope[]; ts: number }): VaultTokenRequest {
  const signPub = b64encode(signKeyPairFromSeed(seed).publicKey);
  const body = { sign_pub: signPub, scope: [...args.scope], ts: args.ts, sig: '' };
  body.sig = signDetached(ISSUER_CONTEXT.tokenRequest, vaultTokenRequestSigned(body, args), seed);
  return body;
}

/**
 * Shape and time checks of a token request: exact keys, a 32-byte `sign_pub`, `scope`
 * a non-empty array of distinct vault scopes, `ts` within ±60 s. Returns the body and
 * the key's device ID.
 */
export function parseVaultTokenRequest(value: unknown, opts: { now: number }): { body: VaultTokenRequest; did: string } {
  const what = 'vault_token_request';
  const obj: Obj = asObject(value, what);
  exactKeys(obj, TOKEN_REQUEST_KEYS, what);
  const did = keyId(obj['sign_pub'], `${what}.sign_pub`);
  const rawScope = obj['scope'];
  if (!Array.isArray(rawScope) || rawScope.length === 0 || rawScope.length > ISSUER_TOKEN_SCOPES.length) fail('bad_request', `${what}.scope must be a non-empty array`);
  const scope = rawScope.map((s, i) => asEnum(s, ISSUER_TOKEN_SCOPES, `${what}.scope[${i}]`));
  if (new Set(scope).size !== scope.length) fail('bad_request', `${what}.scope contains duplicates`);
  const ts = asInt(obj['ts'], `${what}.ts`);
  const sig = asB64(obj['sig'], `${what}.sig`, 64);
  checkTs(ts, opts.now, what);
  return { body: { sign_pub: obj['sign_pub'] as string, scope, ts, sig }, did };
}

/** Verify a parsed token request's signature for enrolment `sid` (`invalid_signature`). */
export function verifyVaultTokenRequest(body: VaultTokenRequest, args: { aud: string; sid: string }): void {
  if (!verifyDetached(ISSUER_CONTEXT.tokenRequest, vaultTokenRequestSigned(body, args), body.sig, body.sign_pub)) {
    fail('invalid_signature', 'vault_token_request: signature verification failed');
  }
}

/** RFC 7638 thumbprint of a P-256 public JWK: `b64(SHA-256(cjson({crv,kty,x,y})))`, the issuer key's `kid`. */
export function p256JwkThumbprint(jwk: { x: string; y: string }): string {
  return b64encode(sha256(cjsonBytes({ crv: 'P-256', kty: 'EC', x: jwk.x, y: jwk.y })));
}
