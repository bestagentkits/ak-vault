/** issuer.json: standalone issuer documents (spec §9.9). */
import {
  issuerBootstrapMac,
  issuerBootstrapSecretHash,
  issuerSessionClaims,
  p256JwkThumbprint,
  parseIssuerEnroll,
  parseIssuerRevoke,
  parseVaultTokenRequest,
  signIssuerBootstrap,
  signIssuerEnroll,
  signIssuerList,
  signIssuerRevoke,
  signVaultTokenRequest,
  verifyIssuerBootstrap,
  verifyIssuerList,
  verifyIssuerSigned,
  verifyVaultTokenRequest,
} from '../../src/index.js';
import { deviceIdFromSignPub, signDetached, signKeyPairFromSeed } from '../../src/signing.js';
import { b64, BASE_TS, flipByte, id, negative, seed } from './fixtures.js';

const AUD = 'https://vault.self-host.example';
const OTHER_AUD = 'https://vault.other.example';
const NOW = Math.floor(BASE_TS / 1000) + 50_000;
const SECRET = 'synthetic-bootstrap-secret-0123456789abcdefghijk';
const OTHER_SECRET = 'synthetic-bootstrap-secret-other-0123456789abcdef';
const SID = id('issuer/enrolment/laptop');

function key(name: string): { name: string; seed: Uint8Array; pub: string; did: string } {
  const s = seed(`issuer/${name}`);
  const pub = b64(signKeyPairFromSeed(s).publicKey);
  return { name, seed: s, pub, did: deviceIdFromSignPub(pub) };
}

const owner = key('owner');
const laptop = key('laptop');
const ci = key('ci');
const mallory = key('mallory');

const omit = (obj: object, ...keys: string[]) => Object.fromEntries(Object.entries(obj).filter(([k]) => !keys.includes(k)));

/** Re-sign an altered enrolment or revocation body so only the intended field is wrong. */
function resign(context: string, body: Record<string, unknown>, s: Uint8Array): Record<string, unknown> {
  const unsigned = omit(body, 'sig');
  return { ...unsigned, sig: signDetached(context, unsigned, s) };
}

/** Re-MAC and re-sign an altered bootstrap body. */
function rebootstrap(body: Record<string, unknown>, s: Uint8Array, secret = SECRET): Record<string, unknown> {
  const unsigned = omit(body, 'sig', 'mac');
  return { ...unsigned, mac: issuerBootstrapMac(secret, unsigned), sig: signDetached('akv1/issuer-bootstrap', unsigned, s) };
}

export function issuerVectors(): Record<string, unknown> {
  const boot = signIssuerBootstrap(owner.seed, SECRET, { aud: AUD, ts: NOW });
  verifyIssuerBootstrap(boot, SECRET, { aud: AUD, now: NOW });

  const enrolLaptop = signIssuerEnroll(owner.seed, { aud: AUD, signPub: laptop.pub, kind: 'human', iat: NOW, exp: NOW + 600 });
  const enrolCi = signIssuerEnroll(owner.seed, { aud: AUD, signPub: ci.pub, kind: 'machine', iat: NOW, exp: NOW + 300 });
  for (const d of [enrolLaptop, enrolCi]) verifyIssuerSigned(parseIssuerEnroll(d, { aud: AUD, now: NOW }).doc, owner.pub);

  const revokeCi = signIssuerRevoke(laptop.seed, { aud: AUD, did: ci.did, iat: NOW, exp: NOW + 600 });
  const revokeSelf = signIssuerRevoke(owner.seed, { aud: AUD, did: owner.did, iat: NOW, exp: NOW + 60 });

  const tokenBoth = signVaultTokenRequest(laptop.seed, { aud: AUD, sid: SID, scope: ['vault:read', 'vault:write'], ts: NOW });
  const tokenRead = signVaultTokenRequest(laptop.seed, { aud: AUD, sid: SID, scope: ['vault:read'], ts: NOW });
  for (const t of [tokenBoth, tokenRead]) verifyVaultTokenRequest(parseVaultTokenRequest(t, { now: NOW }).body, { aud: AUD, sid: SID });

  const listOwner = signIssuerList(owner.seed, { aud: AUD, ts: NOW });
  const listLaptop = signIssuerList(laptop.seed, { aud: AUD, ts: NOW + 30 });
  for (const l of [listOwner, listLaptop]) verifyIssuerList(l, { aud: AUD, now: l.ts });

  const bootInvalid = (name: string, expected: string, doc: unknown, opts: { now?: number; secret?: string } = {}) => {
    const now = opts.now ?? NOW;
    const secret = opts.secret ?? SECRET;
    return negative(name, expected, { now, secret, doc }, () => verifyIssuerBootstrap(doc, secret, { aud: AUD, now }));
  };
  const enrolInvalid = (name: string, expected: string, doc: unknown, opts: { now?: number; signer?: string } = {}) => {
    const now = opts.now ?? NOW;
    const signer = opts.signer ?? owner.pub;
    return negative(name, expected, { now, signer_pub: signer, doc }, () => verifyIssuerSigned(parseIssuerEnroll(doc, { aud: AUD, now }).doc, signer));
  };
  const revokeInvalid = (name: string, expected: string, doc: unknown, opts: { now?: number; signer?: string } = {}) => {
    const now = opts.now ?? NOW;
    const signer = opts.signer ?? laptop.pub;
    return negative(name, expected, { now, signer_pub: signer, doc }, () => verifyIssuerSigned(parseIssuerRevoke(doc, { aud: AUD, now }), signer));
  };
  const tokenInvalid = (name: string, expected: string, body: unknown, opts: { now?: number; sid?: string } = {}) => {
    const now = opts.now ?? NOW;
    const sid = opts.sid ?? SID;
    return negative(name, expected, { now, sid, body }, () => verifyVaultTokenRequest(parseVaultTokenRequest(body, { now }).body, { aud: AUD, sid }));
  };

  const listInvalid = (name: string, expected: string, doc: unknown, opts: { now?: number } = {}) => {
    const now = opts.now ?? NOW;
    return negative(name, expected, { now, doc }, () => verifyIssuerList(doc, { aud: AUD, now }));
  };
  const claimsInvalid = (name: string, kind: string, via: string) =>
    negative(name, 'bad_request', { kind, via }, () => issuerSessionClaims(kind as 'human', via as 'bootstrap'));

  const listBody = listOwner as unknown as Record<string, unknown>;
  const enrolBody = enrolLaptop as unknown as Record<string, unknown>;
  const revokeBody = revokeCi as unknown as Record<string, unknown>;
  const bootBody = boot as unknown as Record<string, unknown>;
  const tokenBody = tokenBoth as unknown as Record<string, unknown>;

  return {
    version: 1,
    description:
      'Standalone issuer documents (spec §9.9). bootstrap: input = utf8("akv1/issuer-bootstrap") || 0x0A || cjson(doc minus sig and mac); mac = HMAC-SHA256(utf8(secret), input); sig = Ed25519(sign_pub key, input). signIssuerBootstrap(seed, secret, {aud, ts}) MUST reproduce doc; verifyIssuerBootstrap(doc, secret, {aud, now}) checks order: shape (exact keys; v: unsupported_version; type, aud other than expected, sign_pub 32 B, mac 32 B, sig 64 B: bad_request), |now - ts| <= 60 (unauthorized), mac (unauthorized), sig (invalid_signature). secret_hash = b64(SHA-256(utf8("akv1/issuer-bootstrap-secret\\n") || utf8(secret))). enrolments/revocations: signed by the enrolled human key `by` under "akv1/issuer-enroll" / "akv1/issuer-revoke"; parse order: shape (exact keys; v: unsupported_version; type, aud, by 16 B, sign_pub 32 B or did 16 B, kind in {human, machine}, sig 64 B: bad_request), a key enrolling itself (bad_request), exp <= iat or exp - iat > 600 (bad_request), now outside [iat - 60, exp) (unauthorized); then verifyIssuerSigned(doc, signer_pub): kid(signer_pub) != by (bad_request), signature (invalid_signature). list_requests: {v, type: "issuer_list", aud, sign_pub, ts, sig}, sig = Ed25519(sign_pub key) under "akv1/issuer-list" over cjson(doc minus sig); signIssuerList(seed, {aud, ts}) MUST reproduce doc; verifyIssuerList(doc, {aud, now}) checks order: shape (exact keys; v: unsupported_version; type, aud, sign_pub 32 B, sig 64 B: bad_request), |now - ts| <= 60 (unauthorized), signature (invalid_signature), and returns did = kid(sign_pub). session_claims: issuerSessionClaims(kind, via) for a minted token: human -> {session_kind: "owner_key", recovery_identity: via == "bootstrap"}, machine + enroll -> {session_kind: "machine"}; machine + bootstrap or an unknown kind or via is bad_request. token_requests: body {sign_pub, scope, ts, sig}, sig = Ed25519(sign_pub key) under "akv1/vault-token-request" over cjson({aud, scope, sid, sign_pub, ts}) with sid the enrolment ID; parse: exact keys, sign_pub 32 B, scope a non-empty array of distinct vault scopes, sig 64 B (bad_request), |now - ts| <= 60 (unauthorized); verify (invalid_signature). jwk_thumbprints: RFC 7638 kid = b64(SHA-256(cjson({crv:"P-256",kty:"EC",x,y}))).',
    aud: AUD,
    bootstrap_secret: SECRET,
    keys: [owner, laptop, ci, mallory].map((k) => ({ name: k.name, sign_seed: b64(k.seed), sign_pub: k.pub, did: k.did })),
    bootstrap: { signer: owner.name, now: NOW, did: owner.did, secret_hash: issuerBootstrapSecretHash(SECRET), doc: boot },
    enrolments: [
      { name: 'human_laptop', signer: owner.name, now: NOW, did: laptop.did, doc: enrolLaptop },
      { name: 'machine_ci', signer: owner.name, now: NOW + 299, did: ci.did, doc: enrolCi },
    ],
    revocations: [
      { name: 'laptop_revokes_ci', signer: laptop.name, now: NOW + 599, doc: revokeCi },
      { name: 'owner_revokes_itself', signer: owner.name, now: NOW - 60, doc: revokeSelf },
    ],
    token_requests: [
      { name: 'read_write', signer: laptop.name, sid: SID, now: NOW + 60, body: tokenBoth },
      { name: 'read_only', signer: laptop.name, sid: SID, now: NOW - 60, body: tokenRead },
    ],
    list_requests: [
      { name: 'owner', signer: owner.name, now: NOW + 60, did: owner.did, doc: listOwner },
      { name: 'laptop', signer: laptop.name, now: NOW - 30, did: laptop.did, doc: listLaptop },
    ],
    session_claims: [
      { name: 'human_bootstrap', kind: 'human', via: 'bootstrap', claims: issuerSessionClaims('human', 'bootstrap') },
      { name: 'human_enroll', kind: 'human', via: 'enroll', claims: issuerSessionClaims('human', 'enroll') },
      { name: 'machine_enroll', kind: 'machine', via: 'enroll', claims: issuerSessionClaims('machine', 'enroll') },
    ],
    jwk_thumbprints: [
      { jwk: { x: b64(seed('issuer/jwk/x')), y: b64(seed('issuer/jwk/y')) }, kid: p256JwkThumbprint({ x: b64(seed('issuer/jwk/x')), y: b64(seed('issuer/jwk/y')) }) },
    ],
    bootstrap_invalid: [
      bootInvalid('version_2', 'unsupported_version', rebootstrap({ ...bootBody, v: 2 }, owner.seed)),
      bootInvalid('extra_field', 'bad_request', rebootstrap({ ...bootBody, kind: 'human' }, owner.seed)),
      bootInvalid('missing_mac', 'bad_request', omit(bootBody, 'mac')),
      bootInvalid('wrong_type', 'bad_request', rebootstrap({ ...bootBody, type: 'issuer_enroll' }, owner.seed)),
      bootInvalid('other_audience', 'bad_request', rebootstrap({ ...bootBody, aud: OTHER_AUD }, owner.seed)),
      bootInvalid('short_sign_pub', 'bad_request', { ...bootBody, sign_pub: b64(seed('x').slice(0, 31)) }),
      bootInvalid('ts_too_old', 'unauthorized', boot, { now: NOW + 61 }),
      bootInvalid('ts_in_future', 'unauthorized', boot, { now: NOW - 61 }),
      bootInvalid('wrong_secret', 'unauthorized', boot, { secret: OTHER_SECRET }),
      bootInvalid('tampered_mac', 'unauthorized', { ...bootBody, mac: flipByte(boot.mac) }),
      bootInvalid('mac_under_other_secret', 'unauthorized', rebootstrap(bootBody, owner.seed, OTHER_SECRET)),
      bootInvalid('signed_by_other_key', 'invalid_signature', { ...rebootstrap(bootBody, mallory.seed) }),
      bootInvalid('tampered_sig', 'invalid_signature', { ...bootBody, sig: flipByte(boot.sig, 5) }),
    ],
    enroll_invalid: [
      enrolInvalid('version_2', 'unsupported_version', resign('akv1/issuer-enroll', { ...enrolBody, v: 2 }, owner.seed)),
      enrolInvalid('extra_field', 'bad_request', resign('akv1/issuer-enroll', { ...enrolBody, role: 'owner' }, owner.seed)),
      enrolInvalid('missing_kind', 'bad_request', resign('akv1/issuer-enroll', omit(enrolBody, 'kind'), owner.seed)),
      enrolInvalid('unknown_kind', 'bad_request', resign('akv1/issuer-enroll', { ...enrolBody, kind: 'browser' }, owner.seed)),
      enrolInvalid('wrong_type', 'bad_request', resign('akv1/issuer-enroll', { ...enrolBody, type: 'issuer_revoke' }, owner.seed)),
      enrolInvalid('other_audience', 'bad_request', resign('akv1/issuer-enroll', { ...enrolBody, aud: OTHER_AUD }, owner.seed)),
      enrolInvalid('enrols_itself', 'bad_request', resign('akv1/issuer-enroll', { ...enrolBody, sign_pub: owner.pub }, owner.seed)),
      enrolInvalid('exp_not_after_iat', 'bad_request', resign('akv1/issuer-enroll', { ...enrolBody, exp: NOW }, owner.seed)),
      enrolInvalid('validity_over_600', 'bad_request', resign('akv1/issuer-enroll', { ...enrolBody, exp: NOW + 601 }, owner.seed)),
      enrolInvalid('expired', 'unauthorized', enrolLaptop, { now: NOW + 600 }),
      enrolInvalid('not_yet_valid', 'unauthorized', enrolLaptop, { now: NOW - 61 }),
      enrolInvalid('signer_not_by', 'bad_request', enrolLaptop, { signer: laptop.pub }),
      enrolInvalid('signed_by_other_key', 'invalid_signature', { ...resign('akv1/issuer-enroll', enrolBody, mallory.seed) }),
      enrolInvalid('signed_under_revoke_context', 'invalid_signature', resign('akv1/issuer-revoke', enrolBody, owner.seed)),
      enrolInvalid('tampered_sig', 'invalid_signature', { ...enrolBody, sig: flipByte(enrolLaptop.sig, 5) }),
    ],
    revoke_invalid: [
      revokeInvalid('version_2', 'unsupported_version', resign('akv1/issuer-revoke', { ...revokeBody, v: 2 }, laptop.seed)),
      revokeInvalid('extra_field', 'bad_request', resign('akv1/issuer-revoke', { ...revokeBody, kind: 'machine' }, laptop.seed)),
      revokeInvalid('short_did', 'bad_request', resign('akv1/issuer-revoke', { ...revokeBody, did: b64(seed('d').slice(0, 15)) }, laptop.seed)),
      revokeInvalid('other_audience', 'bad_request', resign('akv1/issuer-revoke', { ...revokeBody, aud: OTHER_AUD }, laptop.seed)),
      revokeInvalid('validity_over_600', 'bad_request', resign('akv1/issuer-revoke', { ...revokeBody, exp: NOW + 601 }, laptop.seed)),
      revokeInvalid('expired', 'unauthorized', revokeCi, { now: NOW + 600 }),
      revokeInvalid('signer_not_by', 'bad_request', revokeCi, { signer: owner.pub }),
      revokeInvalid('signed_under_enroll_context', 'invalid_signature', resign('akv1/issuer-enroll', revokeBody, laptop.seed)),
      revokeInvalid('tampered_did', 'invalid_signature', { ...revokeBody, did: owner.did }),
    ],
    list_invalid: [
      listInvalid('version_2', 'unsupported_version', resign('akv1/issuer-list', { ...listBody, v: 2 }, owner.seed)),
      listInvalid('extra_field', 'bad_request', resign('akv1/issuer-list', { ...listBody, by: owner.did }, owner.seed)),
      listInvalid('missing_ts', 'bad_request', resign('akv1/issuer-list', omit(listBody, 'ts'), owner.seed)),
      listInvalid('wrong_type', 'bad_request', resign('akv1/issuer-list', { ...listBody, type: 'issuer_revoke' }, owner.seed)),
      listInvalid('other_audience', 'bad_request', resign('akv1/issuer-list', { ...listBody, aud: OTHER_AUD }, owner.seed)),
      listInvalid('short_sign_pub', 'bad_request', { ...listBody, sign_pub: b64(seed('x').slice(0, 31)) }),
      listInvalid('ts_too_old', 'unauthorized', listOwner, { now: NOW + 61 }),
      listInvalid('ts_in_future', 'unauthorized', listOwner, { now: NOW - 61 }),
      listInvalid('signed_by_other_key', 'invalid_signature', { ...resign('akv1/issuer-list', listBody, mallory.seed) }),
      listInvalid('signed_under_revoke_context', 'invalid_signature', resign('akv1/issuer-revoke', listBody, owner.seed)),
      listInvalid('tampered_sig', 'invalid_signature', { ...listBody, sig: flipByte(listOwner.sig, 5) }),
    ],
    session_claims_invalid: [claimsInvalid('machine_bootstrap', 'machine', 'bootstrap'), claimsInvalid('unknown_kind', 'browser', 'enroll'), claimsInvalid('unknown_via', 'human', 'invite')],
    token_request_invalid: [
      tokenInvalid('extra_field', 'bad_request', { ...tokenBody, sid: SID }),
      tokenInvalid('missing_ts', 'bad_request', omit(tokenBody, 'ts')),
      tokenInvalid('empty_scope', 'bad_request', { ...tokenBody, scope: [] }),
      tokenInvalid('unknown_scope', 'bad_request', { ...tokenBody, scope: ['vault:admin'] }),
      tokenInvalid('duplicate_scope', 'bad_request', { ...tokenBody, scope: ['vault:read', 'vault:read'] }),
      tokenInvalid('scope_not_array', 'bad_request', { ...tokenBody, scope: 'vault:read vault:write' }),
      tokenInvalid('ts_too_old', 'unauthorized', tokenBoth, { now: NOW + 61 }),
      tokenInvalid('other_enrolment', 'invalid_signature', tokenBoth, { sid: id('issuer/enrolment/other') }),
      tokenInvalid('reordered_scope', 'invalid_signature', { ...tokenBody, scope: ['vault:write', 'vault:read'] }),
      tokenInvalid('other_key', 'invalid_signature', { ...tokenBody, sign_pub: mallory.pub }),
    ],
  };
}
