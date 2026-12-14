/** Standalone issuer vectors (spec §9.9): bootstrap, enrolment, revocation and token-request documents, and every refusal. */
import { describe, expect, it } from 'vitest';
import {
  b64decode,
  issuerBootstrapSecretHash,
  p256JwkThumbprint,
  parseIssuerEnroll,
  parseIssuerRevoke,
  parseVaultTokenRequest,
  signIssuerBootstrap,
  signIssuerEnroll,
  signIssuerRevoke,
  signVaultTokenRequest,
  verifyIssuerBootstrap,
  verifyIssuerSigned,
  verifyVaultTokenRequest,
} from '../src/index.js';
import { expectCode, loadVector, named } from './helpers.js';

describe('issuer.json', () => {
  const v = loadVector('issuer.json');
  const key = (name: string) => v.keys.find((k: { name: string }) => k.name === name);
  const aud = v.aud;

  it('reproduces and verifies the bootstrap document', () => {
    const b = v.bootstrap;
    const signer = key(b.signer);
    expect(signIssuerBootstrap(b64decode(signer.sign_seed), v.bootstrap_secret, { aud, ts: b.doc.ts })).toEqual(b.doc);
    expect(verifyIssuerBootstrap(b.doc, v.bootstrap_secret, { aud, now: b.now }).did).toBe(b.did);
    expect(issuerBootstrapSecretHash(v.bootstrap_secret)).toBe(b.secret_hash);
  });

  it.each(named(v.enrolments))('reproduces and verifies enrolment %s', (_n, c) => {
    const signer = key(c.signer);
    const d = c.doc;
    expect(signIssuerEnroll(b64decode(signer.sign_seed), { aud, signPub: d.sign_pub, kind: d.kind, iat: d.iat, exp: d.exp })).toEqual(d);
    const parsed = parseIssuerEnroll(d, { aud, now: c.now });
    expect(parsed.did).toBe(c.did);
    verifyIssuerSigned(parsed.doc, signer.sign_pub);
  });

  it.each(named(v.revocations))('reproduces and verifies revocation %s', (_n, c) => {
    const signer = key(c.signer);
    const d = c.doc;
    expect(signIssuerRevoke(b64decode(signer.sign_seed), { aud, did: d.did, iat: d.iat, exp: d.exp })).toEqual(d);
    verifyIssuerSigned(parseIssuerRevoke(d, { aud, now: c.now }), signer.sign_pub);
  });

  it.each(named(v.token_requests))('reproduces and verifies token request %s', (_n, c) => {
    const signer = key(c.signer);
    expect(signVaultTokenRequest(b64decode(signer.sign_seed), { aud, sid: c.sid, scope: c.body.scope, ts: c.body.ts })).toEqual(c.body);
    const parsed = parseVaultTokenRequest(c.body, { now: c.now });
    expect(parsed.did).toBe(signer.did);
    verifyVaultTokenRequest(parsed.body, { aud, sid: c.sid });
  });

  it('computes RFC 7638 thumbprints', () => {
    for (const c of v.jwk_thumbprints) expect(p256JwkThumbprint(c.jwk)).toBe(c.kid);
  });

  it.each(named(v.bootstrap_invalid))('refuses bootstrap %s', (_n, c) => {
    expectCode(() => verifyIssuerBootstrap(c.doc, c.secret, { aud, now: c.now }), c.expect_error);
  });

  it.each(named(v.enroll_invalid))('refuses enrolment %s', (_n, c) => {
    expectCode(() => verifyIssuerSigned(parseIssuerEnroll(c.doc, { aud, now: c.now }).doc, c.signer_pub), c.expect_error);
  });

  it.each(named(v.revoke_invalid))('refuses revocation %s', (_n, c) => {
    expectCode(() => verifyIssuerSigned(parseIssuerRevoke(c.doc, { aud, now: c.now }), c.signer_pub), c.expect_error);
  });

  it.each(named(v.token_request_invalid))('refuses token request %s', (_n, c) => {
    expectCode(() => verifyVaultTokenRequest(parseVaultTokenRequest(c.body, { now: c.now }).body, { aud, sid: c.sid }), c.expect_error);
  });
});
