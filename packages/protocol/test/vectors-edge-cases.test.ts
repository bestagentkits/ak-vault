/** Reproduce edge-cases.json: ASCII-only recovery keys, X25519 key lengths, strict Ed25519. */
import { describe, expect, it } from 'vitest';
import {
  PASSWORD_UNICODE_VERSION,
  UNICODE15_ASSIGNED_COUNT,
  b64decode,
  b64encode,
  checkPortablePassword,
  decodeRecoveryKey,
  derivePasswordKek,
  isAssignedUnicode15,
  kxKeyPairFromSecret,
  openRecoveryBundle,
  runtimeNormalizesUnicode15,
  sealRecoveryBundle,
  unwrapFromDevice,
  unwrapWithPassword,
  verifyObject,
  wrapToDevice,
  wrapWithPassword,
  x25519Shared,
} from '../src/index.js';
import { expectCode, loadVector, named, type Vec } from './helpers.js';

describe('edge-cases.json', () => {
  const v = loadVector('edge-cases.json');
  it.each(named(v.recovery_key_display_valid))('decodes %s', (_n, c: Vec) => {
    expect(b64encode(decodeRecoveryKey(c.input))).toBe(c.rk);
  });
  it.each(named(v.recovery_key_display_invalid))('rejects display %s', (_n, c: Vec) => {
    expectCode(() => decodeRecoveryKey(c.display), c.expect_error);
  });
  it.each(named(v.x25519_public_key_invalid))('rejects kx secret %s', (_n, c: Vec) => {
    expectCode(() => kxKeyPairFromSecret(b64decode(c.secret)), c.expect_error);
  });
  it.each(named(v.x25519_shared_invalid))('rejects X25519 %s', (_n, c: Vec) => {
    expectCode(() => x25519Shared(b64decode(c.secret), b64decode(c.public_key)), c.expect_error);
  });
  it.each(named(v.unwrap_from_device_invalid))('rejects unwrap %s', (_n, c: Vec) => {
    expectCode(() => unwrapFromDevice({ wrap: c.wrap, vaultId: c.vault_id, deviceId: c.device_id, kxSecret: b64decode(c.kx_secret) }), c.expect_error);
  });
  it.each(named(v.wrap_to_device_invalid))('rejects wrap %s', (_n, c: Vec) => {
    expectCode(
      () =>
        wrapToDevice({
          vk: b64decode(c.vk),
          vaultId: c.vault_id,
          keyEpoch: c.key_epoch,
          recipient: c.recipient,
          ephemeralSecret: b64decode(c.ephemeral_secret),
          nonce: b64decode(c.nonce),
        }),
      c.expect_error,
    );
  });
  it.each(named(v.ed25519_valid))('verifies %s', (_n, c: Vec) => {
    expect(() => verifyObject(c.context, c.object, c.public_key)).not.toThrow();
  });
  it.each(named(v.ed25519_invalid))('rejects signature %s', (_n, c: Vec) => {
    expectCode(() => verifyObject(c.context, c.object, c.public_key), c.expect_error);
  });

  const pw = v.password_unicode;
  it('pins passwords to the Unicode version and table of the vectors', () => {
    expect(PASSWORD_UNICODE_VERSION).toBe(pw.unicode_version);
    expect(UNICODE15_ASSIGNED_COUNT).toBe(pw.assigned_code_points);
    let n = 0;
    for (let cp = 0; cp <= 0x10ffff; cp++) if (isAssignedUnicode15(cp)) n++;
    expect(n).toBe(pw.assigned_code_points);
    expect(runtimeNormalizesUnicode15()).toBe(true);
  });
  it.each(named(pw.valid))('accepts password %s', (_n, c: Vec) => {
    expect(() => checkPortablePassword(c.password)).not.toThrow();
    expect(c.password.normalize('NFC')).toBe(c.password_nfc);
  });
  it.each(named(pw.invalid))('refuses password %s', (_n, c: Vec) => {
    expectCode(() => checkPortablePassword(c.password), c.expect_error);
  });
  it('refuses every lone surrogate, leading or trailing', () => {
    for (const s of ['\ud800', 'a\udbff', '\udc00b', 'a\udfffb', '\ud83d']) {
      expectCode(() => checkPortablePassword(`pass${s}word`), 'bad_request');
      expectCode(() => checkPortablePassword(s), 'bad_request');
    }
    expect(() => checkPortablePassword('pass\ud83d\ude00word')).not.toThrow();
  });

  const legacy = pw.legacy_wrap_opens;
  it('a wrap and a bundle sealed with a pre-pin password still open and re-seal', () => {
    expectCode(() => checkPortablePassword(legacy.password), 'bad_request');
    const w = legacy.wrap;
    const params = { t: w.t, m: w.m, p: w.p };
    expect(b64encode(unwrapWithPassword({ wrap: w.wire, vaultId: legacy.vault_id, password: legacy.password }).vk)).toBe(w.vk);
    const rewrap = wrapWithPassword({ vk: b64decode(w.vk), vaultId: legacy.vault_id, keyEpoch: w.key_epoch, password: legacy.password, params, salt: b64decode(w.salt), nonce: b64decode(w.nonce) });
    expect(rewrap).toEqual(w.wire);

    const b = legacy.bundle;
    const opened = openRecoveryBundle({ bundle: b.wire, vaultId: legacy.vault_id, password: legacy.password });
    expect(Object.fromEntries(Object.entries(opened.vk).map(([e, k]) => [e, b64encode(k)]))).toEqual(b.vk);
    expect(opened.recovery_sign_pub).toBe(b.recovery_sign_pub);
    const resealed = sealRecoveryBundle({
      vaultId: legacy.vault_id,
      bundleSeq: b.bundle_seq,
      vk: Object.fromEntries(Object.entries(b.vk as Record<string, string>).map(([e, k]) => [e, b64decode(k)])),
      ownerSignPub: b.owner_sign_pub,
      recoverySignSk: b64decode(b.recovery_sign_sk),
      checkpoint: b.checkpoint,
      password: legacy.password,
      rk: b64decode(b.rk),
      params: { t: b.t, m: b.m, p: b.p },
      bundleKey: b64decode(b.bundle_key),
      salt: b64decode(b.salt),
      nonces: { env: b64decode(b.nonces.env), pw: b64decode(b.nonces.pw), rk: b64decode(b.nonces.rk) },
    });
    expect(resealed).toEqual(b.wire);
  });
  it('NFD and NFC spellings derive the same password KEK', () => {
    const e = pw.equivalent;
    const params = { t: e.t, m: e.m, p: e.p };
    expect(b64encode(derivePasswordKek(e.password_nfd, b64decode(e.salt), params))).toBe(e.kek);
    expect(b64encode(derivePasswordKek(e.password_nfc, b64decode(e.salt), params))).toBe(e.kek);
  });
});
