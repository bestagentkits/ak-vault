/**
 * `PUT /seal-key` never replays the stored membership chain in full: a document
 * signed at the head is checked against the cached, verified state, one signed
 * below it against the stored prefix only, and a cached state that does not
 * describe the last stored event is refused (fail closed).
 */
import { env } from 'cloudflare:workers';
import { runInDurableObject } from 'cloudflare:test';
import { b64encode, buildSealKeyDoc, randomBytes, randomId, type SealKeyDoc } from '@ak-vault/protocol';
import { describe, expect, it, vi } from 'vitest';
import { call as rawCall, type TestDevice } from './helpers/api-client.js';
import { MembershipStore } from '../src/vault/membership-store.js';
import { VaultFixture } from './helpers/vault-fixture.js';

const stubFor = (vaultId: string) => env.VAULT.get(env.VAULT.idFromName(vaultId));

function sealDoc(fx: VaultFixture, author: TestDevice = fx.owner, membershipSeq = fx.state.seq): SealKeyDoc {
  return buildSealKeyDoc(
    { vk: fx.vk.get(fx.keyEpoch)!, vaultId: fx.vaultId, keyEpoch: fx.keyEpoch, membershipSeq, author: author.keys.record.device_id, ts: Date.now() },
    author.keys.signSecret,
  );
}

const put = (fx: VaultFixture, doc: SealKeyDoc, device: TestDevice = fx.owner) => rawCall(device, 'PUT', `/v1/vaults/${fx.vaultId}/seal-key`, { seal_key: doc });

/** Run `fn` while counting full-chain reads and prefix replays of every membership store. */
async function counting<T>(fn: () => Promise<T>): Promise<{ result: T; chainReads: number; prefixReplays: number[] }> {
  const chain = vi.spyOn(MembershipStore.prototype, 'chain');
  const stateAt = vi.spyOn(MembershipStore.prototype, 'stateAt');
  try {
    const result = await fn();
    return { result, chainReads: chain.mock.calls.length, prefixReplays: stateAt.mock.calls.map(([seq]) => seq) };
  } finally {
    chain.mockRestore();
    stateAt.mockRestore();
  }
}

describe('seal-key verification against the cached membership state', () => {
  it.each([2, 30])('a document at the head of a chain of %i rekeys reads no stored event', async (rekeys) => {
    const fx = await VaultFixture.create();
    for (let i = 0; i < rekeys; i++) expect((await fx.rekey()).status).toBe(201);
    const { result, chainReads, prefixReplays } = await counting(() => put(fx, sealDoc(fx)));
    expect(result.status).toBe(200);
    expect(result.json).toEqual({ key_epoch: fx.keyEpoch, membership_seq: fx.state.seq });
    expect(chainReads).toBe(0);
    expect(prefixReplays).toEqual([]);
  });

  it('a document below the head replays only the prefix up to its membership_seq', async () => {
    const fx = await VaultFixture.create();
    expect((await fx.rekey()).status).toBe(201);
    const signedAt = fx.state.seq;
    const early = sealDoc(fx);
    await fx.addDevice();
    await fx.addDevice();
    const { result, chainReads, prefixReplays } = await counting(() => put(fx, early));
    expect(result.status).toBe(200);
    expect(result.json).toEqual({ key_epoch: fx.keyEpoch, membership_seq: signedAt });
    expect(chainReads).toBe(0);
    expect(prefixReplays).toEqual([signedAt]);
  });

  it('keeps the full-replay results: an author added after membership_seq, a past epoch, a forged signature', async () => {
    const fx = await VaultFixture.create();
    const before = fx.state.seq;
    const laptop = await fx.addDevice();
    // Current at the head, but not at the document's membership_seq.
    expect((await put(fx, sealDoc(fx, laptop, before), laptop)).json.error.code).toBe('forbidden');
    expect((await put(fx, sealDoc(fx, laptop), laptop)).status).toBe(200);
    // Signed in an epoch the chain has left.
    const epochOne = sealDoc(fx);
    expect((await fx.rekey()).status).toBe(201);
    expect((await put(fx, epochOne)).json.error.code).toBe('bad_request');
    // A signature that does not verify, at the head and below it.
    const forged = { ...sealDoc(fx), sig: b64encode(randomBytes(64)) };
    expect((await put(fx, forged)).json.error.code).toBe('invalid_signature');
    const head = fx.state.seq;
    await fx.addDevice();
    expect((await put(fx, { ...sealDoc(fx, fx.owner, head), sig: b64encode(randomBytes(64)) })).json.error.code).toBe('invalid_signature');
    expect((await put(fx, sealDoc(fx, fx.owner, fx.state.seq + 1))).json.error.code).toBe('bad_request');
    expect((await put(fx, { ...sealDoc(fx), vault_id: randomId() })).json.error.code).toBe('bad_request');
  });

  it('refuses when the cached state does not describe the last stored event', async () => {
    const fx = await VaultFixture.create();
    await runInDurableObject(stubFor(fx.vaultId), (instance: unknown) => {
      const sql = (instance as { sql: SqlStorage }).sql;
      sql.exec('UPDATE membership_events SET hash = ? WHERE seq = (SELECT MAX(seq) FROM membership_events)', b64encode(randomBytes(32)));
    });
    const res = await put(fx, sealDoc(fx));
    expect(res.status).toBe(500);
    expect(res.json.error.code).toBe('internal');
    expect((await fx.get(fx.owner, '/seal-key')).status).toBe(404);
  });
});
