/**
 * Per-account vault cap (spec §10, `vaults_per_account`): checked only when a new
 * vault's genesis is stored, never on a rekey, a recovery enrollment or any other op.
 */
import { randomId, type JsonObject } from '@ak-vault/protocol';
import { describe, expect, it } from 'vitest';
import { LIMITS } from '../src/limits.js';
import { reserveGenesisSlot } from '../src/vault/account-vault-cap.js';
import { call, createDevice } from './helpers/api-client.js';
import { VaultFixture } from './helpers/vault-fixture.js';

/** Genesis with the wrap set left out: refused in the mutation step, after the slot is taken. */
function badGenesis(fx: VaultFixture) {
  return call(fx.owner, 'PUT', `/v1/vaults/${fx.vaultId}`, { event: fx.events[0] as unknown as JsonObject, wraps: [] });
}

async function fillAccount(account: string): Promise<VaultFixture[]> {
  const vaults: VaultFixture[] = [];
  for (let i = 0; i < LIMITS.vaults_per_account; i++) vaults.push(await VaultFixture.create('personal', account));
  return vaults;
}

describe('vaults per account', () => {
  it('refuses the genesis of a vault past the cap with quota_exceeded and stores nothing', async () => {
    const account = `acct-${randomId()}`;
    expect(LIMITS.vaults_per_account).toBe(3);
    const [first] = await fillAccount(account);
    const over = VaultFixture.local('personal', account);
    const refused = await over.putGenesis();
    expect([refused.status, refused.json.error.code]).toEqual([403, 'quota_exceeded']);
    expect((await over.get(over.owner, '/membership')).status).toBe(404);
    // Another account is not affected, and an existing vault still answers its own genesis as before.
    expect((await VaultFixture.local('personal', `acct-${randomId()}`).putGenesis()).status).toBe(201);
    expect((await first!.putGenesis()).status).toBe(409);
  });

  it('never blocks a rekey or a recovery enrollment of an account at the cap', async () => {
    const account = `acct-${randomId()}`;
    const [fx] = await fillAccount(account);
    const laptop = await fx!.addDevice();
    expect((await fx!.removeDevice(laptop)).status).toBe(201);
    expect((await fx!.rekey()).status).toBe(201);
    const recoverer = { id: fx!.state.recovery_author, secret: fx!.recovery.secretKey };
    const recovered = createDevice(account, 'owner');
    const { event, wraps } = fx!.enrollEvent(recovered, [fx!.keyEpoch], recoverer);
    expect((await fx!.append(event, wraps, recovered, { sessionKind: 'email_otp' })).status).toBe(201);
    expect((await fx!.write(recovered, randomId(), 0, { name: 'SYNTHETIC_NAME', value: 'synthetic' })).status).toBe(200);
  });

  it('gives back the slot of a genesis refused after the slot was taken', async () => {
    const account = `acct-${randomId()}`;
    for (let i = 0; i < LIMITS.vaults_per_account - 1; i++) await VaultFixture.create('personal', account);
    // The wrap set does not match the signed digest: refused in the mutation step, after the slot check.
    const res = await badGenesis(VaultFixture.local('personal', account));
    expect(res.status).toBe(400);
    expect((await VaultFixture.local('personal', account).putGenesis()).status).toBe(201);
    expect((await VaultFixture.local('personal', account).putGenesis()).json.error.code).toBe('quota_exceeded');
  });

  it('a failed genesis never frees the slot of a concurrent genesis of the same vault', async () => {
    const account = `acct-${randomId()}`;
    // Each round races a refused and a valid genesis of one new vault ID. Every valid one
    // must stay counted, so the round after the cap is refused.
    for (let round = 0; round <= LIMITS.vaults_per_account; round++) {
      const fx = VaultFixture.local('personal', account);
      const [bad, good] = await Promise.all([badGenesis(fx), fx.putGenesis()]);
      expect(bad.status).toBe(round < LIMITS.vaults_per_account ? 400 : 403);
      if (round < LIMITS.vaults_per_account) expect(good.status).toBe(201);
      else expect([good.status, good.json.error.code]).toEqual([403, 'quota_exceeded']);
    }
  });

  it('fails closed when the account object cannot answer', async () => {
    const down = { idFromName: () => ({}), get: () => ({ reserveVault: () => Promise.reject(new Error('down')) }) };
    await expect(reserveGenesisSlot({ RELAY: down } as never, `acct-${randomId()}`, randomId())).rejects.toMatchObject({ code: 'internal', status: 503 });
    const full = { idFromName: () => ({}), get: () => ({ reserveVault: () => Promise.resolve(false) }) };
    await expect(reserveGenesisSlot({ RELAY: full } as never, `acct-${randomId()}`, randomId())).rejects.toMatchObject({ code: 'quota_exceeded', status: 403 });
  });
});
