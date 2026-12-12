/** Per-device fixed-window rate limit inside the vault Durable Object. */
import { randomBytes, randomId, type VaultKind } from '@ak-vault/protocol';
import { env } from 'cloudflare:workers';
import { runDurableObjectAlarm, runInDurableObject } from 'cloudflare:test';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { IDLE_FLUSH_MS } from '../src/vault/request-replay-state.js';
import { rateCounters } from './helpers/replay-state.js';
import { VaultFixture } from './helpers/vault-fixture.js';

const stubFor = (vaultId: string) => env.VAULT.get(env.VAULT.idFromName(vaultId));

/**
 * Freeze the clock 10 s into a window so a test cannot straddle a boundary. The window is
 * one that has not started yet: a vault object arms its idle flush alarm from this clock,
 * and workerd fires alarms by the real one. Frozen behind real time by more than
 * `IDLE_FLUSH_MS`, the alarm would come due at once and re-arm itself for as long as the
 * clock stays frozen, then make its last run while the file is torn down.
 */
function freezeIntoWindow(): void {
  vi.useFakeTimers({ toFake: ['Date'], now: Math.ceil(Date.now() / 60_000) * 60_000 + 10_000 });
}

/** Vaults created by the running test; their idle flush alarms are drained after it. */
const vaults: string[] = [];

async function createVault(kind?: VaultKind): Promise<VaultFixture> {
  const fx = await VaultFixture.create(kind);
  vaults.push(fx.vaultId);
  return fx;
}

afterEach(async () => {
  // Run each vault's idle flush alarm now, past its due time, so it saves the session and
  // none is left to fire later: an alarm still running when Vitest closes the file's RPC
  // is an uncaught exception, and the runtime-log guard fails the run on it.
  vi.setSystemTime(Date.now() + IDLE_FLUSH_MS);
  for (const vaultId of vaults.splice(0)) await runDurableObjectAlarm(stubFor(vaultId));
  vi.useRealTimers();
});

describe('rate limit', () => {
  it('allows the window budget, then 429 with Retry-After for that device only', async () => {
    freezeIntoWindow();
    const fx = await createVault();
    const laptop = await fx.addDevice();
    // Genesis and the enrollment above already used 2 of the owner's 120 requests.
    for (let i = 0; i < 118; i++) {
      const res = await fx.get(fx.owner, '/membership');
      expect(res.status).toBe(200);
    }
    const limited = await fx.get(fx.owner, '/membership');
    expect(limited.status).toBe(429);
    expect(limited.json.error.code).toBe('rate_limited');
    expect(limited.headers.get('Retry-After')).toBe('50');
    expect((await fx.get(laptop, '/membership')).status).toBe(200);

    vi.setSystemTime(Date.now() + 50_000);
    expect((await fx.get(fx.owner, '/membership')).status).toBe(200);
  });

  it('requests refused at authorization spend a separate budget, so a stolen token cannot exhaust the device', async () => {
    freezeIntoWindow();
    const fx = await createVault();
    const laptop = await fx.addDevice();
    // The thief holds a valid token for the owner device but signs proofs with a key of its own.
    const thief = { proofSecret: randomBytes(32) };
    for (let i = 0; i < 120; i++) {
      const res = await fx.get(fx.owner, '/changes', thief);
      expect(res.status).toBe(401);
      expect(res.json.error.code).toBe('invalid_signature');
    }
    const limited = await fx.get(fx.owner, '/changes', thief);
    expect(limited.status).toBe(429);
    expect(limited.json.error.code).toBe('rate_limited');
    expect(limited.headers.get('Retry-After')).toBe('50');

    // The refused budget is per device: another device's refusals still answer with their real error.
    expect((await fx.get(laptop, '/changes', thief)).status).toBe(401);

    // The device itself still has its whole budget: genesis and the enrollment used 2 of 120.
    for (let i = 0; i < 118; i++) expect((await fx.get(fx.owner, '/changes')).status).toBe(200);
    expect((await fx.get(fx.owner, '/changes')).status).toBe(429);

    // Both windows reset together.
    vi.setSystemTime(Date.now() + 50_000);
    expect((await fx.get(fx.owner, '/changes', thief)).status).toBe(401);
    expect((await fx.get(fx.owner, '/changes')).status).toBe(200);
  });

  it('a device over its own budget is refused before authorization and charges nothing more', async () => {
    freezeIntoWindow();
    const fx = await createVault();
    for (let i = 0; i < 119; i++) expect((await fx.get(fx.owner, '/changes')).status).toBe(200);
    // Anyone presenting the token now gets 429 without a proof check, and the refused budget is untouched.
    expect((await fx.get(fx.owner, '/changes', { proofSecret: randomBytes(32) })).status).toBe(429);
    expect((await fx.get(fx.owner, '/changes')).status).toBe(429);
    expect(await rateCounters(fx.vaultId, 'refused')).toEqual([]);
  });

  it('a mutation without a valid Idempotency-Key is charged to the refused budget', async () => {
    freezeIntoWindow();
    const fx = await createVault();
    const v = { name: 'n', value: 'v' };
    for (let i = 0; i < 120; i++) expect((await fx.write(fx.owner, randomId(), 0, v, { idempotencyKey: 'k'.repeat(200) })).status).toBe(400);
    expect((await fx.write(fx.owner, randomId(), 0, v, { idempotencyKey: 'k'.repeat(200) })).status).toBe(429);
    expect((await fx.write(fx.owner, randomId(), 0, v)).status).toBe(200);
  });

  it('a device refused for its role spends its refused budget, not its authorized one', async () => {
    freezeIntoWindow();
    const fx = await createVault('shared');
    const reader = await fx.addDevice({ account: `acct-${randomId()}`, role: 'reader' });
    for (let i = 0; i < 120; i++) expect((await fx.get(reader, '/recovery')).status).toBe(403);
    expect((await fx.get(reader, '/recovery')).status).toBe(429);
    expect((await fx.get(reader, '/membership')).status).toBe(200);
  });

  it('a device that is not a member spends only its own refused budget', async () => {
    freezeIntoWindow();
    const fx = await createVault();
    const outsider = fx.newDevice({ account: `acct-${randomId()}` });
    for (let i = 0; i < 120; i++) expect((await fx.get(outsider, '/changes')).status).toBe(403);
    const limited = await fx.get(outsider, '/changes');
    expect(limited.status).toBe(429);
    expect(limited.json.error.code).toBe('rate_limited');
    const did = outsider.keys.record.device_id;
    expect((await rateCounters(fx.vaultId, 'refused')).filter((c) => c.subject === did).map((c) => c.count)).toEqual([121]);
    expect((await rateCounters(fx.vaultId, 'authorized')).filter((c) => c.subject === did)).toEqual([]);
  });

  it('prunes counters of earlier windows, so fresh device IDs never accumulate', async () => {
    freezeIntoWindow();
    const fx = await createVault();
    const counts = async () => ({
      refused: (await rateCounters(fx.vaultId, 'refused')).length,
      authorized: (await rateCounters(fx.vaultId, 'authorized')).length,
    });
    // Each outsider is refused at authorization and adds one refused counter in this window.
    for (let i = 0; i < 5; i++) expect((await fx.get(fx.newDevice({ account: `acct-${randomId()}` }), '/changes')).status).toBe(403);
    expect((await counts()).refused).toBe(5);

    // In the next window the first request of any device drops every counter of the old one.
    vi.setSystemTime(Date.now() + 60_000);
    expect((await fx.get(fx.newDevice({ account: `acct-${randomId()}` }), '/changes')).status).toBe(403);
    expect((await fx.get(fx.owner, '/changes')).status).toBe(200);
    expect(await counts()).toEqual({ refused: 1, authorized: 1 });
  });

  it('pruning leaves the current window counts of other devices alone', async () => {
    freezeIntoWindow();
    const fx = await createVault();
    const laptop = await fx.addDevice();
    for (let i = 0; i < 5; i++) expect((await fx.get(laptop, '/membership')).status).toBe(200);
    vi.setSystemTime(Date.now() + 60_000);
    // The owner's first request of the new window prunes the old counters, leaving only its own.
    expect((await fx.get(fx.owner, '/membership')).status).toBe(200);
    expect(await rateCounters(fx.vaultId, 'authorized')).toHaveLength(1);
    // A device that already spent budget in this window keeps it when another device prunes.
    for (let i = 0; i < 119; i++) expect((await fx.get(laptop, '/membership')).status).toBe(200);
    expect((await fx.get(fx.owner, '/membership')).status).toBe(200);
    expect((await fx.get(laptop, '/membership')).status).toBe(200);
    expect((await fx.get(laptop, '/membership')).status).toBe(429);
  });
});
