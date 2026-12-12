/**
 * Membership appends resume verification from the stored state instead of
 * replaying the chain (spec §4, "Resuming verification"): an append reads no
 * stored event and verifies one signature whatever the chain's length, and its
 * result equals a full replay. Missing or mismatched resume facts fall back to a
 * full replay; a rejected event is refused without one.
 */
import { env } from 'cloudflare:workers';
import { evictDurableObject, runInDurableObject } from 'cloudflare:test';
import { b64encode, randomBytes, verifyMembershipChain, verifyMembershipChainForResume, type MembershipEvent } from '@ak-vault/protocol';
import { describe, expect, it, vi } from 'vitest';
import { MembershipStore } from '../src/vault/membership-store.js';
import { replayStateFor } from '../src/vault/request-replay-state.js';
import { VaultFixture } from './helpers/vault-fixture.js';

const stubFor = (vaultId: string) => env.VAULT.get(env.VAULT.idFromName(vaultId));

interface Inside {
  sql: SqlStorage;
  membership: MembershipStore;
}

/** Run `fn` inside the vault's Durable Object with a spy counting full-chain reads. */
function inside<T>(fx: VaultFixture, fn: (o: Inside & { chainReads: () => number }) => T): Promise<T> {
  return runInDurableObject(stubFor(fx.vaultId), (instance: unknown) => {
    const o = instance as Inside;
    const spy = vi.spyOn(o.membership, 'chain');
    try {
      return fn({ ...o, chainReads: () => spy.mock.calls.length });
    } finally {
      spy.mockRestore();
    }
  });
}

/** A vault with `rekeys` rekeys after genesis (chain length rekeys + 1). */
async function vaultOfLength(rekeys: number): Promise<VaultFixture> {
  const fx = await VaultFixture.create();
  for (let i = 0; i < rekeys; i++) expect((await fx.rekey()).status).toBe(201);
  return fx;
}

/** Stop the vault object cleanly (its proof replay state saved), so the next request starts a new one. */
async function cleanRestart(fx: VaultFixture): Promise<void> {
  await inside(fx, ({ sql }) => replayStateFor(sql, Date.now()).flush(Date.now()));
  await evictDurableObject(stubFor(fx.vaultId));
}

/** The `membership_resume_fallback` lines written while `run` executes, parsed. */
async function fallbackLogs(run: () => Promise<void>): Promise<unknown[]> {
  const spy = vi.spyOn(console, 'log');
  try {
    await run();
    return spy.mock.calls
      .map((args) => String(args[0]))
      .filter((line) => line.includes('membership_resume_fallback'))
      .map((line) => JSON.parse(line) as unknown);
  } finally {
    spy.mockRestore();
  }
}

const resumeFacts = (sql: SqlStorage) => sql.exec<{ v: string }>("SELECT v FROM meta WHERE k = 'membership_resume'").toArray()[0]?.v;

describe('resumable membership verification', () => {
  it.each([2, 40])('a chain of %i rekeys: the append reads no stored event and equals full replay', async (rekeys) => {
    const fx = await vaultOfLength(rekeys);
    const { event } = fx.rekeyEvent();
    await inside(fx, ({ membership, chainReads }) => {
      const point = membership.verifyAppend(event);
      expect(chainReads()).toBe(0);
      expect(point).toEqual(verifyMembershipChainForResume([...fx.events, event]));
    });
    expect((await fx.rekey()).status).toBe(201);
    expect(fx.state.seq).toBe(rekeys + 1);
  });

  it('stores resume facts bound to the stored state at every append', async () => {
    const fx = await vaultOfLength(1);
    await inside(fx, ({ sql, membership }) => {
      const facts = JSON.parse(resumeFacts(sql)!);
      const state = membership.requireState();
      expect(state).toEqual(verifyMembershipChain(fx.events));
      expect(facts).toEqual({ seq: state.seq, head: state.head, recovery_authors: [fx.recoveryAuthorId()], fenced_role_set: false });
    });
  });

  it('falls back to a full replay when the resume facts are missing, then stores them again', async () => {
    const fx = await vaultOfLength(3);
    await inside(fx, ({ sql, membership, chainReads }) => {
      sql.exec("DELETE FROM meta WHERE k = 'membership_resume'");
      membership.invalidate();
      const { event } = fx.rekeyEvent();
      expect(membership.verifyAppend(event)).toEqual(verifyMembershipChainForResume([...fx.events, event]));
      expect(chainReads()).toBe(1);
    });
    expect((await fx.rekey()).status).toBe(201);
    const { event } = fx.rekeyEvent();
    await inside(fx, ({ sql, membership, chainReads }) => {
      expect(JSON.parse(resumeFacts(sql)!).seq).toBe(fx.state.seq);
      membership.verifyAppend(event);
      expect(chainReads()).toBe(0);
    });
  });

  it.each([
    ['facts for another head', (sql: SqlStorage) => sql.exec("UPDATE meta SET v = json_set(v, '$.head', ?) WHERE k = 'membership_resume'", b64encode(randomBytes(32)))],
    ['facts for an older seq', (sql: SqlStorage) => sql.exec("UPDATE meta SET v = json_set(v, '$.seq', json_extract(v, '$.seq') - 1) WHERE k = 'membership_resume'")],
    ['malformed facts', (sql: SqlStorage) => sql.exec("UPDATE meta SET v = 'not json' WHERE k = 'membership_resume'")],
    ['facts that contradict the state', (sql: SqlStorage) => sql.exec("UPDATE meta SET v = json_set(v, '$.recovery_authors', json('[]')) WHERE k = 'membership_resume'")],
    ['a state that is not at the last stored event', (sql: SqlStorage) => sql.exec("UPDATE membership_events SET hash = ? WHERE seq = (SELECT MAX(seq) FROM membership_events)", b64encode(randomBytes(32)))],
  ])('falls back to a full replay on %s', async (_name, tamper) => {
    const fx = await vaultOfLength(2);
    const { event } = fx.rekeyEvent();
    await inside(fx, ({ sql, membership, chainReads }) => {
      tamper(sql);
      membership.invalidate();
      expect(membership.verifyAppend(event)).toEqual(verifyMembershipChainForResume([...fx.events, event]));
      expect(chainReads()).toBe(1);
    });
  });

  it('refuses a rejected event on the resume path without replaying the chain', async () => {
    const fx = await vaultOfLength(2);
    const { event } = fx.rekeyEvent();
    const forged: MembershipEvent = { ...event, sig: b64encode(randomBytes(64)) };
    await inside(fx, ({ membership, chainReads }) => {
      expect(() => membership.verifyAppend(forged)).toThrow(expect.objectContaining({ code: 'invalid_signature' }));
      expect(chainReads()).toBe(0);
    });
    const stale = fx.events[1]!;
    await inside(fx, ({ membership, chainReads }) => {
      expect(() => membership.verifyAppend(stale)).toThrow(expect.objectContaining({ code: 'bad_request' }));
      expect(chainReads()).toBe(0);
    });
    expect((await fx.append(forged)).json.error.code).toBe('invalid_signature');
  });

  it('backfills missing resume facts once at object start, so refused appends never replay the chain', async () => {
    const fx = await vaultOfLength(3);
    await inside(fx, ({ sql, membership }) => {
      sql.exec("DELETE FROM meta WHERE k = 'membership_resume'");
      membership.invalidate();
    });
    await cleanRestart(fx);
    const { event } = fx.rekeyEvent();
    const forged: MembershipEvent = { ...event, sig: b64encode(randomBytes(64)) };
    const chainSpy = vi.spyOn(MembershipStore.prototype, 'chain');
    let logs: unknown[];
    try {
      logs = await fallbackLogs(async () => {
        expect((await fx.append(forged)).json.error.code).toBe('invalid_signature');
        expect((await fx.append(forged)).json.error.code).toBe('invalid_signature');
      });
      expect(chainSpy.mock.calls.length).toBe(1);
    } finally {
      chainSpy.mockRestore();
    }
    expect(logs).toEqual([{ code: 'membership_resume_fallback', reason: 'missing' }]);
    await inside(fx, ({ sql, membership }) => {
      const state = membership.requireState();
      expect(state).toEqual(verifyMembershipChain(fx.events));
      expect(JSON.parse(resumeFacts(sql)!)).toEqual({ seq: state.seq, head: state.head, recovery_authors: [fx.recoveryAuthorId()], fenced_role_set: false });
    });
    expect((await fx.rekey()).status).toBe(201);
  });

  it('replays nothing at object start when the resume facts are current', async () => {
    const fx = await vaultOfLength(2);
    await cleanRestart(fx);
    const chainSpy = vi.spyOn(MembershipStore.prototype, 'chain');
    try {
      const logs = await fallbackLogs(async () => {
        expect((await fx.rekey()).status).toBe(201);
      });
      expect(logs).toEqual([]);
      expect(chainSpy.mock.calls.length).toBe(0);
    } finally {
      chainSpy.mockRestore();
    }
  });

  it.each([
    ['missing', (sql: SqlStorage) => sql.exec("DELETE FROM meta WHERE k = 'membership_resume'")],
    ['stale', (sql: SqlStorage) => sql.exec("UPDATE meta SET v = json_set(v, '$.seq', json_extract(v, '$.seq') - 1) WHERE k = 'membership_resume'")],
    ['invalid', (sql: SqlStorage) => sql.exec("UPDATE meta SET v = 'not json' WHERE k = 'membership_resume'")],
  ])('logs a fallback with reason %s and no data', async (reason, tamper) => {
    const fx = await vaultOfLength(1);
    const { event } = fx.rekeyEvent();
    const logs = await fallbackLogs(() =>
      inside(fx, ({ sql, membership }) => {
        tamper(sql);
        membership.invalidate();
        membership.verifyAppend(event);
      }),
    );
    expect(logs).toEqual([{ code: 'membership_resume_fallback', reason }]);
  });
});
