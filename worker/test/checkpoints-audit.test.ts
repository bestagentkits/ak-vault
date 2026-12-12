/** Signed checkpoints (anti-rollback witness) and the encrypted audit stream (spec §6, §7). */
import {
  appendAuditEntry,
  auditAttestationFlags,
  auditEntryHash,
  parseAuditEvent,
  randomId,
  sha256b64,
  signAuditCheckpoint,
  signCheckpoint,
  verifyAuditChain,
  type AuditHead,
  type Envelope,
  type JsonObject,
} from '@ak-vault/protocol';
import { env } from 'cloudflare:workers';
import { runInDurableObject } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { LIMITS } from '../src/limits.js';
import { applyVaultSchema } from '../src/vault/vault-schema.js';
import type { TestDevice } from './helpers/api-client.js';
import { VaultFixture } from './helpers/vault-fixture.js';

function checkpoint(fx: VaultFixture, device: TestDevice, over: Partial<{ membership_seq: number; membership_head: string; log_seq: number; state_digest: string }> = {}) {
  return signCheckpoint(
    { vault_id: fx.vaultId, membership_seq: fx.state.seq, membership_head: fx.state.head, log_seq: 0, state_digest: sha256b64(new Uint8Array(1)), key_epoch: fx.keyEpoch, ts: Date.now(), author: device.keys.record.device_id, ...over },
    device.keys.signSecret,
  );
}

describe('checkpoints', () => {
  it('stores the latest checkpoint per device and refuses rollback, forks and future state', async () => {
    const fx = await VaultFixture.create();
    const laptop = await fx.addDevice();
    await fx.write(fx.owner, randomId(), 0, { name: 'A', value: 'b' });
    const cp1 = checkpoint(fx, fx.owner, { log_seq: 1 });
    expect((await fx.post(fx.owner, '/checkpoints', cp1)).status).toBe(201);
    expect((await fx.get(laptop, '/checkpoints')).json.checkpoints).toEqual([cp1]);

    const older = await fx.post(fx.owner, '/checkpoints', checkpoint(fx, fx.owner, { log_seq: 0 }));
    expect(older.json.error.code).toBe('rollback');
    const forked = await fx.post(fx.owner, '/checkpoints', checkpoint(fx, fx.owner, { log_seq: 1, state_digest: sha256b64(new Uint8Array(2)) }));
    expect(forked.json.error.code).toBe('rollback');
    const badHead = await fx.post(fx.owner, '/checkpoints', checkpoint(fx, fx.owner, { log_seq: 1, membership_head: sha256b64(new Uint8Array(3)) }));
    expect(badHead.json.error.code).toBe('rollback');
    expect((await fx.post(fx.owner, '/checkpoints', checkpoint(fx, fx.owner, { log_seq: 99 }))).status).toBe(400);
  });

  it('refuses a checkpoint signed by a different device than the caller or with a bad signature', async () => {
    const fx = await VaultFixture.create();
    const laptop = await fx.addDevice();
    expect((await fx.post(laptop, '/checkpoints', checkpoint(fx, fx.owner))).status).toBe(403);
    const cp = { ...checkpoint(fx, fx.owner), ts: 1 };
    expect((await fx.post(fx.owner, '/checkpoints', cp)).json.error.code).toBe('invalid_signature');
  });

  it('read-only devices (reader, machine) and read-scoped tokens cannot post checkpoints but can read them', async () => {
    const fx = await VaultFixture.create('shared');
    const machine = await fx.addDevice({ kind: 'machine' });
    const reader = await fx.addDevice({ account: `acct-${randomId()}`, role: 'reader' });
    expect((await fx.post(machine, '/checkpoints', checkpoint(fx, machine))).status).toBe(403);
    expect((await fx.post(reader, '/checkpoints', checkpoint(fx, reader))).status).toBe(403);
    expect((await fx.post(fx.owner, '/checkpoints', checkpoint(fx, fx.owner), { scope: 'vault:read' })).status).toBe(403);
    expect((await fx.post(fx.owner, '/checkpoints', checkpoint(fx, fx.owner))).status).toBe(201);
    expect((await fx.get(machine, '/checkpoints')).json.checkpoints).toHaveLength(1);
    expect((await fx.get(reader, '/checkpoints')).status).toBe(200);
  });
});

describe('audit stream', () => {
  function seal(fx: VaultFixture, head: AuditHead | null, n: number, keyEpoch = fx.keyEpoch): { entries: Envelope[]; head: AuditHead | null } {
    const entries: Envelope[] = [];
    for (let i = 0; i < n; i++) {
      const out = appendAuditEntry({ vk: fx.vk.get(keyEpoch)!, vaultId: fx.vaultId, keyEpoch, head, event: { op: 'item.read', i } });
      entries.push(out.entry);
      head = out.head;
    }
    return { entries, head };
  }
  const batch = (prevHead: AuditHead | null, entries: Envelope[]) => ({ start_seq: prevHead ? prevHead.seq + 1 : 0, prev: prevHead ? prevHead.head : '', entries: entries as unknown as JsonObject[] });

  it('appends in order, pages, and the client verifies the decrypted chain', async () => {
    const fx = await VaultFixture.create();
    const a = seal(fx, null, 3);
    expect((await fx.post(fx.owner, '/audit', batch(null, a.entries))).json.head).toEqual(a.head);
    const b = seal(fx, a.head, 2);
    expect((await fx.post(fx.owner, '/audit', batch(a.head, b.entries))).status).toBe(201);

    const p1 = await fx.get(fx.owner, '/audit?limit=3');
    expect(p1.json.has_more).toBe(true);
    const p2 = await fx.get(fx.owner, `/audit?cursor=${p1.json.next_cursor}`);
    const all = [...p1.json.entries, ...p2.json.entries].map((e: { entry: unknown }) => e.entry);
    const verified = verifyAuditChain(all, { vaultKeys: (e) => fx.vk.get(e), vaultId: fx.vaultId, keyEpoch: fx.keyEpoch });
    expect(verified.events).toHaveLength(5);
    expect(verified.head).toEqual(b.head);
  });

  it('refuses a stale head, a reused nonce, and a batch over the limit', async () => {
    const fx = await VaultFixture.create();
    const a = seal(fx, null, 2);
    await fx.post(fx.owner, '/audit', batch(null, a.entries));
    const stale = seal(fx, null, 1);
    expect((await fx.post(fx.owner, '/audit', batch(null, stale.entries))).status).toBe(409);
    const wrongPrev = { ...batch(a.head, seal(fx, a.head, 1).entries), prev: sha256b64(new Uint8Array(5)) };
    expect((await fx.post(fx.owner, '/audit', wrongPrev)).status).toBe(409);
    const reused = { ...seal(fx, a.head, 1).entries[0]!, n: a.entries[0]!.n };
    expect((await fx.post(fx.owner, '/audit', batch(a.head, [reused]))).status).toBe(400);
    expect((await fx.post(fx.owner, '/audit', batch(a.head, seal(fx, a.head, 101).entries))).json.error.code).toBe('quota_exceeded');
  });

  it('accepts audit checkpoints that match the chain and refuses forks and regressions', async () => {
    const fx = await VaultFixture.create();
    const laptop = await fx.addDevice();
    const a = seal(fx, null, 2);
    const sign = (seq: number, head: string, d: TestDevice = laptop) =>
      signAuditCheckpoint({ vault_id: fx.vaultId, seq, head, author: d.keys.record.device_id, ts: Date.now() }, d.keys.signSecret);
    expect((await fx.post(laptop, '/audit', { ...batch(null, a.entries), checkpoint: sign(1, a.head!.head) })).status).toBe(201);
    const forked = await fx.post(laptop, '/audit', { ...batch(a.head, []), checkpoint: sign(1, sha256b64(new Uint8Array(7))) });
    expect(forked.json.error.code).toBe('rollback');
    const behind = await fx.post(laptop, '/audit', { ...batch(a.head, []), checkpoint: sign(0, auditEntryHash(a.entries[0]!)) });
    expect(behind.json.error.code).toBe('rollback');
    expect((await fx.get(fx.owner, '/audit')).json.checkpoints).toHaveLength(1);
    expect((await fx.post(fx.owner, '/audit', { ...batch(a.head, []), checkpoint: sign(1, a.head!.head) })).status).toBe(403);
  });

  it('refuses entries not sealed for the current key epoch, and verifies a chain across a rekey', async () => {
    const fx = await VaultFixture.create();
    const laptop = await fx.addDevice();
    const a = seal(fx, null, 2);
    expect((await fx.post(fx.owner, '/audit', batch(null, a.entries))).status).toBe(201);
    expect((await fx.removeDevice(laptop)).status).toBe(201);
    expect((await fx.rekey()).status).toBe(201);
    const stale = await fx.post(fx.owner, '/audit', batch(a.head, seal(fx, a.head, 1, 1).entries));
    expect(stale.status).toBe(400);
    expect(stale.json.error.code).toBe('bad_request');
    const b = seal(fx, a.head, 2);
    expect((await fx.post(fx.owner, '/audit', batch(a.head, b.entries))).status).toBe(201);
    const all = (await fx.get(fx.owner, '/audit')).json.entries.map((e: { entry: unknown }) => e.entry);
    expect(verifyAuditChain(all, { vaultKeys: (e) => fx.vk.get(e), vaultId: fx.vaultId, keyEpoch: 2 }).events).toHaveLength(4);
    // A device holding only the new epoch still verifies the chain; older entries stay opaque.
    expect(verifyAuditChain(all, { vaultKeys: (e) => (e === 2 ? fx.vk.get(2) : undefined), vaultId: fx.vaultId, keyEpoch: 2 }).events.filter((e) => e.opaque)).toHaveLength(2);
    // Without the current epoch's key the chain is refused, never reported as all-opaque.
    expect(() => verifyAuditChain(all, { vaultKeys: (e) => (e === 1 ? fx.vk.get(1) : undefined), vaultId: fx.vaultId, keyEpoch: 2 })).toThrow(/required audit epoch/);
  });

  it('a human reader and read-scoped tokens cannot append, but can read the stream', async () => {
    const fx = await VaultFixture.create('shared');
    const machine = await fx.addDevice({ kind: 'machine' });
    const reader = await fx.addDevice({ account: `acct-${randomId()}`, role: 'reader' });
    const a = seal(fx, null, 1);
    const res = await fx.post(reader, '/audit', batch(null, a.entries));
    expect([res.status, res.json.error.code]).toEqual([403, 'forbidden']);
    for (const device of [fx.owner, machine]) expect((await fx.post(device, '/audit', batch(null, a.entries), { scope: 'vault:read' })).status).toBe(403);
    expect((await fx.post(fx.owner, '/audit', batch(null, a.entries))).status).toBe(201);
    expect((await fx.get(reader, '/audit')).json.entries).toHaveLength(1);
    expect((await fx.get(machine, '/audit')).status).toBe(200);
  });
});

describe('audit stream: machine appends and attestation', () => {
  function sealEvents(fx: VaultFixture, head: AuditHead | null, events: JsonObject[], keyEpoch = fx.keyEpoch): { entries: Envelope[]; head: AuditHead | null } {
    const entries: Envelope[] = [];
    for (const event of events) {
      const out = appendAuditEntry({ vk: fx.vk.get(keyEpoch)!, vaultId: fx.vaultId, keyEpoch, head, event });
      entries.push(out.entry);
      head = out.head;
    }
    return { entries, head };
  }
  const batch = (prevHead: AuditHead | null, entries: Envelope[]) => ({ start_seq: prevHead ? prevHead.seq + 1 : 0, prev: prevHead ? prevHead.head : '', entries: entries as unknown as JsonObject[] });
  const read = (d: TestDevice, itemId: string): JsonObject => ({ v: 1, type: 'secret_read', device_id: d.keys.record.device_id, ts: Date.now(), item_id: itemId, revision: 1 });

  it('a machine device appends its reads, and GET /audit attests the appending device of every entry', async () => {
    const fx = await VaultFixture.create('shared');
    const machine = await fx.addDevice({ kind: 'machine' });
    const itemId = randomId();
    const a = sealEvents(fx, null, [read(machine, itemId)]);
    expect((await fx.post(machine, '/audit', batch(null, a.entries))).status).toBe(201);
    // A machine entry that names the owner device is stored, attested to the machine; the reader flags it.
    const b = sealEvents(fx, a.head, [{ v: 1, type: 'item_put', device_id: fx.owner.keys.record.device_id, ts: Date.now(), item_id: itemId, revision: 2 }]);
    expect((await fx.post(machine, '/audit', batch(a.head, b.entries))).status).toBe(201);
    const c = sealEvents(fx, b.head, [read(fx.owner, itemId)]);
    expect((await fx.post(fx.owner, '/audit', batch(b.head, c.entries))).status).toBe(201);

    const page = (await fx.get(fx.owner, '/audit')).json;
    const machineId = machine.keys.record.device_id;
    expect(page.entries.map((e: { seq: number; device_id: string }) => [e.seq, e.device_id])).toEqual([
      [0, machineId],
      [1, machineId],
      [2, fx.owner.keys.record.device_id],
    ]);
    const verified = verifyAuditChain(page.entries.map((e: { entry: unknown }) => e.entry), { vaultKeys: (e) => fx.vk.get(e), vaultId: fx.vaultId, keyEpoch: fx.keyEpoch });
    const kinds = new Map(fx.state.devices.map((d) => [d.device_id, d.kind]));
    const flags = verified.events.map((e, i) => {
      if (e.opaque) throw new Error('entry not decrypted');
      const attested = page.entries[i].device_id as string;
      return auditAttestationFlags(parseAuditEvent(e.event), attested, kinds.get(attested) ?? null);
    });
    expect(flags).toEqual([[], ['device_id_mismatch', 'machine_non_read_event'], []]);
  });

  it('a machine device may not sign an audit checkpoint, alone or with entries', async () => {
    const fx = await VaultFixture.create('shared');
    const machine = await fx.addDevice({ kind: 'machine' });
    const a = sealEvents(fx, null, [read(machine, randomId())]);
    const sign = (seq: number, head: string) => signAuditCheckpoint({ vault_id: fx.vaultId, seq, head, author: machine.keys.record.device_id, ts: Date.now() }, machine.keys.signSecret);
    const withEntries = await fx.post(machine, '/audit', { ...batch(null, a.entries), checkpoint: sign(0, a.head!.head) });
    expect([withEntries.status, withEntries.json.error.code]).toEqual([403, 'forbidden']);
    expect((await fx.get(fx.owner, '/audit')).json.entries).toHaveLength(0);
    expect((await fx.post(machine, '/audit', batch(null, a.entries))).status).toBe(201);
    const alone = await fx.post(machine, '/audit', { ...batch(a.head, []), checkpoint: sign(0, a.head!.head) });
    expect([alone.status, alone.json.error.code]).toEqual([403, 'forbidden']);
    expect((await fx.get(fx.owner, '/audit')).json.checkpoints).toHaveLength(0);
  });

  it('a machine device appends only at the current key epoch', async () => {
    const fx = await VaultFixture.create('shared');
    const machine = await fx.addDevice({ kind: 'machine' });
    const laptop = await fx.addDevice();
    expect((await fx.removeDevice(laptop)).status).toBe(201);
    expect((await fx.rekey()).status).toBe(201);
    const stale = await fx.post(machine, '/audit', batch(null, sealEvents(fx, null, [read(machine, randomId())], fx.keyEpoch - 1).entries));
    expect([stale.status, stale.json.error.code]).toEqual([400, 'bad_request']);
    expect((await fx.post(machine, '/audit', batch(null, sealEvents(fx, null, [read(machine, randomId())]).entries))).status).toBe(201);
  });

  it('caps each machine device at machine_audit_entries_per_device; other devices keep appending', async () => {
    const fx = await VaultFixture.create('shared');
    const machine = await fx.addDevice({ kind: 'machine' });
    const other = await fx.addDevice({ kind: 'machine' });
    const quota = LIMITS.machine_audit_entries_per_device;
    expect(quota).toBe(LIMITS.audit_entries_per_vault / 100);
    let head: AuditHead | null = null;
    for (let done = 0; done < quota; done += LIMITS.audit_batch_max) {
      const n = Math.min(LIMITS.audit_batch_max, quota - done);
      const next = sealEvents(fx, head, Array.from({ length: n }, () => read(machine, randomId())));
      expect((await fx.post(machine, '/audit', batch(head, next.entries))).status).toBe(201);
      head = next.head;
    }
    const over = sealEvents(fx, head, [read(machine, randomId())]);
    const refused = await fx.post(machine, '/audit', batch(head, over.entries));
    expect([refused.status, refused.json.error.code]).toEqual([403, 'quota_exceeded']);
    expect((await fx.get(fx.owner, `/audit?cursor=${quota}`)).json.entries).toHaveLength(0);
    // Another machine device has its own quota, and a human writer is bounded by the vault total only.
    const next = sealEvents(fx, head, [read(other, randomId())]);
    expect((await fx.post(other, '/audit', batch(head, next.entries))).status).toBe(201);
    const human = sealEvents(fx, next.head, [read(fx.owner, randomId())]);
    expect((await fx.post(fx.owner, '/audit', batch(next.head, human.entries))).status).toBe(201);
  });

  it('adds the attested device column to an audit table created without it; older entries stay unattested', async () => {
    const fx = await VaultFixture.create();
    const a = sealEvents(fx, null, [read(fx.owner, randomId())]);
    expect((await fx.post(fx.owner, '/audit', batch(null, a.entries))).status).toBe(201);
    const names = await runInDurableObject(env.VAULT.get(env.VAULT.idFromName(fx.vaultId)), (_i: unknown, state: DurableObjectState) => {
      const sql = state.storage.sql;
      sql.exec('DROP INDEX audit_entries_device');
      sql.exec('ALTER TABLE audit_entries DROP COLUMN device_id');
      applyVaultSchema(sql);
      applyVaultSchema(sql);
      return sql.exec<{ name: string }>("SELECT name FROM pragma_table_info('audit_entries')").toArray().map((c) => c.name);
    });
    expect(names).toContain('device_id');
    const b = sealEvents(fx, a.head, [read(fx.owner, randomId())]);
    expect((await fx.post(fx.owner, '/audit', batch(a.head, b.entries))).status).toBe(201);
    const entries = (await fx.get(fx.owner, '/audit')).json.entries as { device_id: string | null }[];
    expect(entries.map((e) => e.device_id)).toEqual([null, fx.owner.keys.record.device_id]);
  });
});
