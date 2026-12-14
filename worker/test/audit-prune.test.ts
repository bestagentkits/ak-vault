/** Owner prune of the encrypted audit stream below its own stored checkpoint (spec §7, "Pruning"). */
import {
  appendAuditEntry,
  randomBytes,
  auditEntryHash,
  randomId,
  sha256b64,
  signAuditCheckpoint,
  signAuditPrune,
  verifyAuditBase,
  verifyAuditChain,
  type AuditHead,
  type Envelope,
  type JsonObject,
} from '@ak-vault/protocol';
import { env } from 'cloudflare:workers';
import { runInDurableObject } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { LIMITS } from '../src/limits.js';
import type { TestDevice } from './helpers/api-client.js';
import { VaultFixture } from './helpers/vault-fixture.js';

type Chain = { entries: Envelope[]; head: AuditHead | null; hashes: string[] };

function seal(fx: VaultFixture, head: AuditHead | null, events: JsonObject[]): Chain {
  const entries: Envelope[] = [];
  for (const event of events) {
    const out = appendAuditEntry({ vk: fx.vk.get(fx.keyEpoch)!, vaultId: fx.vaultId, keyEpoch: fx.keyEpoch, head, event });
    entries.push(out.entry);
    head = out.head;
  }
  return { entries, head, hashes: entries.map((e) => auditEntryHash(e)) };
}

const batch = (prevHead: AuditHead | null, entries: Envelope[], extra: JsonObject = {}) => ({
  start_seq: prevHead ? prevHead.seq + 1 : 0,
  prev: prevHead ? prevHead.head : '',
  entries: entries as unknown as JsonObject[],
  ...extra,
});
const read = (d: TestDevice): JsonObject => ({ v: 1, type: 'secret_read', device_id: d.keys.record.device_id, ts: Date.now(), item_id: randomId(), revision: 1 });
const reads = (d: TestDevice, n: number) => Array.from({ length: n }, () => read(d));
const checkpointOf = (fx: VaultFixture, d: TestDevice, seq: number, head: string) =>
  signAuditCheckpoint({ vault_id: fx.vaultId, seq, head, author: d.keys.record.device_id, ts: Date.now() }, d.keys.signSecret);
const pruneOf = (fx: VaultFixture, d: TestDevice, seq: number, head: string, prev: string) =>
  signAuditPrune({ vault_id: fx.vaultId, seq, head, prev, author: d.keys.record.device_id, ts: Date.now() }, d.keys.signSecret);

/** Five entries, with `d`'s audit checkpoint over entry `at` stored by the Worker. */
async function streamWithCheckpoint(fx: VaultFixture, d: TestDevice, at = 3): Promise<Chain> {
  const chain = seal(fx, null, reads(fx.owner, 5));
  expect((await fx.post(fx.owner, '/audit', batch(null, chain.entries))).status).toBe(201);
  const cp = checkpointOf(fx, d, at, chain.hashes[at]!);
  expect((await fx.post(d, '/audit', batch(chain.head, [], { checkpoint: cp as unknown as JsonObject }))).status).toBe(201);
  return chain;
}

describe('audit prune: owner, anchored on its own checkpoint', () => {
  it('deletes entries below the checkpoint, serves the base, and readers verify from it', async () => {
    const fx = await VaultFixture.create();
    const chain = await streamWithCheckpoint(fx, fx.owner);
    const prune = pruneOf(fx, fx.owner, 3, chain.hashes[3]!, chain.hashes[2]!);
    const res = await fx.post(fx.owner, '/audit-prune', { prune });
    expect(res.status).toBe(201);
    expect(res.json.base.prune).toEqual(prune);
    expect(res.json.head).toEqual(chain.head);

    const page = (await fx.get(fx.owner, '/audit')).json;
    expect(page.entries.map((e: { seq: number }) => e.seq)).toEqual([3, 4]);
    expect(page.base).toEqual(res.json.base);
    // A cursor below the base starts at the base.
    expect((await fx.get(fx.owner, '/audit?cursor=0&limit=1')).json.entries[0].seq).toBe(3);

    const base = verifyAuditBase(page.base, fx.state);
    const verified = verifyAuditChain(
      page.entries.map((e: { entry: unknown }) => e.entry),
      { vaultKeys: (e) => fx.vk.get(e), vaultId: fx.vaultId, keyEpoch: fx.keyEpoch, base, witnessed: { seq: 1, head: chain.hashes[1]! } },
    );
    expect(verified.events.map((e) => e.seq)).toEqual([3, 4]);
    expect(verified.head).toEqual(chain.head);

    // The chain keeps growing from its head; a checkpoint below the base is refused.
    const more = seal(fx, chain.head, reads(fx.owner, 1));
    expect((await fx.post(fx.owner, '/audit', batch(chain.head, more.entries))).status).toBe(201);
    const below = checkpointOf(fx, fx.owner, 2, chain.hashes[2]!);
    const refused = await fx.post(fx.owner, '/audit', batch(more.head, [], { checkpoint: below as unknown as JsonObject }));
    expect(refused.status).toBe(400);
    // The same prune again does not move the base forward.
    expect((await fx.post(fx.owner, '/audit-prune', { prune }, { idempotencyKey: null })).status).toBe(400);
  });

  it('serves only the stored checkpoints at or above the base', async () => {
    const fx = await VaultFixture.create();
    const laptop = await fx.addDevice();
    const chain = await streamWithCheckpoint(fx, fx.owner);
    const low = checkpointOf(fx, laptop, 1, chain.hashes[1]!);
    expect((await fx.post(laptop, '/audit', batch(chain.head, [], { checkpoint: low as unknown as JsonObject }))).status).toBe(201);
    expect((await fx.get(fx.owner, '/audit')).json.checkpoints).toHaveLength(2);
    const prune = pruneOf(fx, fx.owner, 3, chain.hashes[3]!, chain.hashes[2]!);
    expect((await fx.post(fx.owner, '/audit-prune', { prune })).status).toBe(201);
    const served = (await fx.get(fx.owner, '/audit')).json.checkpoints as { author: string; seq: number }[];
    expect(served.map((c) => [c.author, c.seq])).toEqual([[fx.owner.keys.record.device_id, 3]]);
  });

  it('accepts an API-key device session of an owner device', async () => {
    const fx = await VaultFixture.create();
    const chain = await streamWithCheckpoint(fx, fx.owner, 1);
    const res = await fx.post(fx.owner, '/audit-prune', { prune: pruneOf(fx, fx.owner, 1, chain.hashes[1]!, chain.hashes[0]!) }, { sessionKind: 'api_key_device' });
    expect(res.status).toBe(201);
  });

  it('refuses editors, readers, machine devices and read-scoped tokens', async () => {
    const fx = await VaultFixture.create('shared');
    const editor = await fx.addDevice({ account: `acct-${randomId()}`, role: 'editor' });
    const reader = await fx.addDevice({ account: `acct-${randomId()}`, role: 'reader' });
    const machine = await fx.addDevice({ kind: 'machine' });
    const chain = await streamWithCheckpoint(fx, editor);
    const prune = (d: TestDevice) => ({ prune: pruneOf(fx, d, 3, chain.hashes[3]!, chain.hashes[2]!) });
    for (const d of [editor, reader, machine]) {
      const res = await fx.post(d, '/audit-prune', prune(d));
      expect([res.status, res.json.error.code]).toEqual([403, 'forbidden']);
    }
    expect((await fx.post(fx.owner, '/audit-prune', prune(fx.owner), { scope: 'vault:read' })).status).toBe(403);
    expect((await fx.get(fx.owner, '/audit')).json.entries).toHaveLength(5);
  });

  it('refuses browser and machine sessions of an owner device', async () => {
    const fx = await VaultFixture.create();
    const chain = await streamWithCheckpoint(fx, fx.owner);
    const body = { prune: pruneOf(fx, fx.owner, 3, chain.hashes[3]!, chain.hashes[2]!) };
    for (const sessionKind of ['browser', 'machine']) {
      const res = await fx.post(fx.owner, '/audit-prune', body, { sessionKind });
      expect([res.status, res.json.error.code]).toEqual([403, 'forbidden']);
    }
    expect((await fx.get(fx.owner, '/audit')).json.base).toBeNull();
  });

  it('refuses browser and machine sessions before checking their proof', async () => {
    const fx = await VaultFixture.create();
    const chain = await streamWithCheckpoint(fx, fx.owner);
    const body = { prune: pruneOf(fx, fx.owner, 3, chain.hashes[3]!, chain.hashes[2]!) };
    // A proof signed with a key that is not the device's: verifying it would fail with 401.
    const badProof = { proofSecret: randomBytes(32) };
    for (const sessionKind of ['browser', 'machine']) {
      const res = await fx.post(fx.owner, '/audit-prune', body, { sessionKind, ...badProof });
      expect([res.status, res.json.error.code]).toEqual([403, 'forbidden']);
    }
    // The same bad proof from an allowed session reaches the proof check.
    expect((await fx.post(fx.owner, '/audit-prune', body, badProof)).status).toBe(401);
    expect((await fx.get(fx.owner, '/audit')).json.base).toBeNull();
  });

  it('refuses a prune not anchored on the caller own stored checkpoint', async () => {
    const fx = await VaultFixture.create();
    const laptop = await fx.addDevice();
    const chain = await streamWithCheckpoint(fx, fx.owner);
    const h = chain.hashes;
    // The laptop (an owner device too) has stored no checkpoint.
    const none = await fx.post(laptop, '/audit-prune', { prune: pruneOf(fx, laptop, 3, h[3]!, h[2]!) });
    expect([none.status, none.json.error.code]).toEqual([403, 'forbidden']);
    // Another device's prune, even of the owner's own checkpoint.
    const other = await fx.post(laptop, '/audit-prune', { prune: pruneOf(fx, fx.owner, 3, h[3]!, h[2]!) });
    expect([other.status, other.json.error.code]).toEqual([403, 'forbidden']);
    // A seq or head other than the stored checkpoint's.
    const seq = await fx.post(fx.owner, '/audit-prune', { prune: pruneOf(fx, fx.owner, 4, h[4]!, h[3]!) });
    expect([seq.status, seq.json.error.code]).toEqual([403, 'forbidden']);
    const head = await fx.post(fx.owner, '/audit-prune', { prune: pruneOf(fx, fx.owner, 3, h[4]!, h[2]!) });
    expect([head.status, head.json.error.code]).toEqual([403, 'forbidden']);
    // A prev that is not the stored hash of entry seq - 1.
    const prev = await fx.post(fx.owner, '/audit-prune', { prune: pruneOf(fx, fx.owner, 3, h[3]!, sha256b64(new Uint8Array(9))) });
    expect([prev.status, prev.json.error.code]).toEqual([409, 'rollback']);
    // A bad signature, an unknown field, and a prune at seq 0.
    const signed = pruneOf(fx, fx.owner, 3, h[3]!, h[2]!);
    const badSig = await fx.post(fx.owner, '/audit-prune', { prune: { ...signed, ts: signed.ts + 1 } });
    expect(badSig.json.error.code).toBe('invalid_signature');
    expect((await fx.post(fx.owner, '/audit-prune', { prune: signed, extra: 1 })).status).toBe(400);
    expect((await fx.post(fx.owner, '/audit-prune', { prune: { ...signed, seq: 0 } })).status).toBe(400);
    // A prune signed for another vault.
    const elsewhere = signAuditPrune({ vault_id: randomId(), seq: 3, head: h[3]!, prev: h[2]!, author: fx.owner.keys.record.device_id, ts: Date.now() }, fx.owner.keys.signSecret);
    const vault = await fx.post(fx.owner, '/audit-prune', { prune: elsewhere });
    expect([vault.status, vault.json.error.code]).toEqual([400, 'bad_request']);
    expect((await fx.get(fx.owner, '/audit')).json.entries).toHaveLength(5);
  });
});

describe('audit prune: quotas', () => {
  it('counts the vault cap from the base: a pruned stream appends again', async () => {
    const fx = await VaultFixture.create();
    const chain = seal(fx, null, reads(fx.owner, 2));
    expect((await fx.post(fx.owner, '/audit', batch(null, chain.entries))).status).toBe(201);
    // Stand in for a full stream: the head sits at the cap's last seq.
    const last = LIMITS.audit_entries_per_vault - 1;
    const fakeHead = sha256b64(new Uint8Array(11));
    await runInDurableObject(env.VAULT.get(env.VAULT.idFromName(fx.vaultId)), (_i: unknown, state: DurableObjectState) => {
      state.storage.sql.exec('INSERT INTO audit_entries (seq, hash, nonce, entry_json, device_id) VALUES (?, ?, ?, ?, NULL)', last, fakeHead, randomId(), '{}');
    });
    const head = { seq: last, head: fakeHead };
    const next = seal(fx, head, reads(fx.owner, 1));
    const full = await fx.post(fx.owner, '/audit', batch(head, next.entries));
    expect([full.status, full.json.error.code]).toEqual([403, 'quota_exceeded']);

    const cp = checkpointOf(fx, fx.owner, 1, chain.hashes[1]!);
    expect((await fx.post(fx.owner, '/audit', batch(head, [], { checkpoint: cp as unknown as JsonObject }))).status).toBe(201);
    expect((await fx.post(fx.owner, '/audit-prune', { prune: pruneOf(fx, fx.owner, 1, chain.hashes[1]!, chain.hashes[0]!) })).status).toBe(201);
    expect((await fx.post(fx.owner, '/audit', batch(head, next.entries))).status).toBe(201);
  });

  it('keeps the machine quota a lifetime quota: pruned entries still count', async () => {
    const fx = await VaultFixture.create('shared');
    const machine = await fx.addDevice({ kind: 'machine' });
    const quota = LIMITS.machine_audit_entries_per_device;
    let head: AuditHead | null = null;
    for (let done = 0; done < quota; done += LIMITS.audit_batch_max) {
      const next = seal(fx, head, reads(machine, Math.min(LIMITS.audit_batch_max, quota - done)));
      expect((await fx.post(machine, '/audit', batch(head, next.entries))).status).toBe(201);
      head = next.head;
    }
    const prev = head!;
    const own = seal(fx, prev, reads(fx.owner, 1));
    const cp = checkpointOf(fx, fx.owner, own.head!.seq, own.head!.head);
    expect((await fx.post(fx.owner, '/audit', batch(prev, own.entries, { checkpoint: cp as unknown as JsonObject }))).status).toBe(201);
    expect((await fx.post(fx.owner, '/audit-prune', { prune: pruneOf(fx, fx.owner, own.head!.seq, own.head!.head, prev.head) })).status).toBe(201);
    expect((await fx.get(fx.owner, '/audit')).json.entries).toHaveLength(1);
    const over = seal(fx, own.head, reads(machine, 1));
    const refused = await fx.post(machine, '/audit', batch(own.head, over.entries));
    expect([refused.status, refused.json.error.code]).toEqual([403, 'quota_exceeded']);
  });
});
