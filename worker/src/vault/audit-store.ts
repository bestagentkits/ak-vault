/**
 * Encrypted audit stream (spec §7), stored apart from the operational log. The
 * server cannot decrypt entries (the AAD binds seq, prev and key_epoch), so it
 * enforces the structure it can see: envelope shape, kid = the current key epoch, append-only continuity (`start_seq` and
 * `prev` must equal the stored head, else 409 so the client re-seals), unique
 * nonces, and audit checkpoints that are signed by the posting device, match the
 * stored chain hash, and never move backwards (`rollback`). Each entry also records
 * the authenticated device that appended it (server-attested, returned by GET as
 * `device_id`), so a reader can flag an entry that names another device or a machine
 * device's entry that is not a read event (spec §7, §7.1). A `machine` device may
 * append entries only, never a checkpoint, up to `machine_audit_entries_per_device`
 * over the vault's life (spec §9.4).
 *
 * POST body: {"start_seq":n, "prev":"<hash of entry n-1 or ''>", "entries":[envelope], "checkpoint"?: audit checkpoint}
 *
 * Pruning (spec §7, "Pruning"): only an `owner` device may prune, and only below its
 * own stored audit checkpoint at seq s, with a prune document it signed over that
 * checkpoint's seq and head and the stored hash of entry s - 1. The Worker then
 * deletes the entries below s and keeps `{checkpoint, prune}` as the stream base
 * that `GET /audit` serves. It never deletes audit entries on its own.
 *
 * POST /audit-prune body: {"prune": audit prune}
 */
import {
  assertUniqueNonces,
  auditEntryHash,
  cjson,
  epochTag,
  parseAuditCheckpoint,
  parseAuditPrune,
  parseEnvelope,
  parseJson,
  SIGN_CONTEXT,
  verifyAuditCheckpoint,
  verifyObject,
  type JsonObject,
  type MembershipState,
} from '@ak-vault/protocol';
import { ApiError, okResult, type ApiResult } from '../http/errors.js';
import { LIMITS } from '../limits.js';
import { queryInt, requireArray, requireInt, requireKeys } from './request-body.js';
import type { VaultRequest } from './vault-request.js';

function auditHead(sql: SqlStorage): { seq: number; head: string } | null {
  const row = sql.exec<{ seq: number; hash: string }>('SELECT seq, hash FROM audit_entries ORDER BY seq DESC LIMIT 1').toArray()[0];
  return row ? { seq: row.seq, head: row.hash } : null;
}

/** Seq of the first stored entry: the pruned base, or 0 when the stream was never pruned. */
function auditBaseSeq(sql: SqlStorage): number {
  return sql.exec<{ seq: number }>('SELECT seq FROM audit_base WHERE id = 1').toArray()[0]?.seq ?? 0;
}

function auditBase(sql: SqlStorage): { checkpoint: unknown; prune: unknown } | null {
  const row = sql.exec<{ checkpoint_json: string; prune_json: string }>('SELECT checkpoint_json, prune_json FROM audit_base WHERE id = 1').toArray()[0];
  return row ? { checkpoint: JSON.parse(row.checkpoint_json) as unknown, prune: JSON.parse(row.prune_json) as unknown } : null;
}

function storeAuditCheckpoint(sql: SqlStorage, state: MembershipState, did: string, raw: unknown): void {
  const cp = verifyAuditCheckpoint(raw, state);
  if (cp.author !== did) throw new ApiError('forbidden', { message: 'audit checkpoint author is not the authenticated device' });
  if (cp.seq < auditBaseSeq(sql)) throw new ApiError('bad_request', { message: 'audit checkpoint is below the pruned base' });
  const hash = sql.exec<{ hash: string }>('SELECT hash FROM audit_entries WHERE seq = ?', cp.seq).toArray()[0]?.hash;
  if (hash === undefined) throw new ApiError('bad_request', { message: 'audit checkpoint is ahead of the stored chain' });
  if (hash !== cp.head) throw new ApiError('rollback', { message: 'audit checkpoint forks from the stored chain' });
  const previous = sql.exec<{ checkpoint_json: string }>('SELECT checkpoint_json FROM audit_checkpoints WHERE author = ?', did).toArray()[0];
  if (previous) {
    const old = parseAuditCheckpoint(parseJson(previous.checkpoint_json));
    if (cp.seq < old.seq || (cp.seq === old.seq && cp.head !== old.head)) throw new ApiError('rollback');
  }
  sql.exec(
    'INSERT INTO audit_checkpoints (author, seq, checkpoint_json) VALUES (?, ?, ?) ON CONFLICT (author) DO UPDATE SET seq = excluded.seq, checkpoint_json = excluded.checkpoint_json',
    did,
    cp.seq,
    cjson(cp as unknown as JsonObject),
  );
}

export function appendAudit(sql: SqlStorage, state: MembershipState, did: string, body: JsonObject): ApiResult {
  requireKeys(body, ['start_seq', 'prev', 'entries'], ['checkpoint']);
  const startSeq = requireInt(body['start_seq']);
  const prev = body['prev'];
  const entries = requireArray(body['entries'], LIMITS.audit_batch_max).map((e, i) => parseEnvelope(e, `audit entry ${i}`));
  if (entries.length === 0 && body['checkpoint'] === undefined) throw new ApiError('bad_request');
  assertUniqueNonces(entries);
  // Entries are sealed under the audit key of the current epoch; a lagging device re-pulls and re-seals.
  const kid = epochTag(state.key_epoch);
  for (const entry of entries) if (entry.kid !== kid) throw new ApiError('bad_request', { message: 'audit entry is not sealed for the current key epoch' });
  for (const entry of entries) if (cjson(entry as unknown as JsonObject).length > LIMITS.envelope_max_bytes) throw new ApiError('quota_exceeded');

  const machine = state.devices.find((d) => d.device_id === did)?.kind !== 'human';
  if (machine && body['checkpoint'] !== undefined) throw new ApiError('forbidden', { message: 'a machine device may not sign audit checkpoints' });

  const head = auditHead(sql);
  if (startSeq !== (head ? head.seq + 1 : 0) || prev !== (head ? head.head : '')) throw new ApiError('conflict', { message: 'audit chain head moved' });
  // The cap bounds the entries stored at once: those below a pruned base no longer count.
  if (startSeq - auditBaseSeq(sql) + entries.length > LIMITS.audit_entries_per_vault) throw new ApiError('quota_exceeded', { status: 403 });
  if (machine) {
    // A lifetime quota: entries a prune deleted still count.
    const stored = sql.exec<{ n: number }>('SELECT COUNT(*) AS n FROM audit_entries WHERE device_id = ?', did).toArray()[0]?.n ?? 0;
    const pruned = sql.exec<{ n: number }>('SELECT n FROM audit_pruned_counts WHERE device_id = ?', did).toArray()[0]?.n ?? 0;
    const own = stored + pruned;
    if (own + entries.length > LIMITS.machine_audit_entries_per_device) throw new ApiError('quota_exceeded', { status: 403 });
  }
  entries.forEach((entry, i) => {
    if (sql.exec('SELECT 1 FROM audit_entries WHERE nonce = ?', entry.n).toArray().length > 0) throw new ApiError('bad_request', { message: 'reused audit nonce' });
    sql.exec('INSERT INTO audit_entries (seq, hash, nonce, entry_json, device_id) VALUES (?, ?, ?, ?, ?)', startSeq + i, auditEntryHash(entry), entry.n, cjson(entry as unknown as JsonObject), did);
  });
  if (body['checkpoint'] !== undefined) storeAuditCheckpoint(sql, state, did, body['checkpoint']);
  return okResult({ head: auditHead(sql) }, 201);
}

/**
 * Prune the stream below the caller's own stored audit checkpoint (spec §7, "Pruning").
 * Role and session kind are checked by authorization (a human `owner` device, never a
 * `browser` or `machine` session). Here: the prune is signed by the caller's current
 * device key, names exactly the caller's stored checkpoint (seq and head), its `prev`
 * is the stored hash of entry seq - 1, and it moves the base forward.
 */
export function pruneAudit(sql: SqlStorage, state: MembershipState, did: string, body: JsonObject): ApiResult {
  requireKeys(body, ['prune']);
  const prune = parseAuditPrune(body['prune']);
  if (prune.vault_id !== state.vault_id) throw new ApiError('bad_request', { message: 'audit prune belongs to another vault' });
  if (prune.author !== did) throw new ApiError('forbidden', { message: 'audit prune author is not the authenticated device' });
  const device = state.devices.find((d) => d.device_id === did);
  if (!device || device.role !== 'owner' || device.kind !== 'human') throw new ApiError('forbidden');
  verifyObject(SIGN_CONTEXT.auditPrune, prune, device.sign_pub);
  const own = sql.exec<{ checkpoint_json: string }>('SELECT checkpoint_json FROM audit_checkpoints WHERE author = ?', did).toArray()[0];
  if (!own) throw new ApiError('forbidden', { message: 'audit prune is not anchored on a stored checkpoint of its author' });
  const cp = parseAuditCheckpoint(parseJson(own.checkpoint_json));
  if (cp.seq !== prune.seq || cp.head !== prune.head) throw new ApiError('forbidden', { message: 'audit prune is not anchored on a stored checkpoint of its author' });
  if (prune.seq <= auditBaseSeq(sql)) throw new ApiError('bad_request', { message: 'audit prune is not above the current base' });
  const at = (seq: number) => sql.exec<{ hash: string }>('SELECT hash FROM audit_entries WHERE seq = ?', seq).toArray()[0]?.hash;
  if (at(prune.seq) !== prune.head) throw new ApiError('rollback', { message: 'audit prune forks from the stored chain' });
  if (at(prune.seq - 1) !== prune.prev) throw new ApiError('rollback', { message: 'audit prune prev forks from the stored chain' });
  sql.exec(
    `INSERT INTO audit_pruned_counts (device_id, n)
       SELECT device_id, COUNT(*) FROM audit_entries WHERE seq < ? AND device_id IS NOT NULL GROUP BY device_id
     ON CONFLICT (device_id) DO UPDATE SET n = n + excluded.n`,
    prune.seq,
  );
  sql.exec('DELETE FROM audit_entries WHERE seq < ?', prune.seq);
  sql.exec(
    'INSERT INTO audit_base (id, seq, checkpoint_json, prune_json) VALUES (1, ?, ?, ?) ON CONFLICT (id) DO UPDATE SET seq = excluded.seq, checkpoint_json = excluded.checkpoint_json, prune_json = excluded.prune_json',
    prune.seq,
    cjson(cp as unknown as JsonObject),
    cjson(prune as unknown as JsonObject),
  );
  return okResult({ base: auditBase(sql), head: auditHead(sql) }, 201);
}

export function readAudit(sql: SqlStorage, state: MembershipState, req: VaultRequest): ApiResult {
  const cursor = Math.max(queryInt(req.query, 'cursor', 0), auditBaseSeq(sql));
  const limit = Math.max(1, queryInt(req.query, 'limit', LIMITS.audit_page_max, LIMITS.audit_page_max));
  const rows = sql
    .exec<{ seq: number; entry_json: string; device_id: string | null }>('SELECT seq, entry_json, device_id FROM audit_entries WHERE seq >= ? ORDER BY seq LIMIT ?', cursor, limit + 1)
    .toArray();
  const page = rows.slice(0, limit);
  const current = new Set(state.devices.map((d) => d.device_id));
  // Checkpoints below the base point at deleted entries; readers ignore them (spec §7), so they are not served.
  const checkpoints = sql
    .exec<{ author: string; checkpoint_json: string }>('SELECT author, checkpoint_json FROM audit_checkpoints WHERE seq >= ? ORDER BY seq DESC, author', auditBaseSeq(sql))
    .toArray()
    .filter((r) => current.has(r.author))
    .map((r) => JSON.parse(r.checkpoint_json) as unknown);
  return okResult({
    // device_id: the device that appended the entry (server-attested); null before attestation existed.
    entries: page.map((r) => ({ seq: r.seq, entry: JSON.parse(r.entry_json) as unknown, device_id: r.device_id })),
    next_cursor: page.length > 0 ? page[page.length - 1]!.seq + 1 : cursor,
    has_more: rows.length > limit,
    head: auditHead(sql),
    // The pruned stream base ({checkpoint, prune}), or null: readers verify from it (spec §7).
    base: auditBase(sql),
    checkpoints,
  });
}
