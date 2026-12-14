/**
 * Standalone issuer registry (spec §9.9, ADR 0008 D3): the one account a standalone
 * deployment serves, the bootstrap secrets already used (as domain-tagged hashes, never
 * the secret), and the device keys allowed to mint tokens. It lives in its own instance
 * of the revocation registry class, named after the deployment's audience
 * (`issuer:<VAULT_AUDIENCE>`), so it needs no new Durable Object binding or migration.
 *
 * Invariants, each checked inside one transaction:
 * - a key's enrolment ID is its device ID, and a device ID enrols at most once: a
 *   revoked key never comes back, by any path;
 * - a bootstrap secret is used at most once; a new one revokes every enrolment and
 *   enrols its key as the only human key, keeping the account's `sub`;
 * - only an enrolled, unrevoked human key may enrol or revoke a key;
 * - active keys are capped at `ISSUER_ACTIVE_KEYS_MAX`, stored keys at `ISSUER_KEYS_MAX`.
 * Results are plain objects with a stable code; nothing here sees a secret or a token.
 */
import { randomId } from '@ak-vault/protocol';

export const ISSUER_ACTIVE_KEYS_MAX = 64;
export const ISSUER_KEYS_MAX = 1024;

export type IssuerKind = 'human' | 'machine';

export interface IssuerKeyRecord {
  did: string;
  sign_pub: string;
  kind: IssuerKind;
  sub: string;
}

export type IssuerOutcome<T> = { ok: true; value: T } | { ok: false; code: 'conflict' | 'forbidden' | 'not_found' | 'quota_exceeded' };

export function applyIssuerSchema(sql: SqlStorage): void {
  sql.exec(`
    CREATE TABLE IF NOT EXISTS issuer_account (id INTEGER PRIMARY KEY CHECK (id = 1), sub TEXT NOT NULL, created_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS issuer_bootstrap_secrets (secret_hash TEXT PRIMARY KEY, used_at INTEGER NOT NULL);
    CREATE TABLE IF NOT EXISTS issuer_keys (
      did TEXT PRIMARY KEY,
      sign_pub TEXT NOT NULL,
      kind TEXT NOT NULL CHECK (kind IN ('human', 'machine')),
      via TEXT NOT NULL CHECK (via IN ('bootstrap', 'enroll')),
      enrolled_by TEXT,
      created_at INTEGER NOT NULL,
      revoked_at INTEGER
    );
  `);
}

function account(sql: SqlStorage): string | null {
  return sql.exec<{ sub: string }>('SELECT sub FROM issuer_account WHERE id = 1').toArray()[0]?.sub ?? null;
}

function keyExists(sql: SqlStorage, did: string): boolean {
  return sql.exec('SELECT 1 FROM issuer_keys WHERE did = ?', did).toArray().length > 0;
}

function count(sql: SqlStorage, activeOnly: boolean): number {
  const q = activeOnly ? 'SELECT COUNT(*) AS n FROM issuer_keys WHERE revoked_at IS NULL' : 'SELECT COUNT(*) AS n FROM issuer_keys';
  return sql.exec<{ n: number }>(q).one().n;
}

/** The enrolled, unrevoked key with device ID `did`, or null. */
export function activeIssuerKey(sql: SqlStorage, did: string): IssuerKeyRecord | null {
  const sub = account(sql);
  if (sub === null) return null;
  const row = sql.exec<{ did: string; sign_pub: string; kind: IssuerKind }>('SELECT did, sign_pub, kind FROM issuer_keys WHERE did = ? AND revoked_at IS NULL', did).toArray()[0];
  return row ? { did: row.did, sign_pub: row.sign_pub, kind: row.kind, sub } : null;
}

function activeHuman(sql: SqlStorage, did: string): boolean {
  return activeIssuerKey(sql, did)?.kind === 'human';
}

export function bootstrapIssuer(sql: SqlStorage, args: { secretHash: string; did: string; signPub: string; nowMs: number }): IssuerOutcome<{ sub: string; reset: boolean }> {
  if (sql.exec('SELECT 1 FROM issuer_bootstrap_secrets WHERE secret_hash = ?', args.secretHash).toArray().length > 0) return { ok: false, code: 'conflict' };
  if (keyExists(sql, args.did)) return { ok: false, code: 'conflict' };
  if (count(sql, false) >= ISSUER_KEYS_MAX) return { ok: false, code: 'quota_exceeded' };
  let sub = account(sql);
  const reset = sub !== null;
  if (sub === null) {
    sub = randomId();
    sql.exec('INSERT INTO issuer_account (id, sub, created_at) VALUES (1, ?, ?)', sub, args.nowMs);
  } else {
    sql.exec('UPDATE issuer_keys SET revoked_at = ? WHERE revoked_at IS NULL', args.nowMs);
  }
  sql.exec("INSERT INTO issuer_keys (did, sign_pub, kind, via, enrolled_by, created_at, revoked_at) VALUES (?, ?, 'human', 'bootstrap', NULL, ?, NULL)", args.did, args.signPub, args.nowMs);
  sql.exec('INSERT INTO issuer_bootstrap_secrets (secret_hash, used_at) VALUES (?, ?)', args.secretHash, args.nowMs);
  return { ok: true, value: { sub, reset } };
}

export function enrollIssuerKey(sql: SqlStorage, args: { by: string; did: string; signPub: string; kind: IssuerKind; nowMs: number }): IssuerOutcome<{ sub: string }> {
  if (!activeHuman(sql, args.by)) return { ok: false, code: 'forbidden' };
  if (keyExists(sql, args.did)) return { ok: false, code: 'conflict' };
  if (count(sql, true) >= ISSUER_ACTIVE_KEYS_MAX || count(sql, false) >= ISSUER_KEYS_MAX) return { ok: false, code: 'quota_exceeded' };
  sql.exec("INSERT INTO issuer_keys (did, sign_pub, kind, via, enrolled_by, created_at, revoked_at) VALUES (?, ?, ?, 'enroll', ?, ?, NULL)", args.did, args.signPub, args.kind, args.by, args.nowMs);
  return { ok: true, value: { sub: account(sql)! } };
}

/** Revoke `did`. Revoking an already revoked key succeeds and changes nothing. */
export function revokeIssuerKey(sql: SqlStorage, args: { by: string; did: string; nowMs: number }): IssuerOutcome<{ revoked: boolean }> {
  if (!activeHuman(sql, args.by)) return { ok: false, code: 'forbidden' };
  if (!keyExists(sql, args.did)) return { ok: false, code: 'not_found' };
  const changed = sql.exec('UPDATE issuer_keys SET revoked_at = ? WHERE did = ? AND revoked_at IS NULL', args.nowMs, args.did).rowsWritten > 0;
  return { ok: true, value: { revoked: changed } };
}
