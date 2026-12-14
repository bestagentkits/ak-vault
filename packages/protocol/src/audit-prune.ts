/**
 * Owner-authorized audit prune (spec §7, "Pruning"). An `owner`-role human device
 * signs a prune document with `akv1/audit-prune`:
 *
 *   {v:1, vault_id, seq, head, prev, author, ts, sig}
 *
 * naming its own stored audit checkpoint at `seq` (`head` = hash of entry `seq`) and
 * the hash `prev` of entry `seq - 1`. The Worker then deletes the entries below
 * `seq` and serves the pair `{checkpoint, prune}` as the stream base; readers verify
 * the chain from entry `seq` instead of entry 0 (`verifyAuditChain` option `base`).
 */
import type { VerifiedAuditBase } from './audit.js';
import { parseAuditCheckpoint, type AuditCheckpoint } from './audit.js';
import { fail } from './errors.js';
import type { MembershipState } from './membership-types.js';
import { SIGN_CONTEXT, signObject, verifyObject } from './signing.js';
import { asB64, asId, asInt, asObject, checkVersion, exactKeys } from './validate.js';

export interface AuditPrune {
  v: 1;
  vault_id: string;
  seq: number;
  head: string;
  prev: string;
  author: string;
  ts: number;
  sig: string;
}

/** The stream base the Worker serves after a prune: the pruner's checkpoint and its signed prune. */
export interface AuditBase {
  checkpoint: AuditCheckpoint;
  prune: AuditPrune;
}

export function signAuditPrune(fields: Omit<AuditPrune, 'v' | 'sig'>, secretKey: Uint8Array): AuditPrune {
  return signObject(SIGN_CONTEXT.auditPrune, { v: 1 as const, ...fields }, secretKey);
}

/** Structural parse of an untrusted prune document. `seq` is at least 1: a prune at 0 removes nothing. */
export function parseAuditPrune(value: unknown, what = 'audit prune'): AuditPrune {
  const obj = asObject(value, what);
  checkVersion(obj, what);
  exactKeys(obj, ['v', 'vault_id', 'seq', 'head', 'prev', 'author', 'ts', 'sig'], what);
  return {
    v: 1,
    vault_id: asId(obj['vault_id'], `${what}.vault_id`),
    seq: asInt(obj['seq'], `${what}.seq`, 1),
    head: asB64(obj['head'], `${what}.head`, 32),
    prev: asB64(obj['prev'], `${what}.prev`, 32),
    author: asId(obj['author'], `${what}.author`),
    ts: asInt(obj['ts'], `${what}.ts`),
    sig: asB64(obj['sig'], `${what}.sig`, 64),
  };
}

/**
 * The signing key of a prune author and the highest key epoch its base may sit at
 * (null: no bound). A current human `owner` device has no bound. A removed device
 * counts only if its latest removal records it as a human `owner`, and only for a
 * base at or below the key epoch it held when removed, so a removed device's key can
 * never hide history written after the rekey that follows its removal. Entries
 * appended between the removal and that rekey are at its epoch and stay within
 * reach. Anything else is `forbidden`.
 */
function pruneAuthority(state: MembershipState, author: string): { sign_pub: string; max_key_epoch: number | null } {
  const current = state.devices.find((d) => d.device_id === author);
  if (current) {
    if (current.role !== 'owner' || current.kind !== 'human') fail('forbidden', 'audit prune author is not an owner device');
    return { sign_pub: current.sign_pub, max_key_epoch: null };
  }
  const removal = [...state.removals].reverse().find((r) => r.device_id === author);
  if (!removal) fail('forbidden', 'audit prune author is not a device of the vault');
  if (removal.role !== 'owner' || removal.kind !== 'human') fail('forbidden', 'audit prune author was not an owner device');
  return { sign_pub: removal.sign_pub, max_key_epoch: removal.key_epoch };
}

/**
 * Verify a served stream base `{checkpoint, prune}` against the reader's verified
 * membership state. Both documents MUST be for this vault, signed by the same
 * device, and name the same `seq` and `head`; the author MUST be an owner device
 * (`pruneAuthority`). Rejects (code): another vault, a prune that does not match its
 * checkpoint (bad_request); a non-owner author, or a prune not anchored on the
 * author's own checkpoint (forbidden); a bad signature (invalid_signature).
 */
export function verifyAuditBase(value: unknown, state: MembershipState): VerifiedAuditBase {
  const obj = asObject(value, 'audit base');
  exactKeys(obj, ['checkpoint', 'prune'], 'audit base');
  const cp = parseAuditCheckpoint(obj['checkpoint'], 'audit base checkpoint');
  const prune = parseAuditPrune(obj['prune'], 'audit base prune');
  if (cp.vault_id !== state.vault_id || prune.vault_id !== state.vault_id) fail('bad_request', 'audit base belongs to another vault');
  if (prune.author !== cp.author) fail('forbidden', 'audit prune is not anchored on its own author checkpoint');
  if (prune.seq !== cp.seq || prune.head !== cp.head) fail('bad_request', 'audit prune does not match its checkpoint');
  const authority = pruneAuthority(state, prune.author);
  verifyObject(SIGN_CONTEXT.auditCheckpoint, cp, authority.sign_pub);
  verifyObject(SIGN_CONTEXT.auditPrune, prune, authority.sign_pub);
  return { seq: prune.seq, head: prune.head, prev: prune.prev, author: prune.author, max_key_epoch: authority.max_key_epoch };
}
