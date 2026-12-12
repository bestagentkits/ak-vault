/**
 * Owner-signed seal-key documents (spec §3.6, §9.6). The server cannot check
 * `seal_pub` against a vault key it never holds; it runs `verifySealKeyDoc`
 * steps 1–5 against its stored, anchor-pinned chain, requires the current key
 * epoch and the calling device as author, and keeps one document per epoch
 * (an older `membership_seq` for the same epoch is `409 conflict`).
 *
 * The stored chain is never replayed in full: a document signed at the head is
 * checked against the cached, verified state (one signature), and one signed
 * below it against a replay of the stored prefix up to its `membership_seq`.
 * That replay costs O(`membership_seq`) event signatures and runs before the
 * document's own signature is checked (spec §3.6 order), so a forged document
 * one below the head still costs close to a full replay. Only an authenticated
 * human owner device (`sealkey.put` authorization), within its rate budget,
 * reaches this path; threat model D2 records the cost.
 */
import {
  checkSealKeyDocReplace,
  cjson,
  parseJson,
  parseSealKeyDoc,
  verifySealKeyDocAgainstState,
  type JsonObject,
  type MembershipState,
  type SealKeyDoc,
} from '@ak-vault/protocol';
import { ApiError, okResult, type ApiResult } from '../http/errors.js';
import type { MembershipStore } from './membership-store.js';
import { requireKeys } from './request-body.js';

function storedDoc(sql: SqlStorage, keyEpoch: number): SealKeyDoc | null {
  const row = sql.exec<{ doc: string }>('SELECT doc FROM seal_keys WHERE key_epoch = ?', keyEpoch).toArray()[0];
  return row ? parseSealKeyDoc(parseJson(row.doc)) : null;
}

/** The document for the vault's current key epoch, or null. */
export function currentSealKey(sql: SqlStorage, state: MembershipState): SealKeyDoc | null {
  return storedDoc(sql, state.key_epoch);
}

/** `GET /seal-key`. */
export function getSealKey(sql: SqlStorage, state: MembershipState): ApiResult {
  const doc = currentSealKey(sql, state);
  if (!doc) throw new ApiError('not_found');
  return okResult({ seal_key: doc });
}

/** `PUT /seal-key` by an owner device (authorized by the caller). Caller holds the transaction. */
export function putSealKey(sql: SqlStorage, membership: MembershipStore, did: string, body: JsonObject): ApiResult {
  requireKeys(body, ['seal_key']);
  const state = membership.verifiedHead();
  const doc = verifySealKeyDocAgainstState(body['seal_key'], state, (seq) => membership.stateAt(seq), { vaultId: state.vault_id });
  if (doc.key_epoch !== state.key_epoch) throw new ApiError('bad_request', { message: 'seal-key document is not for the current key epoch' });
  if (doc.author !== did) throw new ApiError('forbidden', { message: 'seal-key document author is not the authenticated device' });
  checkSealKeyDocReplace(storedDoc(sql, doc.key_epoch), doc);
  sql.exec(
    'INSERT INTO seal_keys (key_epoch, doc, membership_seq) VALUES (?, ?, ?) ON CONFLICT (key_epoch) DO UPDATE SET doc = excluded.doc, membership_seq = excluded.membership_seq',
    doc.key_epoch,
    cjson(doc as unknown as JsonObject),
    doc.membership_seq,
  );
  return okResult({ key_epoch: doc.key_epoch, membership_seq: doc.membership_seq });
}
