/** Handlers for genesis, membership append/read and wrap-set reads. */
import { parseMembershipEvent, verifyDeviceWraps, verifyRekeyWraps, type JsonObject, type MembershipEvent, type MembershipResumePoint, type MembershipState, type X25519Wrap } from '@ak-vault/protocol';
import { ApiError, okResult, type ApiResult } from '../http/errors.js';
import { LIMITS } from '../limits.js';
import { logHeadAt } from './change-log-heads.js';
import { currentLogSeq } from './changes-feed.js';
import type { MembershipStore } from './membership-store.js';
import { recordRecoveryRotate, storeRecoveryBundle } from './recovery-store.js';
import { queryInt, requireArray, requireKeys } from './request-body.js';
import { listWraps, storeWrapSet, wrapSet } from './wrap-store.js';
import type { VaultRequest } from './vault-request.js';

function membershipSummary(state: MembershipState) {
  return {
    seq: state.seq,
    head: state.head,
    key_epoch: state.key_epoch,
    rekey_required: state.rekey_required,
    needs_rotate: state.needs_rotate,
  };
}

/**
 * The wrap set an event must carry. Device-adding events (genesis, device_add,
 * member_add) and rekeys MUST carry the set their signed `wraps_digest` commits
 * to; every other event carries none.
 */
function verifyEventWraps(event: MembershipEvent, raw: unknown, next: MembershipState): X25519Wrap[] {
  switch (event.type) {
    case 'rekey':
      return verifyRekeyWraps(event, requireArray(raw ?? null, LIMITS.wraps_per_request), { state: next });
    case 'genesis':
    case 'device_add':
    case 'member_add':
      return verifyDeviceWraps(event, requireArray(raw ?? null, LIMITS.wraps_per_request));
    default:
      if (raw !== undefined) throw new ApiError('bad_request', { message: 'this event type carries no wraps' });
      return [];
  }
}

/**
 * A removal's or `role_set`'s signed `log_fence` must be the change-log head at
 * the moment the event lands: then every record the removed device got accepted,
 * or the account wrote under its old role, is at or below the fence, and every
 * later one is above it. A stale fence is `conflict` (pull the change log and
 * re-sign); a fence ahead of the log is `bad_request`. Its signed `log_head` must
 * equal the stored head at the fence (`bad_request`), so the signed head
 * describes the log every later reader is served.
 *
 * Chain verification accepts a legacy `role_set` without a fence (only before the
 * chain's first fenced one), so CLIs that predate role fences keep working during
 * the transition. With `refuseLegacyRoleSet` (the `VAULT_REFUSE_LEGACY_ROLE_SET`
 * setting) a new one is `bad_request`; stored ones keep verifying either way.
 */
function checkLogFence(sql: SqlStorage, event: MembershipEvent, refuseLegacyRoleSet: boolean): void {
  if (event.type !== 'device_remove' && event.type !== 'member_remove' && event.type !== 'role_set') return;
  // Only a role_set reaches this without a fence: chain verification requires one on removals.
  if (event.body['log_fence'] === undefined) {
    if (refuseLegacyRoleSet) throw new ApiError('bad_request', { message: 'a new role_set must carry log_fence and log_head' });
    return;
  }
  const fence = event.body['log_fence'] as number; // integer >= 0, checked by chain verification
  const head = currentLogSeq(sql);
  // `reason` lets a client tell these refusals apart without matching message text (spec §10).
  if (fence > head) throw new ApiError('bad_request', { message: 'log_fence is ahead of the change log', extra: { reason: 'log_fence_ahead' } });
  if (fence < head) throw new ApiError('conflict', { message: 'log_fence is behind the change log head' });
  if (event.body['log_head'] !== logHeadAt(sql, head)) {
    throw new ApiError('bad_request', { message: 'log_head does not match the change log', extra: { reason: 'log_head_mismatch' } });
  }
}

/**
 * An owner-authored device-adding event may not grow the vault past
 * `devices_per_vault`; a recovery enrollment may use one more device, which is
 * still within `wraps_per_request`, so a rekey of every device fits one request.
 */
function checkDeviceCount(event: MembershipEvent, next: MembershipState, recoveryEnrollment: boolean): void {
  if (event.type !== 'device_add' && event.type !== 'member_add') return;
  const max = LIMITS.devices_per_vault + (recoveryEnrollment ? 1 : 0);
  if (next.devices.length > max) throw new ApiError('quota_exceeded', { status: 403 });
}

/** `PUT /v1/vaults/:vid` with `{event: genesis, wraps: [...]}` (already verified by the guard). */
export function handleGenesis(sql: SqlStorage, store: MembershipStore, body: JsonObject, point: MembershipResumePoint): ApiResult {
  if (store.state() !== null) throw new ApiError('conflict', { message: 'vault already exists' });
  const genesis = point.state;
  const event = parseMembershipEvent(body['event']);
  const wraps = verifyEventWraps(event, body['wraps'], genesis);
  store.persist(event, point);
  storeWrapSet(sql, genesis.seq, wraps);
  return okResult({ membership: membershipSummary(genesis), wraps_stored: wraps.length }, 201);
}

/**
 * `POST /membership` with `{event, wraps?, bundle?}`. `point` is the verified chain
 * position including `event`. The event, its wrap set (checked against the signed
 * digest) and, for `recovery_rotate`, the resealed recovery bundle land in one
 * transaction, so the chain never trusts a recovery key the stored bundle lacks.
 */
export function handleMembershipPost(
  sql: SqlStorage,
  store: MembershipStore,
  vaultId: string,
  body: JsonObject,
  point: MembershipResumePoint,
  opts: { refuseLegacyRoleSet: boolean },
): ApiResult {
  const next = point.state;
  requireKeys(body, ['event'], ['wraps', 'bundle']);
  const event = parseMembershipEvent(body['event']);
  const rotating = event.type === 'recovery_rotate';
  if (rotating !== (body['bundle'] !== undefined)) throw new ApiError('bad_request', { message: 'recovery_rotate, and only it, carries the resealed bundle' });
  const wraps = verifyEventWraps(event, body['wraps'], next);
  checkLogFence(sql, event, opts.refuseLegacyRoleSet);
  const before = store.requireState();
  const recoveryEnrollment = event.type === 'device_add' && event.author === before.recovery_author;
  checkDeviceCount(event, next, recoveryEnrollment);
  const requiredRekey = event.type === 'rekey' && before.rekey_required;
  store.persist(event, point);
  storeWrapSet(sql, next.seq, wraps, requiredRekey || recoveryEnrollment);
  const bundleSeq = rotating ? storeRecoveryBundle(sql, vaultId, body['bundle']) : null;
  if (rotating) recordRecoveryRotate(sql, next.seq);
  return okResult({ membership: membershipSummary(next), wraps_stored: wraps.length, ...(bundleSeq !== null ? { bundle_seq: bundleSeq } : {}) }, 201);
}

/** `GET /membership?from=&limit=`: signed events for client-side replay plus the derived summary. */
export function handleMembershipGet(store: MembershipStore, req: VaultRequest): ApiResult {
  const state = store.requireState();
  const from = queryInt(req.query, 'from', 0);
  const limit = queryInt(req.query, 'limit', LIMITS.membership_page_max, LIMITS.membership_page_max);
  const events = store.page(from, Math.max(1, limit));
  return okResult({ events, has_more: from + events.length <= state.seq, membership: membershipSummary(state) });
}

/**
 * `GET /wraps?membership_seq=n`: the complete signed set of event n as uploaded
 * (404 when that event carries none). Otherwise `GET /wraps?key_epoch=&rcpt=`:
 * wraps of current devices, each with the `membership_seq` of its set.
 */
export function handleWrapsGet(sql: SqlStorage, state: MembershipState, req: VaultRequest): ApiResult {
  if (req.query['membership_seq'] !== undefined) {
    if (req.query['key_epoch'] !== undefined || req.query['rcpt'] !== undefined) throw new ApiError('bad_request');
    const seq = queryInt(req.query, 'membership_seq', 0);
    const wraps = seq <= state.seq ? wrapSet(sql, seq) : null;
    if (!wraps) throw new ApiError('not_found');
    return okResult({ membership_seq: seq, wraps });
  }
  const filter: { keyEpoch?: number; rcpt?: string } = {};
  if (req.query['key_epoch'] !== undefined) filter.keyEpoch = queryInt(req.query, 'key_epoch', 0);
  if (req.query['rcpt'] !== undefined) filter.rcpt = req.query['rcpt'];
  return okResult({ wraps: listWraps(sql, state, filter), key_epoch: state.key_epoch });
}

export { membershipSummary };
