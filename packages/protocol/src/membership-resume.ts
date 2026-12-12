/**
 * Resumable membership chain verification (spec §4, "Resuming verification").
 *
 * An implementation optimisation, never a different rule set: resuming from the
 * resume point of a verified prefix and verifying the new events MUST give the same
 * state, or the same error code, as replaying the whole chain from genesis. Only
 * the new events' signatures are checked, so an append costs the same whatever the
 * chain's length. A resume point carries no signature of its own: it is only as
 * trustworthy as the storage the verifier kept it in, so a verifier resumes only from
 * a point it derived itself, never from one a server or a peer supplied.
 */
import { parseLogPosition } from './change-log.js';
import { fail } from './errors.js';
import { replayMembershipChain, verifyNextEvent, type ChainTail } from './membership-log.js';
import { ReplayState } from './membership-rules.js';
import {
  DEVICE_KINDS,
  MAX_ACCOUNT_LENGTH,
  ROLES,
  VAULT_KINDS,
  parseDevice,
  type DeviceRecord,
  type DeviceRemoval,
  type MembershipState,
  type RoleChange,
  type VerifyChainOptions,
} from './membership-types.js';
import { deviceIdFromSignPub } from './signing.js';
import { asArray, asB64, asBool, asEnum, asId, asIdList, asInt, asObject, asString, exactKeys } from './validate.js';

/**
 * The derived state of a verified chain plus the two facts later events depend on
 * that {@link MembershipState} does not list.
 */
export interface MembershipResumePoint {
  state: MembershipState;
  /** Every recovery author ID the chain has trusted (genesis and each `recovery_rotate`), sorted. */
  recovery_authors: string[];
  /** Whether the chain holds a fenced `role_set` (a legacy one after it is refused). */
  fenced_role_set: boolean;
}

/** Options for {@link resumeMembershipChain}: a witnessed checkpoint needs the full chain. */
export type ResumeChainOptions = Omit<VerifyChainOptions, 'witnessedCheckpoint'>;

/** Upper bound on every list in a resume point; the event cap keeps real ones far below it. */
const MAX_LIST = 1_000_000;

const STATE_KEYS = [
  'vault_id', 'vault_kind', 'owner_account', 'trust_anchor', 'recovery_sign_pub', 'recovery_author', 'seq', 'head', 'membership_epoch', 'key_epoch',
  'rekey_required', 'needs_rotate', 'wraps_digest', 'members', 'devices', 'removed_device_ids', 'removals', 'role_changes',
] as const;

/** Strictly ascending in JavaScript string order (UTF-16 code units), so also unique. */
function requireAscending(keys: readonly string[], what: string): void {
  for (let i = 1; i < keys.length; i++) if (!(keys[i - 1]! < keys[i]!)) fail('bad_request', `${what} must be sorted and unique`);
}

function requireNonDecreasing(values: readonly number[], what: string): void {
  for (let i = 1; i < values.length; i++) if (values[i - 1]! > values[i]!) fail('bad_request', `${what} must be in chain order`);
}

function parseRemoval(value: unknown, what: string, seq: number, keyEpoch: number): DeviceRemoval {
  const obj = asObject(value, what);
  exactKeys(obj, ['device_id', 'sign_pub', 'removed_seq', 'key_epoch', 'log_fence', 'log_head', 'role', 'kind'], what);
  const deviceId = asId(obj['device_id'], `${what}.device_id`);
  const signPub = asB64(obj['sign_pub'], `${what}.sign_pub`, 32);
  if (deviceIdFromSignPub(signPub) !== deviceId) fail('bad_request', `${what}.device_id does not match sign_pub`);
  const fence = parseLogPosition(obj['log_fence'], obj['log_head'], `${what}.log_fence`, `${what}.log_head`);
  return {
    device_id: deviceId,
    sign_pub: signPub,
    removed_seq: asInt(obj['removed_seq'], `${what}.removed_seq`, 1, seq),
    key_epoch: asInt(obj['key_epoch'], `${what}.key_epoch`, 1, keyEpoch),
    log_fence: fence.log_seq,
    log_head: fence.log_head,
    role: asEnum(obj['role'], ROLES, `${what}.role`),
    kind: asEnum(obj['kind'], DEVICE_KINDS, `${what}.kind`),
  };
}

function parseRoleChange(value: unknown, what: string, seq: number): RoleChange {
  const obj = asObject(value, what);
  exactKeys(obj, ['device_id', 'changed_seq', 'prev_role', 'role', 'log_fence', 'log_head'], what);
  const legacy = obj['log_fence'] === null && obj['log_head'] === null;
  const fence = legacy ? null : parseLogPosition(obj['log_fence'], obj['log_head'], `${what}.log_fence`, `${what}.log_head`);
  return {
    device_id: asId(obj['device_id'], `${what}.device_id`),
    changed_seq: asInt(obj['changed_seq'], `${what}.changed_seq`, 1, seq),
    prev_role: asEnum(obj['prev_role'], ROLES, `${what}.prev_role`),
    role: asEnum(obj['role'], ROLES, `${what}.role`),
    log_fence: fence?.log_seq ?? null,
    log_head: fence?.log_head ?? null,
  };
}

function parseState(value: unknown): MembershipState {
  const what = 'resume point state';
  const obj = asObject(value, what);
  exactKeys(obj, STATE_KEYS, what);
  const seq = asInt(obj['seq'], `${what}.seq`);
  if (asInt(obj['membership_epoch'], `${what}.membership_epoch`) !== seq) fail('bad_request', `${what}.membership_epoch must equal seq`);
  const keyEpoch = asInt(obj['key_epoch'], `${what}.key_epoch`, 1);
  const recoverySignPub = asB64(obj['recovery_sign_pub'], `${what}.recovery_sign_pub`, 32);
  const recoveryAuthor = asId(obj['recovery_author'], `${what}.recovery_author`);
  if (deviceIdFromSignPub(recoverySignPub) !== recoveryAuthor) fail('bad_request', `${what}.recovery_author does not match recovery_sign_pub`);
  const wrapsDigest = obj['wraps_digest'] === null ? null : asB64(obj['wraps_digest'], `${what}.wraps_digest`, 32);
  const needsRotate = asIdList(obj['needs_rotate'], `${what}.needs_rotate`, MAX_LIST);
  requireAscending(needsRotate, `${what}.needs_rotate`);

  const members = asArray(obj['members'], `${what}.members`, MAX_LIST).map((m, i) => {
    const o = asObject(m, `${what}.members[${i}]`);
    exactKeys(o, ['account', 'role'], `${what}.members[${i}]`);
    return { account: asString(o['account'], `${what}.members[${i}].account`, MAX_ACCOUNT_LENGTH, 1), role: asEnum(o['role'], ROLES, `${what}.members[${i}].role`) };
  });
  requireAscending(members.map((m) => m.account), `${what}.members`);
  const roleOf = new Map(members.map((m) => [m.account, m.role]));

  const devices: DeviceRecord[] = asArray(obj['devices'], `${what}.devices`, MAX_LIST).map((d, i) => parseDevice(d, `${what}.devices[${i}]`));
  requireAscending(devices.map((d) => d.device_id), `${what}.devices`);
  for (const d of devices) if (roleOf.get(d.account) !== d.role) fail('bad_request', `${what}: a device's role must equal its member account's role`);

  const removed = asIdList(obj['removed_device_ids'], `${what}.removed_device_ids`, MAX_LIST);
  requireAscending(removed, `${what}.removed_device_ids`);
  const current = new Set(devices.map((d) => d.device_id));
  if (removed.some((id) => current.has(id))) fail('bad_request', `${what}: a removed device is still a current device`);

  const removals = asArray(obj['removals'], `${what}.removals`, MAX_LIST).map((r, i) => parseRemoval(r, `${what}.removals[${i}]`, seq, keyEpoch));
  requireNonDecreasing(removals.map((r) => r.removed_seq), `${what}.removals`);
  const roleChanges = asArray(obj['role_changes'], `${what}.role_changes`, MAX_LIST).map((c, i) => parseRoleChange(c, `${what}.role_changes[${i}]`, seq));
  requireNonDecreasing(roleChanges.map((c) => c.changed_seq), `${what}.role_changes`);

  return {
    vault_id: asId(obj['vault_id'], `${what}.vault_id`),
    vault_kind: asEnum(obj['vault_kind'], VAULT_KINDS, `${what}.vault_kind`),
    owner_account: asString(obj['owner_account'], `${what}.owner_account`, MAX_ACCOUNT_LENGTH, 1),
    trust_anchor: asB64(obj['trust_anchor'], `${what}.trust_anchor`, 32),
    recovery_sign_pub: recoverySignPub,
    recovery_author: recoveryAuthor,
    seq,
    head: asB64(obj['head'], `${what}.head`, 32),
    membership_epoch: seq,
    key_epoch: keyEpoch,
    rekey_required: asBool(obj['rekey_required'], `${what}.rekey_required`),
    needs_rotate: needsRotate,
    wraps_digest: wrapsDigest,
    members,
    devices,
    removed_device_ids: removed,
    removals,
    role_changes: roleChanges,
  };
}

/**
 * Structurally validate a stored resume point and bind it to `head`, the hash of
 * the last event of the chain it claims to describe (the caller's own record of
 * that chain). Any malformed field, a list out of canonical order, an internal
 * inconsistency, or `state.head !== head` is `bad_request`. Passing this check does
 * not prove the point is the honest result of a replay: see the module comment.
 */
export function parseMembershipResumePoint(value: unknown, head: string): MembershipResumePoint {
  const obj = asObject(value, 'resume point');
  exactKeys(obj, ['state', 'recovery_authors', 'fenced_role_set'], 'resume point');
  const state = parseState(obj['state']);
  const recoveryAuthors = asIdList(obj['recovery_authors'], 'resume point recovery_authors', MAX_LIST);
  requireAscending(recoveryAuthors, 'resume point recovery_authors');
  if (!recoveryAuthors.includes(state.recovery_author)) fail('bad_request', 'resume point recovery_authors must include the current recovery author');
  const fencedRoleSet = asBool(obj['fenced_role_set'], 'resume point fenced_role_set');
  if (!fencedRoleSet && state.role_changes.some((c) => c.log_fence !== null)) fail('bad_request', 'resume point fenced_role_set contradicts role_changes');
  if (state.head !== asB64(head, 'resume head', 32)) fail('bad_request', 'resume point does not match the chain head');
  return { state, recovery_authors: recoveryAuthors, fenced_role_set: fencedRoleSet };
}

function pointOf(tail: ChainTail): MembershipResumePoint {
  return {
    state: tail.replay.snapshot(tail.vaultId, tail.seq, tail.head),
    recovery_authors: [...tail.replay.recoveryAuthors].sort(),
    fenced_role_set: tail.replay.fencedRoleSet,
  };
}

/** {@link verifyMembershipChain} that also returns the resume point of the verified chain. */
export function verifyMembershipChainForResume(events: readonly unknown[], opts: VerifyChainOptions = {}): MembershipResumePoint {
  return pointOf(replayMembershipChain(events, opts).tail);
}

/**
 * Verify `events`, the events after seq `point.state.seq`, from a resume point the
 * caller derived itself and stored, and return the new resume point. `head` is the
 * caller's own hash of its last stored event. The result equals
 * `verifyMembershipChainForResume(prefix ++ events, opts)` for the prefix the point
 * was derived from, and every event-level rejection has the code full replay gives.
 * An empty `events` returns the validated point.
 *
 * Rejects (code): an invalid point or a point not at `head` (bad_request, see
 * {@link parseMembershipResumePoint}); `opts.vaultId` other than the point's vault
 * (bad_request); `opts.trustedAnchor` other than the point's anchor (forbidden);
 * then each event exactly as {@link verifyMembershipChain} would.
 */
export function resumeMembershipChain(point: unknown, head: string, events: readonly unknown[], opts: ResumeChainOptions = {}): MembershipResumePoint {
  const start = parseMembershipResumePoint(point, head);
  const list = asArray(events, 'membership events', MAX_LIST);
  const state = start.state;
  if (opts.vaultId !== undefined && opts.vaultId !== state.vault_id) fail('bad_request', 'membership chain belongs to another vault');
  if (opts.trustedAnchor !== undefined && opts.trustedAnchor !== state.trust_anchor) fail('forbidden', 'genesis author is not the trusted anchor');
  const tail: ChainTail = { replay: ReplayState.fromSnapshot(state, start.recovery_authors, start.fenced_role_set), vaultId: state.vault_id, seq: state.seq, head: state.head };
  for (let i = 0; i < list.length; i++) verifyNextEvent(tail, list[i], `membership event ${state.seq + 1 + i}`);
  return pointOf(tail);
}
