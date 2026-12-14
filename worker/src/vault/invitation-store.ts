/**
 * Member invitations held beside the chain (spec §3.15, §9.10, ADR 0003 D4). The Worker keeps
 * per vault the owner-signed invitations and cancellations, and per invitation the joins:
 * the join commitment with the account, device ID and `sign_pub` it attested, then the
 * owner's offer, the joiner's reveal and the owner's `invite_accept`. All of it is public
 * key material, IDs, timestamps and one 64-byte label; the invite secret is never stored
 * (only its `secret_hash`, inside the signed invitation). None of it adds a member: that
 * is still only an owner-signed `member_add` (§4).
 *
 * Worker states are availability state, not the reader's derived state (§3.15): `open`;
 * `accepted` once the chain holds the device record its `invite_accept` binds; `cancelled`
 * by a verified cancellation of scope `invitation`; `expired` at `exp`; `void` once its
 * inviter is no longer a current human owner device with the key it signed with. A join
 * expires `invite_join_ttl_s` after its commit unless its `invite_accept` is stored, and a
 * join never ends or uses up its invitation. When an invitation closes every join but the
 * accepted one is deleted; the invitation, its cancellations and the accepted join are
 * purged `invitation_retention_s` later.
 */
import {
  SIGN_CONTEXT,
  cjson,
  inviteCommit,
  inviteJoinerRecordHash,
  parseInviteAccept,
  parseInviteJoin,
  parseInviteOffer,
  parseInviteReveal,
  sasDigest,
  verifyInvitation,
  verifyInviteCancel,
  verifyObject,
  type DeviceRecord,
  type InviteReveal,
  type JsonObject,
  type MembershipState,
} from '@ak-vault/protocol';
import { ApiError, okResult, type ApiResult } from '../http/errors.js';
import { INVITATION_LIMITS as L } from '../limits.js';
import { requireKeys } from './request-body.js';
import type { VaultRequest } from './vault-request.js';

export type InvitationWorkerState = 'open' | 'accepted' | 'cancelled' | 'expired' | 'void';

export type InvitationRow = {
  invite_id: string;
  inviter: string;
  inviter_sign_pub: string;
  role: string;
  secret_hash: string;
  invitation: string;
  cancellations: string;
  state: InvitationWorkerState;
  max_attempt: number;
  created_at: number;
  expires_at: number;
  closed_at: number | null;
};

export type JoinRow = {
  invite_id: string;
  join_commit: string;
  account: string;
  device_id: string;
  sign_pub: string;
  created_at: number;
  expires_at: number | null;
  offer: string | null;
  reveal: string | null;
  accept: string | null;
  joiner_record_hash: string | null;
};

/** The lookups the invitee gate makes; a vault that does not exist answers them with null. */
export interface InviteLookup {
  invitation(inviteId: string): { row: InvitationRow; status: InvitationWorkerState } | null;
  join(inviteId: string, commit: string): JoinRow | null;
}

/** The lookups of a vault that does not exist: the same calls, no storage touched. */
export const MISSING_VAULT_LOOKUP: InviteLookup = { invitation: () => null, join: () => null };

/** Read-only lookups against a vault's storage at `nowMs` (no sweep: the gate writes nothing). */
export function sqlInviteLookup(sql: SqlStorage, state: MembershipState, nowMs: number): InviteLookup {
  return {
    invitation: (inviteId) => {
      const row = invitationRow(sql, inviteId);
      return row ? { row, status: liveStatus(sql, row, state, nowMs) } : null;
    },
    join: (inviteId, commit) => liveJoin(sql, inviteId, commit, nowMs),
  };
}

function invitationRow(sql: SqlStorage, inviteId: string): InvitationRow | null {
  return sql.exec<InvitationRow>('SELECT * FROM invitations WHERE invite_id = ?', inviteId).toArray()[0] ?? null;
}

function liveJoin(sql: SqlStorage, inviteId: string, commit: string, nowMs: number): JoinRow | null {
  const row = sql.exec<JoinRow>('SELECT * FROM invite_joins WHERE invite_id = ? AND join_commit = ?', inviteId, commit).toArray()[0];
  return row && (row.expires_at === null || row.expires_at > nowMs) ? row : null;
}

/** Whether the chain added the device record an accepted join binds (it may have been removed since). */
function joinerAdded(state: MembershipState, join: JoinRow): boolean {
  if (join.accept === null || join.joiner_record_hash === null) return false;
  if (state.removed_device_ids.includes(join.device_id)) return true;
  const device = state.devices.find((d) => d.device_id === join.device_id);
  return !!device && inviteJoinerRecordHash(device) === join.joiner_record_hash;
}

function inviterCurrent(state: MembershipState, row: InvitationRow): boolean {
  const d = state.devices.find((x) => x.device_id === row.inviter);
  return !!d && d.kind === 'human' && d.role === 'owner' && d.sign_pub === row.inviter_sign_pub && row.inviter !== state.recovery_author;
}

/** The state an open row has now: acceptance first, then expiry, then a void inviter. */
function liveStatus(sql: SqlStorage, row: InvitationRow, state: MembershipState, nowMs: number): InvitationWorkerState {
  if (row.state !== 'open') return row.state;
  const accepted = sql.exec<JoinRow>('SELECT * FROM invite_joins WHERE invite_id = ? AND accept IS NOT NULL', row.invite_id).toArray();
  if (accepted.some((j) => joinerAdded(state, j))) return 'accepted';
  if (nowMs >= row.expires_at) return 'expired';
  if (!inviterCurrent(state, row)) return 'void';
  return 'open';
}

function close(sql: SqlStorage, inviteId: string, next: InvitationWorkerState, nowMs: number): void {
  sql.exec("UPDATE invitations SET state = ?, closed_at = ? WHERE invite_id = ? AND state = 'open'", next, nowMs, inviteId);
  if (next === 'accepted') sql.exec('DELETE FROM invite_joins WHERE invite_id = ? AND accept IS NULL', inviteId);
  else sql.exec('DELETE FROM invite_joins WHERE invite_id = ?', inviteId);
}

/**
 * Close lapsed invitations, drop expired joins and purge closed rows past retention. Caller
 * holds the transaction. Runs on every invitation request and from the vault alarm at
 * `nextInvitationPurgeAt`.
 */
export function sweepInvitations(sql: SqlStorage, state: MembershipState, nowMs: number): void {
  sweep(sql, state, nowMs);
}

/**
 * The earliest time the sweep has work: an open invitation's `exp`, an unaccepted join's
 * expiry, or a closed invitation's end of retention. Null when there are no invitations.
 */
export function nextInvitationPurgeAt(sql: SqlStorage): number | null {
  const row = sql
    .exec<{ t: number | null }>(
      `SELECT MIN(t) AS t FROM (
         SELECT expires_at AS t FROM invitations WHERE state = 'open'
         UNION ALL SELECT closed_at + ? FROM invitations WHERE state != 'open'
         UNION ALL SELECT expires_at FROM invite_joins WHERE accept IS NULL AND expires_at IS NOT NULL)`,
      L.invitation_retention_s * 1000,
    )
    .one();
  return row.t ?? null;
}

function sweep(sql: SqlStorage, state: MembershipState, nowMs: number): void {
  for (const row of sql.exec<InvitationRow>("SELECT * FROM invitations WHERE state = 'open'").toArray()) {
    const next = liveStatus(sql, row, state, nowMs);
    if (next !== 'open') close(sql, row.invite_id, next, nowMs);
  }
  sql.exec('DELETE FROM invite_joins WHERE accept IS NULL AND expires_at <= ?', nowMs);
  sql.exec("DELETE FROM invitations WHERE state != 'open' AND closed_at <= ?", nowMs - L.invitation_retention_s * 1000);
  sql.exec('DELETE FROM invite_joins WHERE invite_id NOT IN (SELECT invite_id FROM invitations)');
}

/** One invitation for an owner op: `not_found` when unknown. */
function ownerRow(sql: SqlStorage, inviteId: string): InvitationRow {
  const row = invitationRow(sql, inviteId);
  if (!row) throw new ApiError('not_found');
  return row;
}

function requireOpen(row: InvitationRow): void {
  if (row.state !== 'open') throw new ApiError('conflict', { message: 'invitation is not open' });
}

function docOf(body: JsonObject, key: string): unknown {
  requireKeys(body, [key]);
  return body[key];
}

/** The calling device, which authorization found to be a current human owner device. */
function caller(state: MembershipState, did: string): DeviceRecord {
  const d = state.devices.find((x) => x.device_id === did);
  if (!d) throw new ApiError('forbidden');
  return d;
}

// ---------------------------------------------------------------------------
// Owner side

/**
 * `POST /invitations` with `{"invitation":<doc>}`: `verifyInvitation` against the stored chain
 * at the server clock, the inviter is the token `did`, a fresh `invite_id`, and room under
 * `invitations_open_per_vault`. Caller holds the transaction.
 */
export function createInvitation(sql: SqlStorage, state: MembershipState, req: VaultRequest, body: JsonObject): ApiResult {
  const inv = verifyInvitation(docOf(body, 'invitation'), state, { now: req.nowMs });
  if (inv.inviter !== req.claims.did) throw new ApiError('forbidden');
  sweep(sql, state, req.nowMs);
  if (invitationRow(sql, inv.invite_id)) throw new ApiError('conflict', { message: 'invite_id is already used' });
  const count = (where: string) => sql.exec<{ n: number }>(`SELECT COUNT(*) AS n FROM invitations ${where}`).one().n;
  if (count("WHERE state = 'open'") >= L.invitations_open_per_vault) throw new ApiError('quota_exceeded', { status: 403, message: 'too many open invitations' });
  const excess = count('') - L.invitations_retained_per_vault + 1;
  if (excess > 0) {
    const drop = sql.exec<{ invite_id: string }>("SELECT invite_id FROM invitations WHERE state != 'open' ORDER BY closed_at LIMIT ?", excess).toArray();
    for (const r of drop) {
      sql.exec('DELETE FROM invite_joins WHERE invite_id = ?', r.invite_id);
      sql.exec('DELETE FROM invitations WHERE invite_id = ?', r.invite_id);
    }
  }
  sql.exec(
    "INSERT INTO invitations (invite_id, inviter, inviter_sign_pub, role, secret_hash, invitation, cancellations, state, max_attempt, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, '[]', 'open', 0, ?, ?)",
    inv.invite_id,
    inv.inviter,
    caller(state, inv.inviter).sign_pub,
    inv.role,
    inv.secret_hash,
    cjson(inv as unknown as JsonObject),
    req.nowMs,
    inv.exp,
  );
  return okResult({ invite_id: inv.invite_id, state: 'open', expires_at: inv.exp }, 201);
}

function joinView(j: JoinRow): JsonObject {
  const doc = (s: string | null) => (s === null ? {} : (JSON.parse(s) as JsonObject));
  return {
    commit: j.join_commit,
    account: j.account,
    device_id: j.device_id,
    sign_pub: j.sign_pub,
    created_at: j.created_at,
    expires_at: j.expires_at,
    ...(j.offer === null ? {} : { offer: doc(j.offer) }),
    ...(j.reveal === null ? {} : { reveal: doc(j.reveal) }),
    ...(j.accept === null ? {} : { invite_accept: doc(j.accept) }),
  };
}

function view(sql: SqlStorage, row: InvitationRow): JsonObject {
  const joins = sql.exec<JoinRow>('SELECT * FROM invite_joins WHERE invite_id = ? ORDER BY created_at, join_commit', row.invite_id).toArray();
  return {
    invite_id: row.invite_id,
    state: row.state,
    created_at: row.created_at,
    expires_at: row.expires_at,
    ...(row.closed_at === null ? {} : { closed_at: row.closed_at }),
    invitation: JSON.parse(row.invitation) as JsonObject,
    cancellations: JSON.parse(row.cancellations) as JsonObject[],
    joins: joins.map(joinView),
  };
}

/** `GET /invitations?state=open|all`: newest first, with every document and join. */
export function listInvitations(sql: SqlStorage, state: MembershipState, req: VaultRequest): ApiResult {
  const names = req.queryList.map(([n]) => n);
  if (names.some((n) => n !== 'state') || names.length > 1) throw new ApiError('bad_request');
  const which = req.query['state'] ?? 'open';
  if (which !== 'open' && which !== 'all') throw new ApiError('bad_request');
  sweep(sql, state, req.nowMs);
  const rows = sql.exec<InvitationRow>(`SELECT * FROM invitations ${which === 'open' ? "WHERE state = 'open'" : ''} ORDER BY created_at DESC, invite_id`).toArray();
  return okResult({ invitations: rows.map((r) => view(sql, r)) });
}

/** `GET /invitations/{iid}`. */
export function getInvitation(sql: SqlStorage, state: MembershipState, req: VaultRequest): ApiResult {
  if (req.queryList.length > 0) throw new ApiError('bad_request');
  sweep(sql, state, req.nowMs);
  return okResult(view(sql, ownerRow(sql, req.inviteId!)));
}

/**
 * `POST /invitations/{iid}/cancel` with `{"cancel":<doc>}` signed by the calling owner device
 * (`verifyInviteCancel`). Scope `invitation` closes it and is always accepted while it is open;
 * scope `join` deletes the unaccepted join whose record hashes to `joiner_record_hash`, if it is
 * still stored, records the cancellation either way and leaves it open. Join cancellations stop
 * at `invitation_cancellations_max - 1`, keeping the last slot for scope `invitation`.
 */
export function cancelInvitation(sql: SqlStorage, state: MembershipState, req: VaultRequest, body: JsonObject): ApiResult {
  const doc = verifyInviteCancel(docOf(body, 'cancel'), state);
  if (doc.author !== req.claims.did) throw new ApiError('forbidden');
  if (doc.invite_id !== req.inviteId) throw new ApiError('bad_request');
  sweep(sql, state, req.nowMs);
  const row = ownerRow(sql, doc.invite_id);
  requireOpen(row);
  const cancellations = JSON.parse(row.cancellations) as JsonObject[];
  if (doc.scope === 'join') {
    // The last slot is kept for the cancellation of the whole invitation, which is always accepted.
    if (cancellations.length >= L.invitation_cancellations_max - 1) throw new ApiError('conflict', { message: 'too many cancellations' });
    const hash = doc.joiner_record_hash!;
    if (cancellations.some((c) => c['scope'] === 'join' && c['joiner_record_hash'] === hash)) throw new ApiError('conflict', { message: 'this join is already cancelled' });
    if (sql.exec('SELECT 1 FROM invite_joins WHERE invite_id = ? AND joiner_record_hash = ? AND accept IS NOT NULL', row.invite_id, hash).toArray().length > 0) {
      throw new ApiError('conflict', { message: 'this join has an invite_accept' });
    }
    // The join may already be gone (a newer join of its account replaced it); the signed
    // cancellation is still recorded, so the wrong-SAS outcome stays beside the chain.
    sql.exec('DELETE FROM invite_joins WHERE invite_id = ? AND joiner_record_hash = ? AND accept IS NULL', row.invite_id, hash);
  }
  cancellations.push(doc as unknown as JsonObject);
  sql.exec('UPDATE invitations SET cancellations = ? WHERE invite_id = ?', JSON.stringify(cancellations), row.invite_id);
  if (doc.scope === 'invitation') close(sql, row.invite_id, 'cancelled', req.nowMs);
  return okResult({ invite_id: row.invite_id, state: doc.scope === 'invitation' ? 'cancelled' : 'open' });
}

/** The open invitation and live join an owner answers. */
function ownerJoin(sql: SqlStorage, state: MembershipState, req: VaultRequest): { row: InvitationRow; join: JoinRow; inviter: DeviceRecord } {
  sweep(sql, state, req.nowMs);
  const row = ownerRow(sql, req.inviteId!);
  requireOpen(row);
  // Only the inviting device signs the offer and `invite_accept` (§3.15); other owners may only cancel.
  if (row.inviter !== req.claims.did) throw new ApiError('forbidden');
  const join = liveJoin(sql, row.invite_id, req.joinCommit!, req.nowMs);
  if (!join) throw new ApiError('not_found');
  return { row, join, inviter: caller(state, row.inviter) };
}

/**
 * `POST /invitations/{iid}/joins/{commit}/offer` with `{"offer":<doc>}` by the inviter device:
 * the offer names this join's commit, carries the stored invitation byte for byte and a
 * checkpoint the inviter signed, and its signature verifies under the inviter's key. One offer
 * per join, no offer while another join's offer is unanswered, and `attempt` above every
 * earlier one of the invitation (`conflict` otherwise).
 */
export function postOffer(sql: SqlStorage, state: MembershipState, req: VaultRequest, body: JsonObject): ApiResult {
  const offer = parseInviteOffer(docOf(body, 'offer'));
  if (offer.vault_id !== state.vault_id || offer.invite_id !== req.inviteId || offer.commit !== req.joinCommit) throw new ApiError('bad_request');
  const { row, join, inviter } = ownerJoin(sql, state, req);
  if (offer.initiator !== row.inviter || offer.checkpoint.author !== row.inviter) throw new ApiError('forbidden');
  if (cjson(offer.invitation as unknown as JsonObject) !== row.invitation) throw new ApiError('bad_request', { message: 'offer carries another invitation' });
  verifyObject(SIGN_CONTEXT.inviteOffer, offer, inviter.sign_pub);
  verifyObject(SIGN_CONTEXT.checkpoint, offer.checkpoint, inviter.sign_pub);
  if (join.offer !== null) throw new ApiError('conflict', { message: 'this join already has an offer' });
  const unanswered = sql.exec('SELECT 1 FROM invite_joins WHERE invite_id = ? AND offer IS NOT NULL AND accept IS NULL AND join_commit != ?', row.invite_id, join.join_commit).toArray();
  if (unanswered.length > 0) throw new ApiError('conflict', { message: 'another offer is live' });
  if (offer.attempt <= row.max_attempt) throw new ApiError('conflict', { message: 'attempt must increase' });
  sql.exec('UPDATE invite_joins SET offer = ? WHERE invite_id = ? AND join_commit = ?', cjson(offer as unknown as JsonObject), row.invite_id, join.join_commit);
  sql.exec('UPDATE invitations SET max_attempt = ? WHERE invite_id = ?', offer.attempt, row.invite_id);
  return okResult({ invite_id: row.invite_id, commit: join.join_commit, attempt: offer.attempt }, 201);
}

/**
 * `POST /invitations/{iid}/joins/{commit}/accept` with `{"invite_accept":<doc>}` by the inviter
 * device, after the reveal: it binds the revealed record and the SAS transcript of this offer
 * and reveal. The join then no longer expires; the invitation closes as `accepted` once the
 * chain holds that record. One accepted join per invitation.
 */
export function postAccept(sql: SqlStorage, state: MembershipState, req: VaultRequest, body: JsonObject): ApiResult {
  const acc = parseInviteAccept(docOf(body, 'invite_accept'));
  if (acc.vault_id !== state.vault_id || acc.invite_id !== req.inviteId) throw new ApiError('bad_request');
  const { row, join, inviter } = ownerJoin(sql, state, req);
  if (acc.author !== row.inviter) throw new ApiError('forbidden');
  verifyObject(SIGN_CONTEXT.inviteAccept, acc, inviter.sign_pub);
  if (join.offer === null || join.reveal === null) throw new ApiError('conflict', { message: 'this join is not revealed' });
  if (join.accept !== null || sql.exec('SELECT 1 FROM invite_joins WHERE invite_id = ? AND accept IS NOT NULL', row.invite_id).toArray().length > 0) {
    throw new ApiError('conflict', { message: 'the invitation already has an invite_accept' });
  }
  const offer = parseInviteOffer(JSON.parse(join.offer));
  const reveal = parseInviteReveal(JSON.parse(join.reveal));
  const transcript = sasDigest({ vault_id: state.vault_id, initiator: offer.initiator, joiner: reveal.device, nonce_i: offer.nonce_i, nonce_j: reveal.nonce_j });
  if (acc.joiner_record_hash !== join.joiner_record_hash || acc.transcript_hash !== transcript) throw new ApiError('forbidden');
  sql.exec('UPDATE invite_joins SET accept = ?, expires_at = NULL WHERE invite_id = ? AND join_commit = ?', cjson(acc as unknown as JsonObject), row.invite_id, join.join_commit);
  return okResult({ invite_id: row.invite_id, commit: join.join_commit }, 201);
}

// ---------------------------------------------------------------------------
// Invitee side (after the gate in invitee-gate.ts admitted the caller)

/**
 * `POST /invitations/{iid}/joins` with `{"join":<doc>}`: store the commitment with the account,
 * device ID and key the Worker attested. A newer join of the same account replaces its live
 * one, unless that one holds an `invite_accept` (`conflict`); a reused commit is `conflict`.
 */
export function postJoin(sql: SqlStorage, state: MembershipState, req: VaultRequest, body: JsonObject): ApiResult {
  const join = parseInviteJoin(body['join']);
  sweep(sql, state, req.nowMs);
  const own = sql.exec<JoinRow>('SELECT * FROM invite_joins WHERE invite_id = ? AND account = ?', join.invite_id, req.claims.sub).toArray();
  if (own.some((j) => j.accept !== null)) throw new ApiError('conflict', { message: 'this account already has an accepted join' });
  if (sql.exec('SELECT 1 FROM invite_joins WHERE invite_id = ? AND join_commit = ?', join.invite_id, join.commit).toArray().length > 0) throw new ApiError('conflict');
  sql.exec('DELETE FROM invite_joins WHERE invite_id = ? AND account = ?', join.invite_id, req.claims.sub);
  const expiresAt = req.nowMs + L.invite_join_ttl_s * 1000;
  sql.exec(
    'INSERT INTO invite_joins (invite_id, join_commit, account, device_id, sign_pub, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
    join.invite_id,
    join.commit,
    req.claims.sub,
    req.claims.did,
    req.deviceKey!,
    req.nowMs,
    expiresAt,
  );
  return okResult({ invite_id: join.invite_id, commit: join.commit, expires_at: expiresAt }, 201);
}

/**
 * `POST /invitations/{iid}/joins/{commit}/reveal` with `{"reveal":<doc>}` by the joining device,
 * after its offer: the reveal recomputes to the commit (`forbidden` otherwise, so a substituted
 * `kx_pub`, nonce or label is refused) and its device is the attested one with the invited role.
 */
export function postReveal(sql: SqlStorage, state: MembershipState, req: VaultRequest, body: JsonObject): ApiResult {
  const reveal: InviteReveal = parseInviteReveal(body['reveal']);
  sweep(sql, state, req.nowMs);
  const row = invitationRow(sql, req.inviteId!);
  const join = liveJoin(sql, req.inviteId!, req.joinCommit!, req.nowMs);
  if (!row || row.state !== 'open' || !join) throw new ApiError('forbidden');
  if (inviteCommit(reveal) !== join.join_commit) throw new ApiError('forbidden');
  const d = reveal.device;
  if (d.device_id !== join.device_id || d.account !== join.account || d.sign_pub !== join.sign_pub || d.role !== row.role) throw new ApiError('forbidden');
  if (join.offer === null) throw new ApiError('conflict', { message: 'no offer for this join yet' });
  if (join.reveal !== null) throw new ApiError('conflict', { message: 'this join is already revealed' });
  sql.exec(
    'UPDATE invite_joins SET reveal = ?, joiner_record_hash = ? WHERE invite_id = ? AND join_commit = ?',
    cjson(reveal as unknown as JsonObject),
    inviteJoinerRecordHash(d),
    join.invite_id,
    join.join_commit,
  );
  return okResult({ invite_id: join.invite_id, commit: join.join_commit }, 201);
}

/** `GET …/joins/{commit}/offer` and `…/accept` for the joining device: the document, or `not_found` before it exists. */
export function getJoinDocument(sql: SqlStorage, req: VaultRequest, which: 'offer' | 'invite_accept'): ApiResult {
  const join = sql.exec<JoinRow>('SELECT * FROM invite_joins WHERE invite_id = ? AND join_commit = ?', req.inviteId!, req.joinCommit!).toArray()[0];
  const doc = which === 'offer' ? join?.offer : join?.accept;
  if (!doc) throw new ApiError('not_found');
  return okResult({ [which]: JSON.parse(doc) as JsonObject });
}
