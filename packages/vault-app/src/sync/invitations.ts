/**
 * Member invitations, read-only (spec §3.15, §9.10, ADR 0003 D9). An owner's
 * `browser` session may read a vault's invitations and joins; it never creates,
 * cancels, offers or approves one (the Worker refuses a `browser` session on all
 * of them, and this module has no write path).
 *
 * Nothing here trusts the Worker's `state`. Every document is verified against
 * this browser's verified membership state and chain, and the state is derived
 * here: `accepted` only when the chain holds the `member_add` of the revealed
 * device record, `cancelled` only by a verified cancellation of scope
 * `invitation`, `expired` by this browser's clock, `void` when the invitation's
 * signature verifies under the key of a human device that was an owner device in
 * the verified chain and no longer is one, else `joined` or `pending`. A verified
 * cancellation of scope `join` ends the revealed join whose record it names. An invitation whose own signature
 * does not verify is listed as unverifiable, never as an invitation. A joiner is
 * shown by account ID and, once its reveal is bound to an owner-signed offer, by
 * its label; never by email (owner decision on #137).
 */
import {
  SIGN_CONTEXT,
  cjson,
  deriveInvitationStatus,
  inviteCommit,
  inviteJoinerRecordHash,
  INVITE_SKEW_MS,
  isAkvError,
  parseInvitation,
  parseInviteAccept,
  parseInviteOffer,
  parseInviteReveal,
  sasDigest,
  verifyInvitation,
  verifyInviteCancel,
  verifyObject,
  type InvitationStatus,
  type InviteCancel,
  type Invitation,
  type InviteReveal,
  type InviteRole,
  type MembershipEvent,
  type MembershipState,
} from '@ak-vault/protocol';
import { AppError } from '../app-error.js';
import type { AkvClient } from './akv-client.js';
import { isOpaqueId } from './write-request.js';

/** The derived states the dashboard shows. `void` is added to the protocol's reader states. */
export type InvitationState = InvitationStatus | 'void';

/** Why a document is unverifiable. Fixed codes the UI maps to text; never server text. */
export type UnverifiableReason = 'malformed' | 'other_vault' | 'unknown_signer' | 'bad_signature' | 'future_iat';

/** Where a join stands, by the documents that verified. */
export type JoinStage = 'joined' | 'offered' | 'revealed' | 'accepted';

export interface JoinView {
  /** Account the Worker attested for the join (the joiner's token `sub`); verified only from stage `revealed` on. Display text only. */
  account: string;
  /** The joiner's label, only once its reveal is bound to an owner-signed offer. Display text only. */
  label: string | null;
  stage: JoinStage;
  /** The join is past its Worker expiry (and holds no accepted `invite_accept`). */
  lapsed: boolean;
  /** A verified join-scoped cancellation names this join's revealed record: an owner device ended it. */
  ended: boolean;
}

export interface InvitationView {
  kind: 'invitation';
  /** First 8 characters of the invite ID. */
  shortId: string;
  role: InviteRole;
  /** First 8 characters of the inviting device's ID. */
  inviterShortId: string;
  /** The inviting device is a current human owner device (false: it was one, and was removed or demoted). */
  inviterCurrentOwner: boolean;
  issuedMs: number;
  expiresMs: number;
  state: InvitationState;
  joins: JoinView[];
  /** Verified join-scoped cancellations (each ended one attempt). */
  cancelledJoins: number;
  /** Documents of this invitation (joins, offers, reveals, acceptances, cancellations) that did not verify and are ignored. */
  unverifiedDocuments: number;
  /** The Worker's availability state, when it differs from the derived state (shown as a note only). */
  serverDiffers: WorkerState | null;
}

export interface UnverifiableView {
  kind: 'unverifiable';
  reason: UnverifiableReason;
}

export type InvitationEntry = InvitationView | UnverifiableView;

/**
 * What the Vault access tab shows: `owners_only` for an editor or reader device
 * (the Worker shows them nothing), `error` when the list could not be read, or the
 * verified list. Hidden altogether (null at the caller) when the deployment does
 * not publish the invitation limits.
 */
export type InvitationsPanel =
  | { kind: 'owners_only' }
  | { kind: 'error' }
  | { kind: 'list'; entries: InvitationEntry[] };

export type WorkerState = 'open' | 'accepted' | 'cancelled' | 'expired' | 'void';
const WORKER_STATES: readonly WorkerState[] = ['open', 'accepted', 'cancelled', 'expired', 'void'];

const SHORT = 8;
/** An account ID as the chain allows it (1 to 256 characters), with no control character. */
const ACCOUNT = /^[^\u0000-\u001f\u007f]{1,256}$/u;
/** At most this many entries are verified and shown (the Worker retains 64 per vault). */
export const MAX_INVITATIONS = 64;
/** At most this many joins per invitation are verified and shown. */
const MAX_JOINS = 64;

/** True when `/v1/meta` publishes the invitation limits, i.e. the deployment serves the routes (spec §10). */
export function invitationsPublished(meta: unknown): boolean {
  if (typeof meta !== 'object' || meta === null) return false;
  const limits = (meta as Record<string, unknown>)['limits'];
  if (typeof limits !== 'object' || limits === null) return false;
  const open = (limits as Record<string, unknown>)['invitations_open_per_vault'];
  return typeof open === 'number' && Number.isInteger(open) && open > 0;
}

/** `GET /v1/meta` (public). Any failure reads as "not published": the section stays hidden. */
export async function fetchInvitationsPublished(fetchFn: typeof fetch, origin: string): Promise<boolean> {
  try {
    const res = await fetchFn(`${origin}/v1/meta`, { credentials: 'omit', cache: 'no-store' });
    if (!res.ok) return false;
    return invitationsPublished(await res.json().catch(() => null));
  } catch {
    return false;
  }
}

/** `GET /v1/vaults/{vid}/invitations?state=all`: the raw entries, unverified. */
export async function fetchInvitations(client: AkvClient, vaultId: string): Promise<unknown[]> {
  const raw = await client.get(`/v1/vaults/${encodeURIComponent(vaultId)}/invitations?state=all`);
  const list = typeof raw === 'object' && raw !== null ? (raw as Record<string, unknown>)['invitations'] : undefined;
  if (!Array.isArray(list)) throw new AppError('vault_verification_failed');
  return list;
}

function reasonOf(err: unknown): UnverifiableReason {
  if (!isAkvError(err)) return 'malformed';
  if (err.code === 'invalid_signature') return 'bad_signature';
  if (err.code === 'forbidden') return 'unknown_signer';
  return 'malformed';
}

function obj(value: unknown): Record<string, unknown> | null {
  return typeof value === 'object' && value !== null && !Array.isArray(value) ? (value as Record<string, unknown>) : null;
}

/** Run a check; a throw means "does not verify". */
function verifies(check: () => unknown): boolean {
  try {
    check();
    return true;
  } catch {
    return false;
  }
}

interface Signer {
  signPub: string;
  /** A current human owner device: its invitations can still complete. */
  currentOwner: boolean;
}

/** Whether the verified state shows the device was demoted from `owner` at some point. */
function demotedOwner(state: MembershipState, deviceId: string): boolean {
  return state.role_changes.some((c) => c.device_id === deviceId && c.prev_role === 'owner');
}

/**
 * The key of the device an invitation names as inviter: a current human owner
 * device, or a human device that was an owner device in the verified chain and was
 * since demoted (a current device with an owner `prev_role` row) or removed (its
 * removal row keeps its key and role). A device that was never an owner, the
 * recovery key and machine devices never invite: null (unknown signer).
 */
function inviterKey(state: MembershipState, inviter: string): Signer | null {
  if (inviter === state.recovery_author) return null;
  const current = state.devices.find((d) => d.device_id === inviter);
  if (current) {
    if (current.kind !== 'human') return null;
    if (current.role === 'owner') return { signPub: current.sign_pub, currentOwner: true };
    return demotedOwner(state, inviter) ? { signPub: current.sign_pub, currentOwner: false } : null;
  }
  const removed = [...state.removals].reverse().find((r) => r.device_id === inviter);
  if (!removed || removed.kind !== 'human') return null;
  return removed.role === 'owner' || demotedOwner(state, inviter) ? { signPub: removed.sign_pub, currentOwner: false } : null;
}

/** Verify the invitation document: the full §3.15 check for a current owner, else its signature for `void` (a former owner only). */
function verifyInvitationDoc(doc: unknown, state: MembershipState): { inv: Invitation; signer: Signer } {
  const inv = parseInvitation(doc);
  if (inv.vault_id !== state.vault_id) throw new AppError('vault_verification_failed');
  const signer = inviterKey(state, inv.inviter);
  // No known human device, a current owner, or a vault that is not shared: the full check
  // decides (it refuses the first and the last).
  if (!signer || signer.currentOwner || state.vault_kind !== 'shared') {
    const checked = verifyInvitation(doc, state);
    if (!signer) throw new AppError('vault_verification_failed');
    return { inv: checked, signer };
  }
  verifyObject(SIGN_CONTEXT.invite, inv, signer.signPub);
  return { inv, signer };
}

/** Whether the chain holds a `member_add` by the inviter of exactly this revealed record with the invited role. */
function chainAdded(events: readonly MembershipEvent[], inv: Invitation, reveal: InviteReveal): boolean {
  const record = cjson(reveal.device);
  return events.some((e) => {
    if (e.type !== 'member_add' || e.author !== inv.inviter) return false;
    const body = e.body;
    const devices = body['devices'];
    return body['account'] === reveal.device.account && body['role'] === inv.role && Array.isArray(devices) && devices.length === 1 && cjson(devices[0]) === record;
  });
}

interface JoinResult {
  view: JoinView;
  unverified: number;
  added: boolean;
  live: boolean;
}

function verifyJoin(
  raw: unknown,
  inv: Invitation,
  signer: Signer,
  events: readonly MembershipEvent[],
  cancelledRecords: ReadonlySet<string>,
  nowMs: number,
): JoinResult | null {
  const j = obj(raw);
  const account = j?.['account'];
  const deviceId = j?.['device_id'];
  const commit = j?.['commit'];
  const expiresAt = j?.['expires_at'];
  if (!j || typeof account !== 'string' || !ACCOUNT.test(account) || typeof deviceId !== 'string' || !isOpaqueId(deviceId) || typeof commit !== 'string') return null;
  if (!(expiresAt === null || (typeof expiresAt === 'number' && Number.isSafeInteger(expiresAt)))) return null;

  let unverified = 0;
  let stage: JoinStage = 'joined';
  let label: string | null = null;
  let added = false;

  // The offer binds the commit under the inviter's key; the reveal is trusted only through it.
  let offer: ReturnType<typeof parseInviteOffer> | null = null;
  if (j['offer'] !== undefined) {
    const ok = verifies(() => {
      const o = parseInviteOffer(j['offer']);
      if (o.vault_id !== inv.vault_id || o.invite_id !== inv.invite_id || o.commit !== commit || o.initiator !== inv.inviter) throw new Error('mismatch');
      if (cjson(o.invitation) !== cjson(inv)) throw new Error('mismatch');
      verifyObject(SIGN_CONTEXT.inviteOffer, o, signer.signPub);
      offer = o;
    });
    if (ok) stage = 'offered';
    else unverified++;
  }
  let reveal: InviteReveal | null = null;
  if (j['reveal'] !== undefined) {
    const ok = offer !== null && verifies(() => {
      const r = parseInviteReveal(j['reveal']);
      if (r.vault_id !== inv.vault_id || r.invite_id !== inv.invite_id || r.commit !== commit || inviteCommit(r) !== commit) throw new Error('mismatch');
      if (r.device.device_id !== deviceId || r.device.account !== account || r.device.role !== inv.role) throw new Error('mismatch');
      reveal = r;
    });
    if (ok && reveal) {
      stage = 'revealed';
      label = (reveal as InviteReveal).label;
    } else unverified++;
  }
  let accepted = false;
  if (j['invite_accept'] !== undefined) {
    const o = offer as ReturnType<typeof parseInviteOffer> | null;
    const r = reveal as InviteReveal | null;
    const ok = o !== null && r !== null && verifies(() => {
      const a = parseInviteAccept(j['invite_accept']);
      if (a.vault_id !== inv.vault_id || a.invite_id !== inv.invite_id || a.author !== inv.inviter) throw new Error('mismatch');
      verifyObject(SIGN_CONTEXT.inviteAccept, a, signer.signPub);
      if (a.joiner_record_hash !== inviteJoinerRecordHash(r.device)) throw new Error('mismatch');
      if (a.transcript_hash !== sasDigest({ vault_id: inv.vault_id, initiator: o.initiator, joiner: r.device, nonce_i: o.nonce_i, nonce_j: r.nonce_j })) throw new Error('mismatch');
    });
    if (ok) accepted = true;
    else unverified++;
  }
  let ended = false;
  if (reveal !== null) {
    if (chainAdded(events, inv, reveal)) {
      added = true;
      stage = 'accepted';
    } else if (cancelledRecords.has(inviteJoinerRecordHash((reveal as InviteReveal).device))) {
      // The Worker deletes a cancelled join; one it still serves is ended here, not by its word.
      ended = true;
    }
  }
  const lapsed = !accepted && !added && !ended && (expiresAt === null ? false : nowMs >= expiresAt);
  return { view: { account, label, stage, lapsed, ended }, unverified, added, live: !added && !lapsed && !ended };
}

/** Verify one list entry and derive its state. */
export function verifyInvitationEntry(raw: unknown, state: MembershipState, events: readonly MembershipEvent[], nowMs: number): InvitationEntry {
  const entry = obj(raw);
  if (!entry) return { kind: 'unverifiable', reason: 'malformed' };
  let inv: Invitation;
  let signer: Signer;
  try {
    ({ inv, signer } = verifyInvitationDoc(entry['invitation'], state));
  } catch (err) {
    if (err instanceof AppError) return { kind: 'unverifiable', reason: 'other_vault' };
    return { kind: 'unverifiable', reason: reasonOf(err) };
  }
  if (entry['invite_id'] !== inv.invite_id) return { kind: 'unverifiable', reason: 'malformed' };
  // Issued in the future by this browser's clock (spec §3.15: 60 s skew on `iat` only).
  if (inv.iat > nowMs + INVITE_SKEW_MS) return { kind: 'unverifiable', reason: 'future_iat' };

  let unverified = 0;
  const cancellations: InviteCancel[] = [];
  const rawCancels = Array.isArray(entry['cancellations']) ? entry['cancellations'] : [];
  if (!Array.isArray(entry['cancellations'])) unverified++;
  for (const c of rawCancels.slice(0, MAX_JOINS)) {
    try {
      const doc = verifyInviteCancel(c, state);
      if (doc.invite_id !== inv.invite_id) throw new Error('mismatch');
      cancellations.push(doc);
    } catch {
      unverified++;
    }
  }
  const cancelledRecords = new Set(cancellations.flatMap((c) => (c.scope === 'join' && c.joiner_record_hash !== undefined ? [c.joiner_record_hash] : [])));
  const joins: JoinView[] = [];
  let live = 0;
  let added = false;
  const rawJoins = Array.isArray(entry['joins']) ? entry['joins'] : [];
  if (!Array.isArray(entry['joins'])) unverified++;
  for (const j of rawJoins.slice(0, MAX_JOINS)) {
    const r = verifyJoin(j, inv, signer, events, cancelledRecords, nowMs);
    if (!r) {
      unverified++;
      continue;
    }
    unverified += r.unverified;
    joins.push(r.view);
    if (r.added) added = true;
    if (r.live) live++;
  }
  let status: InvitationState = deriveInvitationStatus({ invitation: inv, now: nowMs, liveJoins: live, cancellations, memberAdded: added });
  if ((status === 'pending' || status === 'joined') && !signer.currentOwner) status = 'void';

  const server = typeof entry['state'] === 'string' && (WORKER_STATES as readonly string[]).includes(entry['state']) ? (entry['state'] as WorkerState) : null;
  const sameAsServer = server === null || server === status || (server === 'open' && (status === 'pending' || status === 'joined'));
  return {
    kind: 'invitation',
    shortId: inv.invite_id.slice(0, SHORT),
    role: inv.role,
    inviterShortId: inv.inviter.slice(0, SHORT),
    inviterCurrentOwner: signer.currentOwner,
    issuedMs: inv.iat,
    expiresMs: inv.exp,
    state: status,
    joins,
    cancelledJoins: cancellations.filter((c) => c.scope === 'join').length,
    unverifiedDocuments: unverified,
    serverDiffers: sameAsServer ? null : server,
  };
}

/** Verify every entry (at most {@link MAX_INVITATIONS}); the order is the Worker's (newest first). */
export function verifyInvitations(raw: readonly unknown[], state: MembershipState, events: readonly MembershipEvent[], nowMs: number): InvitationEntry[] {
  return raw.slice(0, MAX_INVITATIONS).map((e) => verifyInvitationEntry(e, state, events, nowMs));
}
