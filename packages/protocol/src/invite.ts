/**
 * Owner-signed member invitations (spec §3.15, ADR 0003). Every document lives
 * beside the membership chain and grants nothing by itself: membership still
 * comes only from an owner-signed `member_add` (§4).
 *
 *   invitation = {v, vault_id, invite_id, role, inviter, iat, exp, secret_hash, sig}      "akv1/invite"
 *   code       = "aki1-" || b64(cjson({v, ctx:"agentkit/akv1-invite", vault_origin, vault_id, invite_id,
 *                                      role, secret, trust_anchor, inviter_sign_pub}))
 *   join       = {v, vault_id, invite_id, secret, commit}
 *   commit     = b64(sha256(cjson({ctx:"akv1/invite-commit", vault_id, invite_id, device, nonce_j, label})))
 *   offer      = {v, vault_id, invite_id, initiator, nonce_i, commit, attempt, invitation, checkpoint, ts, sig}  "akv1/invite-offer"
 *   reveal     = {v, vault_id, invite_id, commit, device, nonce_j, label}
 *   accept     = {v, vault_id, invite_id, author, transcript_hash, joiner_record_hash, ts, sig}   "akv1/invite-accept"
 *   cancel     = {v, vault_id, invite_id, scope, joiner_record_hash?, author, ts, sig}            "akv1/invite-cancel"
 *
 * The SAS is the §3.5 transcript with `initiator` = the inviter and `joiner` =
 * the revealed device record.
 */
import { b64decode, b64encode } from './base64url.js';
import { sha256 } from './bytes.js';
import { cjson, cjsonBytes } from './canonical-json.js';
import type { Checkpoint } from './checkpoints.js';
import { decodeCode, encodeCode, isCanonicalOrigin, MAX_DEVICE_LABEL_BYTES, parseEmbeddedCheckpoint } from './enroll-codes.js';
import { fail, isAkvError } from './errors.js';
import { verifyMembershipChain } from './membership-log.js';
import { parseDevice, parseMembershipEvent, type DeviceRecord, type MembershipState, type Role } from './membership-types.js';
import { sasDigest, type SasInput } from './sas.js';
import { SIGN_CONTEXT, deviceIdFromSignPub, signObject, verifyObject } from './signing.js';
import { asB64, asEnum, asId, asInt, asObject, asPrintableAscii, checkVersion, exactKeys, type Obj } from './validate.js';

export const INVITE_CODE_PREFIX = 'aki1-';
export const INVITE_CODE_CONTEXT = 'agentkit/akv1-invite';
export const INVITE_COMMIT_CONTEXT = 'akv1/invite-commit';
/** Roles an invitation may carry in v1 (never `owner`). */
export const INVITE_ROLES = ['editor', 'reader'] as const;
export type InviteRole = (typeof INVITE_ROLES)[number];
export const INVITE_CANCEL_SCOPES = ['join', 'invitation'] as const;
export type InviteCancelScope = (typeof INVITE_CANCEL_SCOPES)[number];
/** Longest invitation lifetime (`exp - iat`), 72 hours. */
export const INVITE_MAX_LIFETIME_MS = 72 * 3_600_000;
/** `a`: the most offers an inviter device signs for one invitation. */
export const INVITE_MAX_OFFER_ATTEMPTS = 5;
/** Wrong SAS entries after which the inviter device cancels the invitation. */
export const INVITE_MAX_WRONG_SAS = 3;
/** Clock skew a verifier tolerates on `iat` (never on `exp`). */
export const INVITE_SKEW_MS = 60_000;

const SECRET_BYTES = 16;
const NONCE_BYTES = 16;
const HASH_BYTES = 32;
const INVITATION_KEYS = ['v', 'vault_id', 'invite_id', 'role', 'inviter', 'iat', 'exp', 'secret_hash', 'sig'] as const;
const CODE_KEYS = ['v', 'ctx', 'vault_origin', 'vault_id', 'invite_id', 'role', 'secret', 'trust_anchor', 'inviter_sign_pub'] as const;
const JOIN_KEYS = ['v', 'vault_id', 'invite_id', 'secret', 'commit'] as const;
const REVEAL_KEYS = ['v', 'vault_id', 'invite_id', 'commit', 'device', 'nonce_j', 'label'] as const;
const OFFER_KEYS = ['v', 'vault_id', 'invite_id', 'initiator', 'nonce_i', 'commit', 'attempt', 'invitation', 'checkpoint', 'ts', 'sig'] as const;
const ACCEPT_KEYS = ['v', 'vault_id', 'invite_id', 'author', 'transcript_hash', 'joiner_record_hash', 'ts', 'sig'] as const;
const CANCEL_KEYS = ['v', 'vault_id', 'invite_id', 'scope', 'author', 'ts', 'sig'] as const;

export interface Invitation {
  v: 1;
  vault_id: string;
  invite_id: string;
  role: InviteRole;
  inviter: string;
  iat: number;
  exp: number;
  secret_hash: string;
  sig: string;
}
export type UnsignedInvitation = Omit<Invitation, 'v' | 'sig'>;

export interface InviteCode {
  vault_origin: string;
  vault_id: string;
  invite_id: string;
  role: InviteRole;
  secret: string;
  trust_anchor: string;
  inviter_sign_pub: string;
}

export interface InviteJoin {
  v: 1;
  vault_id: string;
  invite_id: string;
  secret: string;
  commit: string;
}

export interface InviteReveal {
  v: 1;
  vault_id: string;
  invite_id: string;
  commit: string;
  device: DeviceRecord;
  nonce_j: string;
  label: string;
}

export interface InviteOffer {
  v: 1;
  vault_id: string;
  invite_id: string;
  initiator: string;
  nonce_i: string;
  commit: string;
  attempt: number;
  invitation: Invitation;
  checkpoint: Checkpoint;
  ts: number;
  sig: string;
}
export type UnsignedInviteOffer = Omit<InviteOffer, 'v' | 'sig'>;

export interface InviteAccept {
  v: 1;
  vault_id: string;
  invite_id: string;
  author: string;
  transcript_hash: string;
  joiner_record_hash: string;
  ts: number;
  sig: string;
}
export type UnsignedInviteAccept = Omit<InviteAccept, 'v' | 'sig'>;

export interface InviteCancel {
  v: 1;
  vault_id: string;
  invite_id: string;
  scope: InviteCancelScope;
  /** Present exactly when `scope` is `join`. */
  joiner_record_hash?: string;
  author: string;
  ts: number;
  sig: string;
}
export type UnsignedInviteCancel = Omit<InviteCancel, 'v' | 'sig'>;

// ---------------------------------------------------------------------------
// Hashes

/** `secret_hash = b64(sha256(secret bytes))`. */
export function inviteSecretHash(secret: string): string {
  return b64encode(sha256(b64decode(asB64(secret, 'secret', SECRET_BYTES))));
}

/** `joiner_record_hash = b64(sha256(cjson(device record)))`. */
export function inviteJoinerRecordHash(device: DeviceRecord): string {
  return b64encode(sha256(cjsonBytes(parseDevice(device, 'device'))));
}

export interface InviteCommitInput {
  vault_id: string;
  invite_id: string;
  device: DeviceRecord;
  nonce_j: string;
  label: string;
}

/** `commit = b64(sha256(cjson({ctx:"akv1/invite-commit", vault_id, invite_id, device, nonce_j, label})))`. */
export function inviteCommit(input: InviteCommitInput): string {
  return b64encode(
    sha256(
      cjsonBytes({
        ctx: INVITE_COMMIT_CONTEXT,
        vault_id: asId(input.vault_id, 'vault_id'),
        invite_id: asId(input.invite_id, 'invite_id'),
        device: parseInviteeDevice(input.device, 'device'),
        nonce_j: asB64(input.nonce_j, 'nonce_j', NONCE_BYTES),
        label: asPrintableAscii(input.label, 'label', MAX_DEVICE_LABEL_BYTES),
      }),
    ),
  );
}

/** An invitee device: a human device whose role an invitation may carry. */
function parseInviteeDevice(value: unknown, what: string): DeviceRecord {
  const device = parseDevice(value, what);
  if (device.kind !== 'human') fail('bad_request', `${what} must be a human device`);
  if (device.role === 'owner') fail('bad_request', `${what} role must be editor or reader`);
  return device;
}

/** Parse an embedded document; only the outer document's `v` yields unsupported_version. */
function embedded<T>(parse: () => T, what: string): T {
  try {
    return parse();
  } catch (err) {
    if (isAkvError(err) && err.code === 'unsupported_version') fail('bad_request', `${what} does not parse`);
    throw err;
  }
}

// ---------------------------------------------------------------------------
// Invitation

export function parseInvitation(value: unknown, what = 'invitation'): Invitation {
  const obj = asObject(value, what);
  checkVersion(obj, what);
  exactKeys(obj, INVITATION_KEYS, what);
  const iat = asInt(obj['iat'], `${what}.iat`);
  const exp = asInt(obj['exp'], `${what}.exp`);
  if (exp <= iat || exp - iat > INVITE_MAX_LIFETIME_MS) fail('bad_request', `${what}.exp must be after iat and at most 72 hours later`);
  return {
    v: 1,
    vault_id: asId(obj['vault_id'], `${what}.vault_id`),
    invite_id: asId(obj['invite_id'], `${what}.invite_id`),
    role: asEnum(obj['role'], INVITE_ROLES, `${what}.role`),
    inviter: asId(obj['inviter'], `${what}.inviter`),
    iat,
    exp,
    secret_hash: asB64(obj['secret_hash'], `${what}.secret_hash`, HASH_BYTES),
    sig: asB64(obj['sig'], `${what}.sig`, 64),
  };
}

export function signInvitation(fields: UnsignedInvitation, secretKey: Uint8Array): Invitation {
  const doc = signObject(SIGN_CONTEXT.invite, { v: 1 as const, ...fields }, secretKey);
  return parseInvitation(doc);
}

/** A current human owner device of `state` (never the recovery key), else `forbidden`. */
function ownerDevice(state: MembershipState, deviceId: string, what: string): DeviceRecord {
  const d = state.devices.find((x) => x.device_id === deviceId);
  if (!d || d.kind !== 'human' || d.role !== 'owner' || deviceId === state.recovery_author) fail('forbidden', `${what} is not a current human owner device`);
  return d;
}

/**
 * Verify an invitation against the verified membership state of its vault (an
 * owner device or the dashboard), in order: shape; `vault_id` (`bad_request`);
 * a `shared` vault (`forbidden`); `inviter` a current human owner device
 * (`forbidden`); signature (`invalid_signature`); with `now`, `iat` no more
 * than 60 s ahead (`bad_request`) and `now < exp` (`forbidden`).
 */
export function verifyInvitation(value: unknown, state: MembershipState, opts: { now?: number } = {}): Invitation {
  const inv = parseInvitation(value);
  if (inv.vault_id !== state.vault_id) fail('bad_request', 'invitation belongs to another vault');
  if (state.vault_kind !== 'shared') fail('forbidden', 'invitations exist only in shared vaults');
  const inviter = ownerDevice(state, inv.inviter, 'invitation inviter');
  verifyObject(SIGN_CONTEXT.invite, inv, inviter.sign_pub);
  if (opts.now !== undefined) checkInvitationTime(inv, opts.now);
  return inv;
}

function checkInvitationTime(inv: Invitation, now: number): void {
  if (inv.iat > now + INVITE_SKEW_MS) fail('bad_request', 'invitation is issued in the future');
  if (now >= inv.exp) fail('forbidden', 'invitation has expired');
}

// ---------------------------------------------------------------------------
// Invite code

function checkInviteCode(obj: Obj, what: string): InviteCode {
  const origin = obj['vault_origin'];
  if (typeof origin !== 'string' || !isCanonicalOrigin(origin)) fail('bad_request', `${what}.vault_origin is not a canonical origin`);
  return {
    vault_origin: origin,
    vault_id: asId(obj['vault_id'], `${what}.vault_id`),
    invite_id: asId(obj['invite_id'], `${what}.invite_id`),
    role: asEnum(obj['role'], INVITE_ROLES, `${what}.role`),
    secret: asB64(obj['secret'], `${what}.secret`, SECRET_BYTES),
    trust_anchor: asB64(obj['trust_anchor'], `${what}.trust_anchor`, 32),
    inviter_sign_pub: asB64(obj['inviter_sign_pub'], `${what}.inviter_sign_pub`, 32),
  };
}

export function encodeInviteCode(code: InviteCode): string {
  const obj = {
    v: 1, ctx: INVITE_CODE_CONTEXT, vault_origin: code.vault_origin, vault_id: code.vault_id, invite_id: code.invite_id, role: code.role,
    secret: code.secret, trust_anchor: code.trust_anchor, inviter_sign_pub: code.inviter_sign_pub,
  };
  checkInviteCode(obj, 'invite code');
  return encodeCode(INVITE_CODE_PREFIX, obj);
}

/**
 * Parse an `aki1-` code with the §3.8 rules (every failure `bad_request`
 * except the code's own `v`). With `vaultOrigin`, a code for any other origin is
 * refused (`bad_request`); a client MUST pass its configured origin.
 */
export function parseInviteCode(code: unknown, opts: { vaultOrigin?: string } = {}): InviteCode {
  const parsed = checkInviteCode(decodeCode(code, INVITE_CODE_PREFIX, INVITE_CODE_CONTEXT, CODE_KEYS, 'invite code'), 'invite code');
  if (opts.vaultOrigin !== undefined && parsed.vault_origin !== opts.vaultOrigin) fail('bad_request', 'invite code is for another vault origin');
  return parsed;
}

// ---------------------------------------------------------------------------
// Join and reveal

/** The join request: the commitment only. A device record, nonce or label here is refused. */
export function parseInviteJoin(value: unknown, what = 'invite join'): InviteJoin {
  const obj = asObject(value, what);
  checkVersion(obj, what);
  exactKeys(obj, JOIN_KEYS, what);
  return {
    v: 1,
    vault_id: asId(obj['vault_id'], `${what}.vault_id`),
    invite_id: asId(obj['invite_id'], `${what}.invite_id`),
    secret: asB64(obj['secret'], `${what}.secret`, SECRET_BYTES),
    commit: asB64(obj['commit'], `${what}.commit`, HASH_BYTES),
  };
}

export function parseInviteReveal(value: unknown, what = 'invite reveal'): InviteReveal {
  const obj = asObject(value, what);
  checkVersion(obj, what);
  exactKeys(obj, REVEAL_KEYS, what);
  return {
    v: 1,
    vault_id: asId(obj['vault_id'], `${what}.vault_id`),
    invite_id: asId(obj['invite_id'], `${what}.invite_id`),
    commit: asB64(obj['commit'], `${what}.commit`, HASH_BYTES),
    device: parseInviteeDevice(obj['device'], `${what}.device`),
    nonce_j: asB64(obj['nonce_j'], `${what}.nonce_j`, NONCE_BYTES),
    label: asPrintableAscii(obj['label'], `${what}.label`, MAX_DEVICE_LABEL_BYTES),
  };
}

/** What the owner device knows of a join before the reveal (the Worker attests `account` and `device_id`). */
export interface InviteJoinView {
  vault_id: string;
  invite_id: string;
  commit: string;
  account: string;
  device_id: string;
}

/**
 * The owner device checks a reveal before it shows any digit, in order: shape;
 * `vault_id`/`invite_id` of the join (`bad_request`); the reveal names the
 * join's commit and hashes to it (`forbidden`); the device is the join's device
 * and account with the invited role (`forbidden`); the device is neither a
 * current nor a removed device and the account not a member (`forbidden`).
 */
export function verifyInviteReveal(value: unknown, opts: { join: InviteJoinView; role: InviteRole; state: MembershipState }): InviteReveal {
  const reveal = parseInviteReveal(value);
  const { join } = opts;
  if (reveal.vault_id !== join.vault_id || reveal.invite_id !== join.invite_id) fail('bad_request', 'reveal belongs to another invitation');
  if (reveal.commit !== join.commit) fail('forbidden', 'reveal names another commit');
  if (inviteCommit(reveal) !== join.commit) fail('forbidden', 'reveal does not match its commit');
  if (reveal.device.device_id !== join.device_id || reveal.device.account !== join.account) fail('forbidden', 'reveal device is not the joining device');
  if (reveal.device.role !== opts.role) fail('forbidden', 'reveal device role is not the invited role');
  const { state } = opts;
  if (state.devices.some((d) => d.device_id === reveal.device.device_id) || state.removed_device_ids.includes(reveal.device.device_id)) {
    fail('forbidden', 'joining device is a current or removed device of the vault');
  }
  if (state.members.some((m) => m.account === reveal.device.account)) fail('forbidden', 'joining account is already a member');
  return reveal;
}

// ---------------------------------------------------------------------------
// Offer

export function parseInviteOffer(value: unknown, what = 'invite offer'): InviteOffer {
  const obj = asObject(value, what);
  checkVersion(obj, what);
  exactKeys(obj, OFFER_KEYS, what);
  const vaultId = asId(obj['vault_id'], `${what}.vault_id`);
  const inviteId = asId(obj['invite_id'], `${what}.invite_id`);
  const invitation = embedded(() => parseInvitation(obj['invitation'], `${what}.invitation`), `${what}.invitation`);
  const checkpoint = parseEmbeddedCheckpoint(obj['checkpoint'], `${what}.checkpoint`);
  if (invitation.vault_id !== vaultId || invitation.invite_id !== inviteId) fail('bad_request', `${what}.invitation is another invitation`);
  if (checkpoint.vault_id !== vaultId) fail('bad_request', `${what}.checkpoint names another vault`);
  return {
    v: 1,
    vault_id: vaultId,
    invite_id: inviteId,
    initiator: asId(obj['initiator'], `${what}.initiator`),
    nonce_i: asB64(obj['nonce_i'], `${what}.nonce_i`, NONCE_BYTES),
    commit: asB64(obj['commit'], `${what}.commit`, HASH_BYTES),
    attempt: asInt(obj['attempt'], `${what}.attempt`, 1, INVITE_MAX_OFFER_ATTEMPTS),
    invitation,
    checkpoint,
    ts: asInt(obj['ts'], `${what}.ts`),
    sig: asB64(obj['sig'], `${what}.sig`, 64),
  };
}

export function signInviteOffer(fields: UnsignedInviteOffer, secretKey: Uint8Array): InviteOffer {
  const doc = signObject(SIGN_CONTEXT.inviteOffer, { v: 1 as const, ...fields }, secretKey);
  return parseInviteOffer(doc);
}

export interface VerifyInviteOfferOptions {
  /** The parsed `aki1-` code the joiner holds. */
  code: InviteCode;
  /** The joiner's own commit. */
  commit: string;
  /** The joiner's clock (unix ms). */
  now: number;
  /** True once the joiner revealed for this commit: every further offer is refused. */
  revealed: boolean;
}

/**
 * The joiner's check before it reveals, in order: shape (`unsupported_version`
 * / `bad_request`); a revealed commit takes no further offer (`forbidden`);
 * `vault_id`/`invite_id` of the code (`bad_request`); `initiator` is
 * `kid(inviter_sign_pub)` (`forbidden`); offer signature under
 * `inviter_sign_pub` (`invalid_signature`); `commit` is its own (`forbidden`);
 * the embedded invitation names `initiator` (`forbidden`), its signature
 * (`invalid_signature`), `secret_hash` = sha256(code secret), its role the
 * code's (`forbidden`), `iat` not ahead (`bad_request`) and `now < exp`
 * (`forbidden`); offer `ts` in `[iat, exp)` (`bad_request`); the checkpoint's
 * author is `initiator` (`forbidden`) and its signature (`invalid_signature`).
 * The joiner never fetches a signer key from the Worker.
 */
export function verifyInviteOffer(value: unknown, opts: VerifyInviteOfferOptions): InviteOffer {
  const offer = parseInviteOffer(value);
  if (opts.revealed) fail('forbidden', 'this commit was already revealed; start a new join');
  const { code } = opts;
  if (offer.vault_id !== code.vault_id || offer.invite_id !== code.invite_id) fail('bad_request', 'offer belongs to another invitation');
  if (offer.initiator !== deviceIdFromSignPub(code.inviter_sign_pub)) fail('forbidden', 'offer is not from the inviter');
  verifyObject(SIGN_CONTEXT.inviteOffer, offer, code.inviter_sign_pub);
  if (offer.commit !== opts.commit) fail('forbidden', 'offer answers another commit');
  const inv = offer.invitation;
  if (inv.inviter !== offer.initiator) fail('forbidden', 'invitation is not from the inviter');
  verifyObject(SIGN_CONTEXT.invite, inv, code.inviter_sign_pub);
  if (inv.secret_hash !== inviteSecretHash(code.secret)) fail('forbidden', 'invitation does not match the invite secret');
  if (inv.role !== code.role) fail('forbidden', 'invitation role is not the code role');
  checkInvitationTime(inv, opts.now);
  if (offer.ts < inv.iat || offer.ts >= inv.exp) fail('bad_request', 'offer is outside the invitation lifetime');
  if (offer.checkpoint.author !== offer.initiator) fail('forbidden', 'offer checkpoint is not from the inviter');
  verifyObject(SIGN_CONTEXT.checkpoint, offer.checkpoint, code.inviter_sign_pub);
  return offer;
}

// ---------------------------------------------------------------------------
// invite_accept and cancellation

export function parseInviteAccept(value: unknown, what = 'invite accept'): InviteAccept {
  const obj = asObject(value, what);
  checkVersion(obj, what);
  exactKeys(obj, ACCEPT_KEYS, what);
  return {
    v: 1,
    vault_id: asId(obj['vault_id'], `${what}.vault_id`),
    invite_id: asId(obj['invite_id'], `${what}.invite_id`),
    author: asId(obj['author'], `${what}.author`),
    transcript_hash: asB64(obj['transcript_hash'], `${what}.transcript_hash`, HASH_BYTES),
    joiner_record_hash: asB64(obj['joiner_record_hash'], `${what}.joiner_record_hash`, HASH_BYTES),
    ts: asInt(obj['ts'], `${what}.ts`),
    sig: asB64(obj['sig'], `${what}.sig`, 64),
  };
}

export function signInviteAccept(fields: UnsignedInviteAccept, secretKey: Uint8Array): InviteAccept {
  return parseInviteAccept(signObject(SIGN_CONTEXT.inviteAccept, { v: 1 as const, ...fields }, secretKey));
}

/**
 * The joiner's check of `invite_accept`, in order: shape; `vault_id`/`invite_id`
 * of the code (`bad_request`); `author` is `kid(inviter_sign_pub)`
 * (`forbidden`); signature (`invalid_signature`); `transcript_hash` is
 * `b64(sha256(transcript))` of its own SAS input and `joiner_record_hash` its
 * own device record (`forbidden`).
 */
export function verifyInviteAccept(value: unknown, opts: { code: InviteCode; sas: SasInput }): InviteAccept {
  const acc = parseInviteAccept(value);
  if (acc.vault_id !== opts.code.vault_id || acc.invite_id !== opts.code.invite_id) fail('bad_request', 'invite_accept belongs to another invitation');
  if (acc.author !== deviceIdFromSignPub(opts.code.inviter_sign_pub)) fail('forbidden', 'invite_accept is not from the inviter');
  verifyObject(SIGN_CONTEXT.inviteAccept, acc, opts.code.inviter_sign_pub);
  if (acc.transcript_hash !== sasDigest(opts.sas)) fail('forbidden', 'invite_accept binds another SAS transcript');
  if (acc.joiner_record_hash !== inviteJoinerRecordHash(opts.sas.joiner)) fail('forbidden', 'invite_accept binds another device record');
  return acc;
}

export function parseInviteCancel(value: unknown, what = 'invite cancel'): InviteCancel {
  const obj = asObject(value, what);
  checkVersion(obj, what);
  exactKeys(obj, CANCEL_KEYS, what, ['joiner_record_hash']);
  const scope = asEnum(obj['scope'], INVITE_CANCEL_SCOPES, `${what}.scope`);
  const hasHash = Object.prototype.hasOwnProperty.call(obj, 'joiner_record_hash');
  if (hasHash !== (scope === 'join')) fail('bad_request', `${what}.joiner_record_hash is required for scope join and refused otherwise`);
  const doc: InviteCancel = {
    v: 1,
    vault_id: asId(obj['vault_id'], `${what}.vault_id`),
    invite_id: asId(obj['invite_id'], `${what}.invite_id`),
    scope,
    author: asId(obj['author'], `${what}.author`),
    ts: asInt(obj['ts'], `${what}.ts`),
    sig: asB64(obj['sig'], `${what}.sig`, 64),
  };
  if (hasHash) doc.joiner_record_hash = asB64(obj['joiner_record_hash'], `${what}.joiner_record_hash`, HASH_BYTES);
  return doc;
}

export function signInviteCancel(fields: UnsignedInviteCancel, secretKey: Uint8Array): InviteCancel {
  return parseInviteCancel(signObject(SIGN_CONTEXT.inviteCancel, { v: 1 as const, ...fields }, secretKey));
}

/**
 * Verify a cancellation against the verified state: shape; `vault_id`
 * (`bad_request`); author a current human owner device (`forbidden`; any owner
 * device may cancel); signature (`invalid_signature`).
 */
export function verifyInviteCancel(value: unknown, state: MembershipState): InviteCancel {
  const doc = parseInviteCancel(value);
  if (doc.vault_id !== state.vault_id) fail('bad_request', 'cancellation belongs to another vault');
  const author = ownerDevice(state, doc.author, 'cancellation author');
  verifyObject(SIGN_CONTEXT.inviteCancel, doc, author.sign_pub);
  return doc;
}

// ---------------------------------------------------------------------------
// Inviter device: attempts and wrong SAS entries

/** Local, never-synced approval state the inviter device keeps per invitation. */
export interface InviteApprovalState {
  /** Offers signed so far (spent even when the join fails). */
  attempts: number;
  /** Wrong SAS entries typed so far. */
  wrong_entries: number;
  /** Commit of the one live offer, or null. */
  live: string | null;
  /** `open` until accepted or cancelled. */
  status: 'open' | 'accepted' | 'cancelled';
}

export type InviteApprovalEvent =
  | { type: 'join' }
  | { type: 'offer'; commit: string }
  | { type: 'sas'; commit: string; match: boolean }
  | { type: 'abandon'; commit: string };

export type InviteApprovalAction =
  | { action: 'none' }
  | { action: 'offer'; attempt: number }
  | { action: 'accept' }
  | { action: 'cancel'; scope: InviteCancelScope };

export const INITIAL_INVITE_APPROVAL: InviteApprovalState = { attempts: 0, wrong_entries: 0, live: null, status: 'open' };

/**
 * One step of the inviter device's approval state (spec §3.15). A `join`
 * changes nothing: a join neither uses up nor voids the invitation. An `offer`
 * needs an open invitation (`forbidden`), no live offer (`conflict`) and an
 * unspent attempt (`forbidden` past `a`). A `sas` or `abandon` names the live
 * commit (`forbidden` otherwise). A match accepts; a mismatch cancels the join,
 * and the third mismatch cancels the invitation. An abandoned offer keeps its
 * attempt spent.
 */
export function inviteApprovalStep(state: InviteApprovalState, event: InviteApprovalEvent): { state: InviteApprovalState; result: InviteApprovalAction } {
  switch (event.type) {
    case 'join':
      return { state, result: { action: 'none' } };
    case 'offer': {
      if (state.status !== 'open') fail('forbidden', 'invitation is closed');
      if (state.live !== null) fail('conflict', 'an offer is already live for this invitation');
      if (state.attempts >= INVITE_MAX_OFFER_ATTEMPTS) fail('forbidden', 'every offer attempt of this invitation is spent');
      asB64(event.commit, 'commit', HASH_BYTES);
      const attempts = state.attempts + 1;
      return { state: { ...state, attempts, live: event.commit }, result: { action: 'offer', attempt: attempts } };
    }
    case 'sas':
    case 'abandon': {
      if (state.status !== 'open' || state.live === null || state.live !== event.commit) fail('forbidden', 'no live offer for this commit');
      if (event.type === 'abandon') return { state: { ...state, live: null }, result: { action: 'none' } };
      if (event.match) return { state: { ...state, live: null, status: 'accepted' }, result: { action: 'accept' } };
      const wrong = state.wrong_entries + 1;
      if (wrong >= INVITE_MAX_WRONG_SAS) return { state: { ...state, wrong_entries: wrong, live: null, status: 'cancelled' }, result: { action: 'cancel', scope: 'invitation' } };
      return { state: { ...state, wrong_entries: wrong, live: null }, result: { action: 'cancel', scope: 'join' } };
    }
    default:
      return fail('bad_request', 'unknown approval event');
  }
}

// ---------------------------------------------------------------------------
// Derived state (readers)

export type InvitationStatus = 'pending' | 'joined' | 'accepted' | 'cancelled' | 'expired';

/**
 * Derive an invitation's state from verified documents (spec §3.15): `accepted`
 * once the chain holds the `member_add`; else `cancelled` by a verified
 * cancellation of scope `invitation`; else `expired` when `now >= exp`; else
 * `joined` while any join is live; else `pending`. Join-scoped cancellations and
 * further joins never end the invitation.
 */
export function deriveInvitationStatus(args: {
  invitation: Invitation;
  now: number;
  liveJoins: number;
  cancellations: readonly InviteCancel[];
  memberAdded: boolean;
}): InvitationStatus {
  const inv = args.invitation;
  if (args.memberAdded) return 'accepted';
  const cancelled = args.cancellations.some((c) => c.vault_id === inv.vault_id && c.invite_id === inv.invite_id && c.scope === 'invitation');
  if (cancelled) return 'cancelled';
  if (args.now >= inv.exp) return 'expired';
  return asInt(args.liveJoins, 'liveJoins') > 0 ? 'joined' : 'pending';
}

// ---------------------------------------------------------------------------
// Joiner, after the member_add

/**
 * The joiner's second stage (ADR 0003 D8), in order: verify the chain from
 * `trust_anchor` with the offer's checkpoint as witnessed (`forbidden` /
 * `rollback`, so an older prefix fails); a `shared` vault (`forbidden`); a
 * `member_add` after the checkpoint whose body carries exactly its own device
 * record byte for byte, its account and the invited role (`forbidden` when
 * absent); its author is the offer's `initiator` and was a current human owner
 * device just before it (`forbidden`); the device is still current at the head
 * (`forbidden`). Returns the `seq` of that `member_add`.
 */
export function verifyInviteMembership(chain: readonly unknown[], opts: { code: InviteCode; offer: InviteOffer; device: DeviceRecord }): number {
  const { code, offer } = opts;
  const device = parseInviteeDevice(opts.device, 'device');
  const witnessed = { vault_id: code.vault_id, membership_seq: offer.checkpoint.membership_seq, membership_head: offer.checkpoint.membership_head };
  const head = verifyMembershipChain(chain, { vaultId: code.vault_id, trustedAnchor: code.trust_anchor, witnessedCheckpoint: witnessed });
  if (head.vault_kind !== 'shared') fail('forbidden', 'invitations exist only in shared vaults');
  const record = cjson(device);
  let seq = -1;
  for (let i = offer.checkpoint.membership_seq + 1; i < chain.length; i++) {
    const ev = parseMembershipEvent(chain[i]);
    if (ev.type !== 'member_add') continue;
    const devices = ev.body['devices'];
    if (!Array.isArray(devices) || !devices.some((d) => cjson(d as never) === record)) continue;
    if (devices.length !== 1 || ev.body['account'] !== device.account || ev.body['role'] !== offer.invitation.role) fail('forbidden', 'member_add does not add exactly the revealed device with the invited role');
    if (ev.author !== offer.initiator) fail('forbidden', 'member_add is not from the inviter');
    ownerDevice(verifyMembershipChain(chain.slice(0, i), { vaultId: code.vault_id, trustedAnchor: code.trust_anchor }), ev.author, 'member_add author');
    seq = i;
    break;
  }
  if (seq < 0) fail('forbidden', 'the chain does not add this device');
  if (!head.devices.some((d) => cjson(d) === record)) fail('forbidden', 'the invited device is no longer current');
  return seq;
}
