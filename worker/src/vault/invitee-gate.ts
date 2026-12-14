/**
 * The invitee identity (spec §9 item 4, §9.10, ADR 0003 D4): a device outside the vault posts a
 * join or a reveal, or reads the offer or `invite_accept` bound to its own commit. Admitted only
 * for an `email_otp` session presenting its key in `AKV-Device-Key` (token `did` =
 * kid(key), proof verified under it), a device that is neither a current nor a removed device of
 * the vault, of an account that is not a member. A join also needs a `secret` hashing to the
 * invitation's `secret_hash`; the other three need a live join of the caller's `sub` and `did`
 * under that commit. After its `member_add` lands, the joining device may still read its own
 * `invite_accept` (D8: it verifies it before the chain).
 *
 * Unknown vault, unknown invitation, wrong secret, an expired, void, cancelled or accepted
 * invitation and another caller's join all answer the same `403 forbidden` from the same final
 * check, and a vault that does not exist runs the same lookups (`MISSING_VAULT_LOOKUP` answers
 * them with null) without touching storage. In an existing vault the path spends a per-account
 * budget (`invite_identity_requests_per_window`) and its refusals a per-account refused budget,
 * because an outsider can mint any number of device IDs.
 */
import { b64decodeLength, deviceIdFromSignPub, inviteSecretHash, parseInviteJoin, parseInviteReveal, type JsonObject, type MembershipState } from '@ak-vault/protocol';
import type { Scope } from '../auth/jwt-verify.js';
import { ApiError } from '../http/errors.js';
import type { InviteLookup } from './invitation-store.js';
import { parseBodyObject, requireKeys } from './request-body.js';
import { enforceRateLimit, requireRateBudget, requireScope, verifyRequestProof } from './request-guard.js';
import type { VaultRequest } from './vault-request.js';

const READ: readonly Scope[] = ['vault:read'];
const WRITE: readonly Scope[] = ['vault:write'];

/** Shape checks that need no vault state: the same for a vault that exists and one that does not. */
function parseInviteeBody(req: VaultRequest): JsonObject | null {
  if (req.op === 'invite.join') {
    const body = parseBodyObject(req.body);
    requireKeys(body, ['join']);
    const join = parseInviteJoin(body['join']);
    if (join.vault_id !== req.vaultId || join.invite_id !== req.inviteId) throw new ApiError('bad_request');
    return body;
  }
  if (req.op === 'invite.reveal') {
    const body = parseBodyObject(req.body);
    requireKeys(body, ['reveal']);
    const reveal = parseInviteReveal(body['reveal']);
    if (reveal.vault_id !== req.vaultId || reveal.invite_id !== req.inviteId || reveal.commit !== req.joinCommit) throw new ApiError('bad_request');
    return body;
  }
  return null;
}

/**
 * Admit an invitee or throw. `sql` and `state` are null for a vault that does not exist: the
 * proof signature is still checked (nothing is burned or counted) and `lookup` answers null.
 */
export function gateInvitee(req: VaultRequest, ctx: { sql: SqlStorage | null; state: MembershipState | null; lookup: InviteLookup }): { body: JsonObject | null } {
  if (req.claims.kind !== 'email_otp') throw new ApiError('forbidden');
  const { sub, did } = req.claims;
  let signPub: string;
  try {
    signPub = req.deviceKey ?? '';
    b64decodeLength(signPub, 32);
    if (deviceIdFromSignPub(signPub) !== did) throw new ApiError('unauthorized');
  } catch {
    throw new ApiError('unauthorized');
  }
  const posting = req.op === 'invite.join' || req.op === 'invite.reveal';
  requireScope(req.claims.scope, posting ? WRITE : READ);
  const body = parseInviteeBody(req);
  if (ctx.sql) requireRateBudget(ctx.sql, 'invite_identity', sub, req.nowMs);
  verifyRequestProof(ctx.sql, req, signPub);
  if (ctx.sql) enforceRateLimit(ctx.sql, 'invite_identity', sub, req.nowMs);

  // The same lookups whatever exists; the decision below is one uniform refusal.
  const found = ctx.lookup.invitation(req.inviteId!);
  const join = req.op === 'invite.join' ? null : ctx.lookup.join(req.inviteId!, req.joinCommit!);
  const secretHash = req.op === 'invite.join' ? inviteSecretHash(parseInviteJoin(body!['join']).secret) : null;

  const state = ctx.state;
  const outsider = state !== null && !state.devices.some((d) => d.device_id === did) && !state.removed_device_ids.includes(did) && !state.members.some((m) => m.account === sub);
  const ownJoin = join !== null && join.account === sub && join.device_id === did && join.sign_pub === signPub;
  let admitted: boolean;
  switch (req.op) {
    case 'invite.join':
      admitted = outsider && found !== null && found.status === 'open' && secretHash === found.row.secret_hash;
      break;
    case 'invite.reveal':
    case 'invite.offer_get':
      admitted = outsider && found !== null && found.status === 'open' && ownJoin;
      break;
    case 'invite.accept_get': {
      // Before its member_add the joiner is an outsider; after it, the device the join attested.
      const joined = state !== null && state.devices.some((d) => d.device_id === did && d.account === sub && d.sign_pub === signPub);
      admitted = (outsider || joined) && found !== null && (found.status === 'open' || found.status === 'accepted') && ownJoin;
      break;
    }
    default:
      admitted = false;
  }
  if (!admitted) throw new ApiError('forbidden');
  return { body };
}
