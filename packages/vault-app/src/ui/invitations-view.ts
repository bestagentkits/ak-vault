/**
 * Invitations section of the Vault access tab: a read-only list (ADR 0003 D9).
 * There is no button, form or handler here: creating, cancelling, offering and
 * approving an invitation happen on the inviting owner's CLI device. States are
 * the ones this browser derived from verified documents; the Worker's own state
 * appears only as a note when it differs. The joiner's account ID and label are
 * inserted as text (the DOM builder has no HTML sink); no email is ever shown.
 */
import type { InvitationEntry, InvitationsPanel, InvitationState, InvitationView, JoinStage, JoinView, UnverifiableReason, WorkerState } from '../sync/invitations.js';
import { h, type Child } from './dom.js';

const STATE_TEXT: Record<InvitationState, string> = {
  pending: 'Pending: no one has joined yet.',
  joined: 'Joined: someone used the code and waits for the inviting owner device to confirm the six-digit code.',
  accepted: 'Accepted: the membership chain holds the owner-signed addition of the joining device.',
  cancelled: 'Cancelled by an owner device.',
  expired: 'Expired by this browser’s clock. The owner can issue a new invitation.',
  void: 'Void: the inviting device is no longer a current owner device, so this invitation can no longer complete.',
};

const STATE_BADGE: Record<InvitationState, string> = {
  pending: 'badge',
  joined: 'badge badge-rot-ok',
  accepted: 'badge badge-rot-ok',
  cancelled: 'badge badge-conflict',
  expired: 'badge badge-conflict',
  void: 'badge badge-conflict',
};

const STAGE_TEXT: Record<JoinStage, string> = {
  joined: 'joined, waiting for the owner device',
  offered: 'offer sent by the owner device',
  revealed: 'device revealed, waiting for the six-digit code',
  accepted: 'added to the vault',
};

const WORKER_TEXT: Record<WorkerState, string> = {
  open: 'open', accepted: 'accepted', cancelled: 'cancelled', expired: 'expired', void: 'void',
};

const UNVERIFIABLE_TEXT: Record<UnverifiableReason, string> = {
  malformed: 'The server returned an invitation this browser cannot read.',
  other_vault: 'The server returned an invitation of another vault.',
  unknown_signer: 'Its signer is not an owner device this vault’s membership chain knows.',
  bad_signature: 'Its signature does not verify.',
  future_iat: 'It is issued in the future by this browser’s clock. Check that this computer’s clock is correct.',
};

function date(ms: number): string {
  const d = new Date(ms);
  return Number.isNaN(d.getTime()) ? 'an unreadable time' : `${d.toISOString().slice(0, 16).replace('T', ' ')} UTC`;
}

/** Until the reveal verifies, the account is only what the Worker attested. */
function accountVerified(stage: JoinStage): boolean {
  return stage === 'revealed' || stage === 'accepted';
}

function joinRow(j: JoinView): HTMLElement {
  const stage = j.ended ? 'ended by an owner device' : `${STAGE_TEXT[j.stage]}${j.lapsed ? ', expired' : ''}`;
  return h('li', { 'data-testid': 'invitation-join' }, [
    h('span', { 'data-testid': 'join-account' }, [`Account ${j.account}`]),
    accountVerified(j.stage) ? null : h('span', { class: 'muted', 'data-testid': 'join-account-unverified' }, [' (as reported by the server)']),
    j.label !== null ? ' — label: ' : null,
    j.label !== null ? h('span', { class: 'name', 'data-testid': 'join-label' }, [j.label]) : null,
    h('span', { 'data-testid': 'join-stage' }, [` (${stage})`]),
  ]);
}

function invitationRow(v: InvitationView): HTMLElement {
  const notes: Child[] = [];
  if (v.cancelledJoins > 0) notes.push(h('p', { class: 'muted' }, [`${v.cancelledJoins} join attempt(s) ended by an owner device.`]));
  if (v.unverifiedDocuments > 0) {
    notes.push(h('p', { class: 'muted', 'data-testid': 'invitation-unverified-docs' }, [`${v.unverifiedDocuments} document(s) of this invitation did not verify and are ignored.`]));
  }
  if (v.serverDiffers) {
    notes.push(h('p', { class: 'muted', 'data-testid': 'invitation-server-state' }, [`The server reports it ${WORKER_TEXT[v.serverDiffers]}; the state above is what this browser verified.`]));
  }
  return h('li', { class: 'item', 'data-testid': 'invitation' }, [
    h('div', { class: 'item-head' }, [
      h('span', { class: 'name' }, [`Invitation ${v.shortId} as ${v.role}`]),
      h('span', { class: 'meta' }, [h('span', { class: STATE_BADGE[v.state], 'data-testid': 'invitation-state' }, [v.state])]),
    ]),
    h('p', {}, [STATE_TEXT[v.state]]),
    h('p', { class: 'muted', 'data-testid': 'invitation-signer' }, [
      v.inviterCurrentOwner
        ? `Signed by owner device ${v.inviterShortId}, ${date(v.issuedMs)}; expires ${date(v.expiresMs)}.`
        : `Signed by device ${v.inviterShortId} (no longer an owner device), ${date(v.issuedMs)}; expires ${date(v.expiresMs)}.`,
    ]),
    v.joins.length > 0 ? h('ul', { class: 'devices' }, v.joins.map(joinRow)) : null,
    ...notes,
  ]);
}

function entryRow(e: InvitationEntry): HTMLElement {
  if (e.kind === 'invitation') return invitationRow(e);
  return h('li', { class: 'item', 'data-testid': 'invitation-unverifiable' }, [
    h('div', { class: 'item-head' }, [h('span', { class: 'name' }, ['Unverifiable document']), h('span', { class: 'meta' }, [h('span', { class: 'badge badge-conflict' }, ['unverifiable'])])]),
    h('p', {}, [`${UNVERIFIABLE_TEXT[e.reason]} It is not shown as an invitation and grants nothing.`]),
  ]);
}

const READ_ONLY_TEXT =
  'Read-only. Creating, cancelling and approving an invitation, and confirming the six-digit code, happen on the inviting owner’s CLI device, never in this browser. An account becomes a member only when that device signs it in.';

/** The invitations section; the caller omits it where the deployment does not serve invitations. */
export function invitationsSection(panel: InvitationsPanel): HTMLElement {
  const body: Child[] = [h('p', { class: 'muted', 'data-testid': 'invitations-read-only' }, [READ_ONLY_TEXT])];
  if (panel.kind === 'owners_only') {
    body.push(h('p', { 'data-testid': 'invitations-owners-only' }, ['Only owner devices see this vault’s invitations.']));
  } else if (panel.kind === 'error') {
    body.push(h('p', { class: 'notice notice-error', 'data-testid': 'invitations-error' }, ['The invitation list could not be loaded. Refresh to try again.']));
  } else if (panel.entries.length === 0) {
    body.push(h('p', { 'data-testid': 'invitations-empty' }, ['No invitations.']));
  } else {
    body.push(h('ul', { class: 'items', 'data-testid': 'invitation-list' }, panel.entries.map(entryRow)));
  }
  return h('section', { 'aria-labelledby': 'h-invites', 'data-testid': 'invitations-section' }, [h('h3', { id: 'h-invites' }, ['Invitations']), ...body]);
}
