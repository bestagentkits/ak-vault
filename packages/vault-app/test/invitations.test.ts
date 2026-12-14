// @vitest-environment happy-dom
/**
 * Read-only invitations in the Vault access tab (spec §3.15, §9.10, ADR 0003 D9):
 * every document is verified against the verified chain and the state derived
 * here, never taken from the Worker; unverifiable documents are shown as such;
 * the joiner label is text; the browser never writes. Documents come from the
 * synthetic `invite.json` vectors, re-signed where a test needs a variant.
 */
import { readFileSync } from 'node:fs';
import { join as pathJoin } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  b64decode,
  createDeviceKeys,
  inviteCommit,
  parseMembershipEvent,
  signInvitation,
  signInviteOffer,
  verifyMembershipChain,
  type MembershipState,
} from '@ak-vault/protocol';
import { fetchInvitations, invitationsPublished, verifyInvitationEntry, verifyInvitations, type InvitationView } from '../src/sync/invitations.js';
import { invitationsSection } from '../src/ui/invitations-view.js';
import type { AkvClient } from '../src/sync/akv-client.js';
import { ACCOUNT, FakeWorld } from './helpers/fake-world.js';
import { Browser, byTestId } from './helpers/dashboard-page.js';

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Vec = any;
const v: Vec = JSON.parse(readFileSync(pathJoin(process.cwd(), '../../protocol/v1/vectors/invite.json'), 'utf8'));
const SK = b64decode(v.inviter.sign_seed);
const strip = ({ v: _v, sig: _s, ...rest }: Vec) => rest;

const sharedEvents = (v.chains.shared as unknown[]).map((e) => parseMembershipEvent(e));
const addedEvents = [...(v.chains.shared as unknown[]), v.appended.invited].map((e) => parseMembershipEvent(e));
const STATE: MembershipState = verifyMembershipChain(v.chains.shared);
const ADDED_STATE: MembershipState = verifyMembershipChain([...v.chains.shared, v.appended.invited]);
const NOW: number = v.invitation.iat + 60_000;

function entry(over: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    invite_id: v.invitation.invite_id, state: 'open', created_at: v.invitation.iat, expires_at: v.invitation.exp,
    invitation: v.invitation, cancellations: [], joins: [], ...over,
  };
}

function join(over: Record<string, unknown> = {}): Record<string, unknown> {
  const d = v.reveal.device;
  return { commit: v.commit, account: d.account, device_id: d.device_id, sign_pub: d.sign_pub, created_at: NOW, expires_at: NOW + 15 * 60_000, ...over };
}

function asInvitation(e: ReturnType<typeof verifyInvitationEntry>): InvitationView {
  expect(e.kind).toBe('invitation');
  return e as InvitationView;
}

function flipSig<T extends { sig: string }>(doc: T): T {
  const c = doc.sig[0] === 'A' ? 'B' : 'A';
  return { ...doc, sig: c + doc.sig.slice(1) };
}

describe('state derivation', () => {
  it('derives pending for an invitation with no join', () => {
    const view = asInvitation(verifyInvitationEntry(entry(), STATE, sharedEvents, NOW));
    expect(view).toMatchObject({ state: 'pending', role: 'editor', joins: [], unverifiedDocuments: 0, serverDiffers: null });
    expect(view.shortId).toBe(v.invitation.invite_id.slice(0, 8));
  });

  it('derives joined from a live join and shows the label only once the reveal is bound to the signed offer', () => {
    const committed = asInvitation(verifyInvitationEntry(entry({ joins: [join()] }), STATE, sharedEvents, NOW));
    expect(committed.state).toBe('joined');
    expect(committed.joins).toEqual([{ account: v.reveal.device.account, label: null, stage: 'joined', lapsed: false, ended: false }]);
    const revealed = asInvitation(verifyInvitationEntry(entry({ joins: [join({ offer: v.offer, reveal: v.reveal })] }), STATE, sharedEvents, NOW));
    expect(revealed.state).toBe('joined');
    expect(revealed.joins[0]).toMatchObject({ stage: 'revealed', label: v.reveal.label });
  });

  it('derives pending again once the only join has lapsed', () => {
    const view = asInvitation(verifyInvitationEntry(entry({ joins: [join({ expires_at: NOW - 1 })] }), STATE, sharedEvents, NOW));
    expect(view.state).toBe('pending');
    expect(view.joins[0]!.lapsed).toBe(true);
  });

  it('derives accepted only when the chain holds the member_add of the revealed record', () => {
    const full = join({ offer: v.offer, reveal: v.reveal, invite_accept: v.invite_accept, expires_at: null });
    const accepted = asInvitation(verifyInvitationEntry(entry({ state: 'open', joins: [full] }), ADDED_STATE, addedEvents, NOW));
    expect(accepted.state).toBe('accepted');
    expect(accepted.joins[0]!.stage).toBe('accepted');
    expect(accepted.unverifiedDocuments).toBe(0);
    expect(accepted.serverDiffers).toBe('open');
    // The Worker claims accepted, but the chain this browser verified holds no member_add: not accepted.
    const claimed = asInvitation(verifyInvitationEntry(entry({ state: 'accepted', joins: [full] }), STATE, sharedEvents, NOW));
    expect(claimed.state).not.toBe('accepted');
    expect(claimed.serverDiffers).toBe('accepted');
  });

  it('derives cancelled from a verified cancellation of scope invitation, and ignores a join-scoped one', () => {
    const cancelled = asInvitation(verifyInvitationEntry(entry({ state: 'cancelled', cancellations: [v.cancel_join, v.cancel_invitation] }), STATE, sharedEvents, NOW));
    expect(cancelled).toMatchObject({ state: 'cancelled', cancelledJoins: 1, serverDiffers: null });
    const joinOnly = asInvitation(verifyInvitationEntry(entry({ cancellations: [v.cancel_join] }), STATE, sharedEvents, NOW));
    expect(joinOnly.state).toBe('pending');
  });

  it('derives expired by its own clock, whatever the Worker says', () => {
    const view = asInvitation(verifyInvitationEntry(entry({ state: 'open' }), STATE, sharedEvents, v.invitation.exp));
    expect(view).toMatchObject({ state: 'expired', serverDiffers: 'open' });
  });

  it('derives void when the inviter was removed or demoted, from its verified signature', () => {
    const inviter = STATE.devices.find((d) => d.device_id === v.invitation.inviter)!;
    const removed: MembershipState = {
      ...STATE,
      devices: STATE.devices.filter((d) => d.device_id !== inviter.device_id),
      removals: [...STATE.removals, { device_id: inviter.device_id, sign_pub: inviter.sign_pub, removed_seq: STATE.seq, key_epoch: STATE.key_epoch, log_fence: 0, log_head: '', role: 'owner', kind: 'human' }],
    };
    expect(asInvitation(verifyInvitationEntry(entry({ state: 'void' }), removed, sharedEvents, NOW))).toMatchObject({ state: 'void', serverDiffers: null });
    const demoted: MembershipState = {
      ...STATE,
      devices: STATE.devices.map((d) => (d.device_id === inviter.device_id ? { ...d, role: 'editor' as const } : d)),
      role_changes: [...STATE.role_changes, { device_id: inviter.device_id, changed_seq: STATE.seq, prev_role: 'owner', role: 'editor', log_fence: null, log_head: null }],
    };
    expect(asInvitation(verifyInvitationEntry(entry({ joins: [join()] }), demoted, sharedEvents, NOW)).state).toBe('void');
    // A void invitation that was accepted earlier stays accepted.
    const full = join({ offer: v.offer, reveal: v.reveal, invite_accept: v.invite_accept, expires_at: null });
    const removedAfter: MembershipState = { ...removed, seq: ADDED_STATE.seq };
    expect(asInvitation(verifyInvitationEntry(entry({ joins: [full] }), removedAfter, addedEvents, NOW)).state).toBe('accepted');
  });
});

describe('signer and join cancellation', () => {
  it('refuses an invitation signed by a device that was never an owner, current or removed', () => {
    const editor = createDeviceKeys({ account: 'acct-erin', role: 'editor', kind: 'human' });
    const forged = signInvitation({ ...strip(v.invitation), inviter: editor.record.device_id }, editor.signSecret);
    const withEditor: MembershipState = { ...STATE, devices: [...STATE.devices, editor.record] };
    expect(verifyInvitationEntry(entry({ invitation: forged, state: 'void' }), withEditor, sharedEvents, NOW)).toEqual({ kind: 'unverifiable', reason: 'unknown_signer' });
    const removedEditor: MembershipState = {
      ...STATE,
      removals: [...STATE.removals, { device_id: editor.record.device_id, sign_pub: editor.record.sign_pub, removed_seq: STATE.seq, key_epoch: STATE.key_epoch, log_fence: 0, log_head: '', role: 'editor', kind: 'human' }],
    };
    expect(verifyInvitationEntry(entry({ invitation: forged, state: 'void' }), removedEditor, sharedEvents, NOW)).toEqual({ kind: 'unverifiable', reason: 'unknown_signer' });
    // The same editor, once an owner and since demoted, signs a void invitation.
    const demotedOwner: MembershipState = {
      ...withEditor,
      role_changes: [...STATE.role_changes, { device_id: editor.record.device_id, changed_seq: STATE.seq, prev_role: 'owner', role: 'editor', log_fence: null, log_head: null }],
    };
    const view = asInvitation(verifyInvitationEntry(entry({ invitation: forged, state: 'void' }), demotedOwner, sharedEvents, NOW));
    expect(view).toMatchObject({ state: 'void', inviterCurrentOwner: false });
    expect(byTestId(invitationsSection({ kind: 'list', entries: [view] }), 'invitation-signer').textContent).toContain('no longer an owner device');
  });

  it('ends a revealed join named by a verified join-scoped cancellation, whatever the Worker keeps serving', () => {
    const revealed = join({ offer: v.offer, reveal: v.reveal });
    const view = asInvitation(verifyInvitationEntry(entry({ state: 'open', cancellations: [v.cancel_join], joins: [revealed] }), STATE, sharedEvents, NOW));
    expect(view.state).toBe('pending');
    expect(view.joins[0]).toMatchObject({ stage: 'revealed', ended: true, lapsed: false });
    expect(byTestId(invitationsSection({ kind: 'list', entries: [view] }), 'join-stage').textContent).toContain('ended by an owner device');
    // A forged join-scoped cancellation ends nothing.
    const forged = asInvitation(verifyInvitationEntry(entry({ cancellations: [flipSig(v.cancel_join)], joins: [revealed] }), STATE, sharedEvents, NOW));
    expect(forged).toMatchObject({ state: 'joined', unverifiedDocuments: 1 });
    expect(forged.joins[0]!.ended).toBe(false);
  });

  it('marks the joiner account as reported by the server until the reveal verifies', () => {
    const view = asInvitation(verifyInvitationEntry(entry({ joins: [join(), join({ offer: v.offer, reveal: v.reveal })] }), STATE, sharedEvents, NOW));
    const el = invitationsSection({ kind: 'list', entries: [view] });
    const rows = el.querySelectorAll('[data-testid="invitation-join"]');
    expect(rows[0]!.querySelector('[data-testid="join-account-unverified"]')?.textContent).toContain('reported by the server');
    expect(rows[1]!.querySelector('[data-testid="join-account-unverified"]')).toBeNull();
    expect(byTestId(el, 'invitation-signer').textContent).toContain('Signed by owner device');
  });

  it('shows a future invitation with clock wording', () => {
    const e = verifyInvitationEntry(entry(), STATE, sharedEvents, v.invitation.iat - 61_000);
    expect(e).toEqual({ kind: 'unverifiable', reason: 'future_iat' });
    expect(byTestId(invitationsSection({ kind: 'list', entries: [e] }), 'invitation-unverifiable').textContent).toContain('clock');
  });
});

describe('unverifiable documents', () => {
  it('shows an invitation whose signature does not verify as unverifiable, never as an invitation', () => {
    expect(verifyInvitationEntry(entry({ invitation: flipSig(v.invitation) }), STATE, sharedEvents, NOW)).toEqual({ kind: 'unverifiable', reason: 'bad_signature' });
  });

  it('refuses a signer the chain does not know, another vault and garbage', () => {
    const stranger = createDeviceKeys({ account: 'acct-mallory', role: 'owner', kind: 'human' });
    const forged = signInvitation({ ...strip(v.invitation), inviter: stranger.record.device_id }, stranger.signSecret);
    expect(verifyInvitationEntry(entry({ invitation: forged }), STATE, sharedEvents, NOW)).toEqual({ kind: 'unverifiable', reason: 'unknown_signer' });
    const other = signInvitation({ ...strip(v.invitation), vault_id: 'AAAAAAAAAAAAAAAAAAAAAA' }, SK);
    expect(verifyInvitationEntry(entry({ invitation: other }), STATE, sharedEvents, NOW)).toEqual({ kind: 'unverifiable', reason: 'other_vault' });
    expect(verifyInvitationEntry(entry(), STATE, sharedEvents, v.invitation.iat - 120_000)).toEqual({ kind: 'unverifiable', reason: 'future_iat' });
    expect(verifyInvitationEntry('nope', STATE, sharedEvents, NOW)).toEqual({ kind: 'unverifiable', reason: 'malformed' });
    expect(verifyInvitationEntry(entry({ invitation: { ...v.invitation, extra: 1 } }), STATE, sharedEvents, NOW)).toEqual({ kind: 'unverifiable', reason: 'malformed' });
    expect(verifyInvitationEntry(entry({ invite_id: 'BBBBBBBBBBBBBBBBBBBBBB' }), STATE, sharedEvents, NOW)).toEqual({ kind: 'unverifiable', reason: 'malformed' });
  });

  it('ignores a forged cancellation, offer, reveal or acceptance and counts it', () => {
    const forgedCancel = asInvitation(verifyInvitationEntry(entry({ state: 'cancelled', cancellations: [flipSig(v.cancel_invitation)] }), STATE, sharedEvents, NOW));
    expect(forgedCancel).toMatchObject({ state: 'pending', unverifiedDocuments: 1, serverDiffers: 'cancelled' });

    const badOffer = asInvitation(verifyInvitationEntry(entry({ joins: [join({ offer: flipSig(v.offer), reveal: v.reveal })] }), STATE, sharedEvents, NOW));
    // Without a verified offer the reveal is not trusted either, so no label is shown.
    expect(badOffer.joins[0]).toMatchObject({ stage: 'joined', label: null });
    expect(badOffer.unverifiedDocuments).toBe(2);

    const swapped = asInvitation(verifyInvitationEntry(entry({ joins: [join({ offer: v.offer, reveal: { ...v.reveal, label: 'someone else' } })] }), STATE, sharedEvents, NOW));
    expect(swapped.joins[0]).toMatchObject({ stage: 'offered', label: null });
    expect(swapped.unverifiedDocuments).toBe(1);

    const badAccept = asInvitation(verifyInvitationEntry(entry({ joins: [join({ offer: v.offer, reveal: v.reveal, invite_accept: flipSig(v.invite_accept), expires_at: null })] }), STATE, sharedEvents, NOW));
    expect(badAccept.unverifiedDocuments).toBe(1);
    expect(badAccept.state).not.toBe('accepted');
  });

  it('renders unverifiable entries with fixed text only', () => {
    const entries = verifyInvitations([entry({ invitation: flipSig(v.invitation) })], STATE, sharedEvents, NOW);
    const el = invitationsSection({ kind: 'list', entries });
    expect(byTestId(el, 'invitation-unverifiable').textContent).toContain('signature does not verify');
    expect(el.querySelector('[data-testid="invitation"]')).toBeNull();
  });
});

describe('joiner label', () => {
  it('renders a hostile label as text, never as HTML', () => {
    const label = '<img src=x onerror=alert(1)><b>x</b>';
    const reveal = { ...v.reveal, label };
    const commit = inviteCommit({ vault_id: reveal.vault_id, invite_id: reveal.invite_id, device: reveal.device, nonce_j: reveal.nonce_j, label });
    reveal.commit = commit;
    const offer = signInviteOffer({ ...strip(v.offer), commit }, SK);
    const entries = verifyInvitations([entry({ joins: [join({ commit, offer, reveal })] })], STATE, sharedEvents, NOW);
    expect((entries[0] as InvitationView).joins[0]!.label).toBe(label);
    const el = invitationsSection({ kind: 'list', entries });
    document.body.appendChild(el);
    expect(el.querySelector('img')).toBeNull();
    expect(el.querySelector('b')).toBeNull();
    expect(byTestId(el, 'join-label').textContent).toBe(label);
    expect(byTestId(el, 'join-account').textContent).toBe(`Account ${v.reveal.device.account}`);
    el.remove();
  });
});

describe('read-only', () => {
  it('has no control: no button, form, input or link in the section', () => {
    const full = join({ offer: v.offer, reveal: v.reveal });
    const el = invitationsSection({ kind: 'list', entries: verifyInvitations([entry({ joins: [full] }), entry()], STATE, sharedEvents, NOW) });
    expect(el.querySelectorAll('button, form, input, a, select, textarea')).toHaveLength(0);
    expect(byTestId(el, 'invitations-read-only').textContent).toContain('CLI device');
  });

  it('only ever reads the list', async () => {
    const calls: string[] = [];
    const client: AkvClient = {
      get: async (path) => { calls.push(`GET ${path}`); return { invitations: [] }; },
      put: async () => { throw new Error('no writes'); },
      post: async () => { throw new Error('no writes'); },
    };
    await fetchInvitations(client, v.invitation.vault_id);
    expect(calls).toEqual([`GET /v1/vaults/${v.invitation.vault_id}/invitations?state=all`]);
  });

  it('keys the section off the published invitation limits', () => {
    expect(invitationsPublished({ limits: { invitations_open_per_vault: 16 } })).toBe(true);
    expect(invitationsPublished({ limits: { rate_requests_per_window: 600 } })).toBe(false);
    expect(invitationsPublished({ limits: { invitations_open_per_vault: '16' } })).toBe(false);
    expect(invitationsPublished(null)).toBe(false);
  });
});

describe('invitations through the dashboard', () => {
  async function open(world: FakeWorld) {
    const b = new Browser(world);
    const { page } = await b.enroll();
    byTestId(page.root, 'tab-members').click();
    return page;
  }

  function signedBy(world: FakeWorld, over: Record<string, unknown> = {}): unknown {
    const now = Date.now();
    const invitation = signInvitation({
      vault_id: world.vaultId, invite_id: 'CCCCCCCCCCCCCCCCCCCCCA', role: 'reader', inviter: world.owner.record.device_id,
      iat: now - 60_000, exp: now + 3_600_000, secret_hash: v.invitation.secret_hash, ...over,
    }, world.owner.signSecret);
    return { invite_id: 'CCCCCCCCCCCCCCCCCCCCCA', state: 'open', created_at: now, expires_at: now + 3_600_000, invitation, cancellations: [], joins: [] };
  }

  it('hides the list when the deployment does not publish invitation limits', async () => {
    const world = new FakeWorld({ shared: true });
    const page = await open(world);
    expect(page.root.querySelector('[data-testid="invitations-section"]')).toBeNull();
    expect(byTestId(page.root, 'invitations').textContent).toContain('no pending invitation');
    expect(world.exchanges.some((e) => e.url.includes('/invitations'))).toBe(false);
  });

  it('lists verified invitations for an owner browser, read-only, with only GET requests', async () => {
    const world = new FakeWorld({ shared: true });
    world.invitations = [signedBy(world), { ...(signedBy(world) as object), invitation: flipSig((signedBy(world) as { invitation: { sig: string } }).invitation) }];
    const page = await open(world);
    expect(byTestId(page.root, 'invitation-state').textContent).toBe('pending');
    expect(byTestId(page.root, 'invitation-unverifiable')).toBeTruthy();
    expect(byTestId(page.root, 'invitations-section').querySelectorAll('button, form, input')).toHaveLength(0);
    expect(world.exchanges.filter((e) => e.url.includes('/invitations')).every((e) => e.method === 'GET')).toBe(true);
  });

  it('shows an editor or reader only that owners see invitations', async () => {
    const world = new FakeWorld({ shared: true });
    world.invitations = [signedBy(world)];
    // Another owner account keeps the vault owned once this account is demoted.
    world.addMember(createDeviceKeys({ account: 'acct-bob', role: 'owner', kind: 'human' }), 'owner');
    const page = await open(world);
    world.setRole(ACCOUNT, 'reader');
    await page.controller.refresh();
    expect(byTestId(page.root, 'invitations-owners-only')).toBeTruthy();
    expect(page.root.querySelector('[data-testid="invitation"]')).toBeNull();
  });
});
