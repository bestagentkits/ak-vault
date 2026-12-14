/**
 * Member invitation test helpers (spec §3.15, §9.10): owner-signed documents built with the
 * protocol library, an invitee device that is never enrolled until its `member_add`, and calls
 * through the real Worker with the invitation flag on. All keys and secrets are synthetic.
 */
import {
  b64encode,
  createDeviceKeys,
  inviteCommit,
  inviteJoinerRecordHash,
  inviteSecretHash,
  randomBytes,
  randomId,
  sasDigest,
  signCheckpoint,
  signInvitation,
  signInviteAccept,
  signInviteCancel,
  signInviteOffer,
  type DeviceRecord,
  type Invitation,
  type InviteOffer,
  type JsonObject,
} from '@ak-vault/protocol';
import { call, type CallOptions, type CallResult, type TestDevice } from './api-client.js';
import type { VaultFixture } from './vault-fixture.js';

export const INVITES_ON = { VAULT_INVITATIONS_ENABLED: 'true' } as const;

export const invitesPath = (vaultId: string, rest = '') => `/v1/vaults/${vaultId}/invitations${rest}`;

/** A member-pipeline call with the flag on. */
export function ownerCall(device: TestDevice, method: string, path: string, body?: unknown, opts: CallOptions = {}): Promise<CallResult> {
  return call(device, method, path, body, { ...opts, env: { ...INVITES_ON, ...opts.env } });
}

/** An invitee call: `email_otp` session, `AKV-Device-Key` = its own key, flag on. */
export function inviteeCall(device: TestDevice, method: string, path: string, body?: unknown, opts: CallOptions = {}): Promise<CallResult> {
  return call(device, method, path, body, {
    sessionKind: 'email_otp',
    ...opts,
    headers: { 'AKV-Device-Key': device.keys.record.sign_pub, ...opts.headers },
    env: { ...INVITES_ON, ...opts.env },
  });
}

export interface IssuedInvite {
  invitation: Invitation;
  secret: string;
  inviter: TestDevice;
}

export function issue(fx: VaultFixture, opts: { inviter?: TestDevice; role?: 'editor' | 'reader'; iat?: number; life?: number; inviterId?: string } = {}): IssuedInvite {
  const inviter = opts.inviter ?? fx.owner;
  const secret = b64encode(randomBytes(16));
  const iat = opts.iat ?? Date.now();
  const invitation = signInvitation(
    {
      vault_id: fx.vaultId,
      invite_id: randomId(),
      role: opts.role ?? 'editor',
      inviter: opts.inviterId ?? inviter.keys.record.device_id,
      iat,
      exp: iat + (opts.life ?? 3_600_000),
      secret_hash: inviteSecretHash(secret),
    },
    inviter.keys.signSecret,
  );
  return { invitation, secret, inviter };
}

export async function created(fx: VaultFixture, opts: Parameters<typeof issue>[1] = {}): Promise<IssuedInvite> {
  const inv = issue(fx, opts);
  const res = await ownerCall(inv.inviter, 'POST', invitesPath(fx.vaultId), { invitation: inv.invitation });
  if (res.status !== 201) throw new Error(`create failed: ${res.status} ${JSON.stringify(res.json)}`);
  return inv;
}

export interface Joiner {
  device: TestDevice;
  nonceJ: string;
  label: string;
  commit: string;
}

/** A fresh device of a new account (or `account`) and its commitment for `inv`. */
export function joiner(fx: VaultFixture, inv: IssuedInvite, opts: { account?: string; label?: string; role?: 'editor' | 'reader' } = {}): Joiner {
  const account = opts.account ?? `acct-${randomId()}`;
  const device: TestDevice = { keys: createDeviceKeys({ account, role: opts.role ?? inv.invitation.role, kind: 'human' }), account, sid: `sid-${randomId()}` };
  const nonceJ = b64encode(randomBytes(16));
  const label = opts.label ?? 'Test laptop';
  const commit = inviteCommit({ vault_id: fx.vaultId, invite_id: inv.invitation.invite_id, device: device.keys.record, nonce_j: nonceJ, label });
  return { device, nonceJ, label, commit };
}

export function joinBody(fx: VaultFixture, inv: IssuedInvite, j: Joiner, secret = inv.secret): JsonObject {
  return { join: { v: 1, vault_id: fx.vaultId, invite_id: inv.invitation.invite_id, secret, commit: j.commit } };
}

export async function joined(fx: VaultFixture, inv: IssuedInvite, opts: Parameters<typeof joiner>[2] = {}): Promise<Joiner> {
  const j = joiner(fx, inv, opts);
  const res = await inviteeCall(j.device, 'POST', invitesPath(fx.vaultId, `/${inv.invitation.invite_id}/joins`), joinBody(fx, inv, j));
  if (res.status !== 201) throw new Error(`join failed: ${res.status} ${JSON.stringify(res.json)}`);
  return j;
}

export const joinPath = (fx: VaultFixture, inv: IssuedInvite, commit: string, action: string) => invitesPath(fx.vaultId, `/${inv.invitation.invite_id}/joins/${commit}/${action}`);

export function offerFor(fx: VaultFixture, inv: IssuedInvite, commit: string, attempt = 1): InviteOffer {
  const sk = inv.inviter.keys.signSecret;
  const author = inv.inviter.keys.record.device_id;
  const checkpoint = signCheckpoint(
    {
      vault_id: fx.vaultId,
      membership_seq: fx.state.seq,
      membership_head: b64encode(randomBytes(32)),
      log_seq: 0,
      state_digest: b64encode(randomBytes(32)),
      key_epoch: fx.keyEpoch,
      ts: Date.now(),
      author,
    },
    sk,
  );
  return signInviteOffer(
    { vault_id: fx.vaultId, invite_id: inv.invitation.invite_id, initiator: author, nonce_i: b64encode(randomBytes(16)), commit, attempt, invitation: inv.invitation, checkpoint, ts: Date.now() },
    sk,
  );
}

export function revealOf(fx: VaultFixture, inv: IssuedInvite, j: Joiner, device: DeviceRecord = j.device.keys.record): JsonObject {
  return { reveal: { v: 1, vault_id: fx.vaultId, invite_id: inv.invitation.invite_id, commit: j.commit, device, nonce_j: j.nonceJ, label: j.label } as unknown as JsonObject };
}

export function acceptFor(fx: VaultFixture, inv: IssuedInvite, j: Joiner, offer: InviteOffer, opts: { transcript?: string } = {}) {
  const record = j.device.keys.record;
  return signInviteAccept(
    {
      vault_id: fx.vaultId,
      invite_id: inv.invitation.invite_id,
      author: inv.inviter.keys.record.device_id,
      transcript_hash: opts.transcript ?? sasDigest({ vault_id: fx.vaultId, initiator: offer.initiator, joiner: record, nonce_i: offer.nonce_i, nonce_j: j.nonceJ }),
      joiner_record_hash: inviteJoinerRecordHash(record),
      ts: Date.now(),
    },
    inv.inviter.keys.signSecret,
  );
}

export function cancelFor(fx: VaultFixture, inv: IssuedInvite, author: TestDevice, scope: 'join' | 'invitation', joinerRecord?: DeviceRecord) {
  return signInviteCancel(
    {
      vault_id: fx.vaultId,
      invite_id: inv.invitation.invite_id,
      scope,
      ...(scope === 'join' ? { joiner_record_hash: inviteJoinerRecordHash(joinerRecord!) } : {}),
      author: author.keys.record.device_id,
      ts: Date.now(),
    },
    author.keys.signSecret,
  );
}

/** Join, offer and reveal through the Worker; returns the stored offer. */
export async function revealed(fx: VaultFixture, inv: IssuedInvite, j: Joiner, attempt = 1): Promise<InviteOffer> {
  const offer = offerFor(fx, inv, j.commit, attempt);
  const o = await ownerCall(inv.inviter, 'POST', joinPath(fx, inv, j.commit, 'offer'), { offer });
  if (o.status !== 201) throw new Error(`offer failed: ${o.status} ${JSON.stringify(o.json)}`);
  const r = await inviteeCall(j.device, 'POST', joinPath(fx, inv, j.commit, 'reveal'), revealOf(fx, inv, j));
  if (r.status !== 201) throw new Error(`reveal failed: ${r.status} ${JSON.stringify(r.json)}`);
  return offer;
}
