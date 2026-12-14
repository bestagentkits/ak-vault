/**
 * The invitee identity (spec §9 item 4, §9.10, ADR 0003 D4): an `email_otp` session of an
 * account outside the vault, with its device key presented and proven. Every refusal of D4 is
 * tested here, the uniform `403 forbidden` for unknown vault, unknown invitation, wrong secret,
 * expired, void, cancelled and accepted invitations, an expired join and another caller's join, the same lookups on the
 * unknown-vault and known-vault paths, and the per-account budgets.
 */
import { env } from 'cloudflare:workers';
import { runInDurableObject } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { b64encode, buildProof, randomBytes, randomId } from '@ak-vault/protocol';
import { INVITATION_LIMITS as L, LIMITS } from '../src/limits.js';
import { MISSING_VAULT_LOOKUP, sqlInviteLookup, type InviteLookup } from '../src/vault/invitation-store.js';
import { gateInvitee } from '../src/vault/invitee-gate.js';
import type { VaultRequest } from '../src/vault/vault-request.js';
import type { TestDevice } from './helpers/api-client.js';
import { acceptFor, cancelFor, created, inviteeCall, issue, invitesPath, joinBody, joinPath, joined, joiner, offerFor, ownerCall, revealOf, revealed, type IssuedInvite, type Joiner } from './helpers/invitation-client.js';
import { VaultFixture } from './helpers/vault-fixture.js';

const FORBIDDEN = { error: { code: 'forbidden', message: 'not permitted' } };

const postJoin = (fx: VaultFixture, inv: IssuedInvite, j: Joiner, opts: Parameters<typeof inviteeCall>[4] = {}, secret?: string) =>
  inviteeCall(j.device, 'POST', invitesPath(fx.vaultId, `/${inv.invitation.invite_id}/joins`), joinBody(fx, inv, j, secret), opts);

describe('invitee: uniform refusal', () => {
  it('answers the same 403 forbidden for unknown vault, unknown invitation, wrong secret, expired, void, cancelled and accepted, and for an expired join', async () => {
    const fx = await VaultFixture.create('shared');
    const bodies: unknown[] = [];
    const record = async (res: { status: number; json: unknown }) => {
      expect(res.status).toBe(403);
      bodies.push(res.json);
    };

    // Unknown vault: a vault ID with no genesis, the body naming it.
    const ghost = VaultFixture.local('shared');
    const ghostInv = issue(ghost);
    const gj = joiner(ghost, ghostInv);
    await record(await inviteeCall(gj.device, 'POST', invitesPath(ghost.vaultId, `/${ghostInv.invitation.invite_id}/joins`), joinBody(ghost, ghostInv, gj)));
    await record(await inviteeCall(gj.device, 'GET', invitesPath(ghost.vaultId, `/${ghostInv.invitation.invite_id}/joins/${gj.commit}/offer`)));

    // Unknown invitation of an existing vault.
    const unknown = issue(fx);
    await record(await postJoin(fx, unknown, joiner(fx, unknown)));

    // Wrong secret.
    const inv = await created(fx);
    await record(await postJoin(fx, inv, joiner(fx, inv), {}, b64encode(randomBytes(16))));

    // Expired.
    const old = await created(fx);
    await setExpiry(fx, old.invitation.invite_id, Date.now() - 1);
    await record(await postJoin(fx, old, joiner(fx, old)));

    // Void: the inviter device is removed.
    const second = await fx.addDevice();
    const voided = await created(fx, { inviter: second });
    expect((await fx.removeDevice(second)).status).toBe(201);
    await record(await postJoin(fx, voided, joiner(fx, voided)));

    // Cancelled.
    const cancelled = await created(fx);
    await ownerCall(fx.owner, 'POST', invitesPath(fx.vaultId, `/${cancelled.invitation.invite_id}/cancel`), { cancel: cancelFor(fx, cancelled, fx.owner, 'invitation') });
    await record(await postJoin(fx, cancelled, joiner(fx, cancelled)));

    // Accepted: the invitation's join was accepted and its member_add landed; a new join is refused.
    const done = await created(fx);
    const winner = await joined(fx, done);
    const offer = await revealed(fx, done, winner);
    expect((await ownerCall(fx.owner, 'POST', joinPath(fx, done, winner.commit, 'accept'), { invite_accept: acceptFor(fx, done, winner, offer) })).status).toBe(201);
    const { event, wraps } = fx.enrollEvent(winner.device);
    expect((await fx.append(event, wraps)).status).toBe(201);
    await record(await postJoin(fx, done, joiner(fx, done)));

    // Offer reads and reveals of a join that expired, and of a live join of an expired or cancelled invitation.
    const joinReads = async (target: IssuedInvite, j: Joiner) => {
      await record(await inviteeCall(j.device, 'GET', joinPath(fx, target, j.commit, 'offer')));
      await record(await inviteeCall(j.device, 'POST', joinPath(fx, target, j.commit, 'reveal'), revealOf(fx, target, j)));
    };
    const lapsedJoin = await created(fx);
    const lj = await joined(fx, lapsedJoin);
    expect((await ownerCall(fx.owner, 'POST', joinPath(fx, lapsedJoin, lj.commit, 'offer'), { offer: offerFor(fx, lapsedJoin, lj.commit) })).status).toBe(201);
    await runInDurableObject(env.VAULT.get(env.VAULT.idFromName(fx.vaultId)), (_i: unknown, s: DurableObjectState) => {
      s.storage.sql.exec('UPDATE invite_joins SET expires_at = ? WHERE join_commit = ?', Date.now() - 1, lj.commit);
    });
    await joinReads(lapsedJoin, lj);

    const lapsedInv = await created(fx);
    const ej = await joined(fx, lapsedInv);
    expect((await ownerCall(fx.owner, 'POST', joinPath(fx, lapsedInv, ej.commit, 'offer'), { offer: offerFor(fx, lapsedInv, ej.commit) })).status).toBe(201);
    await setExpiry(fx, lapsedInv.invitation.invite_id, Date.now() - 1);
    await joinReads(lapsedInv, ej);

    const ended = await created(fx);
    const cj = await joined(fx, ended);
    expect((await ownerCall(fx.owner, 'POST', joinPath(fx, ended, cj.commit, 'offer'), { offer: offerFor(fx, ended, cj.commit) })).status).toBe(201);
    await ownerCall(fx.owner, 'POST', invitesPath(fx.vaultId, `/${ended.invitation.invite_id}/cancel`), { cancel: cancelFor(fx, ended, fx.owner, 'invitation') });
    await joinReads(ended, cj);

    for (const body of bodies) expect(body).toEqual(FORBIDDEN);
    // Nothing was stored under the vault that does not exist.
    const empty = await runInDurableObject(env.VAULT.get(env.VAULT.idFromName(ghost.vaultId)), (_i: unknown, s: DurableObjectState) =>
      s.storage.sql.exec("SELECT COUNT(*) AS n FROM sqlite_master WHERE type = 'table'").one()['n'],
    );
    expect(empty).toBe(0);
  });

  it('runs the same lookups for a vault that does not exist and for an unknown invitation, wrong secret or another join', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const j = joiner(fx, inv);
    const stub = env.VAULT.get(env.VAULT.idFromName(fx.vaultId));
    const traceOf = async (op: 'invite.join' | 'invite.offer_get', lookupFor: (sql: SqlStorage) => InviteLookup | null, inviteId: string, secret?: string) =>
      runInDurableObject(stub, (_i: unknown, s: DurableObjectState) => {
        const steps: string[] = [];
        const sql = s.storage.sql;
        const inner = lookupFor(sql);
        const recorder: InviteLookup = {
          invitation: (id) => (steps.push('invitation'), (inner ?? MISSING_VAULT_LOOKUP).invitation(id)),
          join: (id, c) => (steps.push('join'), (inner ?? MISSING_VAULT_LOOKUP).join(id, c)),
        };
        const req = gateRequest(fx, inv, j, op, inviteId, secret);
        let code = '';
        try {
          gateInvitee(req, { sql: inner ? sql : null, state: inner ? fx.state : null, lookup: recorder });
        } catch (err) {
          code = (err as { code: string }).code;
        }
        return { steps, code };
      });
    const real = (sql: SqlStorage) => sqlInviteLookup(sql, fx.state, Date.now());
    const missing = () => null;
    const results = [
      await traceOf('invite.join', missing, inv.invitation.invite_id),
      await traceOf('invite.join', real, randomId()),
      await traceOf('invite.join', real, inv.invitation.invite_id, b64encode(randomBytes(16))),
    ];
    for (const r of results) expect(r).toEqual({ steps: ['invitation'], code: 'forbidden' });
    const reads = [await traceOf('invite.offer_get', missing, inv.invitation.invite_id), await traceOf('invite.offer_get', real, inv.invitation.invite_id)];
    for (const r of reads) expect(r).toEqual({ steps: ['invitation', 'join'], code: 'forbidden' });
  });
});

describe('invitee: who may take the path', () => {
  it('admits only an email_otp session; api_key_device, machine and browser are forbidden', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    for (const kind of ['api_key_device', 'machine', 'browser']) {
      const res = await postJoin(fx, inv, joiner(fx, inv), { sessionKind: kind });
      expect(res.json).toEqual(FORBIDDEN);
    }
    expect((await postJoin(fx, inv, joiner(fx, inv))).status).toBe(201);
  });

  it('refuses a missing or mismatched device key and a proof under another key', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const j = joiner(fx, inv);
    const other = joiner(fx, inv).device.keys.record.sign_pub;
    expect((await postJoin(fx, inv, j, { headers: { 'AKV-Device-Key': other } })).status).toBe(401);
    expect((await postJoin(fx, inv, j, { headers: { 'AKV-Device-Key': 'not base64url!' } })).status).toBe(401);
    expect((await postJoin(fx, inv, j, { proofSecret: randomBytes(32) })).status).toBe(401);
  });

  it('refuses a current device, a removed device and a member account', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const laptop = await fx.addDevice();
    const editor = await fx.addDevice({ account: `acct-${randomId()}`, role: 'editor' });
    const asJoiner = (device: TestDevice): Joiner => ({ ...joiner(fx, inv), device });
    expect((await postJoin(fx, inv, asJoiner(fx.owner))).json).toEqual(FORBIDDEN);
    expect((await postJoin(fx, inv, asJoiner(editor))).json).toEqual(FORBIDDEN);
    // A fresh device of a member account.
    expect((await postJoin(fx, inv, joiner(fx, inv, { account: editor.account }))).json).toEqual(FORBIDDEN);
    expect((await fx.removeDevice(laptop)).status).toBe(201);
    const removed: Joiner = { ...joiner(fx, inv), device: { ...laptop, account: `acct-${randomId()}` } };
    expect((await postJoin(fx, inv, removed)).json).toEqual(FORBIDDEN);
  });

  it('refuses a join that carries a device, nonce or label, or names another vault or invitation', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const j = joiner(fx, inv);
    const path = invitesPath(fx.vaultId, `/${inv.invitation.invite_id}/joins`);
    const base = joinBody(fx, inv, j)['join'] as Record<string, unknown>;
    for (const extra of [{ device: j.device.keys.record }, { nonce_j: j.nonceJ }, { label: j.label }]) {
      expect((await inviteeCall(j.device, 'POST', path, { join: { ...base, ...extra } })).json.error.code).toBe('bad_request');
    }
    expect((await inviteeCall(j.device, 'POST', path, { join: { ...base, invite_id: randomId() } })).json.error.code).toBe('bad_request');
    expect((await inviteeCall(j.device, 'POST', path, { join: { ...base, v: 2 } })).json.error.code).toBe('unsupported_version');
  });

  it('serves the offer and invite_accept only to the join they are bound to (same sub, did and commit)', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const j = await joined(fx, inv);
    const offer = offerFor(fx, inv, j.commit);
    expect((await ownerCall(fx.owner, 'POST', joinPath(fx, inv, j.commit, 'offer'), { offer })).status).toBe(201);
    // Another outsider, and the same account's other device, are refused like an unknown invitation.
    const stranger = joiner(fx, inv).device;
    const sameAccount = joiner(fx, inv, { account: j.device.account }).device;
    for (const d of [stranger, sameAccount]) {
      expect((await inviteeCall(d, 'GET', joinPath(fx, inv, j.commit, 'offer'))).json).toEqual(FORBIDDEN);
      expect((await inviteeCall(d, 'GET', joinPath(fx, inv, j.commit, 'accept'))).json).toEqual(FORBIDDEN);
      expect((await inviteeCall(d, 'POST', joinPath(fx, inv, j.commit, 'reveal'), revealOf(fx, inv, j))).json.error.code).toMatch(/forbidden|bad_request/);
    }
    // Under another commit the joiner itself is refused.
    expect((await inviteeCall(j.device, 'GET', joinPath(fx, inv, b64encode(randomBytes(32)), 'offer'))).json).toEqual(FORBIDDEN);
    expect((await inviteeCall(j.device, 'GET', joinPath(fx, inv, j.commit, 'offer'))).status).toBe(200);
  });

  it('keeps other joins, the invitation list and the membership log unreadable to an outsider', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const j = await joined(fx, inv);
    expect((await inviteeCall(j.device, 'GET', invitesPath(fx.vaultId))).status).toBe(403);
    expect((await inviteeCall(j.device, 'GET', invitesPath(fx.vaultId, `/${inv.invitation.invite_id}`))).status).toBe(403);
    expect((await inviteeCall(j.device, 'GET', `/v1/vaults/${fx.vaultId}/membership`)).status).toBe(403);
    expect((await inviteeCall(j.device, 'GET', `/v1/vaults/${fx.vaultId}/changes`)).status).toBe(403);
    // Owner routes stay closed to it as well.
    expect((await inviteeCall(j.device, 'POST', joinPath(fx, inv, j.commit, 'offer'), { offer: offerFor(fx, inv, j.commit) })).status).toBe(403);
  });
});

describe('invitee: budgets', () => {
  it('counts refusals per account, so fresh device IDs do not buy a fresh budget', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const account = `acct-${randomId()}`;
    const codes: number[] = [];
    // Each attempt uses a new device ID and a wrong secret; the refused budget is per account.
    for (let i = 0; i <= LIMITS.rate_requests_per_window + 1; i++) {
      const res = await postJoin(fx, inv, joiner(fx, inv, { account }), {}, b64encode(randomBytes(16)));
      codes.push(res.status);
      if (res.status === 429) break;
    }
    // A window boundary can reset the count once; the budget still ends in 429.
    expect(codes.at(-1)).toBe(429);
    expect(codes.filter((c) => c === 403).length).toBeLessThanOrEqual(2 * LIMITS.rate_requests_per_window);
  });

  it('spends invite_identity_requests_per_window per account across device IDs', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const account = `acct-${randomId()}`;
    let last = 0;
    for (let i = 0; i <= 2 * L.invite_identity_requests_per_window + 1 && last !== 429; i++) last = (await postJoin(fx, inv, joiner(fx, inv, { account }))).status;
    expect(last).toBe(429);
  });
});

async function setExpiry(fx: VaultFixture, inviteId: string, at: number): Promise<void> {
  await runInDurableObject(env.VAULT.get(env.VAULT.idFromName(fx.vaultId)), (_i: unknown, s: DurableObjectState) => {
    s.storage.sql.exec('UPDATE invitations SET expires_at = ? WHERE invite_id = ?', at, inviteId);
  });
}

/** A VaultRequest as the Worker builds it, for driving the gate directly (the proof is not reached). */
function gateRequest(fx: VaultFixture, inv: IssuedInvite, j: Joiner, op: 'invite.join' | 'invite.offer_get', inviteId: string, secret?: string): VaultRequest {
  const body = op === 'invite.join' ? new TextEncoder().encode(JSON.stringify({ join: { ...(joinBody(fx, inv, j, secret)['join'] as object), invite_id: inviteId } })) : new Uint8Array();
  const method = op === 'invite.join' ? 'POST' : 'GET';
  const htu = 'https://vault.agentkit.best/gate';
  const token = `t-${randomId()}`;
  const proof = buildProof({ htm: method, htu, ts: Date.now(), token, body, secretKey: j.device.keys.signSecret });
  return {
    op,
    vaultId: fx.vaultId,
    inviteId,
    ...(op === 'invite.offer_get' ? { joinCommit: j.commit } : {}),
    method,
    htu,
    path: '/',
    query: {},
    queryList: [],
    token,
    proof,
    idempotencyKey: null,
    deviceKey: j.device.keys.record.sign_pub,
    body,
    claims: { sub: j.device.account, did: j.device.keys.record.device_id, sid: 's', kind: 'email_otp', scope: ['vault:read', 'vault:write'], iat: 0, exp: 0 } as unknown as VaultRequest['claims'],
    nowMs: Date.now(),
    remoteAccess: true,
  };
}
