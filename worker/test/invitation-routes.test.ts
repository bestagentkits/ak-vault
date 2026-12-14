/**
 * Member invitations, owner side and the whole flow (spec §3.15, §9.10, ADR 0003 D4 to D9):
 * the flag, /v1/meta limits, create, list and cancel, offer and `invite_accept` by the inviting
 * device only, the browser read-only list, a second join that does not void an open
 * invitation, the accepted state once the `member_add` lands, and expiry and purge.
 */
import { env } from 'cloudflare:workers';
import { runDurableObjectAlarm, runInDurableObject } from 'cloudflare:test';
import { describe, expect, it } from 'vitest';
import { b64encode, createDeviceKeys, randomBytes, randomId } from '@ak-vault/protocol';
import { INVITATION_LIMITS as L, LIMITS, REMOTE_ACCESS_LIMITS } from '../src/limits.js';
import { call, fetchRaw, type TestDevice } from './helpers/api-client.js';
import {
  INVITES_ON,
  acceptFor,
  cancelFor,
  created,
  inviteeCall,
  invitesPath,
  issue,
  joinBody,
  joinPath,
  joined,
  joiner,
  offerFor,
  ownerCall,
  revealOf,
  revealed,
} from './helpers/invitation-client.js';
import { VaultFixture } from './helpers/vault-fixture.js';

declare global {
  namespace Cloudflare {
    interface Env {
      TEST_DEPLOYED_INVITATIONS: string;
    }
  }
}

const list = (fx: VaultFixture, device: TestDevice = fx.owner, query = '', opts = {}) => ownerCall(device, 'GET', invitesPath(fx.vaultId, query), undefined, opts);

function storage<T>(fx: VaultFixture, run: (sql: SqlStorage) => T): Promise<T> {
  return runInDurableObject(env.VAULT.get(env.VAULT.idFromName(fx.vaultId)), (_i: unknown, state: DurableObjectState) => run(state.storage.sql));
}

describe('invitations: flag and meta', () => {
  it('is off in production and on in staging as deployed', () => {
    expect(JSON.parse(env.TEST_DEPLOYED_INVITATIONS)).toEqual({ production: null, staging: 'true' });
  });

  it('answers 404 on every invitation route unless the flag is exactly "true"', async () => {
    const fx = await VaultFixture.create('shared');
    const iid = randomId();
    const commit = b64encode(randomBytes(32));
    const routes: [string, string][] = [
      ['POST', ''],
      ['GET', ''],
      ['GET', `/${iid}`],
      ['POST', `/${iid}/cancel`],
      ['POST', `/${iid}/joins`],
      ['POST', `/${iid}/joins/${commit}/offer`],
      ['GET', `/${iid}/joins/${commit}/offer`],
      ['POST', `/${iid}/joins/${commit}/reveal`],
      ['POST', `/${iid}/joins/${commit}/accept`],
      ['GET', `/${iid}/joins/${commit}/accept`],
    ];
    for (const value of [undefined, 'false', 'TRUE', '1']) {
      for (const [method, rest] of routes) {
        const res = await call(fx.owner, method, invitesPath(fx.vaultId, rest), method === 'POST' ? {} : undefined, value === undefined ? {} : { env: { VAULT_INVITATIONS_ENABLED: value } });
        expect(res.status, `${value} ${method} ${rest}`).toBe(404);
      }
    }
    expect((await list(fx)).status).toBe(200);
  });

  it('publishes the invitation limits in /v1/meta only where the flag is on', async () => {
    const off = (await (await fetchRaw('/v1/meta')).json()) as { limits: Record<string, number> };
    expect(off.limits).toEqual({ ...LIMITS, ...REMOTE_ACCESS_LIMITS });
    const on = (await (await fetchRaw('/v1/meta', {}, INVITES_ON)).json()) as { limits: Record<string, number> };
    expect(on.limits).toEqual({ ...LIMITS, ...L, ...REMOTE_ACCESS_LIMITS });
    expect(L.invitation_ttl_max_s).toBe(72 * 3600);
    expect(L.invitation_ttl_default_s).toBe(24 * 3600);
    expect(L.invite_join_ttl_s).toBe(15 * 60);
  });
});

describe('invitations: the whole flow', () => {
  it('create, join, offer, reveal, accept, member_add; the joiner reads its invite_accept before and after', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const iid = inv.invitation.invite_id;
    const listed = await list(fx);
    expect(listed.json.invitations).toHaveLength(1);
    expect(listed.json.invitations[0]).toMatchObject({ invite_id: iid, state: 'open', invitation: inv.invitation, cancellations: [], joins: [] });

    const j = await joined(fx, inv, { label: 'Invitee laptop' });
    expect((await inviteeCall(j.device, 'GET', joinPath(fx, inv, j.commit, 'offer'))).status).toBe(404);
    const offer = await revealed(fx, inv, j);
    const fetched = await inviteeCall(j.device, 'GET', joinPath(fx, inv, j.commit, 'offer'));
    expect(fetched.json.offer).toEqual(offer);

    const view = (await ownerCall(fx.owner, 'GET', invitesPath(fx.vaultId, `/${iid}`))).json;
    expect(view.joins).toHaveLength(1);
    expect(view.joins[0]).toMatchObject({ commit: j.commit, account: j.device.account, device_id: j.device.keys.record.device_id, offer, reveal: revealOf(fx, inv, j)['reveal'] });

    const accept = acceptFor(fx, inv, j, offer);
    expect((await ownerCall(fx.owner, 'POST', joinPath(fx, inv, j.commit, 'accept'), { invite_accept: accept })).status).toBe(201);
    expect((await inviteeCall(j.device, 'GET', joinPath(fx, inv, j.commit, 'accept'))).json.invite_accept).toEqual(accept);

    // The accepted join no longer expires on the join clock.
    expect(await storage(fx, (sql) => sql.exec('SELECT expires_at FROM invite_joins').one()['expires_at'])).toBeNull();

    const { event, wraps } = fx.enrollEvent(j.device);
    expect((await fx.append(event, wraps)).status).toBe(201);
    const after = (await list(fx, fx.owner, '?state=all')).json.invitations[0];
    expect(after.state).toBe('accepted');
    expect(after.joins).toHaveLength(1);
    expect((await list(fx)).json.invitations).toHaveLength(0);
    // Now a member device, the joiner still reads its own invite_accept (it verifies it before the chain).
    expect((await inviteeCall(j.device, 'GET', joinPath(fx, inv, j.commit, 'accept'))).json.invite_accept).toEqual(accept);
    // But no longer takes the outsider path for anything else.
    expect((await inviteeCall(j.device, 'GET', joinPath(fx, inv, j.commit, 'offer'))).status).toBe(403);
  });

  it('a second join on an open invitation does not void it, and the owner may answer either', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const first = await joined(fx, inv);
    const second = await joined(fx, inv);
    const view = (await list(fx)).json.invitations[0];
    expect(view.state).toBe('open');
    expect(view.joins.map((x: { commit: string }) => x.commit).sort()).toEqual([first.commit, second.commit].sort());
    // The owner answers the second, the first stays listed and live.
    await revealed(fx, inv, second);
    const again = (await list(fx)).json.invitations[0];
    expect(again.state).toBe('open');
    expect(again.joins).toHaveLength(2);
  });

  it('a newer join of the same account replaces its live join (one live join per account)', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const a = await joined(fx, inv);
    const b = await joined(fx, inv, { account: a.device.account });
    const joins = (await list(fx)).json.invitations[0].joins;
    expect(joins.map((x: { commit: string }) => x.commit)).toEqual([b.commit]);
  });
});

describe('invitations: owner refusals (D9)', () => {
  it('refuses a browser session on create, cancel, offer and accept, and lets it list and read', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const j = await joined(fx, inv);
    const browser = { sessionKind: 'browser' };
    const iid = inv.invitation.invite_id;
    expect((await ownerCall(fx.owner, 'POST', invitesPath(fx.vaultId), { invitation: issue(fx).invitation }, browser)).status).toBe(403);
    expect((await ownerCall(fx.owner, 'POST', invitesPath(fx.vaultId, `/${iid}/cancel`), { cancel: cancelFor(fx, inv, fx.owner, 'invitation') }, browser)).status).toBe(403);
    expect((await ownerCall(fx.owner, 'POST', joinPath(fx, inv, j.commit, 'offer'), { offer: offerFor(fx, inv, j.commit) }, browser)).status).toBe(403);
    expect((await ownerCall(fx.owner, 'POST', joinPath(fx, inv, j.commit, 'accept'), { invite_accept: {} }, browser)).status).toBe(403);
    expect((await list(fx, fx.owner, '', browser)).status).toBe(200);
    expect((await ownerCall(fx.owner, 'GET', invitesPath(fx.vaultId, `/${iid}`), undefined, browser)).status).toBe(200);
  });

  it('shows nothing to editors, readers or machine devices', async () => {
    const fx = await VaultFixture.create('shared');
    await created(fx);
    const editor = await fx.addDevice({ account: `acct-${randomId()}`, role: 'editor' });
    const reader = await fx.addDevice({ account: `acct-${randomId()}`, role: 'reader' });
    const machine = await fx.addDevice({ kind: 'machine' });
    for (const d of [editor, reader, machine]) {
      expect((await list(fx, d)).status).toBe(403);
      expect((await ownerCall(d, 'POST', invitesPath(fx.vaultId), { invitation: issue(fx).invitation })).status).toBe(403);
    }
  });

  it('refuses an invitation of another inviter, a personal vault, a duplicate ID, and past the open cap', async () => {
    const fx = await VaultFixture.create('shared');
    const second = await fx.addDevice();
    const create = (by: TestDevice, invitation: unknown) => ownerCall(by, 'POST', invitesPath(fx.vaultId), { invitation });
    expect((await create(second, issue(fx).invitation)).json.error.code).toBe('forbidden');
    const inv = issue(fx);
    expect((await create(fx.owner, inv.invitation)).status).toBe(201);
    expect((await create(fx.owner, inv.invitation)).json.error.code).toBe('conflict');
    expect((await create(fx.owner, issue(fx, { iat: Date.now() - 7_200_000 }).invitation)).json.error.code).toBe('forbidden');
    for (let i = 1; i < L.invitations_open_per_vault; i++) expect((await create(fx.owner, issue(fx).invitation)).status).toBe(201);
    const full = await create(fx.owner, issue(fx).invitation);
    expect(full.status).toBe(403);
    expect(full.json.error.code).toBe('quota_exceeded');

    const personal = await VaultFixture.create('personal');
    const res = await ownerCall(personal.owner, 'POST', invitesPath(personal.vaultId), { invitation: issue(personal).invitation });
    expect(res.json.error.code).toBe('forbidden');
  });

  it('lets only the inviting device offer and accept; another owner device may cancel', async () => {
    const fx = await VaultFixture.create('shared');
    const other = await fx.addDevice();
    const inv = await created(fx);
    const j = await joined(fx, inv);
    const foreign = { ...inv, inviter: other };
    expect((await ownerCall(other, 'POST', joinPath(fx, inv, j.commit, 'offer'), { offer: offerFor(fx, foreign, j.commit) })).json.error.code).toBe('forbidden');
    const res = await ownerCall(other, 'POST', invitesPath(fx.vaultId, `/${inv.invitation.invite_id}/cancel`), { cancel: cancelFor(fx, inv, other, 'invitation') });
    expect(res.status).toBe(200);
    expect(res.json.state).toBe('cancelled');
    const view = (await list(fx, fx.owner, '?state=all')).json.invitations[0];
    expect(view.state).toBe('cancelled');
    expect(view.joins).toEqual([]);
    expect(view.cancellations).toHaveLength(1);
  });

  it('refuses an offer for an unknown join, a second offer, an attempt that does not increase and a live offer elsewhere', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const a = await joined(fx, inv);
    const b = await joined(fx, inv);
    const post = (commit: string, attempt: number) => ownerCall(fx.owner, 'POST', joinPath(fx, inv, commit, 'offer'), { offer: offerFor(fx, inv, commit, attempt) });
    expect((await post(b64encode(randomBytes(32)), 1)).json.error.code).toBe('not_found');
    expect((await post(a.commit, 2)).status).toBe(201);
    expect((await post(a.commit, 3)).json.error.code).toBe('conflict');
    expect((await post(b.commit, 3)).json.error.code).toBe('conflict'); // a's offer is still live
    // The joiner of a reveals, the owner's wrong SAS entry ends that join with a join cancellation.
    expect((await inviteeCall(a.device, 'POST', joinPath(fx, inv, a.commit, 'reveal'), revealOf(fx, inv, a))).status).toBe(201);
    const cancel = await ownerCall(fx.owner, 'POST', invitesPath(fx.vaultId, `/${inv.invitation.invite_id}/cancel`), { cancel: cancelFor(fx, inv, fx.owner, 'join', a.device.keys.record) });
    expect(cancel.json.state).toBe('open');
    expect((await post(b.commit, 2)).json.error.code).toBe('conflict'); // the attempt stays spent
    expect((await post(b.commit, 3)).status).toBe(201);
    // A second join cancellation of the same record is conflict.
    const again = await ownerCall(fx.owner, 'POST', invitesPath(fx.vaultId, `/${inv.invitation.invite_id}/cancel`), { cancel: cancelFor(fx, inv, fx.owner, 'join', a.device.keys.record) });
    expect(again.json.error.code).toBe('conflict');
  });

  it('records a join cancellation whose join a newer join of the same account replaced', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const a = await joined(fx, inv);
    await revealed(fx, inv, a);
    // The joiner starts over (a new commit) before the owner's wrong SAS entry is sent.
    const again = await joined(fx, inv, { account: a.device.account });
    const res = await ownerCall(fx.owner, 'POST', invitesPath(fx.vaultId, `/${inv.invitation.invite_id}/cancel`), { cancel: cancelFor(fx, inv, fx.owner, 'join', a.device.keys.record) });
    expect(res.status).toBe(200);
    expect(res.json.state).toBe('open');
    const view = (await list(fx)).json.invitations[0];
    expect(view.cancellations).toHaveLength(1);
    expect(view.cancellations[0]).toMatchObject({ scope: 'join' });
    expect(view.joins.map((j: { commit: string }) => j.commit)).toEqual([again.commit]);
  });

  it('caps join cancellations one below invitation_cancellations_max and always accepts the invitation cancel', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const path = invitesPath(fx.vaultId, `/${inv.invitation.invite_id}/cancel`);
    const record = () => createDeviceKeys({ account: `acct-${randomId()}`, role: inv.invitation.role, kind: 'human' }).record;
    for (let i = 0; i < L.invitation_cancellations_max - 1; i++) {
      expect((await ownerCall(fx.owner, 'POST', path, { cancel: cancelFor(fx, inv, fx.owner, 'join', record()) })).status).toBe(200);
    }
    expect((await ownerCall(fx.owner, 'POST', path, { cancel: cancelFor(fx, inv, fx.owner, 'join', record()) })).json.error.code).toBe('conflict');
    const end = await ownerCall(fx.owner, 'POST', path, { cancel: cancelFor(fx, inv, fx.owner, 'invitation') });
    expect(end.json.state).toBe('cancelled');
    const view = (await list(fx, fx.owner, '?state=all')).json.invitations[0];
    expect(view.cancellations).toHaveLength(L.invitation_cancellations_max);
    expect(view.state).toBe('cancelled');
  });

  it('refuses an offer carrying another invitation or a foreign checkpoint signature', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const j = await joined(fx, inv);
    const otherInv = issue(fx);
    const swapped = { ...offerFor(fx, inv, j.commit), invitation: otherInv.invitation };
    expect((await ownerCall(fx.owner, 'POST', joinPath(fx, inv, j.commit, 'offer'), { offer: swapped })).json.error.code).toBe('bad_request');
    const forged = { ...offerFor(fx, inv, j.commit), nonce_i: b64encode(randomBytes(16)) };
    expect((await ownerCall(fx.owner, 'POST', joinPath(fx, inv, j.commit, 'offer'), { offer: forged })).json.error.code).toBe('invalid_signature');
  });

  it('refuses an invite_accept before the reveal, over another transcript, and a second one', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const j = await joined(fx, inv);
    const offer = offerFor(fx, inv, j.commit);
    expect((await ownerCall(fx.owner, 'POST', joinPath(fx, inv, j.commit, 'offer'), { offer })).status).toBe(201);
    const accept = (body: unknown) => ownerCall(fx.owner, 'POST', joinPath(fx, inv, j.commit, 'accept'), { invite_accept: body });
    expect((await accept(acceptFor(fx, inv, j, offer))).json.error.code).toBe('conflict');
    expect((await inviteeCall(j.device, 'POST', joinPath(fx, inv, j.commit, 'reveal'), revealOf(fx, inv, j))).status).toBe(201);
    expect((await accept(acceptFor(fx, inv, j, offer, { transcript: b64encode(randomBytes(32)) }))).json.error.code).toBe('forbidden');
    expect((await accept(acceptFor(fx, inv, j, offer))).status).toBe(201);
    expect((await accept(acceptFor(fx, inv, j, offer))).json.error.code).toBe('conflict');
  });

  it('refuses a reveal before its offer, a second reveal and one that does not match its commit', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const j = await joined(fx, inv);
    const reveal = (body: unknown) => inviteeCall(j.device, 'POST', joinPath(fx, inv, j.commit, 'reveal'), body);
    expect((await reveal(revealOf(fx, inv, j))).json.error.code).toBe('conflict');
    expect((await ownerCall(fx.owner, 'POST', joinPath(fx, inv, j.commit, 'offer'), { offer: offerFor(fx, inv, j.commit) })).status).toBe(201);
    const swapped = { ...j.device.keys.record, kx_pub: b64encode(randomBytes(32)) };
    expect((await reveal(revealOf(fx, inv, j, swapped))).json.error.code).toBe('forbidden');
    expect((await reveal({ reveal: { ...(revealOf(fx, inv, j)['reveal'] as object), label: 'Other label' } })).json.error.code).toBe('forbidden');
    const wrongRole = createDeviceKeys({ account: j.device.account, role: 'reader', kind: 'human' }).record;
    expect((await reveal(revealOf(fx, inv, j, { ...wrongRole, sign_pub: j.device.keys.record.sign_pub, device_id: j.device.keys.record.device_id }))).json.error.code).toBe('forbidden');
    expect((await reveal(revealOf(fx, inv, j))).status).toBe(201);
    expect((await reveal(revealOf(fx, inv, j))).json.error.code).toBe('conflict');
  });
});

describe('invitations: expiry, void and purge', () => {
  it('expires a join after invite_join_ttl_s unless accepted, and the invitation at exp', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const j = await joined(fx, inv);
    await storage(fx, (sql) => sql.exec('UPDATE invite_joins SET expires_at = ?', Date.now() - 1));
    expect((await list(fx)).json.invitations[0].joins).toEqual([]);
    expect((await inviteeCall(j.device, 'GET', joinPath(fx, inv, j.commit, 'offer'))).status).toBe(403);
    await storage(fx, (sql) => sql.exec('UPDATE invitations SET expires_at = ?', Date.now() - 1));
    expect((await list(fx, fx.owner, '?state=all')).json.invitations[0].state).toBe('expired');
  });

  it('voids the invitations of a removed inviter', async () => {
    const fx = await VaultFixture.create('shared');
    const second = await fx.addDevice();
    const inv = await created(fx, { inviter: second });
    await joined(fx, inv);
    expect((await fx.removeDevice(second)).status).toBe(201);
    const view = (await list(fx, fx.owner, '?state=all')).json.invitations[0];
    expect(view.state).toBe('void');
    expect(view.joins).toEqual([]);
  });

  it('purges a closed invitation invitation_retention_s after it closed', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    await ownerCall(fx.owner, 'POST', invitesPath(fx.vaultId, `/${inv.invitation.invite_id}/cancel`), { cancel: cancelFor(fx, inv, fx.owner, 'invitation') });
    expect((await list(fx, fx.owner, '?state=all')).json.invitations).toHaveLength(1);
    await storage(fx, (sql) => sql.exec('UPDATE invitations SET closed_at = ?', Date.now() - L.invitation_retention_s * 1000 - 1));
    expect((await list(fx, fx.owner, '?state=all')).json.invitations).toHaveLength(0);
    expect(await storage(fx, (sql) => sql.exec('SELECT COUNT(*) AS n FROM invitations').one()['n'])).toBe(0);
  });

  it('purges from the vault alarm, with no request: expired joins, then closed invitations past retention', async () => {
    const fx = await VaultFixture.create('shared');
    const stub = env.VAULT.get(env.VAULT.idFromName(fx.vaultId));
    const inv = await created(fx);
    const j = await joined(fx, inv);
    const joinExpiry = await storage(fx, (sql) => sql.exec('SELECT expires_at FROM invite_joins').one()['expires_at'] as number);
    // The alarm is due no later than the join's expiry.
    const pending = await runInDurableObject(stub, (_i: unknown, s: DurableObjectState) => s.storage.getAlarm());
    expect(pending).not.toBeNull();
    expect(pending!).toBeLessThanOrEqual(joinExpiry);
    await storage(fx, (sql) => sql.exec('UPDATE invite_joins SET expires_at = ? WHERE join_commit = ?', Date.now() - 1, j.commit));
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await storage(fx, (sql) => sql.exec('SELECT COUNT(*) AS n FROM invite_joins').one()['n'])).toBe(0);

    await ownerCall(fx.owner, 'POST', invitesPath(fx.vaultId, `/${inv.invitation.invite_id}/cancel`), { cancel: cancelFor(fx, inv, fx.owner, 'invitation') });
    await storage(fx, (sql) => sql.exec('UPDATE invitations SET closed_at = ?', Date.now() - L.invitation_retention_s * 1000 - 1));
    // The closed invitation keeps an alarm pending for its end of retention.
    expect(await runInDurableObject(stub, (_i: unknown, s: DurableObjectState) => s.storage.getAlarm())).not.toBeNull();
    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await storage(fx, (sql) => sql.exec('SELECT COUNT(*) AS n FROM invitations').one()['n'])).toBe(0);
  });

  it('a wrong secret spends nothing: the right join still goes through', async () => {
    const fx = await VaultFixture.create('shared');
    const inv = await created(fx);
    const j = joiner(fx, inv);
    const wrong = await inviteeCall(j.device, 'POST', invitesPath(fx.vaultId, `/${inv.invitation.invite_id}/joins`), joinBody(fx, inv, j, b64encode(randomBytes(16))));
    expect(wrong.json.error.code).toBe('forbidden');
    expect((await list(fx)).json.invitations[0]).toMatchObject({ state: 'open', joins: [] });
    const right = await inviteeCall(j.device, 'POST', invitesPath(fx.vaultId, `/${inv.invitation.invite_id}/joins`), joinBody(fx, inv, j));
    expect(right.status).toBe(201);
  });
});
