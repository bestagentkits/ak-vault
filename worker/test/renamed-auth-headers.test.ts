/**
 * Credential headers renamed so platform tail redacts their values (spec §9 items 2-3):
 * `AKV-Auth-Proof` (was `AKV-Proof`) and `AKV-Webhook-Auth-Signature` (was
 * `AKV-Webhook-Signature`). During the transition either name is accepted, the new
 * one wins, and both names with different values is `400 bad_request`.
 */
import { randomId } from '@ak-vault/protocol';
import { describe, expect, it } from 'vitest';
import { call, fetchRaw } from './helpers/api-client.js';
import { relayProof, relayToken, upgrade } from './helpers/relay-client.js';
import { VaultFixture } from './helpers/vault-fixture.js';
import { sendRevocation } from './helpers/webhook.js';

const NEW_PROOF = 'AKV-Auth-Proof';
const OLD_PROOF = 'AKV-Proof';
const NEW_SIG = 'AKV-Webhook-Auth-Signature';
const OLD_SIG = 'AKV-Webhook-Signature';

const readMembership = (fx: VaultFixture, opts: Parameters<typeof call>[4] = {}) =>
  call(fx.owner, 'GET', `/v1/vaults/${fx.vaultId}/membership`, undefined, opts);

describe('proof header names', () => {
  it('accepts the proof under the new name, the old name, or both with the same value', async () => {
    const fx = await VaultFixture.create();
    expect((await readMembership(fx, { proofHeaders: [NEW_PROOF] })).status).toBe(200);
    expect((await readMembership(fx, { proofHeaders: [OLD_PROOF] })).status).toBe(200);
    expect((await readMembership(fx, { proofHeaders: [NEW_PROOF, OLD_PROOF] })).status).toBe(200);
  });

  it('refuses both names with different values as bad_request, naming neither value', async () => {
    const fx = await VaultFixture.create();
    const stale = `stale-proof-${randomId()}`;
    const res = await readMembership(fx, { headers: { [OLD_PROOF]: stale } });
    expect(res.status).toBe(400);
    expect(res.json.error.code).toBe('bad_request');
    expect(res.json.error.message).toBe('AKV-Auth-Proof and AKV-Proof differ; send only AKV-Auth-Proof');
    expect(JSON.stringify(res.json)).not.toContain(stale);
    expect(JSON.stringify(res.json)).not.toContain(res.proof!);
    // A valid old-name proof does not rescue an invalid new-name one either.
    const valid = await readMembership(fx, { proofHeaders: [OLD_PROOF] });
    expect(valid.status).toBe(200);
    const mixed = await readMembership(fx, { proofHeaders: [OLD_PROOF], headers: { [NEW_PROOF]: stale } });
    expect(mixed.status).toBe(400);
  });

  it('still refuses a request with no proof under either name', async () => {
    const fx = await VaultFixture.create();
    const res = await readMembership(fx, { proof: null });
    expect(res.status).toBe(401);
    expect(res.json.error.code).toBe('unauthorized');
  });

  it('accepts a relay upgrade under either name and refuses differing values', async () => {
    const fx = await VaultFixture.create();
    for (const proofHeaders of [[NEW_PROOF], [OLD_PROOF], [NEW_PROOF, OLD_PROOF]]) {
      const res = await upgrade(fx.owner, { proofHeaders });
      expect(res.status).toBe(101);
      res.webSocket!.accept();
      res.webSocket!.close(1000, 'done');
    }
    const token = await relayToken(fx.owner);
    const res = await upgrade(fx.owner, { token, proof: relayProof(fx.owner, token), headers: { [OLD_PROOF]: `stale-${randomId()}` } });
    expect(res.status).toBe(400);
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe('bad_request');
  });

  it('meta keeps naming the earlier proof header during the transition', async () => {
    // Released clients refuse any other value, so meta switches only with the removal
    // of the earlier name; the Worker accepts both names meanwhile.
    const res = await fetchRaw('/v1/meta');
    const body = (await res.json()) as { auth: { proof_header: string } };
    expect(body.auth.proof_header).toBe(OLD_PROOF);
  });
});

describe('revocation webhook signature header names', () => {
  it('accepts the signature under the new name, the old name, or both with the same value', async () => {
    const fx = await VaultFixture.create();
    for (const signatureHeaders of [[NEW_SIG], [OLD_SIG], [NEW_SIG, OLD_SIG]]) {
      expect((await sendRevocation({ revoke_sids: [`sid-${randomId()}`] }, { signatureHeaders })).status).toBe(200);
    }
    expect((await readMembership(fx)).status).toBe(200);
  });

  it('refuses both names with different values as bad_request and applies nothing', async () => {
    const fx = await VaultFixture.create();
    const stale = `stale-signature-${randomId()}`;
    const res = await sendRevocation({ revoke_sids: [fx.owner.sid] }, { headers: { [OLD_SIG]: stale } });
    expect(res.status).toBe(400);
    const text = await res.text();
    expect(JSON.parse(text).error.code).toBe('bad_request');
    expect(text).not.toContain(stale);
    expect((await readMembership(fx)).status).toBe(200);
  });

  it('still refuses a webhook with no signature under either name', async () => {
    const res = await sendRevocation({ revoke_sids: [`sid-${randomId()}`] }, { signatureHeaders: [] });
    expect(res.status).toBe(401);
  });
});
