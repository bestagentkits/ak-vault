/** invite.json: owner-signed member invitations (spec §3.15). */
import { describe, expect, it } from 'vitest';
import {
  b64decode,
  cjson,
  deriveInvitationStatus,
  encodeInviteCode,
  INITIAL_INVITE_APPROVAL,
  INVITE_MAX_LIFETIME_MS,
  INVITE_MAX_OFFER_ATTEMPTS,
  INVITE_MAX_WRONG_SAS,
  INVITE_SKEW_MS,
  inviteApprovalStep,
  inviteCommit,
  inviteJoinerRecordHash,
  inviteSecretHash,
  parseInvitation,
  parseInviteCancel,
  parseInviteCode,
  parseInviteJoin,
  parseInviteOffer,
  parseInviteReveal,
  sasCode,
  sasDigest,
  sasTranscript,
  signInvitation,
  signInviteAccept,
  signInviteCancel,
  signInviteOffer,
  utf8Decode,
  verifyInvitation,
  verifyInviteAccept,
  verifyInviteCancel,
  verifyInviteMembership,
  verifyInviteOffer,
  verifyInviteReveal,
  verifyMembershipChain,
  type InviteApprovalState,
} from '../src/index.js';
import { expectCode, loadVector, named, type Vec } from './helpers.js';

describe('invite.json', () => {
  const v = loadVector('invite.json');
  const states: Record<string, ReturnType<typeof verifyMembershipChain>> = {
    shared: verifyMembershipChain(v.chains.shared),
    personal: verifyMembershipChain(v.chains.personal),
  };
  const run = (c: Vec, fn: () => unknown): void => {
    if (c.expect === 'ok') fn();
    else expectCode(fn, c.expect);
  };

  it('constants', () => {
    expect(v.constants).toEqual({ max_offer_attempts: INVITE_MAX_OFFER_ATTEMPTS, max_wrong_sas: INVITE_MAX_WRONG_SAS, max_lifetime_ms: INVITE_MAX_LIFETIME_MS, skew_ms: INVITE_SKEW_MS });
  });
  it('documents parse and hash as published', () => {
    expect(inviteSecretHash(v.secret)).toBe(v.invitation.secret_hash);
    expect(parseInvitation(v.invitation)).toEqual(v.invitation);
    expect(cjson(parseInvitation(v.invitation))).toBe(cjson(v.invitation));
    expect(encodeInviteCode(v.code)).toBe(v.code_text);
    expect(parseInviteCode(v.code_text)).toEqual(v.code);
    expect(inviteCommit(v.commit_input)).toBe(v.commit);
    expect(parseInviteJoin(v.join)).toEqual(v.join);
    expect(parseInviteReveal(v.reveal)).toEqual(v.reveal);
    expect(parseInviteOffer(v.offer)).toEqual(v.offer);
    expect(inviteJoinerRecordHash(v.reveal.device)).toBe(v.joiner_record_hash);
    expect(parseInviteCancel(v.cancel_join)).toEqual(v.cancel_join);
    expect(parseInviteCancel(v.cancel_invitation)).toEqual(v.cancel_invitation);
  });
  it('signing the unsigned documents reproduces them', () => {
    const sk = b64decode(v.inviter.sign_seed);
    const strip = ({ v: _v, sig: _s, ...rest }: Vec) => rest;
    expect(cjson(signInvitation(strip(v.unsigned_invitation), sk))).toBe(cjson(v.invitation));
    expect(cjson(signInviteOffer(strip(v.unsigned_offer), sk))).toBe(cjson(v.offer));
    expect(cjson(signInviteAccept(strip(v.unsigned_invite_accept), sk))).toBe(cjson(v.invite_accept));
    expect(cjson(signInviteCancel(strip(v.cancel_join), sk))).toBe(cjson(v.cancel_join));
    expect(cjson(signInviteCancel(strip(v.cancel_invitation), sk))).toBe(cjson(v.cancel_invitation));
  });
  it('sas known answer', () => {
    expect(utf8Decode(sasTranscript(v.sas.input))).toBe(v.sas.transcript_text);
    expect(sasCode(v.sas.input)).toBe(v.sas.code);
    expect(sasDigest(v.sas.input)).toBe(v.sas.digest);
    expect(v.invite_accept.transcript_hash).toBe(v.sas.digest);
  });
  it.each(named(v.verify_invitation))('verify_invitation %s', (_n, c) =>
    run(c, () => verifyInvitation(c.invitation, states[c.chain]!, c.now === null ? {} : { now: c.now })),
  );
  it.each(named(v.invalid_invitation))('invitation refuses %s', (_n, c) => expectCode(() => parseInvitation(c.invitation), c.expect_error));
  it.each(named(v.invalid_code))('code refuses %s', (_n, c) => expectCode(() => parseInviteCode(c.code_text), c.expect_error));
  it.each(named(v.code_origin))('code origin %s', (_n, c) => {
    if (c.expect === 'ok') expect(parseInviteCode(c.code_text, { vaultOrigin: c.vault_origin })).toEqual(v.code);
    else expectCode(() => parseInviteCode(c.code_text, { vaultOrigin: c.vault_origin }), c.expect_error);
  });
  it.each(named(v.invalid_join))('join refuses %s', (_n, c) => expectCode(() => parseInviteJoin(c.join), c.expect_error));
  it.each(named(v.verify_reveal))('verify_reveal %s', (_n, c) => run(c, () => verifyInviteReveal(c.reveal, { join: c.join, role: c.role, state: states[c.chain]! })));
  it.each(named(v.verify_offer))('verify_offer %s', (_n, c) =>
    run(c, () => verifyInviteOffer(c.offer, { code: parseInviteCode(c.code_text), commit: c.commit, now: c.now, revealed: c.revealed })),
  );
  it.each(named(v.verify_accept))('verify_accept %s', (_n, c) => run(c, () => verifyInviteAccept(c.invite_accept, { code: v.code, sas: c.sas_input })));
  it.each(named(v.verify_cancel))('verify_cancel %s', (_n, c) => run(c, () => verifyInviteCancel(c.cancel, states[c.chain]!)));
  it.each(named(v.invalid_cancel))('cancel refuses %s', (_n, c) => expectCode(() => parseInviteCancel(c.cancel), c.expect_error));
  it.each(named(v.flows))('flow %s', (_n, f) => {
    let state: InviteApprovalState = INITIAL_INVITE_APPROVAL;
    for (const step of f.steps) {
      if (step.expect.error) {
        expectCode(() => inviteApprovalStep(state, step.event), step.expect.error);
        continue;
      }
      const out = inviteApprovalStep(state, step.event);
      expect(out.result).toEqual(step.expect);
      state = out.state;
    }
    expect(state).toEqual(f.final_state);
  });
  it.each(named(v.status))('status %s', (_n, c) => {
    const cancellations = c.cancellations.map((x: Vec) => verifyInviteCancel(x, states['shared']!));
    expect(deriveInvitationStatus({ invitation: v.invitation, now: c.now, liveJoins: c.live_joins, cancellations, memberAdded: c.member_added })).toBe(c.expect);
  });
  it.each(named(v.membership))('membership %s', (_n, c) => {
    const base: unknown[] = v.chains[c.chain.base];
    const events = [...(c.chain.take === null ? base : base.slice(0, c.chain.take)), ...c.chain.append.map((name: string) => v.appended[name])];
    const check = () => verifyInviteMembership(events, { code: parseInviteCode(c.code_text), offer: parseInviteOffer(v.offer), device: v.reveal.device });
    if (c.expect === 'ok') expect(check()).toBe(c.member_add_seq);
    else expectCode(check, c.expect);
  });
});
