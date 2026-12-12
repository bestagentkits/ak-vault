/** Reproduce membership-resume.json: resuming from a verified prefix equals full replay. */
import { describe, expect, it } from 'vitest';
import { resumeMembershipChain, verifyMembershipChain, verifyMembershipChainForResume, type MembershipResumePoint } from '../src/index.js';
import { expectCode, loadVector, named, type Vec } from './helpers.js';

describe('membership-resume.json', () => {
  const v = loadVector('membership-resume.json');
  const chains = Object.fromEntries((v.chains as Vec[]).map((c) => [c.name, c.events as unknown[]])) as Record<string, unknown[]>;
  const points = Object.fromEntries((v.resume_points as Vec[]).map((p) => [p.name, p.resume_point as MembershipResumePoint])) as Record<string, MembershipResumePoint>;
  const options = (o: Vec) => ({ ...(o.trusted_anchor !== undefined ? { trustedAnchor: o.trusted_anchor } : {}), ...(o.vault_id !== undefined ? { vaultId: o.vault_id } : {}) });

  it.each(named(v.resume_points))('resume point %s', (_n, p: Vec) => {
    const events = chains[p.chain]!.slice(0, p.length);
    expect(verifyMembershipChainForResume(events)).toEqual(p.resume_point);
    expect(verifyMembershipChain(events)).toEqual(p.resume_point.state);
  });
  it.each(named(v.resumed))('resumes %s like full replay', (_n, c: Vec) => {
    const start = points[`${c.chain}@${c.from_length}`]!;
    const want = points[`${c.chain}@${c.to_length}`]!;
    expect(resumeMembershipChain(start, start.state.head, chains[c.chain]!.slice(c.from_length, c.to_length))).toEqual(want);
    expect(verifyMembershipChain(chains[c.chain]!.slice(0, c.to_length))).toEqual(want.state);
  });
  it.each(named(v.invalid))('rejects %s', (_n, c: Vec) => {
    const honest = points[`${c.chain}@${c.from_length}`]!;
    const point = c.resume_point ?? honest;
    const head = c.head ?? honest.state.head;
    expectCode(() => resumeMembershipChain(point, head, c.events, options(c.options)), c.expect_error);
    if (c.full_replay_agrees) expectCode(() => verifyMembershipChain([...chains[c.chain]!.slice(0, c.from_length), ...c.events], options(c.options)), c.expect_error);
  });
  it('resumes from every split of both chains', () => {
    for (const [name, events] of Object.entries(chains)) {
      for (let from = 1; from <= events.length; from++) {
        expect((v.resumed as Vec[]).some((c) => c.chain === name && c.from_length === from && c.to_length === events.length)).toBe(true);
      }
    }
  });
});
