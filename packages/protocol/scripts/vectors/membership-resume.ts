/**
 * membership-resume.json: resuming chain verification from a verified prefix's
 * resume point equals full replay, for every split of the membership.json chains,
 * and rejects exactly what full replay rejects, plus invalid or mismatched points.
 */
import {
  b64encode,
  resumeMembershipChain,
  verifyMembershipChain,
  verifyMembershipChainForResume,
  type JsonObject,
  type MembershipEvent,
  type MembershipResumePoint,
  type ResumeChainOptions,
} from '../../src/index.js';
import { aliceLaptop, aliceNewPhone, alicePhone, b64, bobLaptop, buildChain, by, byRecovery, expectCode, flipByte, id, negative, recoveryAuthor, recoverySignPub, seed, stranger, VAULT_PERSONAL, VAULT_SHARED, type ChainStep } from './fixtures.js';
import { fenceAt } from './change-log.js';
import { PERSONAL_RECOVERY, personalChain, SHARED, sharedChain } from './membership.js';

const CHAINS: Record<string, { events: MembershipEvent[]; steps: ChainStep[]; vault: string }> = {
  shared: { events: sharedChain, steps: SHARED, vault: VAULT_SHARED },
  personal: { events: personalChain, steps: PERSONAL_RECOVERY, vault: VAULT_PERSONAL },
};

const pointAt = (chain: string, length: number) => verifyMembershipChainForResume(CHAINS[chain]!.events.slice(0, length));
const clone = <T>(v: T): T => JSON.parse(JSON.stringify(v)) as T;

function optionsJson(o: ResumeChainOptions): JsonObject {
  const out: JsonObject = {};
  if (o.trustedAnchor !== undefined) out['trusted_anchor'] = o.trustedAnchor;
  if (o.vaultId !== undefined) out['vault_id'] = o.vaultId;
  return out;
}

function resumePoints() {
  return Object.entries(CHAINS).flatMap(([chain, { events }]) =>
    events.map((_, i) => ({ name: `${chain}@${i + 1}`, chain, length: i + 1, resume_point: pointAt(chain, i + 1) })),
  );
}

/** Every split: resume from length `from` to `to` and compare with full replay of the first `to` events. */
function resumed() {
  const cases: Record<string, unknown>[] = [];
  for (const [chain, { events }] of Object.entries(CHAINS)) {
    const n = events.length;
    for (let from = 1; from <= n; from++) {
      const tos = new Set([from, Math.min(from + 1, n), n]);
      for (const to of [...tos].sort((a, b) => a - b)) {
        const start = pointAt(chain, from);
        const got = resumeMembershipChain(start, start.state.head, events.slice(from, to));
        const full = verifyMembershipChainForResume(events.slice(0, to));
        if (JSON.stringify(got) !== JSON.stringify(full) || JSON.stringify(got.state) !== JSON.stringify(verifyMembershipChain(events.slice(0, to)))) {
          throw new Error(`vector ${chain} ${from}->${to}: resumed verification differs from full replay`);
        }
        cases.push({ name: `${chain}_${from}_to_${to}`, chain, from_length: from, to_length: to });
      }
    }
  }
  return cases;
}

interface BadCase {
  name: string;
  code: string;
  chain: string;
  from: number;
  events: unknown[];
  opts?: ResumeChainOptions;
  /** A tampered point instead of the honest one at `from`. */
  point?: MembershipResumePoint | unknown;
  /** A head other than the honest one at `from`. */
  head?: string;
}

function bad(c: BadCase): Record<string, unknown> {
  const honest = pointAt(c.chain, c.from);
  const point = c.point ?? honest;
  const head = c.head ?? honest.state.head;
  const opts = c.opts ?? {};
  // Event-level rejections must match full replay of the same chain exactly.
  const fullReplay = c.point === undefined && c.head === undefined;
  if (fullReplay) {
    const fullCode = expectCode(() => verifyMembershipChain([...CHAINS[c.chain]!.events.slice(0, c.from), ...c.events], opts));
    if (fullCode !== c.code) throw new Error(`vector ${c.name}: full replay threw ${fullCode}, expected ${c.code}`);
  }
  const data: Record<string, unknown> = { chain: c.chain, from_length: c.from, events: c.events, options: optionsJson(opts) };
  if (c.point !== undefined) data['resume_point'] = c.point;
  if (c.head !== undefined) data['head'] = c.head;
  data['full_replay_agrees'] = fullReplay;
  return negative(c.name, c.code, data, () => resumeMembershipChain(point, head, c.events, opts));
}

/** The one event `withStep(prefix, step)` appends to the honest prefix of `chain`. */
function stepAfter(chain: string, prefix: number, step: ChainStep): MembershipEvent {
  const { steps, vault } = CHAINS[chain]!;
  return buildChain(vault, [...steps.slice(0, prefix), step]).at(-1)!;
}

function tampered(chain: string, from: number, edit: (p: MembershipResumePoint & JsonObject) => void): unknown {
  const p = clone(pointAt(chain, from)) as MembershipResumePoint & JsonObject;
  edit(p);
  return p;
}

function invalid() {
  const ev = sharedChain;
  const P = PERSONAL_RECOVERY;
  const anyDigest = b64(seed('wraps/x'));
  const strangerAdd: JsonObject = { device: { ...(stranger.record as unknown as JsonObject), account: 'acct_bob', role: 'editor' }, sas: b64(seed('sas/x')), wraps_digest: anyDigest };
  const formerRecoveryDevice: JsonObject = { ...(aliceNewPhone.record as unknown as JsonObject), device_id: recoveryAuthor, sign_pub: recoverySignPub };
  return [
    // Event-level rejections: the same code as full replay.
    bad({ name: 'bad_signature', code: 'invalid_signature', chain: 'shared', from: 1, events: [{ ...ev[1]!, sig: flipByte(ev[1]!.sig, 5) }, ev[2]] }),
    bad({ name: 'tampered_body', code: 'invalid_signature', chain: 'shared', from: 1, events: [{ ...ev[1]!, body: { ...ev[1]!.body, role: 'owner' } }] }),
    bad({ name: 'wrong_prev', code: 'bad_request', chain: 'shared', from: 2, events: [stepAfter('shared', 2, { ...SHARED[2]!, override: { prev: b64(seed('bogus-prev')) } })] }),
    bad({ name: 'seq_gap', code: 'bad_request', chain: 'shared', from: 2, events: [ev[3]] }),
    bad({ name: 'replayed_event', code: 'bad_request', chain: 'shared', from: 3, events: [ev[2]] }),
    bad({ name: 'event_of_another_vault', code: 'bad_request', chain: 'shared', from: 1, events: [personalChain[1]] }),
    bad({ name: 'non_owner_author', code: 'forbidden', chain: 'shared', from: 2, events: [stepAfter('shared', 2, { type: 'device_add', ...by(bobLaptop), body: strangerAdd })] }),
    bad({ name: 'removed_device_authors', code: 'forbidden', chain: 'shared', from: 6, events: [stepAfter('shared', 6, { type: 'role_set', ...by(aliceLaptop), body: { account: 'acct_bob', role: 'reader', ...fenceAt('shared', 4) } })] }),
    bad({ name: 'key_epoch_decrease', code: 'rollback', chain: 'shared', from: 7, events: [stepAfter('shared', 7, { ...SHARED[7]!, override: { key_epoch: 1 } })] }),
    bad({ name: 'demote_last_owner', code: 'forbidden', chain: 'shared', from: 1, events: [stepAfter('shared', 1, { type: 'role_set', ...by(alicePhone), body: { account: 'acct_alice', role: 'editor', log_fence: 0, log_head: '' } })] }),
    // Needs fenced_role_set from the point: the prefix's fenced role_set is at seq 4.
    bad({ name: 'legacy_role_set_after_fenced_role_set', code: 'bad_request', chain: 'shared', from: 5, events: [stepAfter('shared', 5, { type: 'role_set', ...by(alicePhone), body: { account: 'acct_bob', role: 'reader' } })] }),
    // Need recovery_authors from the point: the first recovery key was rotated away at seq 5.
    bad({ name: 'old_recovery_key_after_rotation', code: 'forbidden', chain: 'personal', from: 6, events: [stepAfter('personal', 6, { ...P[6]!, ...byRecovery })] }),
    bad({ name: 'recovery_rotate_back_to_former_key', code: 'bad_request', chain: 'personal', from: 7, events: [stepAfter('personal', 7, { type: 'recovery_rotate', ...by(aliceNewPhone), body: { recovery_sign_pub: recoverySignPub } })] }),
    bad({ name: 'device_key_collides_with_former_recovery_key', code: 'bad_request', chain: 'personal', from: 7, events: [stepAfter('personal', 7, { type: 'device_add', ...by(aliceNewPhone), body: { device: formerRecoveryDevice, sas: b64(seed('sas/x')), wraps_digest: anyDigest } })] }),
    bad({ name: 'unsupported_version', code: 'unsupported_version', chain: 'shared', from: 1, events: [{ ...ev[1]!, v: 2 }] }),
    bad({ name: 'untrusted_anchor', code: 'forbidden', chain: 'shared', from: 4, events: ev.slice(4), opts: { trustedAnchor: stranger.record.sign_pub } }),
    bad({ name: 'another_vault_expected', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), opts: { vaultId: VAULT_PERSONAL } }),
    // Point and head rejections (no full-replay counterpart).
    bad({ name: 'wrong_head', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), head: flipByte(pointAt('shared', 4).state.head) }),
    bad({ name: 'head_of_an_earlier_event', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), head: pointAt('shared', 3).state.head }),
    bad({ name: 'malformed_head', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), head: 'not-a-hash' }),
    bad({ name: 'stale_point_for_newer_head', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), point: pointAt('shared', 3) }),
    bad({ name: 'tampered_state_head', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), point: tampered('shared', 4, (p) => { p.state.head = flipByte(p.state.head); }) }),
    bad({ name: 'tampered_state_seq', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), point: tampered('shared', 4, (p) => { p.state.seq += 1; p.state.membership_epoch += 1; }) }),
    bad({ name: 'tampered_state_membership_epoch', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), point: tampered('shared', 4, (p) => { p.state.membership_epoch += 1; }) }),
    bad({ name: 'tampered_state_extra_field', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), point: tampered('shared', 4, (p) => { (p.state as unknown as JsonObject)['admin'] = true; }) }),
    bad({ name: 'tampered_state_missing_role_changes', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), point: tampered('shared', 4, (p) => { delete (p.state as unknown as JsonObject)['role_changes']; }) }),
    bad({ name: 'tampered_device_role', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), point: tampered('shared', 4, (p) => { p.state.devices.find((d) => d.account === 'acct_bob')!.role = 'owner'; }) }),
    bad({ name: 'tampered_device_id', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), point: tampered('shared', 4, (p) => { p.state.devices[0]!.sign_pub = stranger.record.sign_pub; }) }),
    bad({ name: 'tampered_devices_unsorted', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), point: tampered('shared', 4, (p) => { p.state.devices.reverse(); }) }),
    bad({ name: 'tampered_removed_device_still_current', code: 'bad_request', chain: 'shared', from: 7, events: ev.slice(7), point: tampered('shared', 7, (p) => { p.state.devices.push(aliceLaptop.record); p.state.devices.sort((a, b) => (a.device_id < b.device_id ? -1 : 1)); }) }),
    bad({ name: 'tampered_recovery_author', code: 'bad_request', chain: 'personal', from: 6, events: personalChain.slice(6), point: tampered('personal', 6, (p) => { p.state.recovery_author = id('not-the-recovery-key'); }) }),
    bad({ name: 'recovery_authors_without_current', code: 'bad_request', chain: 'personal', from: 6, events: personalChain.slice(6), point: tampered('personal', 6, (p) => { p.recovery_authors = [recoveryAuthor]; }) }),
    bad({ name: 'fenced_role_set_contradicts_role_changes', code: 'bad_request', chain: 'shared', from: 5, events: ev.slice(5), point: tampered('shared', 5, (p) => { p.fenced_role_set = false; }) }),
    bad({ name: 'removal_after_point_seq', code: 'bad_request', chain: 'shared', from: 7, events: ev.slice(7), point: tampered('shared', 7, (p) => { p.state.removals[0]!.removed_seq = 99; }) }),
    bad({ name: 'point_extra_field', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), point: tampered('shared', 4, (p) => { (p as JsonObject)['trusted'] = true; }) }),
    bad({ name: 'point_not_an_object', code: 'bad_request', chain: 'shared', from: 4, events: ev.slice(4), point: [b64encode(seed('x'))] }),
  ];
}

export function membershipResumeVectors(): Record<string, unknown> {
  return {
    version: 1,
    description:
      'Resumable membership verification (spec §4, "Resuming verification"): an implementation optimisation that MUST equal full replay. chains: the membership.json chains. resume_points: verifying the first `length` events of `chain` MUST yield `resume_point` = {state (as membership.json expected_state), recovery_authors (every recovery author ID the chain trusted, sorted), fenced_role_set}. resumed: resuming from resume_points[chain@from_length] with head = its state.head over events [from_length, to_length) MUST yield resume_points[chain@to_length] (to_length = from_length: no events), which also equals full replay of the first to_length events. invalid: resuming from `resume_point` (default: chain@from_length) with `head` (default: its honest state.head) over `events` with `options` (trusted_anchor, vault_id) MUST fail with expect_error; when full_replay_agrees, full replay of the first from_length events of chain followed by `events` MUST fail with the same code.',
    chains: Object.entries(CHAINS).map(([name, { events }]) => ({ name, events })),
    resume_points: resumePoints(),
    resumed: resumed(),
    invalid: invalid(),
  };
}
