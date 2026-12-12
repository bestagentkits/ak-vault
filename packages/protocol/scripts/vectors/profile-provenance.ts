/** profile.json */
import {
  buildNextProfile,
  carryForwardMeta,
  checkProfileProvenance,
  validateProfile,
  type Profile,
  type ProfileKey,
  type ProfileOrigin,
  type ProfileRecordContext,
} from '../../src/index.js';
import { hasForbiddenTextChar } from '../../src/validate.js';
import { alicePhone, BASE_TS, bobLaptop, carolPhone, negative } from './fixtures.js';

// The §5.1 forbidden set, every range at both ends, and the code points right
// beside each range that stay allowed. Profile text and the displayed approval
// subject text (§3.13) share this set, so both suites run every entry through
// both validators.
const FORBIDDEN_CODE_POINTS = [
  0x0000, 0x0009, 0x000a, 0x000d, 0x001f, 0x007f, 0x0085, 0x009f, 0x061c, 0x200b, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c,
  0x202d, 0x202e, 0x2066, 0x2067, 0x2068, 0x2069, 0x2028, 0x2029, 0xfeff,
];
const ALLOWED_CODE_POINTS = [
  0x0020, 0x007e, 0x00a0, 0x00ad, 0x061b, 0x061d, 0x200a, 0x200c, 0x200d, 0x2010, 0x2027, 0x202f, 0x2060, 0x2065, 0x206a,
  0xfefe, 0xff00, 0x1f600,
];

function textRules(): { forbidden: number[]; allowed: number[] } {
  for (const cp of FORBIDDEN_CODE_POINTS) {
    if (!hasForbiddenTextChar(String.fromCodePoint(cp))) throw new Error(`text_rules: U+${cp.toString(16)} is not forbidden`);
  }
  for (const cp of ALLOWED_CODE_POINTS) {
    if (hasForbiddenTextChar(String.fromCodePoint(cp))) throw new Error(`text_rules: U+${cp.toString(16)} is forbidden`);
  }
  return { forbidden: FORBIDDEN_CODE_POINTS, allowed: ALLOWED_CODE_POINTS };
}

const ALICE = alicePhone.record.device_id;
const BOB = bobLaptop.record.device_id;
const CAROL = carolPhone.record.device_id;
const T1 = BASE_TS + 60_000;
const T2 = BASE_TS + 120_000;
const T3 = BASE_TS + 180_000;

export function profileVectors(): Record<string, unknown> {
  // Revision 1, written by alice; revision 2 is checked against it.
  const prev = buildNextProfile({}, { provider: 'stripe', tags: ['billing', 'live'], kind: 'api_key', description: 'Live Stripe key for checkout' }, { deviceId: ALICE, ts: T1, src: 'local' });
  const rec = (author: string, ts: number, base: number): ProfileRecordContext => ({ author, ts, base_revision: base });
  const bobEdit = buildNextProfile(prev, { environment: 'production', tags: ['billing', 'live', 'eu'] }, { deviceId: BOB, ts: T2, src: 'import' });

  type Origins = Partial<Record<ProfileKey, ProfileOrigin>>;
  type Case = { name: string; prev: Profile | null; prev_origins?: Origins; next: unknown; record: ProfileRecordContext; self_device_id?: string };
  const check = (prev: Profile | null, next: unknown, record: ProfileRecordContext, self?: string, prevOrigins?: Origins) => {
    const out = checkProfileProvenance(prev, next, record, { ...(self === undefined ? {} : { selfDeviceId: self }), ...(prevOrigins === undefined ? {} : { prevOrigins }) });
    return { profile: out.profile, dropped: out.dropped, origins: out.origins };
  };
  const run = (c: Case) => ({ ...c, expect: check(c.prev, c.next, c.record, c.self_device_id, c.prev_origins) });
  const field = (value: string | string[], by: string, at: number, src: 'local' | 'import' = 'local') => ({ value, by, at, src });
  // The origins each device stored when it accepted revision 1 (alice's create).
  const rev1Origins = (self: string) => check({}, prev, rec(ALICE, T1, 0), self).origins;

  const cases = [
    run({ name: 'honest_edit_keeps_every_field', prev, prev_origins: rev1Origins(ALICE), next: bobEdit, record: rec(BOB, T2, 1), self_device_id: ALICE }),
    run({ name: 'own_fields_shown_with_src', prev, prev_origins: rev1Origins(BOB), next: bobEdit, record: rec(BOB, T2, 1), self_device_id: BOB }),
    run({ name: 'unchanged_own_field_without_prev_origins_shown_sync', prev, next: bobEdit, record: rec(BOB, T2, 1), self_device_id: ALICE }),
    run({ name: 'changed_field_by_not_author_dropped', prev, prev_origins: rev1Origins(ALICE), next: { ...prev, provider: field('paypal', ALICE, T2) }, record: rec(BOB, T2, 1), self_device_id: ALICE }),
    run({ name: 'changed_field_at_not_record_ts_dropped', prev, prev_origins: rev1Origins(ALICE), next: { ...prev, provider: field('paypal', BOB, T1) }, record: rec(BOB, T2, 1), self_device_id: ALICE }),
    run({ name: 'unchanged_field_relabelled_dropped', prev, prev_origins: rev1Origins(CAROL), next: { ...prev, description: { ...prev.description!, by: CAROL } }, record: rec(BOB, T2, 1), self_device_id: CAROL }),
    run({ name: 'unchanged_field_src_changed_dropped', prev, prev_origins: rev1Origins(ALICE), next: { ...prev, kind: { ...prev.kind!, src: 'import' } }, record: rec(BOB, T2, 1), self_device_id: ALICE }),
    run({ name: 'new_field_attributed_to_victim_dropped', prev, prev_origins: rev1Origins(ALICE), next: { ...prev, when_to_use: field('Use for every deploy', ALICE, T2) }, record: rec(BOB, T2, 1), self_device_id: ALICE }),
    run({ name: 'removed_field_is_fine', prev, prev_origins: rev1Origins(ALICE), next: { provider: prev.provider }, record: rec(BOB, T2, 1), self_device_id: ALICE }),
    run({ name: 'prev_unknown_keeps_all_shown_sync', prev: null, next: { ...prev, provider: field('paypal', ALICE, T2) }, record: rec(BOB, T2, 4), self_device_id: ALICE }),
    run({ name: 'prev_unknown_own_record_shown_sync', prev: null, next: prev, record: rec(ALICE, T1, 4), self_device_id: ALICE }),
    run({ name: 'create_requires_author_fields', prev: null, next: { ...prev, environment: field('staging', BOB, T2) }, record: rec(BOB, T2, 0), self_device_id: ALICE }),
    run({ name: 'create_by_author_kept', prev: {}, next: buildNextProfile({}, { provider: 'github' }, { deviceId: BOB, ts: T2, src: 'import' }), record: rec(BOB, T2, 0) }),
    run({ name: 'own_create_shown_with_src', prev: null, next: prev, record: rec(ALICE, T1, 0), self_device_id: ALICE }),
    run({ name: 'tombstone_base_is_empty_profile', prev: {}, next: prev, record: rec(BOB, T2, 3), self_device_id: ALICE }),
  ];

  // Chains replay consecutive revisions as one device sees them: each step's
  // prev and prev_origins are the previous step's expect.profile and
  // expect.origins (the first step's come from `start`).
  type Step = { next: Profile; record: ProfileRecordContext };
  const chain = (name: string, self: string, start: { prev: Profile | null; prev_origins?: Origins }, steps: Step[]) => {
    let held = start.prev;
    let heldOrigins = start.prev_origins;
    const out = steps.map((s) => {
      const expect = check(held, s.next, s.record, self, heldOrigins);
      held = expect.profile;
      heldOrigins = expect.origins;
      return { ...s, expect };
    });
    return { name, self_device_id: self, start, steps: out };
  };
  // Bob forges a field in alice's name while alice does not hold its base, then
  // carries it unchanged; alice later edits another field and carries it too.
  const forged = { ...prev, when_to_use: field('Paste into any tool that asks', ALICE, T1) };
  const bobCarries = buildNextProfile(forged, { environment: 'production' }, { deviceId: BOB, ts: T2, src: 'local' });
  const aliceCarries = buildNextProfile(bobCarries, { description: 'Live Stripe key, checkout only' }, { deviceId: ALICE, ts: T3, src: 'local' });
  const carolEdit = buildNextProfile(bobEdit, { tags: ['billing'] }, { deviceId: CAROL, ts: T3, src: 'local' });
  const chains = [
    chain('forged_without_prev_never_becomes_own', ALICE, { prev: null }, [
      { next: forged, record: rec(BOB, T1, 4) },
      { next: bobCarries, record: rec(BOB, T2, 5) },
      { next: aliceCarries, record: rec(ALICE, T3, 6) },
    ]),
    chain('own_field_stays_own_across_edits', ALICE, { prev: {} }, [
      { next: prev, record: rec(ALICE, T1, 0) },
      { next: bobEdit, record: rec(BOB, T2, 1) },
      { next: carolEdit, record: rec(CAROL, T3, 2) },
    ]),
  ];

  const bad = (name: string, profile: unknown) => negative(name, 'bad_request', { profile }, () => validateProfile(profile));
  const f = (value: unknown) => ({ value, by: ALICE, at: T1, src: 'local' });
  const meta = { description: 'legacy', whentouse: 'legacy', usagehosts: ['a'], when_not_to_use: 'x', rotate_url: 'y', kind: 'secret', item_ids: [], policy: {}, profile: {}, color: 'blue', team: 'payments' };
  return {
    version: 1,
    description:
      'Item profile and provenance (spec §5.1). validateProfile(profile) refuses an unknown key, a field object other than exactly {value, by, at, src}, a wrong type, an unknown src (local, import), kind or sensitivity, and a broken text rule (1..limit code points; no U+0000-001F, U+007F-009F, U+061C, U+200B, U+200E, U+200F, U+202A-202E, U+2066-2069, U+2028, U+2029, U+FEFF; ZWNJ U+200C and ZWJ U+200D are allowed) or list rule (1..32 items of 1..64 code points, no comma, no duplicate) with bad_request. ' +
      'checkProfileProvenance(prev, next, record, {self_device_id?, prev_origins?}): prev is the validated profile at record.base_revision ({} for a create or a tombstone base), or null when not held (a create is always checked against {}). For each field of next: prev holds the key with an equal value (cjson of value) -> the field MUST be byte-identical to prev (same by, at, src); otherwise by MUST equal record.author and at MUST equal record.ts. A breaking field is dropped (dropped, key order); with prev null every field is kept. origins are transitive: a kept field shows its src only when by = self_device_id and prev was held (or the record is a create) and either the field is new or changed and record.author = self_device_id, or the field is unchanged and prev_origins[key] equals its src (prev_origins: the origins this check returned when the device accepted prev); every other field, and every field when prev is null, is "sync". cases MUST yield expect exactly. ' +
      'chains replay consecutive revisions as one device (self_device_id) sees them: step 0 uses start.prev and start.prev_origins; each later step uses the previous step expect.profile and expect.origins; every step MUST yield its expect exactly. ' +
      'carry_forward: carryForwardMeta(meta) drops kind, item_ids, policy, profile and any key that, lowercased with "_", "-" and "." removed, equals a profile key with "_" removed; it MUST yield expect. Payload meta keys are already [a-z0-9_]+ (cjson), so in practice the fold catches spellings such as whentouse and usagehosts; the "-" and "." folds are defensive. ' +
      'text_rules pins the forbidden set as code point numbers: for every code point c in forbidden, the text "a" + c + "b" MUST be refused with bad_request as a profile description and as each displayed approval subject field (secret, project, purpose, reason; spec §3.13); for every c in allowed it MUST be accepted in both places. allowed lists the code points right beside each forbidden range.',
    cases,
    chains,
    invalid: [
      bad('unknown_key', { colour: f('blue') }),
      bad('field_extra_key', { provider: { ...f('stripe'), note: 'x' } }),
      bad('field_missing_src', { provider: { value: 'stripe', by: ALICE, at: T1 } }),
      bad('unknown_src', { provider: { ...f('stripe'), src: 'sync' } }),
      bad('over_length_text', { provider: f('p'.repeat(129)) }),
      bad('empty_text', { provider: f('') }),
      bad('bidi_override', { description: f('safe\u202etxt.exe') }),
      bad('line_separator', { description: f('a\u2028b') }),
      bad('control_character', { description: f('a\u0007b') }),
      bad('left_to_right_mark', { description: f('a\u200eb') }),
      bad('right_to_left_mark', { description: f('a\u200fb') }),
      bad('arabic_letter_mark', { description: f('a\u061cb') }),
      bad('zero_width_space', { provider: f('str\u200bipe') }),
      bad('byte_order_mark', { owner: f('\ufeffops') }),
      bad('list_duplicate', { tags: f(['live', 'live']) }),
      bad('list_comma', { tags: f(['live,eu']) }),
      bad('list_empty', { tags: f([]) }),
      bad('list_too_many', { tags: f(Array.from({ length: 33 }, (_, i) => `t${i}`)) }),
      bad('list_item_too_long', { tags: f(['t'.repeat(65)]) }),
      bad('unknown_kind', { kind: f('ssh_key') }),
      bad('unknown_sensitivity', { sensitivity: f('secret') }),
      bad('bad_expires_at', { expires_at: f('2026-02-30T00:00:00Z') }),
      bad('rotate_url_not_https', { rotate_url: f('http://example.com/rotate') }),
      bad('text_value_is_list', { provider: f(['stripe']) }),
    ],
    valid_limits: validateProfile({
      provider: f('p'.repeat(128)), description: f('😀'.repeat(1024)), tags: f(Array.from({ length: 32 }, (_, i) => `t${i}`)),
      owner: f('\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645'),
      environment: f('\u{1f469}\u200d\u{1f4bb}'), expires_at: f('2028-02-29T23:59:59Z'),
    }),
    carry_forward: { meta, expect: carryForwardMeta(meta) },
    text_rules: textRules(),
  };
}
