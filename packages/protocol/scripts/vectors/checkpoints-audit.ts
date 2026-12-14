/** checkpoints.json and audit.json */
import {
  appendAuditEntry,
  auditAad,
  auditEntryHash,
  auditAttestationFlags,
  checkRollback,
  cjsonBytes,
  computeStateDigest,
  deriveAuditKey,
  membershipEventHash,
  parseAuditEvent,
  parseAuditEventEnvelope,
  sealEnvelope,
  signAuditCheckpoint,
  signAuditPrune,
  signCheckpoint,
  verifyAuditBase,
  verifyAuditChain,
  verifyAuditCheckpoint,
  verifyCheckpoint,
  verifyMembershipChain,
  type AuditHead,
  type CheckpointView,
  type Envelope,
  type JsonObject,
  type VerifiedAuditBase,
} from '../../src/index.js';
import { MEMBERSHIPS } from './records.js';
import { aliceLaptop, alicePhone, b64, BASE_TS, bobCi, bobLaptop, buildChain, by, carolPhone, flipByte, id, key32, negative, nonce, seed, stranger, VAULT_PERSONAL, VAULT_SHARED } from './fixtures.js';
import { fenceAt } from './change-log.js';
import { SHARED } from './membership.js';

export function checkpointVectors(): Record<string, unknown> {
  const events = MEMBERSHIPS['epoch3']!;
  const state = verifyMembershipChain(events);
  const rows = [
    { item_id: id('item/B'), revision: 3, head: b64(seed('head/B')) },
    { item_id: id('item/A'), revision: 4, head: b64(seed('head/A')) },
    { item_id: id('item/unwritten'), revision: 0, head: '' },
  ];
  const digest = computeStateDigest(rows);
  const fields = { vault_id: VAULT_SHARED, membership_seq: state.seq, membership_head: state.head, log_seq: 9, state_digest: digest, key_epoch: state.key_epoch, ts: BASE_TS + 3_600_000, author: alicePhone.record.device_id };
  const cp = signCheckpoint(fields, alicePhone.signSecret);
  const strangerCp = signCheckpoint({ ...fields, author: stranger.record.device_id }, stranger.signSecret);
  const otherVault = signCheckpoint({ ...fields, vault_id: VAULT_PERSONAL }, alicePhone.signSecret);
  const verifyBad = (name: string, code: string, checkpoint: unknown) => negative(name, code, { checkpoint }, () => verifyCheckpoint(checkpoint, state));
  const view: CheckpointView = { vault_id: cp.vault_id, membership_seq: cp.membership_seq, membership_head: cp.membership_head, log_seq: cp.log_seq, state_digest: cp.state_digest, key_epoch: cp.key_epoch };
  const ok = (name: string, incoming: CheckpointView) => {
    checkRollback(view, incoming);
    return { name, incoming };
  };
  const rb = (name: string, code: string, incoming: CheckpointView) => negative(name, code, { incoming }, () => checkRollback(view, incoming));
  const other = b64(seed('other-hash'));
  return {
    version: 1,
    description:
      'Checkpoints (spec §6). state_digest_cases: digest = b64 sha256(cjson([[item_id,revision,head]...] sorted by item_id)), rows with revision 0 excluded. checkpoint: signed with akv1/checkpoint by a current device of membership_events; verify MUST succeed; invalid_checkpoints MUST fail with expect_error. rollback: checkRollback(witnessed, incoming) MUST accept `accept` cases and reject `reject` cases with expect_error. It compares checkpoints only: a log restored below the witnessed log_seq and regrown past it is accepted here (regrown_past_witnessed_passes_checkpoint_comparison_alone) and refused by verifyChangeLog against the head the client kept at the witnessed position (removal-fence.json restored_regrown_*), plus the state digest at that position for a peer checkpoint.',
    membership_events: events,
    state_digest_cases: [
      { rows: rows.map((r) => [r.item_id, r.revision, r.head]), digest },
      { rows: [], digest: computeStateDigest([]) },
    ],
    checkpoint: cp,
    invalid_checkpoints: [
      verifyBad('bad_signature', 'invalid_signature', { ...cp, sig: flipByte(cp.sig, 9) }),
      verifyBad('tampered_log_seq', 'invalid_signature', { ...cp, log_seq: 10 }),
      verifyBad('non_member_author', 'forbidden', strangerCp),
      verifyBad('other_vault', 'bad_request', otherVault),
      verifyBad('unsupported_version', 'unsupported_version', { ...cp, v: 2 }),
    ],
    rollback: {
      witnessed: view,
      accept: [
        ok('same_state', view),
        ok('newer_log', { ...view, log_seq: 12, state_digest: other }),
        ok('newer_membership', { ...view, membership_seq: 9, membership_head: other, log_seq: 12, state_digest: other, key_epoch: 4 }),
        // A log restored below the witnessed log_seq and regrown past it looks exactly like newer_log here.
        ok('regrown_past_witnessed_passes_checkpoint_comparison_alone', { ...view, log_seq: view.log_seq + 1, state_digest: other }),
      ],
      reject: [
        rb('membership_seq_lower', 'rollback', { ...view, membership_seq: 2, membership_head: membershipEventHash(events[2]!) }),
        rb('membership_fork_same_seq', 'rollback', { ...view, membership_head: other }),
        rb('log_seq_lower', 'rollback', { ...view, log_seq: 8, state_digest: other }),
        rb('state_fork_same_log_seq', 'rollback', { ...view, state_digest: other }),
        rb('key_epoch_lower', 'rollback', { ...view, log_seq: 12, state_digest: other, key_epoch: 2 }),
      ],
    },
  };
}

export function auditVectors(): Record<string, unknown> {
  // Shared-vault keys of epochs 1 and 2; entries 0-1 are written at epoch 1, 2-3 after the rekey to 2.
  const vaultKeys: Record<number, Uint8Array> = { 1: key32('vk/epoch1'), 2: key32('vk/epoch2') };
  // Plaintext events use the shared envelope (spec §7.1). Entry 2 is a rotation event,
  // a type the CLI does not define: readers accept it on its envelope alone.
  const events: JsonObject[] = [
    { v: 1, type: 'item_put', item_id: id('item/A'), revision: 1, device_id: alicePhone.record.device_id, ts: BASE_TS },
    { v: 1, type: 'item_put', item_id: id('item/A'), revision: 2, device_id: bobLaptop.record.device_id, ts: BASE_TS + 1000 },
    { v: 1, type: 'rotation_started', item_id: id('item/B'), device_id: alicePhone.record.device_id, ts: BASE_TS + 2000 },
    { v: 1, type: 'item_delete', item_id: id('item/B'), revision: 2, device_id: bobLaptop.record.device_id, ts: BASE_TS + 3000 },
  ];
  const EPOCHS = [1, 1, 2, 2, 2];
  const chain = (evs: JsonObject[], label: string, epochs = EPOCHS, nonceFor = (i: number) => nonce(`audit/${label}/${i}`)) => {
    let head: AuditHead | null = null;
    const entries: Envelope[] = [];
    evs.forEach((event, i) => {
      const keyEpoch = epochs[i]!;
      const r = appendAuditEntry({ vk: vaultKeys[keyEpoch]!, vaultId: VAULT_SHARED, keyEpoch, head, event, nonce: nonceFor(i) });
      entries.push(r.entry);
      head = r.head;
    });
    return { entries, head: head! };
  };
  const main = chain(events, 'main');
  const membership = MEMBERSHIPS['base']!;
  const state = verifyMembershipChain(membership);
  const cp = signAuditCheckpoint({ vault_id: VAULT_SHARED, seq: main.head.seq, head: main.head.head, author: alicePhone.record.device_id, ts: BASE_TS + 10_000 }, alicePhone.signSecret);
  verifyAuditCheckpoint(cp, state);
  const witnessed = { seq: cp.seq, head: cp.head };
  const forged = chain([events[0]!, { ...events[1]!, type: 'item_delete' }, events[2]!, events[3]!], 'forged');
  const rewrittenTail = chain([...events.slice(0, 3), { ...events[3]!, type: 'conflict_settled' }], 'tail');
  const extended = chain([...events, { v: 1, type: 'rotation_revoked', item_id: id('item/C'), device_id: alicePhone.record.device_id, ts: BASE_TS + 4000 }], 'main');
  const dup = chain(events.slice(0, 2), 'dup', EPOCHS, () => nonce('audit/dup'));
  const decreasing = chain(events.slice(0, 3), 'decreasing', [1, 2, 1]);
  // The vault key used directly as the audit key instead of the derived per-epoch key.
  const rawKeyEntry = sealEnvelope(vaultKeys[1]!, cjsonBytes(events[0]!), auditAad(VAULT_SHARED, 0, '', 1), { kid: 'e1', nonce: nonce('audit/raw-key/0') });
  const e = main.entries;
  type Opts = { epochs: number[]; keyEpoch: number; minKeyEpoch: number; witnessed: AuditHead | null };
  const FULL: Opts = { epochs: [1, 2], keyEpoch: 2, minKeyEpoch: 1, witnessed };
  const JOINED_AT_2: Opts = { ...FULL, epochs: [2], minKeyEpoch: 2 };
  const run = (entries: Envelope[], o: Opts & { base?: VerifiedAuditBase }) =>
    verifyAuditChain(entries, {
      vaultKeys: (k) => (o.epochs.includes(k) ? vaultKeys[k] : undefined),
      vaultId: VAULT_SHARED,
      keyEpoch: o.keyEpoch,
      minKeyEpoch: o.minKeyEpoch,
      ...(o.witnessed ? { witnessed: o.witnessed } : {}),
      ...(o.base ? { base: o.base } : {}),
    });
  const fields = (entries: Envelope[], o: Opts) => ({ entries, vault_key_epochs: o.epochs, key_epoch: o.keyEpoch, min_key_epoch: o.minKeyEpoch, witnessed: o.witnessed });
  const caseOf = (name: string, entries: Envelope[], o: Opts) => {
    const out = run(entries, o);
    return { name, ...fields(entries, o), events: out.events, head: out.head };
  };
  const bad = (name: string, code: string, entries: Envelope[], o: Partial<Opts> = {}) => {
    const opts = { ...FULL, ...o };
    return negative(name, code, fields(entries, opts), () => run(entries, opts));
  };
  const envelope = (event: unknown) => parseAuditEventEnvelope(event);
  const okEnv = (name: string, event: JsonObject) => ({ name, event, envelope: envelope(event) });
  const badEnv = (name: string, code: string, event: unknown) => negative(name, code, { event }, () => envelope(event));
  const dev = alicePhone.record.device_id;
  const base = { v: 1, type: 'item_put', device_id: dev, ts: BASE_TS };
  // One event of every type spec §7.1 defines, then an unknown type, sealed into one chain.
  const subjects = [bobLaptop.record.device_id, id('device/carol')].sort();
  const ev = (type: string, fields: JsonObject, ts = BASE_TS): JsonObject => ({ v: 1, type, device_id: dev, ts, ...fields });
  const itemFields = { item_id: id('item/A'), revision: 3 };
  const sealedFields = { sealed_id: id('sealed/1'), client_id: 'mcp-client/ci runner' };
  const typed: Record<string, JsonObject> = {
    item_put: ev('item_put', itemFields),
    item_delete: ev('item_delete', itemFields),
    secret_read: ev('secret_read', itemFields),
    conflict_settled: ev('conflict_settled', itemFields),
    device_add: ev('device_add', { subject_device_id: bobLaptop.record.device_id }),
    device_remove: ev('device_remove', { subject_device_id: bobLaptop.record.device_id }),
    rekey: ev('rekey', {}),
    recover: ev('recover', {}),
    recovery_rotate: ev('recovery_rotate', {}),
    member_add: ev('member_add', { account: 'acct_carol', role: 'editor', subject_device_ids: subjects }),
    role_set: ev('role_set', { account: 'acct_carol', role: 'reader', previous_role: 'editor' }),
    member_remove: ev('member_remove', { account: 'acct_carol', subject_device_ids: subjects }),
    profile_invalid: ev('profile_invalid', itemFields),
    profile_provenance_invalid: ev('profile_provenance_invalid', { ...itemFields, field: 'rotate_url' }),
    sealed_applied: ev('sealed_applied', { ...sealedFields, item_id: id('item/A') }),
    sealed_refused: ev('sealed_refused', sealedFields),
    mcp_call: ev('mcp_call', { client_id: 'mcp-client/ci runner', tool: 'run', outcome: 'ok' }),
    audit_pruned: ev('audit_pruned', { seq: 2, head: b64(seed('audit/pruned-head')) }),
  };
  const everyType = [...Object.values(typed), ev('rotation_started', { item_id: id('item/B') })].map((e, i) => ({ ...e, ts: BASE_TS + i * 1000 }));
  const everyTypeChain = chain(everyType, 'every-type', everyType.map(() => 2));
  const okEvent = (name: string, event: JsonObject) => ({ name, event, parsed: parseAuditEvent(event) });
  const badEvent = (name: string, code: string, event: unknown) => negative(name, code, { event }, () => parseAuditEvent(event));
  const without = (o: JsonObject, key: string): JsonObject => Object.fromEntries(Object.entries(o).filter(([k]) => k !== key)) as JsonObject;
  // Attestation (spec §7, §7.1): the event as decrypted, the device the Worker attests appended it
  // (null: no attestation) and that device's kind in the membership state (null: not found).
  const machineId = id('device/ci-machine');
  const attest = (name: string, event: JsonObject, attested_device_id: string | null, attested_kind: string | null) => ({
    name,
    event,
    attested_device_id,
    attested_kind,
    flags: auditAttestationFlags(parseAuditEvent(event), attested_device_id, attested_kind),
  });
  const machineRead = { ...typed['secret_read']!, device_id: machineId };
  return {
    version: 1,
    description:
      'Encrypted audit chain (spec §7). Entry i is an xc20p envelope with kid "e<k>" of cjson(event) under AuditKey[k] = HKDF-SHA256(ikm=VK[k], salt=b64decode(vault_id), info=utf8("akv1/audit-key\\n") || cjson({key_epoch:k}), L=32), aad {ctx:"akv1/audit",vault_id,seq:i,prev,key_epoch:k}, prev = b64 sha256(cjson(entry i-1)) or "" for i=0. vault_keys: VK by epoch; each case lists the epochs the verifier holds (vault_key_epochs), the current membership key_epoch and min_key_epoch. The verifier MUST hold the key of key_epoch, and of every entry epoch >= min_key_epoch (else bad_request); min_key_epoch must lie in 1..key_epoch. Key epochs never decrease along the chain nor exceed key_epoch; an entry at an older epoch the verifier holds no key for is opaque ({seq,key_epoch,opaque:true}) but still hash-chained; a decrypted entry is {seq,key_epoch,opaque:false,event}. checkpoint {v,vault_id,seq,head,author,ts,sig} is signed with akv1/audit-checkpoint by a device of membership_events. cases MUST return `events` and `head`. event_envelopes (spec §7.1): the plaintext of an audit entry is {"v":1,"type","device_id","ts",...}; parseAuditEventEnvelope MUST return {type,device_id,ts} for each valid case and read no other field (an event of a type the reader does not know, such as rotation_started, is accepted on its envelope alone) and MUST fail invalid cases with expect_error. events (spec §7.1): parseAuditEvent MUST return parsed = {type,device_id,ts,known,fields} for each valid case, where a defined type is parsed strictly (fields holds every field of the type besides the envelope) and an unknown type is read on its envelope alone (known false, fields {}, no other field read), and MUST fail invalid cases with expect_error; secret_read is the one read event type (AUDIT_READ_EVENT_TYPES). attestation (spec §7, §7.1): auditAttestationFlags(parseAuditEvent(event), attested_device_id, attested_kind) MUST return flags exactly: [] when attested_device_id is null (only null: any string, the empty string included, is an attestation compared as given); device_id_mismatch when event.device_id differs from attested_device_id; machine_non_read_event when attested_kind is not "human" (null included) and the type is not a read event type; flags in that order. Every decrypted event of every chain case, including every_event_type (one event of each defined type and one unknown type), MUST parse. invalid MUST fail with expect_error (reorder/drop/substitution or a non-derived key -> decrypt_failed, truncation or rewritten tail vs witnessed checkpoint -> rollback, nonce reuse, non-epoch kid, decreasing or future epoch -> bad_request). prune: owner prune documents and verification from a pruned stream base (see prune.description).',
    vault_keys: { '1': b64(vaultKeys[1]!), '2': b64(vaultKeys[2]!) },
    audit_keys: { '1': b64(deriveAuditKey(vaultKeys[1]!, VAULT_SHARED, 1)), '2': b64(deriveAuditKey(vaultKeys[2]!, VAULT_SHARED, 2)) },
    vault_id: VAULT_SHARED,
    membership_events: membership,
    checkpoint: cp,
    cases: [
      caseOf('chain_matches_checkpoint', e, FULL),
      caseOf('chain_extended_after_checkpoint', extended.entries, FULL),
      caseOf('older_epoch_opaque_below_min_key_epoch', e, JOINED_AT_2),
      caseOf('empty_chain', [], { ...FULL, witnessed: null }),
      caseOf('every_event_type', everyTypeChain.entries, { ...JOINED_AT_2, witnessed: null }),
    ],
    invalid: [
      bad('reordered', 'decrypt_failed', [e[0]!, e[2]!, e[1]!, e[3]!]),
      bad('dropped_middle', 'decrypt_failed', [e[0]!, e[1]!, e[3]!]),
      bad('dropped_tail', 'rollback', e.slice(0, 3)),
      bad('overwritten_middle', 'decrypt_failed', [forged.entries[0]!, forged.entries[1]!, e[2]!, e[3]!]),
      bad('overwritten_tail', 'rollback', rewrittenTail.entries),
      bad('nonce_reuse', 'bad_request', dup.entries, { witnessed: null }),
      bad('epoch_relabeled', 'decrypt_failed', [e[0]!, e[1]!, { ...e[2]!, kid: 'e1' }, e[3]!]),
      bad('kid_not_epoch_tag', 'bad_request', [{ ...e[0]!, kid: 'audit' }, ...e.slice(1)]),
      bad('epoch_decreases', 'bad_request', decreasing.entries, { witnessed: null }),
      bad('epoch_ahead_of_membership', 'bad_request', e, { keyEpoch: 1 }),
      bad('vault_key_used_directly', 'decrypt_failed', [rawKeyEntry], { witnessed: null }),
      bad('every_entry_opaque_without_keys', 'bad_request', e, { epochs: [], minKeyEpoch: 2 }),
      bad('tail_opaque_without_current_key', 'bad_request', e, { epochs: [1] }),
      bad('all_opaque_without_current_key', 'bad_request', e.slice(0, 2), { epochs: [1], witnessed: null }),
      bad('older_key_missing_at_or_above_min', 'bad_request', e, { epochs: [2], minKeyEpoch: 1 }),
      bad('min_key_epoch_above_key_epoch', 'bad_request', e, { minKeyEpoch: 3 }),
    ],
    event_envelopes: {
      valid: [
        okEnv('known_type', { ...base, item_id: id('item/A'), revision: 1 }),
        okEnv('unknown_type_rotation_started', { v: 1, type: 'rotation_started', item_id: id('item/B'), device_id: dev, ts: BASE_TS }),
        okEnv('unknown_type_other_fields_unread', { v: 1, type: 'future_event_9', device_id: dev, ts: BASE_TS, extra: { nested: [1, 2] } }),
        okEnv('ts_at_safe_maximum', { ...base, ts: Number.MAX_SAFE_INTEGER }),
        okEnv('type_at_64_bytes', { ...base, type: `a${'b'.repeat(63)}` }),
      ],
      invalid: [
        badEnv('unsupported_version', 'unsupported_version', { ...base, v: 2 }),
        badEnv('missing_version', 'unsupported_version', { type: 'item_put', device_id: dev, ts: BASE_TS }),
        badEnv('legacy_action_shape', 'unsupported_version', { action: 'item_read', item_id: id('item/A'), device_id: dev, ts: BASE_TS }),
        badEnv('missing_type', 'bad_request', { v: 1, device_id: dev, ts: BASE_TS }),
        badEnv('type_not_lowercase', 'bad_request', { ...base, type: 'Rotation_Started' }),
        badEnv('type_starts_with_digit', 'bad_request', { ...base, type: '1rotation' }),
        badEnv('type_has_dash', 'bad_request', { ...base, type: 'rotation-started' }),
        badEnv('type_empty', 'bad_request', { ...base, type: '' }),
        badEnv('type_over_64_bytes', 'bad_request', { ...base, type: `a${'b'.repeat(64)}` }),
        badEnv('missing_device_id', 'bad_request', { v: 1, type: 'item_put', ts: BASE_TS }),
        badEnv('malformed_device_id', 'bad_request', { ...base, device_id: 'not-an-id' }),
        badEnv('missing_ts', 'bad_request', { v: 1, type: 'item_put', device_id: dev }),
        badEnv('version_is_string', 'unsupported_version', { ...base, v: '1' }),
        badEnv('type_not_a_string', 'bad_request', { ...base, type: 7 }),
        badEnv('device_id_wrong_length', 'bad_request', { ...base, device_id: id('x').slice(0, 8) }),
        badEnv('ts_above_safe_maximum', 'bad_request', { ...base, ts: 2 ** 53 }),
        badEnv('negative_ts', 'bad_request', { ...base, ts: -1 }),
        badEnv('fractional_ts', 'bad_request', { ...base, ts: 1.5 }),
        badEnv('not_an_object', 'bad_request', ['item_put']),
      ],
    },
    events: {
      valid: [
        ...Object.entries(typed).map(([type, event]) => okEvent(type, event)),
        okEvent('secret_read_by_machine', machineRead),
        okEvent('sealed_applied_without_item', without(typed['sealed_applied']!, 'item_id')),
        okEvent('member_remove_without_devices', { ...typed['member_remove']!, subject_device_ids: [] }),
        okEvent('mcp_call_relay_error_outcome', { ...typed['mcp_call']!, tool: 'request_input', outcome: 'pending_approval' }),
        okEvent('revision_at_safe_maximum', { ...typed['item_put']!, revision: Number.MAX_SAFE_INTEGER }),
        okEvent('account_at_256_units', { ...typed['role_set']!, account: 'a'.repeat(256) }),
        okEvent('client_id_at_256_bytes', { ...typed['sealed_refused']!, client_id: 'c'.repeat(256) }),
        okEvent('unknown_type_fields_unread', { v: 1, type: 'rotation_started', item_id: id('item/B'), device_id: dev, ts: BASE_TS }),
        okEvent('unknown_type_with_malformed_defined_field_names', { v: 1, type: 'item_put_v2', item_id: 7, revision: 'x', device_id: dev, ts: BASE_TS }),
      ],
      invalid: [
        badEvent('envelope_rules_apply', 'unsupported_version', { ...typed['item_put']!, v: 2 }),
        badEvent('unknown_type_bad_envelope', 'bad_request', { v: 1, type: 'rotation_started', device_id: dev }),
        badEvent('unknown_field_on_defined_type', 'bad_request', { ...typed['item_put']!, note: 'x' }),
        badEvent('field_of_another_type', 'bad_request', { ...typed['rekey']!, item_id: id('item/A') }),
        badEvent('revision_on_sealed_applied', 'bad_request', { ...typed['sealed_applied']!, revision: 1 }),
        badEvent('item_on_sealed_refused', 'bad_request', { ...typed['sealed_refused']!, item_id: id('item/A') }),
        badEvent('subject_on_item_event', 'bad_request', { ...typed['item_delete']!, subject_device_id: bobLaptop.record.device_id }),
        badEvent('empty_subject_list_on_device_add', 'bad_request', { ...typed['device_add']!, subject_device_ids: [] }),
        badEvent('item_put_missing_revision', 'bad_request', without(typed['item_put']!, 'revision')),
        badEvent('secret_read_missing_revision', 'bad_request', without(typed['secret_read']!, 'revision')),
        badEvent('secret_read_with_subject', 'bad_request', { ...typed['secret_read']!, subject_device_id: bobLaptop.record.device_id }),
        badEvent('item_delete_missing_item_id', 'bad_request', without(typed['item_delete']!, 'item_id')),
        badEvent('revision_zero', 'bad_request', { ...typed['conflict_settled']!, revision: 0 }),
        badEvent('revision_fractional', 'bad_request', { ...typed['item_put']!, revision: 1.5 }),
        badEvent('revision_above_safe_maximum', 'bad_request', { ...typed['item_put']!, revision: 2 ** 53 }),
        badEvent('revision_is_string', 'bad_request', { ...typed['item_put']!, revision: '3' }),
        badEvent('item_id_malformed', 'bad_request', { ...typed['profile_invalid']!, item_id: 'not-an-id' }),
        badEvent('device_add_missing_subject', 'bad_request', without(typed['device_add']!, 'subject_device_id')),
        badEvent('device_remove_subject_malformed', 'bad_request', { ...typed['device_remove']!, subject_device_id: '' }),
        badEvent('member_add_missing_role', 'bad_request', without(typed['member_add']!, 'role')),
        badEvent('member_add_unknown_role', 'bad_request', { ...typed['member_add']!, role: 'admin' }),
        badEvent('member_add_without_devices', 'bad_request', { ...typed['member_add']!, subject_device_ids: [] }),
        badEvent('member_add_devices_unsorted', 'bad_request', { ...typed['member_add']!, subject_device_ids: [...subjects].reverse() }),
        badEvent('member_add_devices_repeated', 'bad_request', { ...typed['member_add']!, subject_device_ids: [subjects[0]!, subjects[0]!] }),
        badEvent('member_add_device_malformed', 'bad_request', { ...typed['member_add']!, subject_device_ids: ['not-an-id'] }),
        badEvent('member_add_devices_over_256', 'bad_request', { ...typed['member_add']!, subject_device_ids: Array.from({ length: 257 }, (_, i) => id(`device/${String(i).padStart(3, '0')}`)).sort() }),
        badEvent('member_remove_missing_devices', 'bad_request', without(typed['member_remove']!, 'subject_device_ids')),
        badEvent('member_remove_with_role', 'bad_request', { ...typed['member_remove']!, role: 'editor' }),
        badEvent('role_set_missing_previous_role', 'bad_request', without(typed['role_set']!, 'previous_role')),
        badEvent('previous_role_on_member_add', 'bad_request', { ...typed['member_add']!, previous_role: 'reader' }),
        badEvent('account_empty', 'bad_request', { ...typed['role_set']!, account: '' }),
        badEvent('account_over_256_units', 'bad_request', { ...typed['role_set']!, account: 'a'.repeat(257) }),
        badEvent('provenance_missing_field', 'bad_request', without(typed['profile_provenance_invalid']!, 'field')),
        badEvent('provenance_field_not_a_profile_key', 'bad_request', { ...typed['profile_provenance_invalid']!, field: 'value' }),
        badEvent('field_on_profile_invalid', 'bad_request', { ...typed['profile_invalid']!, field: 'rotate_url' }),
        badEvent('sealed_applied_missing_sealed_id', 'bad_request', without(typed['sealed_applied']!, 'sealed_id')),
        badEvent('sealed_refused_missing_client_id', 'bad_request', without(typed['sealed_refused']!, 'client_id')),
        badEvent('client_id_empty', 'bad_request', { ...typed['sealed_refused']!, client_id: '' }),
        badEvent('client_id_over_256_bytes', 'bad_request', { ...typed['sealed_refused']!, client_id: 'c'.repeat(257) }),
        badEvent('client_id_control_character', 'bad_request', { ...typed['sealed_applied']!, client_id: 'ci\nrunner' }),
        badEvent('client_id_non_ascii', 'bad_request', { ...typed['mcp_call']!, client_id: 'ci-runner-\u00e9' }),
        badEvent('mcp_call_unknown_tool', 'bad_request', { ...typed['mcp_call']!, tool: 'export' }),
        badEvent('mcp_call_unknown_outcome', 'bad_request', { ...typed['mcp_call']!, outcome: 'expired' }),
        badEvent('mcp_call_missing_outcome', 'bad_request', without(typed['mcp_call']!, 'outcome')),
        badEvent('sealed_id_on_mcp_call', 'bad_request', { ...typed['mcp_call']!, sealed_id: id('sealed/1') }),
        badEvent('tool_on_sealed_applied', 'bad_request', { ...typed['sealed_applied']!, tool: 'run' }),
        badEvent('audit_pruned_seq_zero', 'bad_request', { ...typed['audit_pruned']!, seq: 0 }),
        badEvent('audit_pruned_missing_head', 'bad_request', without(typed['audit_pruned']!, 'head')),
        badEvent('audit_pruned_head_wrong_length', 'bad_request', { ...typed['audit_pruned']!, head: b64(seed('x')).slice(0, 20) }),
        badEvent('audit_pruned_with_item', 'bad_request', { ...typed['audit_pruned']!, item_id: id('item/A') }),
      ],
    },
    attestation: [
      attest('human_writer_matches', typed['item_put']!, dev, 'human'),
      attest('human_read_matches', typed['secret_read']!, dev, 'human'),
      attest('machine_read_matches', machineRead, machineId, 'machine'),
      attest('machine_read_claims_human_device', typed['secret_read']!, machineId, 'machine'),
      attest('machine_write_event', { ...typed['item_put']!, device_id: machineId }, machineId, 'machine'),
      attest('machine_write_claims_human_device', typed['item_put']!, machineId, 'machine'),
      attest('machine_unknown_type', { v: 1, type: 'rotation_started', item_id: id('item/B'), device_id: machineId, ts: BASE_TS }, machineId, 'machine'),
      attest('human_claims_other_device', { ...typed['item_put']!, device_id: bobLaptop.record.device_id }, dev, 'human'),
      attest('attested_device_not_in_membership', machineRead, machineId, null),
      attest('attested_device_not_in_membership_write', { ...typed['item_put']!, device_id: machineId }, machineId, null),
      attest('unattested_entry', { ...typed['item_put']!, device_id: machineId }, null, null),
      attest('empty_attested_device_id', machineRead, '', null),
    ],
    prune: pruneVectors(e, FULL, run, fields, chain, events),
    invalid_checkpoints: [
      negative('bad_signature', 'invalid_signature', { checkpoint: { ...cp, sig: flipByte(cp.sig, 2) } }, () => verifyAuditCheckpoint({ ...cp, sig: flipByte(cp.sig, 2) }, state)),
      negative('tampered_seq', 'invalid_signature', { checkpoint: { ...cp, seq: 2 } }, () => verifyAuditCheckpoint({ ...cp, seq: 2 }, state)),
    ],
  };
}

type ChainOpts = { epochs: number[]; keyEpoch: number; minKeyEpoch: number; witnessed: AuditHead | null };

/**
 * Owner prune and pruned stream base (spec §7, "Pruning"). The membership state is
 * `rekey_pending` plus the removal of bob-laptop: alice-phone is a current owner,
 * alice-laptop an owner and bob-laptop an editor removed at key epoch 1, carol-phone
 * a current editor and bob-ci a machine device.
 */
function pruneVectors(
  e: Envelope[],
  FULL: ChainOpts,
  run: (entries: Envelope[], o: ChainOpts & { base?: VerifiedAuditBase }) => unknown,
  fields: (entries: Envelope[], o: ChainOpts) => Record<string, unknown>,
  chain: (evs: JsonObject[], label: string) => { entries: Envelope[] },
  events: JsonObject[],
): Record<string, unknown> {
  const membership = buildChain(VAULT_SHARED, [
    ...SHARED.slice(0, 6),
    { type: 'device_remove', ...by(alicePhone), body: { device_id: bobLaptop.record.device_id, reason: 'lost', ...fenceAt('shared', 4) } },
  ]);
  const state = verifyMembershipChain(membership);
  const hashes = e.map((x) => auditEntryHash(x));
  type Dev = { record: { device_id: string }; signSecret: Uint8Array };
  const cpAt = (d: Dev, seq: number, extra: { vault_id?: string } = {}) =>
    signAuditCheckpoint({ vault_id: extra.vault_id ?? VAULT_SHARED, seq, head: hashes[seq]!, author: d.record.device_id, ts: BASE_TS + 20_000 }, d.signSecret);
  const pruneAt = (d: Dev, seq: number, over: Partial<{ head: string; prev: string; vault_id: string }> = {}) =>
    signAuditPrune(
      { vault_id: over.vault_id ?? VAULT_SHARED, seq, head: over.head ?? hashes[seq]!, prev: over.prev ?? hashes[seq - 1]!, author: d.record.device_id, ts: BASE_TS + 30_000 },
      d.signSecret,
    );
  const baseOf = (d: Dev, seq: number) => ({ checkpoint: cpAt(d, seq), prune: pruneAt(d, seq) });
  const ownerBase = baseOf(alicePhone, 2);
  const removedOwnerBase = baseOf(aliceLaptop, 1);
  const okBase = (name: string, base: unknown) => ({ name, base, verified: verifyAuditBase(base, state) });
  const badBase = (name: string, code: string, base: unknown) => negative(name, code, { base }, () => verifyAuditBase(base, state));
  const ownerCp = ownerBase.checkpoint;
  const ownerPrune = ownerBase.prune;
  const withBase = (base: unknown, entries: Envelope[], o: ChainOpts) => run(entries, { ...o, base: verifyAuditBase(base, state) });
  const caseOf = (name: string, base: unknown, entries: Envelope[], o: ChainOpts) => {
    const out = withBase(base, entries, o) as Record<string, unknown>;
    return { name, base, ...fields(entries, o), events: out['events'], head: out['head'] };
  };
  const bad = (name: string, code: string, base: unknown, entries: Envelope[], o: Partial<ChainOpts> = {}) => {
    const opts = { ...FULL, ...o };
    return negative(name, code, { base, ...fields(entries, opts) }, () => withBase(base, entries, opts));
  };
  const forged = chain([events[0]!, events[1]!, { ...events[2]!, type: 'rotation_paused' }, events[3]!], 'main').entries;
  const wrongPrevBase = { checkpoint: ownerCp, prune: pruneAt(alicePhone, 2, { prev: hashes[0]! }) };
  const laptopAt2 = baseOf(aliceLaptop, 2);
  const tail = e.slice(2);
  return {
    description:
      'Owner prune (spec §7, "Pruning"). A prune {v:1,vault_id,seq,head,prev,author,ts,sig} is signed with akv1/audit-prune; seq >= 1, head = hash of entry seq, prev = hash of entry seq-1. A stream base is {checkpoint, prune}: verifyAuditBase(base, state of membership_events) MUST return verified = {seq,head,prev,author,max_key_epoch} for valid_bases and fail invalid_bases with expect_error. Both documents are for the vault, signed by the same device and name the same seq and head; the author is a current human owner device (max_key_epoch null) or a removed device whose latest removal records a human owner (max_key_epoch = its key epoch at removal); anything else is forbidden (a removed editor included). verifyAuditBase reads only the current membership state, so editor_prunes (a current editor device) also stands for a base whose author was an owner when it pruned and has since been demoted: readers refuse it. cases and invalid: verifyAuditChain(entries, {..., base: verifyAuditBase(base, state)}) with the fields of audit.json cases; entries[0] is entry base.seq, its AAD prev is base.prev and its hash MUST equal base.head (rollback otherwise, an empty chain included); its key epoch MUST NOT exceed max_key_epoch (forbidden); a witnessed checkpoint below base.seq is not compared, one at or above it is. Event seqs and the returned head seq are absolute.',
    membership_events: membership,
    valid_bases: [okBase('current_owner', ownerBase), okBase('removed_owner', removedOwnerBase)],
    invalid_bases: [
      badBase('editor_prunes', 'forbidden', baseOf(carolPhone, 2)),
      badBase('removed_editor_prunes', 'forbidden', baseOf(bobLaptop, 1)),
      badBase('machine_prunes', 'forbidden', baseOf(bobCi, 2)),
      badBase('stranger_prunes', 'forbidden', baseOf(stranger, 2)),
      badBase('prune_on_another_devices_checkpoint', 'forbidden', { checkpoint: cpAt(carolPhone, 2), prune: ownerPrune }),
      badBase('prune_matches_no_checkpoint_seq', 'bad_request', { checkpoint: cpAt(alicePhone, 3), prune: ownerPrune }),
      badBase('prune_matches_no_checkpoint_head', 'bad_request', { checkpoint: ownerCp, prune: pruneAt(alicePhone, 2, { head: hashes[3]! }) }),
      badBase('prune_bad_signature', 'invalid_signature', { checkpoint: ownerCp, prune: { ...ownerPrune, sig: flipByte(ownerPrune.sig, 4) } }),
      badBase('prune_tampered_prev', 'invalid_signature', { checkpoint: ownerCp, prune: { ...ownerPrune, prev: hashes[0]! } }),
      badBase('checkpoint_bad_signature', 'invalid_signature', { checkpoint: { ...ownerCp, sig: flipByte(ownerCp.sig, 4) }, prune: ownerPrune }),
      badBase('checkpoint_signed_as_prune', 'invalid_signature', { checkpoint: ownerCp, prune: { ...ownerPrune, ts: ownerCp.ts, sig: ownerCp.sig } }),
      badBase('prune_seq_zero', 'bad_request', { checkpoint: cpAt(alicePhone, 0), prune: { ...ownerPrune, seq: 0, head: hashes[0]! } }),
      badBase('other_vault', 'bad_request', { checkpoint: ownerCp, prune: pruneAt(alicePhone, 2, { vault_id: VAULT_PERSONAL }) }),
      badBase('unsupported_version', 'unsupported_version', { checkpoint: ownerCp, prune: { ...ownerPrune, v: 2 } }),
      badBase('extra_key', 'bad_request', { ...ownerBase, prev: hashes[1]! }),
      badBase('missing_prune', 'bad_request', { checkpoint: ownerCp }),
    ],
    cases: [
      caseOf('pruned_base_verifies', ownerBase, tail, { ...FULL, witnessed: null }),
      caseOf('witnessed_below_base_is_covered', ownerBase, tail, { ...FULL, witnessed: { seq: 1, head: hashes[1]! } }),
      caseOf('witnessed_at_or_above_base_compared', ownerBase, tail, { ...FULL, witnessed: { seq: 3, head: hashes[3]! } }),
      caseOf('removed_owner_base_within_its_epoch', removedOwnerBase, e.slice(1), { ...FULL, witnessed: null }),
      caseOf('pruned_base_older_epoch_opaque', removedOwnerBase, e.slice(1), { ...FULL, epochs: [2], minKeyEpoch: 2, witnessed: null }),
    ],
    invalid: [
      bad('entries_do_not_start_at_base', 'rollback', ownerBase, e.slice(1), { witnessed: null }),
      bad('base_entry_substituted', 'rollback', ownerBase, forged.slice(2), { witnessed: null }),
      bad('empty_chain_with_base', 'rollback', ownerBase, [], { witnessed: null }),
      bad('base_prev_wrong', 'decrypt_failed', wrongPrevBase, tail, { witnessed: null }),
      bad('removed_owner_base_past_its_epoch', 'forbidden', laptopAt2, tail, { witnessed: null }),
      bad('witnessed_above_base_forked', 'rollback', ownerBase, tail, { witnessed: { seq: 3, head: hashes[2]! } }),
      bad('witnessed_above_base_truncated', 'rollback', ownerBase, tail.slice(0, 1), { witnessed: { seq: 3, head: hashes[3]! } }),
    ],
  };
}
