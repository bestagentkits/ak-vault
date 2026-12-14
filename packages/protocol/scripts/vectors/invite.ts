/** invite.json (spec §3.15, ADR 0003) */
import {
  b64encode,
  cjson,
  deriveInvitationStatus,
  encodeInviteCode,
  INITIAL_INVITE_APPROVAL,
  INVITE_MAX_OFFER_ATTEMPTS,
  inviteApprovalStep,
  inviteCommit,
  inviteJoinerRecordHash,
  inviteSecretHash,
  parseInvitation,
  parseInviteCancel,
  parseInviteCode,
  parseInviteJoin,
  parseInviteOffer,
  sasCode,
  sasDigest,
  sasTranscript,
  signCheckpoint,
  signDetached,
  signInvitation,
  signInviteAccept,
  signInviteCancel,
  signInviteOffer,
  utf8Encode,
  verifyInvitation,
  verifyInviteAccept,
  verifyInviteCancel,
  verifyInviteMembership,
  verifyInviteOffer,
  verifyInviteReveal,
  verifyMembershipChain,
  type InviteApprovalEvent,
  type JsonObject,
  type InviteApprovalState,
  type InviteCode,
  type InviteJoinView,
  type InviteOffer,
  type InviteRole,
  type MembershipEvent,
  type SasInput,
  type UnsignedInvitation,
  type UnsignedInviteOffer,
} from '../../src/index.js';
import { aliceLaptop, alicePhone, aliceTablet, b64, BASE_TS, bobLaptop, buildChain, by, device, expectCode, id, negative, seed, stranger, VAULT_PERSONAL, VAULT_SHARED, type ChainStep } from './fixtures.js';
import { personalChain, SHARED, sharedChain } from './membership.js';
import { fenceAt } from './change-log.js';

const ORIGIN = 'https://vault.example.com';
const HOUR = 3_600_000;
const raw = (prefix: string, text: string) => prefix + b64encode(utf8Encode(text));
const text = (base: object, change: Record<string, unknown>) => cjson({ ...base, ...change } as never);
const without = (o: Record<string, unknown>, key: string) => Object.fromEntries(Object.entries(o).filter(([k]) => k !== key));
const b16 = (label: string) => b64(seed(label).slice(0, 16));

export function inviteVectors(): Record<string, unknown> {
  const head = verifyMembershipChain(sharedChain);
  const personalHead = verifyMembershipChain(personalChain);
  const dave = device('dave-laptop', 'acct_dave', 'editor');
  const daveReader = device('dave-laptop', 'acct_dave', 'reader');
  const daveOtherKx = { ...dave.record, kx_pub: b64(seed('invite/other-kx')) };
  const daveOwner = device('dave-laptop', 'acct_dave', 'owner');
  const daveMachine = device('dave-laptop', 'acct_dave', 'editor', 'machine');
  const bobNew = device('bob-new-laptop', 'acct_bob', 'editor');

  const iat = BASE_TS + 10 * HOUR;
  const exp = iat + 24 * HOUR;
  const now = iat + 10 * 60_000;
  const secret = b16('invite/secret');
  const inviteId = id('invite/1');
  const invFields: UnsignedInvitation = { vault_id: VAULT_SHARED, invite_id: inviteId, role: 'editor', inviter: alicePhone.record.device_id, iat, exp, secret_hash: inviteSecretHash(secret) };
  const invitation = signInvitation(invFields, alicePhone.signSecret);
  const code: InviteCode = {
    vault_origin: ORIGIN, vault_id: VAULT_SHARED, invite_id: inviteId, role: 'editor', secret,
    trust_anchor: alicePhone.record.sign_pub, inviter_sign_pub: alicePhone.record.sign_pub,
  };
  const codeText = encodeInviteCode(code);
  const codeObj = { v: 1, ctx: 'agentkit/akv1-invite', ...code };

  const nonce_j = b16('invite/nonce_j');
  const nonce_i = b16('invite/nonce_i');
  const label = 'Dave laptop';
  const commit = inviteCommit({ vault_id: VAULT_SHARED, invite_id: inviteId, device: dave.record, nonce_j, label });
  const join = parseInviteJoin({ v: 1, vault_id: VAULT_SHARED, invite_id: inviteId, secret, commit });
  const reveal = { v: 1, vault_id: VAULT_SHARED, invite_id: inviteId, commit, device: dave.record, nonce_j, label };
  const joinView: InviteJoinView = { vault_id: VAULT_SHARED, invite_id: inviteId, commit, account: 'acct_dave', device_id: dave.record.device_id };

  const cpFields = { vault_id: VAULT_SHARED, membership_seq: head.seq, membership_head: head.head, log_seq: 9, state_digest: b64(seed('invite/state')), key_epoch: head.key_epoch, ts: iat + 4 * 60_000, author: alicePhone.record.device_id };
  const checkpoint = signCheckpoint(cpFields, alicePhone.signSecret);
  const offerFields: UnsignedInviteOffer = { vault_id: VAULT_SHARED, invite_id: inviteId, initiator: alicePhone.record.device_id, nonce_i, commit, attempt: 1, invitation, checkpoint, ts: iat + 5 * 60_000 };
  const offer = signInviteOffer(offerFields, alicePhone.signSecret);
  const sas: SasInput = { vault_id: VAULT_SHARED, initiator: alicePhone.record.device_id, joiner: dave.record, nonce_i, nonce_j };
  const recordHash = inviteJoinerRecordHash(dave.record);
  const acceptFields = { vault_id: VAULT_SHARED, invite_id: inviteId, author: alicePhone.record.device_id, transcript_hash: sasDigest(sas), joiner_record_hash: recordHash, ts: iat + 7 * 60_000 };
  const accept = signInviteAccept(acceptFields, alicePhone.signSecret);
  const cancelJoin = signInviteCancel({ vault_id: VAULT_SHARED, invite_id: inviteId, scope: 'join', joiner_record_hash: recordHash, author: alicePhone.record.device_id, ts: iat + 8 * 60_000 }, alicePhone.signSecret);
  const cancelInvitation = signInviteCancel({ vault_id: VAULT_SHARED, invite_id: inviteId, scope: 'invitation', author: alicePhone.record.device_id, ts: iat + 9 * 60_000 }, alicePhone.signSecret);

  // Sign without the parser's checks, for documents the parser must refuse.
  const signRaw = (ctx: string, obj: Record<string, unknown>, signer = alicePhone.signSecret) => ({ ...obj, sig: signDetached(ctx, obj, signer) });

  // ---- invitation ----
  const invObj = { v: 1, ...invFields };
  const chains = { shared: sharedChain, personal: personalChain };
  type ChainName = keyof typeof chains;
  const states: Record<ChainName, typeof head> = { shared: head, personal: personalHead };
  const invCase = (name: string, doc: unknown, chain: ChainName, at: number | null, expect: string) => {
    const check = () => verifyInvitation(doc, states[chain], at === null ? {} : { now: at });
    if (expect === 'ok') {
      check();
      return { name, invitation: doc, chain, now: at, expect };
    }
    const got = expectCode(check);
    if (got !== expect) throw new Error(`invite verify_invitation ${name}: expected ${expect}, got ${got}`);
    return { name, invitation: doc, chain, now: at, expect };
  };

  // ---- offers for the joiner checks ----
  const offerWith = (change: Partial<UnsignedInviteOffer>, signer = alicePhone.signSecret): InviteOffer => signInviteOffer({ ...offerFields, ...change }, signer);
  const otherInvitation = (change: Partial<UnsignedInvitation>, signer = alicePhone.signSecret) => signInvitation({ ...invFields, ...change }, signer);
  const offerCase = (name: string, o: unknown, opts: { code?: string; commit?: string; now?: number; revealed?: boolean }, expect: string) => {
    const c = { code_text: opts.code ?? codeText, commit: opts.commit ?? commit, now: opts.now ?? now, revealed: opts.revealed ?? false };
    const check = () => verifyInviteOffer(o, { code: parseInviteCode(c.code_text), commit: c.commit, now: c.now, revealed: c.revealed });
    if (expect === 'ok') check();
    else {
      const got = expectCode(check);
      if (got !== expect) throw new Error(`invite verify_offer ${name}: expected ${expect}, got ${got}`);
    }
    return { name, offer: o, ...c, expect };
  };
  const foreignCommit = inviteCommit({ vault_id: VAULT_SHARED, invite_id: inviteId, device: device('mallory-editor', 'acct_mallory', 'editor').record, nonce_j: b16('invite/mallory-nonce'), label: 'Dave laptop' });
  const otherSecretCode = encodeInviteCode({ ...code, secret: b16('invite/other-secret') });
  const readerCode = encodeInviteCode({ ...code, role: 'reader' });

  // ---- reveal checks (owner device) ----
  const revealCase = (name: string, r: unknown, opts: { join?: InviteJoinView; role?: InviteRole }, expect: string) => {
    const c = { join: opts.join ?? joinView, role: opts.role ?? 'editor' };
    const check = () => verifyInviteReveal(r, { join: c.join, role: c.role, state: head });
    if (expect === 'ok') check();
    else {
      const got = expectCode(check);
      if (got !== expect) throw new Error(`invite verify_reveal ${name}: expected ${expect}, got ${got}`);
    }
    return { name, reveal: r, ...c, chain: 'shared', expect };
  };
  const readerCommit = inviteCommit({ vault_id: VAULT_SHARED, invite_id: inviteId, device: daveReader.record, nonce_j, label });
  const bobCommit = inviteCommit({ vault_id: VAULT_SHARED, invite_id: inviteId, device: bobNew.record, nonce_j, label });

  // ---- inviter approval flows ----
  const commitN = (n: number) => b64(seed(`invite/flow-commit/${n}`));
  type Step = { event: InviteApprovalEvent; expect: Record<string, unknown> };
  const flow = (name: string, events: InviteApprovalEvent[]) => {
    let state: InviteApprovalState = INITIAL_INVITE_APPROVAL;
    const steps: Step[] = events.map((event) => {
      try {
        const out = inviteApprovalStep(state, event);
        state = out.state;
        return { event, expect: out.result as Record<string, unknown> };
      } catch (err) {
        return { event, expect: { error: expectCode(() => { throw err; }) } };
      }
    });
    return { name, steps, final_state: state };
  };
  const offerEv = (n: number): InviteApprovalEvent => ({ type: 'offer', commit: commitN(n) });
  const sasEv = (n: number, match: boolean): InviteApprovalEvent => ({ type: 'sas', commit: commitN(n), match });
  const abandonEv = (n: number): InviteApprovalEvent => ({ type: 'abandon', commit: commitN(n) });
  const joinEv: InviteApprovalEvent = { type: 'join' };
  const flows = [
    flow('accept_first_offer', [joinEv, offerEv(1), sasEv(1, true)]),
    flow('second_join_does_not_void', [joinEv, joinEv, offerEv(1), joinEv, sasEv(1, false), offerEv(2), sasEv(2, true)]),
    flow('third_wrong_sas_cancels_invitation', [offerEv(1), sasEv(1, false), offerEv(2), sasEv(2, false), offerEv(3), sasEv(3, false), joinEv, offerEv(4)]),
    flow('attempt_above_a', [...Array.from({ length: INVITE_MAX_OFFER_ATTEMPTS }, (_, i) => [offerEv(i + 1), abandonEv(i + 1)]).flat(), offerEv(INVITE_MAX_OFFER_ATTEMPTS + 1)]),
    flow('one_live_offer', [offerEv(1), offerEv(2), abandonEv(1), offerEv(2)]),
    flow('sas_for_foreign_commit', [offerEv(1), sasEv(2, true), sasEv(1, true), offerEv(2)]),
  ];
  const expectedFinal: Record<string, string> = {
    accept_first_offer: 'accepted', second_join_does_not_void: 'accepted', third_wrong_sas_cancels_invitation: 'cancelled',
    attempt_above_a: 'open', one_live_offer: 'open', sas_for_foreign_commit: 'accepted',
  };
  for (const f of flows) if (f.final_state.status !== expectedFinal[f.name]) throw new Error(`invite flow ${f.name}: final ${f.final_state.status}`);
  const third = flows[2]!.steps[5]!.expect;
  if (third['action'] !== 'cancel' || third['scope'] !== 'invitation') throw new Error('invite: third wrong SAS did not cancel the invitation');

  // ---- derived status ----
  const statusCase = (name: string, args: { now: number; live_joins: number; cancellations: unknown[]; member_added: boolean }) => ({
    name, ...args,
    expect: deriveInvitationStatus({ invitation, now: args.now, liveJoins: args.live_joins, cancellations: args.cancellations.map((c) => verifyInviteCancel(c, head)), memberAdded: args.member_added }),
  });
  const status = [
    statusCase('pending', { now, live_joins: 0, cancellations: [], member_added: false }),
    statusCase('joined', { now, live_joins: 1, cancellations: [], member_added: false }),
    statusCase('second_join_does_not_void', { now, live_joins: 2, cancellations: [], member_added: false }),
    statusCase('join_cancel_keeps_invitation', { now, live_joins: 1, cancellations: [cancelJoin], member_added: false }),
    statusCase('third_wrong_sas_cancelled', { now, live_joins: 1, cancellations: [cancelJoin, cancelJoin, cancelInvitation], member_added: false }),
    statusCase('expired', { now: exp, live_joins: 1, cancellations: [], member_added: false }),
    statusCase('accepted', { now: exp + HOUR, live_joins: 0, cancellations: [], member_added: true }),
  ];
  const expectStatus = ['pending', 'joined', 'joined', 'joined', 'cancelled', 'expired', 'accepted'];
  status.forEach((s, i) => { if (s.expect !== expectStatus[i]) throw new Error(`invite status ${s.name}: ${s.expect}`); });

  // ---- after the member_add (joiner stage 2) ----
  const wraps = b64(seed('invite/wraps'));
  const addStep = (record: object | object[], role: string, author = alicePhone): ChainStep => ({ type: 'member_add', ...by(author), body: { account: 'acct_dave', role, devices: (Array.isArray(record) ? record : [record]) as JsonObject[], wraps_digest: wraps } });
  // Each appended event extends the shared chain after the steps named in `after`.
  const extend = (step: ChainStep, after: ChainStep[] = []): MembershipEvent => buildChain(VAULT_SHARED, [...SHARED, ...after, step])[SHARED.length + after.length]!;
  const tabletAdd: ChainStep = { type: 'device_add', ...by(alicePhone), body: { device: aliceTablet.record as unknown as JsonObject, sas: b64(seed('invite/tablet-sas')), wraps_digest: wraps } };
  const daveAdd = addStep(dave.record, 'editor');
  const daveRemove: ChainStep = { type: 'member_remove', ...by(alicePhone), body: { account: 'acct_dave', ...fenceAt('shared', 7) } };
  const appended: Record<string, MembershipEvent> = {
    invited: extend(daveAdd),
    invited_reader: extend(addStep(daveReader.record, 'reader')),
    invited_other_kx: extend(addStep(daveOtherKx, 'editor')),
    invited_two_devices: extend(addStep([dave.record, device('dave-phone', 'acct_dave', 'editor').record], 'editor')),
    // Another current owner device (added just before) adds the revealed record.
    owner_tablet_added: extend(tabletAdd),
    invited_by_other_owner: extend(addStep(dave.record, 'editor', aliceTablet), [tabletAdd]),
    // The removed owner device of the shared chain signs the add itself.
    invited_by_removed_owner: extend(addStep(dave.record, 'editor', aliceLaptop)),
    // The invited account is removed again after the add.
    invited_then_removed: extend(daveRemove, [daveAdd]),
  };
  const chainOf = (base: ChainName, take: number | null, append: string[]) => {
    const events: unknown[] = (take === null ? chains[base] : chains[base].slice(0, take)) as unknown[];
    return [...events, ...append.map((a) => appended[a]!)];
  };
  const memberCase = (name: string, chain: { base: ChainName; take: number | null; append: string[] }, opts: { code?: string }, expect: string) => {
    const c = { code_text: opts.code ?? codeText };
    const check = () => verifyInviteMembership(chainOf(chain.base, chain.take, chain.append), { code: parseInviteCode(c.code_text), offer: parseInviteOffer(offer), device: dave.record });
    let seq: number | null = null;
    if (expect === 'ok') seq = check();
    else {
      const got = expectCode(check);
      if (got !== expect) throw new Error(`invite membership ${name}: expected ${expect}, got ${got}`);
    }
    return { name, chain, ...c, expect, ...(seq === null ? {} : { member_add_seq: seq }) };
  };
  const otherAnchorCode = encodeInviteCode({ ...code, trust_anchor: stranger.record.sign_pub });

  // ---- accept checks (joiner) ----
  const acceptCase = (name: string, doc: unknown, sasIn: SasInput, expect: string) => {
    const check = () => verifyInviteAccept(doc, { code, sas: sasIn });
    if (expect === 'ok') check();
    else {
      const got = expectCode(check);
      if (got !== expect) throw new Error(`invite verify_accept ${name}: expected ${expect}, got ${got}`);
    }
    return { name, invite_accept: doc, sas_input: sasIn, expect };
  };

  // ---- cancellation checks ----
  const cancelCase = (name: string, doc: unknown, expect: string) => {
    const check = () => verifyInviteCancel(doc, head);
    if (expect === 'ok') check();
    else {
      const got = expectCode(check);
      if (got !== expect) throw new Error(`invite verify_cancel ${name}: expected ${expect}, got ${got}`);
    }
    return { name, cancel: doc, chain: 'shared', expect };
  };
  const cancelJoinObj = { v: 1, vault_id: VAULT_SHARED, invite_id: inviteId, scope: 'join', joiner_record_hash: recordHash, author: alicePhone.record.device_id, ts: iat };

  return {
    version: 1,
    description:
      'Owner-signed member invitations (spec §3.15, ADR 0003). invitation = {"v":1,"vault_id","invite_id","role":"editor"|"reader","inviter","iat","exp","secret_hash","sig"} signed under "akv1/invite"; secret_hash = b64(sha256(secret bytes)); 0 < exp - iat <= 72 h. ' +
      'code = "aki1-" || b64(cjson({"v":1,"ctx":"agentkit/akv1-invite","vault_origin","vault_id","invite_id","role","secret","trust_anchor","inviter_sign_pub"})), parsed with the §3.8 rules (every failure bad_request except the code own v); with a configured origin, another origin is bad_request. ' +
      'join = {"v":1,"vault_id","invite_id","secret","commit"} carries no device record, nonce or label; commit = b64(sha256(cjson({"ctx":"akv1/invite-commit","vault_id","invite_id","device","nonce_j","label"}))). reveal = {"v":1,"vault_id","invite_id","commit","device","nonce_j","label"}. ' +
      'offer = {"v":1,"vault_id","invite_id","initiator","nonce_i","commit","attempt" (1..a, a = ' + INVITE_MAX_OFFER_ATTEMPTS + '),"invitation","checkpoint","ts","sig"} under "akv1/invite-offer". invite_accept = {"v":1,"vault_id","invite_id","author","transcript_hash","joiner_record_hash","ts","sig"} under "akv1/invite-accept"; transcript_hash = b64(sha256(§3.5 SAS transcript)); joiner_record_hash = b64(sha256(cjson(device record))). ' +
      'cancel = {"v":1,"vault_id","invite_id","scope":"join"|"invitation","joiner_record_hash" (exactly when scope is join),"author","ts","sig"} under "akv1/invite-cancel". ' +
      'Round trips: signing each unsigned_* document (and each cancel without its sig) with inviter.sign_seed MUST give the signed one byte for byte; encoding code MUST give code_text and parsing it MUST give code back. sas: transcript, six digits and digest of the §3.5 transcript with initiator = inviter and joiner = the revealed record. ' +
      'verify_invitation (state = verified head of chains[chain]; now null means no clock check), verify_reveal (owner device, state = chains.shared head), verify_offer (joiner, the parsed code_text, its commit, clock now, revealed), verify_accept (joiner, the parsed code plus sas_input), verify_cancel (state = chains.shared head) and membership (joiner stage 2: chain = chains[base] cut to take events when take is not null, then appended[name] for each name in append, in order; offer is the top-level offer; device is the top-level reveal device) MUST pass when expect is ok and fail with expect otherwise; membership ok returns member_add_seq. ' +
      'flows: replay each event through the inviter approval state from {"attempts":0,"wrong_entries":0,"live":null,"status":"open"}; each step MUST give expect (an action, or error with the code) and the state after the last step MUST equal final_state. A failed step leaves the state unchanged. status: deriving with the top-level invitation MUST give expect. ' +
      'invalid_*: parsing MUST fail with expect_error.',
    constants: { max_offer_attempts: INVITE_MAX_OFFER_ATTEMPTS, max_wrong_sas: 3, max_lifetime_ms: 72 * HOUR, skew_ms: 60_000 },
    inviter: { device_id: alicePhone.record.device_id, sign_pub: alicePhone.record.sign_pub, sign_seed: b64(alicePhone.signSecret) },
    secret,
    unsigned_invitation: invObj,
    invitation,
    code,
    code_text: codeText,
    commit_input: { vault_id: VAULT_SHARED, invite_id: inviteId, device: dave.record, nonce_j, label },
    commit,
    join,
    reveal,
    unsigned_offer: { v: 1, ...offerFields },
    offer,
    sas: { input: sas, transcript_text: new TextDecoder().decode(sasTranscript(sas)), code: sasCode(sas), digest: sasDigest(sas) },
    joiner_record_hash: recordHash,
    unsigned_invite_accept: { v: 1, ...acceptFields },
    invite_accept: accept,
    cancel_join: cancelJoin,
    cancel_invitation: cancelInvitation,
    chains,
    appended,
    verify_invitation: [
      invCase('ok', invitation, 'shared', now, 'ok'),
      invCase('ok_without_clock', invitation, 'shared', null, 'ok'),
      invCase('expired', invitation, 'shared', exp, 'forbidden'),
      invCase('issued_in_future', invitation, 'shared', iat - 61_000, 'bad_request'),
      invCase('non_owner_signer', otherInvitation({ inviter: bobLaptop.record.device_id }, bobLaptop.signSecret), 'shared', now, 'forbidden'),
      invCase('removed_owner_signer', otherInvitation({ inviter: aliceLaptop.record.device_id }, aliceLaptop.signSecret), 'shared', now, 'forbidden'),
      invCase('outsider_signer', otherInvitation({ inviter: stranger.record.device_id }, stranger.signSecret), 'shared', now, 'forbidden'),
      invCase('signed_by_other_key', otherInvitation({}, stranger.signSecret), 'shared', now, 'invalid_signature'),
      invCase('tampered_role', { ...invitation, role: 'reader' }, 'shared', now, 'invalid_signature'),
      invCase('wrong_vault', invitation, 'personal', now, 'bad_request'),
      invCase('personal_vault', otherInvitation({ vault_id: VAULT_PERSONAL }), 'personal', now, 'forbidden'),
    ],
    invalid_invitation: [
      negative('extra_key', 'bad_request', { invitation: { ...invitation, extra: 1 } }, () => parseInvitation({ ...invitation, extra: 1 })),
      negative('missing_secret_hash', 'bad_request', { invitation: without(invitation as never, 'secret_hash') }, () => parseInvitation(without(invitation as never, 'secret_hash'))),
      negative('owner_role', 'bad_request', { invitation: signRaw('akv1/invite', { ...invObj, role: 'owner' }) }, () => parseInvitation(signRaw('akv1/invite', { ...invObj, role: 'owner' }))),
      negative('unknown_role', 'bad_request', { invitation: signRaw('akv1/invite', { ...invObj, role: 'admin' }) }, () => parseInvitation(signRaw('akv1/invite', { ...invObj, role: 'admin' }))),
      negative('exp_not_after_iat', 'bad_request', { invitation: signRaw('akv1/invite', { ...invObj, exp: iat }) }, () => parseInvitation(signRaw('akv1/invite', { ...invObj, exp: iat }))),
      negative('lifetime_over_72h', 'bad_request', { invitation: signRaw('akv1/invite', { ...invObj, exp: iat + 72 * HOUR + 1 }) }, () => parseInvitation(signRaw('akv1/invite', { ...invObj, exp: iat + 72 * HOUR + 1 }))),
      negative('short_secret_hash', 'bad_request', { invitation: { ...invitation, secret_hash: secret } }, () => parseInvitation({ ...invitation, secret_hash: secret })),
      negative('version_2', 'unsupported_version', { invitation: { ...invitation, v: 2 } }, () => parseInvitation({ ...invitation, v: 2 })),
    ],
    invalid_code: [
      negative('wrong_prefix', 'bad_request', { code_text: 'akj1-' + codeText.slice(5) }, () => parseInviteCode('akj1-' + codeText.slice(5))),
      negative('wrong_ctx', 'bad_request', { code_text: raw('aki1-', text(codeObj, { ctx: 'akv1/invite' })) }, () => parseInviteCode(raw('aki1-', text(codeObj, { ctx: 'akv1/invite' })))),
      negative('extra_key', 'bad_request', { code_text: raw('aki1-', text(codeObj, { extra: 1 })) }, () => parseInviteCode(raw('aki1-', text(codeObj, { extra: 1 })))),
      negative('missing_inviter_sign_pub', 'bad_request', { code_text: raw('aki1-', cjson(without(codeObj, 'inviter_sign_pub') as never)) }, () => parseInviteCode(raw('aki1-', cjson(without(codeObj, 'inviter_sign_pub') as never)))),
      negative('non_canonical_json', 'bad_request', { code_text: raw('aki1-', JSON.stringify(codeObj)) }, () => parseInviteCode(raw('aki1-', JSON.stringify(codeObj)))),
      negative('owner_role', 'bad_request', { code_text: raw('aki1-', text(codeObj, { role: 'owner' })) }, () => parseInviteCode(raw('aki1-', text(codeObj, { role: 'owner' })))),
      negative('short_secret', 'bad_request', { code_text: raw('aki1-', text(codeObj, { secret: b64(seed('invite/short').slice(0, 15)) })) }, () => parseInviteCode(raw('aki1-', text(codeObj, { secret: b64(seed('invite/short').slice(0, 15)) })))),
      negative('non_canonical_origin', 'bad_request', { code_text: raw('aki1-', text(codeObj, { vault_origin: 'https://Vault.example.com' })) }, () => parseInviteCode(raw('aki1-', text(codeObj, { vault_origin: 'https://Vault.example.com' })))),
      negative('version_2', 'unsupported_version', { code_text: raw('aki1-', text(codeObj, { v: 2 })) }, () => parseInviteCode(raw('aki1-', text(codeObj, { v: 2 })))),
    ],
    code_origin: [
      { name: 'configured_origin', code_text: codeText, vault_origin: ORIGIN, expect: 'ok' },
      negative('other_origin', 'bad_request', { code_text: codeText, vault_origin: 'https://vault.other.example' }, () => parseInviteCode(codeText, { vaultOrigin: 'https://vault.other.example' })),
      { name: 'split_by_whitespace', code_text: `${codeText.slice(0, 40)}\n  ${codeText.slice(40)}`, vault_origin: ORIGIN, expect: 'ok' },
    ],
    invalid_join: [
      negative('nonce_before_commit', 'bad_request', { join: { ...join, nonce_j } }, () => parseInviteJoin({ ...join, nonce_j })),
      negative('device_before_commit', 'bad_request', { join: { ...join, device: dave.record } }, () => parseInviteJoin({ ...join, device: dave.record })),
      negative('label_before_commit', 'bad_request', { join: { ...join, label } }, () => parseInviteJoin({ ...join, label })),
      negative('missing_secret', 'bad_request', { join: without(join as never, 'secret') }, () => parseInviteJoin(without(join as never, 'secret'))),
      negative('short_commit', 'bad_request', { join: { ...join, commit: nonce_j } }, () => parseInviteJoin({ ...join, commit: nonce_j })),
      negative('version_2', 'unsupported_version', { join: { ...join, v: 2 } }, () => parseInviteJoin({ ...join, v: 2 })),
    ],
    verify_reveal: [
      revealCase('ok', reveal, {}, 'ok'),
      revealCase('foreign_commit', { ...reveal, commit: foreignCommit }, {}, 'forbidden'),
      revealCase('substituted_kx_pub', { ...reveal, device: daveOtherKx }, {}, 'forbidden'),
      revealCase('substituted_nonce', { ...reveal, nonce_j: nonce_i }, {}, 'forbidden'),
      revealCase('substituted_label', { ...reveal, label: 'Alice phone' }, {}, 'forbidden'),
      revealCase('wrong_role', { ...reveal, commit: readerCommit, device: daveReader.record }, { join: { ...joinView, commit: readerCommit } }, 'forbidden'),
      revealCase('other_account', reveal, { join: { ...joinView, account: 'acct_erin' } }, 'forbidden'),
      revealCase('other_device', reveal, { join: { ...joinView, device_id: stranger.record.device_id } }, 'forbidden'),
      revealCase('member_account', { ...reveal, commit: bobCommit, device: bobNew.record }, { join: { ...joinView, commit: bobCommit, account: 'acct_bob', device_id: bobNew.record.device_id } }, 'forbidden'),
      revealCase('other_invitation', { ...reveal, invite_id: id('invite/2') }, {}, 'bad_request'),
      revealCase('owner_device', { ...reveal, device: daveOwner.record }, {}, 'bad_request'),
      revealCase('machine_device', { ...reveal, device: daveMachine.record }, {}, 'bad_request'),
      revealCase('extra_key', { ...reveal, extra: 1 }, {}, 'bad_request'),
    ],
    verify_offer: [
      offerCase('ok', offer, {}, 'ok'),
      offerCase('foreign_commit', offerWith({ commit: foreignCommit }), {}, 'forbidden'),
      offerCase('second_offer_for_revealed_commit', offerWith({ nonce_i: b16('invite/nonce_i/2'), attempt: 2 }), { revealed: true }, 'forbidden'),
      offerCase('attempt_above_a', signRaw('akv1/invite-offer', { v: 1, ...offerFields, attempt: INVITE_MAX_OFFER_ATTEMPTS + 1 }), {}, 'bad_request'),
      offerCase('attempt_zero', signRaw('akv1/invite-offer', { v: 1, ...offerFields, attempt: 0 }), {}, 'bad_request'),
      offerCase('signed_by_other_owner_device', offerWith({ initiator: aliceLaptop.record.device_id, checkpoint: signCheckpoint({ ...cpFields, author: aliceLaptop.record.device_id }, aliceLaptop.signSecret) }, aliceLaptop.signSecret), {}, 'forbidden'),
      offerCase('signed_by_other_key', offerWith({}, stranger.signSecret), {}, 'invalid_signature'),
      offerCase('wrong_vault', offerWith({ vault_id: VAULT_PERSONAL, invitation: otherInvitation({ vault_id: VAULT_PERSONAL }), checkpoint: signCheckpoint({ ...cpFields, vault_id: VAULT_PERSONAL }, alicePhone.signSecret) }), {}, 'bad_request'),
      offerCase('other_invitation', offerWith({ invite_id: id('invite/2'), invitation: otherInvitation({ invite_id: id('invite/2') }) }), {}, 'bad_request'),
      offerCase('invitation_of_other_inviter', offerWith({ invitation: otherInvitation({ inviter: aliceLaptop.record.device_id }, aliceLaptop.signSecret) }), {}, 'forbidden'),
      offerCase('invitation_signed_by_other_key', offerWith({ invitation: otherInvitation({}, stranger.signSecret) }), {}, 'invalid_signature'),
      offerCase('wrong_secret', offer, { code: otherSecretCode }, 'forbidden'),
      offerCase('wrong_role', offer, { code: readerCode }, 'forbidden'),
      offerCase('expired', offer, { now: exp }, 'forbidden'),
      offerCase('offer_after_expiry', offerWith({ ts: exp }), {}, 'bad_request'),
      offerCase('checkpoint_of_other_author', offerWith({ checkpoint: signCheckpoint({ ...cpFields, author: bobLaptop.record.device_id }, bobLaptop.signSecret) }), {}, 'forbidden'),
      offerCase('checkpoint_signed_by_other_key', offerWith({ checkpoint: signCheckpoint(cpFields, stranger.signSecret) }), {}, 'invalid_signature'),
      offerCase('checkpoint_of_other_vault', signRaw('akv1/invite-offer', { v: 1, ...offerFields, checkpoint: signCheckpoint({ ...cpFields, vault_id: VAULT_PERSONAL }, alicePhone.signSecret) }), {}, 'bad_request'),
      offerCase('extra_key', { ...offer, extra: 1 }, {}, 'bad_request'),
      offerCase('embedded_invitation_version_2', { ...offer, invitation: { ...invitation, v: 2 } }, {}, 'bad_request'),
      offerCase('version_2', { ...offer, v: 2 }, {}, 'unsupported_version'),
    ],
    verify_accept: [
      acceptCase('ok', accept, sas, 'ok'),
      acceptCase('other_transcript', accept, { ...sas, nonce_i: b16('invite/nonce_i/2') }, 'forbidden'),
      acceptCase('other_record', signInviteAccept({ ...acceptFields, joiner_record_hash: inviteJoinerRecordHash(daveReader.record) }, alicePhone.signSecret), sas, 'forbidden'),
      acceptCase('other_author', signInviteAccept({ ...acceptFields, author: aliceLaptop.record.device_id }, aliceLaptop.signSecret), sas, 'forbidden'),
      acceptCase('signed_by_other_key', signInviteAccept(acceptFields, stranger.signSecret), sas, 'invalid_signature'),
      acceptCase('other_invitation', signInviteAccept({ ...acceptFields, invite_id: id('invite/2') }, alicePhone.signSecret), sas, 'bad_request'),
      acceptCase('extra_key', { ...accept, extra: 1 }, sas, 'bad_request'),
      acceptCase('version_2', { ...accept, v: 2 }, sas, 'unsupported_version'),
    ],
    verify_cancel: [
      cancelCase('ok_join', cancelJoin, 'ok'),
      cancelCase('ok_invitation', cancelInvitation, 'ok'),
      cancelCase('editor_author', signInviteCancel({ ...without(cancelInvitation as never, 'sig'), author: bobLaptop.record.device_id } as never, bobLaptop.signSecret), 'forbidden'),
      cancelCase('removed_owner_author', signInviteCancel({ ...without(cancelInvitation as never, 'sig'), author: aliceLaptop.record.device_id } as never, aliceLaptop.signSecret), 'forbidden'),
      cancelCase('signed_by_other_key', { ...cancelInvitation, sig: signInviteCancel(without(cancelInvitation as never, 'sig') as never, stranger.signSecret).sig }, 'invalid_signature'),
      cancelCase('wrong_vault', signInviteCancel({ ...without(cancelInvitation as never, 'sig'), vault_id: VAULT_PERSONAL } as never, alicePhone.signSecret), 'bad_request'),
      cancelCase('tampered_scope', { ...without(cancelJoin as never, 'joiner_record_hash'), scope: 'invitation' }, 'invalid_signature'),
    ],
    invalid_cancel: [
      negative('join_without_record_hash', 'bad_request', { cancel: signRaw('akv1/invite-cancel', without(cancelJoinObj, 'joiner_record_hash')) }, () => parseInviteCancel(signRaw('akv1/invite-cancel', without(cancelJoinObj, 'joiner_record_hash')))),
      negative('invitation_with_record_hash', 'bad_request', { cancel: signRaw('akv1/invite-cancel', { ...cancelJoinObj, scope: 'invitation' }) }, () => parseInviteCancel(signRaw('akv1/invite-cancel', { ...cancelJoinObj, scope: 'invitation' }))),
      negative('unknown_scope', 'bad_request', { cancel: signRaw('akv1/invite-cancel', { ...cancelJoinObj, scope: 'offer' }) }, () => parseInviteCancel(signRaw('akv1/invite-cancel', { ...cancelJoinObj, scope: 'offer' }))),
      negative('extra_key', 'bad_request', { cancel: { ...cancelJoin, extra: 1 } }, () => parseInviteCancel({ ...cancelJoin, extra: 1 })),
      negative('version_2', 'unsupported_version', { cancel: { ...cancelJoin, v: 2 } }, () => parseInviteCancel({ ...cancelJoin, v: 2 })),
    ],
    flows,
    status,
    membership: [
      memberCase('ok', { base: 'shared', take: null, append: ['invited'] }, {}, 'ok'),
      memberCase('not_added', { base: 'shared', take: null, append: [] }, {}, 'forbidden'),
      memberCase('old_checkpoint', { base: 'shared', take: head.seq, append: [] }, {}, 'rollback'),
      memberCase('added_with_other_role', { base: 'shared', take: null, append: ['invited_reader'] }, {}, 'forbidden'),
      memberCase('added_with_other_kx_pub', { base: 'shared', take: null, append: ['invited_other_kx'] }, {}, 'forbidden'),
      memberCase('added_with_extra_device', { base: 'shared', take: null, append: ['invited_two_devices'] }, {}, 'forbidden'),
      memberCase('other_trust_anchor', { base: 'shared', take: null, append: ['invited'] }, { code: otherAnchorCode }, 'forbidden'),
      memberCase('added_by_other_owner', { base: 'shared', take: null, append: ['owner_tablet_added', 'invited_by_other_owner'] }, {}, 'forbidden'),
      memberCase('added_by_removed_owner', { base: 'shared', take: null, append: ['invited_by_removed_owner'] }, {}, 'forbidden'),
      memberCase('device_removed_after_add', { base: 'shared', take: null, append: ['invited', 'invited_then_removed'] }, {}, 'forbidden'),
    ],
  };
}
