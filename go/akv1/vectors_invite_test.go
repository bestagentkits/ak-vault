package akv1

import "testing"

// invite.json: owner-signed member invitations (spec §3.15).

func init() { vectorHandlers["invite.json"] = checkInvite }

// checkOutcome asserts err against c.expect ("ok" or an error code).
func checkOutcome(t *testing.T, c *rec, err error) {
	t.Helper()
	want := c.str("expect")
	if want == "ok" {
		if err != nil {
			t.Errorf("%s: unexpected error %v", c.path, err)
		}
		return
	}
	if got := CodeOf(err); got != want {
		t.Errorf("%s: want %s, got %q (%v)", c.path, want, got, err)
	}
}

func inviteSASInput(r *rec) SASInput {
	return SASInput{VaultID: r.str("vault_id"), Initiator: r.str("initiator"), Joiner: r.raw("joiner"), NonceI: r.str("nonce_i"), NonceJ: r.str("nonce_j")}
}

func checkInvite(t *testing.T, f *rec, n *counter) {
	consts := f.obj("constants")
	if consts.i64("max_offer_attempts") != InviteMaxOfferAttempts || consts.i64("max_wrong_sas") != InviteMaxWrongSAS ||
		consts.i64("max_lifetime_ms") != InviteMaxLifetimeMs || consts.i64("skew_ms") != InviteSkewMs {
		t.Errorf("invite constants differ from the vectors")
	}
	consts.done()

	inviter := f.obj("inviter")
	seed := inviter.b64("sign_seed")
	pub := mustOK(SignPublicKey(seed))(t, "inviter sign_pub")
	eqStr(t, "inviter sign_pub", B64Encode(pub), inviter.str("sign_pub"))
	eqStr(t, "inviter device_id", Kid(pub), inviter.str("device_id"))
	inviter.done()

	// Documents: parse, re-sign from the unsigned form, hashes.
	secret := f.str("secret")
	invitation := f.raw("invitation")
	unsignedInv := mustOK(ParseInvitation(withSig(f.raw("unsigned_invitation"))))(t, "unsigned invitation")
	eqJSON(t, "signed invitation", mustOK(SignInvitation(unsignedInv, seed))(t, "sign invitation"), invitation)
	eqStr(t, "secret_hash", mustOK(InviteSecretHash(secret))(t, "secret_hash"), mustOK(ParseInvitation(invitation))(t, "invitation").SecretHash)

	codeText := f.str("code_text")
	code := mustOK(ParseInviteCode(codeText, ""))(t, "code")
	eqJSON(t, "parsed code", dropHeader(code.JSONValue()), f.raw("code"))
	eqStr(t, "encoded code", mustOK(EncodeInviteCode(code))(t, "encode code"), codeText)

	ci := f.obj("commit_input")
	commit := f.str("commit")
	eqStr(t, "commit", mustOK(InviteCommit(InviteCommitInput{VaultID: ci.str("vault_id"), InviteID: ci.str("invite_id"), Device: ci.raw("device"), NonceJ: ci.str("nonce_j"), Label: ci.str("label")}))(t, "commit"), commit)
	ci.done()
	eqJSON(t, "join", mustOK(ParseInviteJoin(f.raw("join")))(t, "join"), f.raw("join"))
	reveal := f.obj("reveal")
	revealDevice := reveal.raw("device")
	mustOK(ParseInviteReveal(reveal.m))(t, "reveal")
	for _, k := range []string{"v", "vault_id", "invite_id", "commit", "nonce_j", "label"} {
		reveal.raw(k)
	}
	reveal.done()

	offer := f.raw("offer")
	unsignedOffer := mustOK(ParseInviteOffer(withSig(f.raw("unsigned_offer"))))(t, "unsigned offer")
	eqJSON(t, "signed offer", mustOK(SignInviteOffer(unsignedOffer, seed))(t, "sign offer"), offer)
	parsedOffer := mustOK(ParseInviteOffer(offer))(t, "offer")

	sas := f.obj("sas")
	in := inviteSASInput(sas.obj("input"))
	eqStr(t, "sas transcript", string(mustOK(SASTranscript(in))(t, "transcript")), sas.str("transcript_text"))
	eqStr(t, "sas code", mustOK(SASCode(in))(t, "code"), sas.str("code"))
	eqStr(t, "sas digest", mustOK(SASDigest(in))(t, "digest"), sas.str("digest"))
	sas.done()
	eqStr(t, "joiner_record_hash", mustOK(InviteJoinerRecordHash(revealDevice))(t, "record hash"), f.str("joiner_record_hash"))

	unsignedAccept := mustOK(ParseInviteAccept(withSig(f.raw("unsigned_invite_accept"))))(t, "unsigned accept")
	eqJSON(t, "signed accept", mustOK(SignInviteAccept(unsignedAccept, seed))(t, "sign accept"), f.raw("invite_accept"))
	for _, k := range []string{"cancel_join", "cancel_invitation"} {
		c := mustOK(ParseInviteCancel(f.raw(k)))(t, k)
		eqJSON(t, k, mustOK(SignInviteCancel(c, seed))(t, "sign "+k), f.raw(k))
	}
	n.add(14)

	// Chains and states.
	chains := f.obj("chains")
	chainList := map[string][]any{"shared": chains.list("shared"), "personal": chains.list("personal")}
	chains.done()
	states := map[string]MembershipState{}
	for name, events := range chainList {
		states[name] = mustOK(VerifyMembershipChain(events, VerifyChainOptions{}))(t, "chain "+name)
	}
	appended := f.obj("appended")
	appendedEvents := map[string]any{}
	for k := range appended.m {
		appendedEvents[k] = appended.raw(k)
	}
	appended.done()

	for _, c := range f.recs("verify_invitation") {
		c.str("name")
		var now *int64
		if c.raw("now") != nil {
			x := c.i64("now")
			now = &x
		}
		_, err := VerifyInvitation(c.raw("invitation"), states[c.str("chain")], now)
		checkOutcome(t, c, err)
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("invalid_invitation") {
		_, err := ParseInvitation(c.raw("invitation"))
		expectCode(t, c, err)
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("invalid_code") {
		_, err := ParseInviteCode(c.str("code_text"), "")
		expectCode(t, c, err)
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("code_origin") {
		c.str("name")
		got, err := ParseInviteCode(c.str("code_text"), c.str("vault_origin"))
		if c.has("expect_error") {
			expectCode(t, c, err)
		} else {
			checkOutcome(t, c, err)
			if err == nil {
				eqJSON(t, c.path, got, code)
			}
		}
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("invalid_join") {
		_, err := ParseInviteJoin(c.raw("join"))
		expectCode(t, c, err)
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("verify_reveal") {
		c.str("name")
		j := c.obj("join")
		view := InviteJoinView{VaultID: j.str("vault_id"), InviteID: j.str("invite_id"), Commit: j.str("commit"), Account: j.str("account"), DeviceID: j.str("device_id")}
		j.done()
		_, err := VerifyInviteReveal(c.raw("reveal"), view, c.str("role"), states[c.str("chain")])
		checkOutcome(t, c, err)
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("verify_offer") {
		c.str("name")
		cc := mustOK(ParseInviteCode(c.str("code_text"), ""))(t, c.path+" code")
		_, err := VerifyInviteOffer(c.raw("offer"), VerifyInviteOfferOptions{Code: cc, Commit: c.str("commit"), Now: c.i64("now"), Revealed: c.boolean("revealed")})
		checkOutcome(t, c, err)
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("verify_accept") {
		c.str("name")
		_, err := VerifyInviteAccept(c.raw("invite_accept"), code, inviteSASInput(c.obj("sas_input")))
		checkOutcome(t, c, err)
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("verify_cancel") {
		c.str("name")
		_, err := VerifyInviteCancel(c.raw("cancel"), states[c.str("chain")])
		checkOutcome(t, c, err)
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("invalid_cancel") {
		_, err := ParseInviteCancel(c.raw("cancel"))
		expectCode(t, c, err)
		c.done()
		n.add(1)
	}

	for _, fl := range f.recs("flows") {
		fl.str("name")
		s := InitialInviteApproval
		for _, step := range fl.recs("steps") {
			ev := step.obj("event")
			e := InviteApprovalEvent{Type: ev.str("type")}
			if ev.has("commit") {
				e.Commit = ev.str("commit")
			}
			if ev.has("match") {
				e.Match = ev.boolean("match")
			}
			ev.done()
			want := step.obj("expect")
			next, act, err := InviteApprovalStep(s, e)
			if want.has("error") {
				if CodeOf(err) != want.str("error") {
					t.Errorf("%s: want %s, got %v", step.path, want.str("error"), err)
				}
			} else {
				if err != nil {
					t.Errorf("%s: unexpected error %v", step.path, err)
				}
				eqStr(t, step.path+" action", act.Action, want.str("action"))
				if want.has("attempt") && act.Attempt != want.i64("attempt") {
					t.Errorf("%s: attempt %d, want %d", step.path, act.Attempt, want.i64("attempt"))
				}
				if want.has("scope") {
					eqStr(t, step.path+" scope", act.Scope, want.str("scope"))
				}
				s = next
			}
			want.done()
			step.done()
		}
		fs := fl.obj("final_state")
		live := ""
		if fs.raw("live") != nil {
			live = fs.str("live")
		}
		if s.Attempts != fs.i64("attempts") || s.WrongEntries != fs.i64("wrong_entries") || s.Live != live || s.Status != fs.str("status") {
			t.Errorf("%s: final state %+v", fl.path, s)
		}
		fs.done()
		fl.done()
		n.add(1)
	}

	inv := mustOK(ParseInvitation(invitation))(t, "invitation")
	for _, c := range f.recs("status") {
		c.str("name")
		var cancels []InviteCancel
		for _, x := range c.list("cancellations") {
			cancels = append(cancels, mustOK(VerifyInviteCancel(x, states["shared"]))(t, c.path+" cancel"))
		}
		got := DeriveInvitationStatus(inv, c.i64("now"), c.i64("live_joins"), cancels, c.boolean("member_added"))
		eqStr(t, c.path, got, c.str("expect"))
		c.done()
		n.add(1)
	}

	for _, c := range f.recs("membership") {
		c.str("name")
		ch := c.obj("chain")
		events := chainList[ch.str("base")]
		if ch.raw("take") != nil {
			events = events[:ch.i64("take")]
		}
		events = append([]any{}, events...)
		for _, name := range ch.list("append") {
			ev, ok := appendedEvents[name.(string)]
			if !ok {
				t.Fatalf("%s: unknown appended event", c.path)
			}
			events = append(events, ev)
		}
		ch.done()
		cc := mustOK(ParseInviteCode(c.str("code_text"), ""))(t, c.path+" code")
		seq, err := VerifyInviteMembership(events, cc, parsedOffer, revealDevice)
		checkOutcome(t, c, err)
		if c.has("member_add_seq") && err == nil && seq != c.i64("member_add_seq") {
			t.Errorf("%s: member_add seq %d, want %d", c.path, seq, c.i64("member_add_seq"))
		}
		c.done()
		n.add(1)
	}
}

// withSig adds a placeholder signature so an unsigned vector document parses;
// the Sign* functions replace it.
func withSig(v any) any {
	m := map[string]any{}
	for k, x := range v.(map[string]any) {
		m[k] = x
	}
	m["sig"] = B64Encode(make([]byte, 64))
	return m
}
