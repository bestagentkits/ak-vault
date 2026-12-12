package akv1

import "strconv"

// WitnessedMembership is the membership part of the highest checkpoint a
// client witnessed. VaultID is optional ("" = not checked).
type WitnessedMembership struct {
	VaultID        string
	MembershipSeq  int64
	MembershipHead string
}

// VerifyChainOptions configures VerifyMembershipChain. Zero values disable a check.
type VerifyChainOptions struct {
	// TrustedAnchor is the pinned b64 sign_pub of the genesis author; mismatch is CodeForbidden.
	TrustedAnchor string
	// Witnessed is the highest witnessed checkpoint; a shorter or forked chain is CodeRollback.
	Witnessed *WitnessedMembership
	// VaultID is the expected vault; mismatch is CodeBadRequest.
	VaultID string
}

// MembershipEventHash returns b64(sha256(signing input)) of an event: the next event's prev.
func MembershipEventHash(e MembershipEvent) (string, error) {
	in, err := SigningInput(ContextMembership, e)
	if err != nil {
		return "", err
	}
	return SHA256B64(in), nil
}

// SignMembershipEvent signs a fully specified event with an Ed25519 seed.
func SignMembershipEvent(e MembershipEvent, seed []byte) (MembershipEvent, error) {
	e.Sig = ""
	sig, err := SignDetached(ContextMembership, e, seed)
	if err != nil {
		return MembershipEvent{}, err
	}
	e.Sig = sig
	return e, nil
}

// BuildGenesisEvent builds and signs the genesis event (seq 0, key_epoch 1, prev "").
func BuildGenesisEvent(vaultID string, ts int64, author string, body map[string]any, seed []byte) (MembershipEvent, error) {
	return SignMembershipEvent(MembershipEvent{
		Type: EventGenesis, VaultID: vaultID, Seq: 0, Prev: "", MembershipEpoch: 0, KeyEpoch: 1, TS: ts, Author: author, Body: body,
	}, seed)
}

// NextMembershipEvent builds and signs the event following state; seq, prev
// and epochs are filled in (key_epoch advances only for rekey).
func NextMembershipEvent(state MembershipState, typ string, ts int64, author string, body map[string]any, seed []byte) (MembershipEvent, error) {
	if typ == EventGenesis || !contains(membershipEvTypes, typ) {
		return MembershipEvent{}, newErr(CodeUnsupportedVersion, "unsupported event type")
	}
	seq := state.Seq + 1
	keyEpoch := state.KeyEpoch
	if typ == EventRekey {
		keyEpoch++
	}
	return SignMembershipEvent(MembershipEvent{
		Type: typ, VaultID: state.VaultID, Seq: seq, Prev: state.Head, MembershipEpoch: seq, KeyEpoch: keyEpoch, TS: ts, Author: author, Body: body,
	}, seed)
}

// VerifyMembershipChain replays an untrusted membership chain from genesis and
// returns the derived state.
//
// Rejects (code): unknown v/type (unsupported_version); malformed fields,
// non-sequential seq, wrong prev, membership_epoch != seq, key_epoch change
// without rekey (bad_request); bad signature (invalid_signature); author not a
// current human owner device (or the current recovery key, for device_add only),
// removed device reappearing, demoting/removing the last owner, member ops in
// non-shared vaults, untrusted anchor (forbidden); key_epoch decreasing, chain
// behind or forked from the witnessed checkpoint (rollback).
func VerifyMembershipChain(events []any, opts VerifyChainOptions) (MembershipState, error) {
	tail, err := replayMembershipChain(events, opts)
	if err != nil {
		return MembershipState{}, err
	}
	return tail.replay.snapshot(tail.vaultID, tail.seq, tail.head), nil
}

// chainTail is where a replay stands after its last verified event.
type chainTail struct {
	replay  *replayState
	vaultID string
	seq     int64
	head    string
}

// verifyNextEvent verifies raw as the event after t (vault, seq, prev, epochs,
// author, signature, body rules) and advances t. The full and the resumed
// verifier share it, so both apply every rule in the same order.
func verifyNextEvent(t *chainTail, raw any, what string) error {
	e, err := parseMembershipEventAs(raw, what)
	if err != nil {
		return err
	}
	if e.VaultID != t.vaultID {
		return badRequest("membership event belongs to another vault")
	}
	if e.Seq != t.seq+1 {
		return badRequest("non-sequential seq")
	}
	if e.Prev != t.head {
		return badRequest("wrong prev hash")
	}
	if e.MembershipEpoch != e.Seq {
		return badRequest("membership_epoch must equal seq")
	}
	r := t.replay
	if e.KeyEpoch < r.keyEpoch {
		return newErr(CodeRollback, "key_epoch decreased")
	}
	if e.Type != EventRekey && e.KeyEpoch != r.keyEpoch {
		return badRequest("key_epoch changes only on rekey")
	}
	key, err := r.authorKey(e)
	if err != nil {
		return err
	}
	if err := VerifyObject(ContextMembership, e, key); err != nil {
		return err
	}
	if err := r.apply(e); err != nil {
		return err
	}
	h, err := MembershipEventHash(e)
	if err != nil {
		return err
	}
	t.seq = e.Seq
	t.head = h
	return nil
}

// replayMembershipChain replays a chain from genesis (see VerifyMembershipChain).
func replayMembershipChain(events []any, opts VerifyChainOptions) (*chainTail, error) {
	if len(events) > 1_000_000 {
		return nil, badRequest("membership events must be an array of at most 1000000 entries")
	}
	if len(events) == 0 {
		return nil, badRequest("membership chain is empty")
	}
	r := newReplayState()
	g, err := parseMembershipEventAs(events[0], "membership event 0")
	if err != nil {
		return nil, err
	}
	if opts.VaultID != "" && opts.VaultID != g.VaultID {
		return nil, badRequest("membership chain belongs to another vault")
	}
	if g.Seq != 0 {
		return nil, badRequest("non-sequential seq")
	}
	if g.Prev != "" {
		return nil, badRequest("wrong prev hash")
	}
	if g.MembershipEpoch != g.Seq {
		return nil, badRequest("membership_epoch must equal seq")
	}
	if g.Type != EventGenesis {
		return nil, badRequest("chain must start with genesis")
	}
	if g.KeyEpoch != 1 {
		return nil, badRequest("genesis key_epoch must be 1")
	}
	author, err := r.applyGenesis(g.Body, g.Author)
	if err != nil {
		return nil, err
	}
	if opts.TrustedAnchor != "" && opts.TrustedAnchor != author.SignPub {
		return nil, newErr(CodeForbidden, "genesis author is not the trusted anchor")
	}
	if err := VerifyObject(ContextMembership, g, author.SignPub); err != nil {
		return nil, err
	}
	h, err := MembershipEventHash(g)
	if err != nil {
		return nil, err
	}
	hashes := make([]string, 0, len(events))
	hashes = append(hashes, h)
	t := &chainTail{replay: r, vaultID: g.VaultID, seq: 0, head: h}
	for i := 1; i < len(events); i++ {
		if err := verifyNextEvent(t, events[i], "membership event "+strconv.Itoa(i)); err != nil {
			return nil, err
		}
		hashes = append(hashes, t.head)
	}
	if w := opts.Witnessed; w != nil {
		if w.VaultID != "" && w.VaultID != t.vaultID {
			return nil, badRequest("checkpoint belongs to another vault")
		}
		if w.MembershipSeq < 0 || w.MembershipSeq >= int64(len(hashes)) {
			return nil, newErr(CodeRollback, "membership chain is behind the witnessed checkpoint")
		}
		if hashes[w.MembershipSeq] != w.MembershipHead {
			return nil, newErr(CodeRollback, "membership chain forks from the witnessed checkpoint")
		}
	}
	return t, nil
}
