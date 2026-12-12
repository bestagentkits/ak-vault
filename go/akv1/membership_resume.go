package akv1

import "strconv"

// Resumable membership chain verification (spec §4, "Resuming verification").
//
// An implementation optimisation, never a different rule set: resuming from the
// resume point of a verified prefix and verifying the new events MUST give the
// same state, or the same error code, as replaying the whole chain from genesis.
// Only the new events' signatures are checked, so an append costs the same
// whatever the chain's length. A resume point carries no signature of its own: it
// is only as trustworthy as the storage the verifier kept it in, so a verifier
// resumes only from a point it derived itself, never from one a server or a peer
// supplied.

// maxResumeList bounds every list in a resume point.
const maxResumeList = 1_000_000

// MembershipResumePoint is the derived state of a verified chain plus the two
// facts later events depend on that MembershipState does not list.
type MembershipResumePoint struct {
	State MembershipState
	// RecoveryAuthors is every recovery author ID the chain has trusted, sorted.
	RecoveryAuthors []string
	// FencedRoleSet reports whether the chain holds a fenced role_set.
	FencedRoleSet bool
}

// JSONValue returns the point in the same JSON shape as the TypeScript reference.
func (p MembershipResumePoint) JSONValue() any {
	return map[string]any{"state": p.State.JSONValue(), "recovery_authors": stringsToAny(p.RecoveryAuthors), "fenced_role_set": p.FencedRoleSet}
}

// ResumeChainOptions configures ResumeMembershipChain (a witnessed checkpoint
// needs the full chain). Zero values disable a check.
type ResumeChainOptions struct {
	TrustedAnchor string
	VaultID       string
}

var stateKeys = []string{
	"vault_id", "vault_kind", "owner_account", "trust_anchor", "recovery_sign_pub", "recovery_author", "seq", "head", "membership_epoch", "key_epoch",
	"rekey_required", "needs_rotate", "wraps_digest", "members", "devices", "removed_device_ids", "removals", "role_changes",
}

func requireAscending(keys []string, what string) error {
	for i := 1; i < len(keys); i++ {
		if !utf16Less(keys[i-1], keys[i]) {
			return badRequest("%s must be sorted and unique", what)
		}
	}
	return nil
}

func requireNonDecreasing(values []int64, what string) error {
	for i := 1; i < len(values); i++ {
		if values[i-1] > values[i] {
			return badRequest("%s must be in chain order", what)
		}
	}
	return nil
}

func parseRemoval(v any, what string, seq, keyEpoch int64) (DeviceRemoval, error) {
	obj, err := asObject(v, what)
	if err != nil {
		return DeviceRemoval{}, err
	}
	if err := exactKeys(obj, []string{"device_id", "sign_pub", "removed_seq", "key_epoch", "log_fence", "log_head", "role", "kind"}, what); err != nil {
		return DeviceRemoval{}, err
	}
	var r DeviceRemoval
	if r.DeviceID, err = asID(obj["device_id"], what+".device_id"); err != nil {
		return DeviceRemoval{}, err
	}
	if r.SignPub, err = asB64(obj["sign_pub"], what+".sign_pub", 32); err != nil {
		return DeviceRemoval{}, err
	}
	id, err := DeviceIDFromSignPubB64(r.SignPub)
	if err != nil {
		return DeviceRemoval{}, err
	}
	if id != r.DeviceID {
		return DeviceRemoval{}, badRequest("%s.device_id does not match sign_pub", what)
	}
	fence, err := ParseLogPosition(obj["log_fence"], obj["log_head"], what+".log_fence", what+".log_head")
	if err != nil {
		return DeviceRemoval{}, err
	}
	r.LogFence, r.LogHead = fence.LogSeq, fence.LogHead
	if r.RemovedSeq, err = asInt(obj["removed_seq"], what+".removed_seq", 1, seq); err != nil {
		return DeviceRemoval{}, err
	}
	if r.KeyEpoch, err = asInt(obj["key_epoch"], what+".key_epoch", 1, keyEpoch); err != nil {
		return DeviceRemoval{}, err
	}
	if r.Role, err = asEnum(obj["role"], roles, what+".role"); err != nil {
		return DeviceRemoval{}, err
	}
	if r.Kind, err = asEnum(obj["kind"], deviceKinds, what+".kind"); err != nil {
		return DeviceRemoval{}, err
	}
	return r, nil
}

func parseRoleChange(v any, what string, seq int64) (RoleChange, error) {
	obj, err := asObject(v, what)
	if err != nil {
		return RoleChange{}, err
	}
	if err := exactKeys(obj, []string{"device_id", "changed_seq", "prev_role", "role", "log_fence", "log_head"}, what); err != nil {
		return RoleChange{}, err
	}
	var c RoleChange
	if !(obj["log_fence"] == nil && obj["log_head"] == nil) {
		fence, err := ParseLogPosition(obj["log_fence"], obj["log_head"], what+".log_fence", what+".log_head")
		if err != nil {
			return RoleChange{}, err
		}
		f, h := fence.LogSeq, fence.LogHead
		c.LogFence, c.LogHead = &f, &h
	}
	if c.DeviceID, err = asID(obj["device_id"], what+".device_id"); err != nil {
		return RoleChange{}, err
	}
	if c.ChangedSeq, err = asInt(obj["changed_seq"], what+".changed_seq", 1, seq); err != nil {
		return RoleChange{}, err
	}
	if c.PrevRole, err = asEnum(obj["prev_role"], roles, what+".prev_role"); err != nil {
		return RoleChange{}, err
	}
	if c.Role, err = asEnum(obj["role"], roles, what+".role"); err != nil {
		return RoleChange{}, err
	}
	return c, nil
}

func parseResumeState(v any) (MembershipState, error) {
	const what = "resume point state"
	obj, err := asObject(v, what)
	if err != nil {
		return MembershipState{}, err
	}
	if err := exactKeys(obj, stateKeys, what); err != nil {
		return MembershipState{}, err
	}
	var s MembershipState
	if s.Seq, err = asUint(obj["seq"], what+".seq"); err != nil {
		return MembershipState{}, err
	}
	if s.MembershipEpoch, err = asUint(obj["membership_epoch"], what+".membership_epoch"); err != nil {
		return MembershipState{}, err
	}
	if s.MembershipEpoch != s.Seq {
		return MembershipState{}, badRequest("%s.membership_epoch must equal seq", what)
	}
	if s.KeyEpoch, err = asInt(obj["key_epoch"], what+".key_epoch", 1, MaxSafeInteger); err != nil {
		return MembershipState{}, err
	}
	if s.RecoverySignPub, err = asB64(obj["recovery_sign_pub"], what+".recovery_sign_pub", 32); err != nil {
		return MembershipState{}, err
	}
	if s.RecoveryAuthor, err = asID(obj["recovery_author"], what+".recovery_author"); err != nil {
		return MembershipState{}, err
	}
	rid, err := DeviceIDFromSignPubB64(s.RecoverySignPub)
	if err != nil {
		return MembershipState{}, err
	}
	if rid != s.RecoveryAuthor {
		return MembershipState{}, badRequest("%s.recovery_author does not match recovery_sign_pub", what)
	}
	if obj["wraps_digest"] != nil {
		if s.WrapsDigest, err = asB64(obj["wraps_digest"], what+".wraps_digest", 32); err != nil {
			return MembershipState{}, err
		}
	}
	if s.NeedsRotate, err = asIDList(obj["needs_rotate"], what+".needs_rotate", maxResumeList); err != nil {
		return MembershipState{}, err
	}
	if err := requireAscending(s.NeedsRotate, what+".needs_rotate"); err != nil {
		return MembershipState{}, err
	}

	members, err := asArray(obj["members"], what+".members", maxResumeList)
	if err != nil {
		return MembershipState{}, err
	}
	roleOf := make(map[string]string, len(members))
	accounts := make([]string, 0, len(members))
	s.Members = make([]Member, 0, len(members))
	for i, m := range members {
		mw := what + ".members[" + strconv.Itoa(i) + "]"
		mo, err := asObject(m, mw)
		if err != nil {
			return MembershipState{}, err
		}
		if err := exactKeys(mo, []string{"account", "role"}, mw); err != nil {
			return MembershipState{}, err
		}
		var mem Member
		if mem.Account, err = asString(mo["account"], mw+".account", MaxAccountLength, 1); err != nil {
			return MembershipState{}, err
		}
		if mem.Role, err = asEnum(mo["role"], roles, mw+".role"); err != nil {
			return MembershipState{}, err
		}
		s.Members = append(s.Members, mem)
		accounts = append(accounts, mem.Account)
		roleOf[mem.Account] = mem.Role
	}
	if err := requireAscending(accounts, what+".members"); err != nil {
		return MembershipState{}, err
	}

	devices, err := asArray(obj["devices"], what+".devices", maxResumeList)
	if err != nil {
		return MembershipState{}, err
	}
	ids := make([]string, 0, len(devices))
	current := make(map[string]bool, len(devices))
	s.Devices = make([]DeviceRecord, 0, len(devices))
	for i, d := range devices {
		dev, err := parseDeviceAs(d, what+".devices["+strconv.Itoa(i)+"]")
		if err != nil {
			return MembershipState{}, err
		}
		s.Devices = append(s.Devices, dev)
		ids = append(ids, dev.DeviceID)
		current[dev.DeviceID] = true
	}
	if err := requireAscending(ids, what+".devices"); err != nil {
		return MembershipState{}, err
	}
	for _, d := range s.Devices {
		if role, ok := roleOf[d.Account]; !ok || role != d.Role {
			return MembershipState{}, badRequest("%s: a device's role must equal its member account's role", what)
		}
	}

	if s.RemovedDeviceIDs, err = asIDList(obj["removed_device_ids"], what+".removed_device_ids", maxResumeList); err != nil {
		return MembershipState{}, err
	}
	if err := requireAscending(s.RemovedDeviceIDs, what+".removed_device_ids"); err != nil {
		return MembershipState{}, err
	}
	for _, id := range s.RemovedDeviceIDs {
		if current[id] {
			return MembershipState{}, badRequest("%s: a removed device is still a current device", what)
		}
	}

	removals, err := asArray(obj["removals"], what+".removals", maxResumeList)
	if err != nil {
		return MembershipState{}, err
	}
	s.Removals = make([]DeviceRemoval, 0, len(removals))
	removedSeqs := make([]int64, 0, len(removals))
	for i, r := range removals {
		rem, err := parseRemoval(r, what+".removals["+strconv.Itoa(i)+"]", s.Seq, s.KeyEpoch)
		if err != nil {
			return MembershipState{}, err
		}
		s.Removals = append(s.Removals, rem)
		removedSeqs = append(removedSeqs, rem.RemovedSeq)
	}
	if err := requireNonDecreasing(removedSeqs, what+".removals"); err != nil {
		return MembershipState{}, err
	}
	changes, err := asArray(obj["role_changes"], what+".role_changes", maxResumeList)
	if err != nil {
		return MembershipState{}, err
	}
	s.RoleChanges = make([]RoleChange, 0, len(changes))
	changedSeqs := make([]int64, 0, len(changes))
	for i, c := range changes {
		ch, err := parseRoleChange(c, what+".role_changes["+strconv.Itoa(i)+"]", s.Seq)
		if err != nil {
			return MembershipState{}, err
		}
		s.RoleChanges = append(s.RoleChanges, ch)
		changedSeqs = append(changedSeqs, ch.ChangedSeq)
	}
	if err := requireNonDecreasing(changedSeqs, what+".role_changes"); err != nil {
		return MembershipState{}, err
	}

	if s.VaultID, err = asID(obj["vault_id"], what+".vault_id"); err != nil {
		return MembershipState{}, err
	}
	if s.VaultKind, err = asEnum(obj["vault_kind"], vaultKinds, what+".vault_kind"); err != nil {
		return MembershipState{}, err
	}
	if s.OwnerAccount, err = asString(obj["owner_account"], what+".owner_account", MaxAccountLength, 1); err != nil {
		return MembershipState{}, err
	}
	if s.TrustAnchor, err = asB64(obj["trust_anchor"], what+".trust_anchor", 32); err != nil {
		return MembershipState{}, err
	}
	if s.Head, err = asB64(obj["head"], what+".head", 32); err != nil {
		return MembershipState{}, err
	}
	if s.RekeyRequired, err = asBool(obj["rekey_required"], what+".rekey_required"); err != nil {
		return MembershipState{}, err
	}
	return s, nil
}

// ParseMembershipResumePoint structurally validates a stored resume point and
// binds it to head, the hash of the last event of the chain it claims to describe
// (the caller's own record of that chain). Any malformed field, a list out of
// canonical order, an internal inconsistency, or state.head != head is
// CodeBadRequest. Passing this check does not prove the point is the honest
// result of a replay.
// A MembershipResumePoint value is validated through its JSON form.
func ParseMembershipResumePoint(v any, head string) (MembershipResumePoint, error) {
	if p, ok := v.(MembershipResumePoint); ok {
		v = p.JSONValue()
	}
	obj, err := asObject(v, "resume point")
	if err != nil {
		return MembershipResumePoint{}, err
	}
	if err := exactKeys(obj, []string{"state", "recovery_authors", "fenced_role_set"}, "resume point"); err != nil {
		return MembershipResumePoint{}, err
	}
	var p MembershipResumePoint
	if p.State, err = parseResumeState(obj["state"]); err != nil {
		return MembershipResumePoint{}, err
	}
	if p.RecoveryAuthors, err = asIDList(obj["recovery_authors"], "resume point recovery_authors", maxResumeList); err != nil {
		return MembershipResumePoint{}, err
	}
	if err := requireAscending(p.RecoveryAuthors, "resume point recovery_authors"); err != nil {
		return MembershipResumePoint{}, err
	}
	if !contains(p.RecoveryAuthors, p.State.RecoveryAuthor) {
		return MembershipResumePoint{}, badRequest("resume point recovery_authors must include the current recovery author")
	}
	if p.FencedRoleSet, err = asBool(obj["fenced_role_set"], "resume point fenced_role_set"); err != nil {
		return MembershipResumePoint{}, err
	}
	if !p.FencedRoleSet {
		for _, c := range p.State.RoleChanges {
			if c.Fenced() {
				return MembershipResumePoint{}, badRequest("resume point fenced_role_set contradicts role_changes")
			}
		}
	}
	h, err := asB64(head, "resume head", 32)
	if err != nil {
		return MembershipResumePoint{}, err
	}
	if p.State.Head != h {
		return MembershipResumePoint{}, badRequest("resume point does not match the chain head")
	}
	return p, nil
}

func pointOf(t *chainTail) MembershipResumePoint {
	return MembershipResumePoint{
		State:           t.replay.snapshot(t.vaultID, t.seq, t.head),
		RecoveryAuthors: sortedKeys(t.replay.recoveryAuthors),
		FencedRoleSet:   t.replay.fencedRoleSet,
	}
}

// VerifyMembershipChainForResume is VerifyMembershipChain that also returns the
// resume point of the verified chain.
func VerifyMembershipChainForResume(events []any, opts VerifyChainOptions) (MembershipResumePoint, error) {
	t, err := replayMembershipChain(events, opts)
	if err != nil {
		return MembershipResumePoint{}, err
	}
	return pointOf(t), nil
}

// ResumeMembershipChain verifies events, the events after seq point.state.seq,
// from a resume point the caller derived itself and stored, and returns the new
// resume point. head is the caller's own hash of its last stored event. The
// result equals VerifyMembershipChainForResume(prefix ++ events) for the prefix
// the point was derived from, and every event-level rejection has the code full
// replay gives. An empty events returns the validated point.
//
// Rejects (code): an invalid point or a point not at head (bad_request, see
// ParseMembershipResumePoint); opts.VaultID other than the point's vault
// (bad_request); opts.TrustedAnchor other than the point's anchor (forbidden);
// then each event exactly as VerifyMembershipChain would.
func ResumeMembershipChain(point any, head string, events []any, opts ResumeChainOptions) (MembershipResumePoint, error) {
	start, err := ParseMembershipResumePoint(point, head)
	if err != nil {
		return MembershipResumePoint{}, err
	}
	if len(events) > maxResumeList {
		return MembershipResumePoint{}, badRequest("membership events must be an array of at most 1000000 entries")
	}
	s := start.State
	if opts.VaultID != "" && opts.VaultID != s.VaultID {
		return MembershipResumePoint{}, badRequest("membership chain belongs to another vault")
	}
	if opts.TrustedAnchor != "" && opts.TrustedAnchor != s.TrustAnchor {
		return MembershipResumePoint{}, newErr(CodeForbidden, "genesis author is not the trusted anchor")
	}
	t := &chainTail{replay: replayFromSnapshot(start), vaultID: s.VaultID, seq: s.Seq, head: s.Head}
	for i, raw := range events {
		if err := verifyNextEvent(t, raw, "membership event "+strconv.FormatInt(s.Seq+1+int64(i), 10)); err != nil {
			return MembershipResumePoint{}, err
		}
	}
	return pointOf(t), nil
}
