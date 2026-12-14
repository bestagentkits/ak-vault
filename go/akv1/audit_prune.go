package akv1

// AuditPrune is the owner-signed prune document {"v":1,"vault_id","seq","head",
// "prev","author","ts","sig"} (context akv1/audit-prune, spec §7 "Pruning"): its
// author's stored audit checkpoint at seq (head = hash of entry seq) and the hash
// prev of entry seq-1. The Worker deletes the entries below seq and serves
// {checkpoint, prune} as the stream base.
type AuditPrune struct {
	VaultID string
	Seq     int64
	Head    string
	Prev    string
	Author  string
	TS      int64
	Sig     string // empty for an unsigned prune
}

// JSONValue returns the wire object ("sig" omitted when empty).
func (p AuditPrune) JSONValue() any {
	m := map[string]any{"v": int64(1), "vault_id": p.VaultID, "seq": p.Seq, "head": p.Head, "prev": p.Prev, "author": p.Author, "ts": p.TS}
	if p.Sig != "" {
		m["sig"] = p.Sig
	}
	return m
}

// AuditBase is a stream base that VerifyAuditBase accepted.
type AuditBase struct {
	Seq    int64  // seq of the first kept entry
	Head   string // hash of entry Seq
	Prev   string // hash of entry Seq-1 (the AAD prev of entry Seq)
	Author string
	// MaxKeyEpoch bounds the key epoch of entry Seq for a removed pruner (its
	// epoch at removal); 0 means no bound.
	MaxKeyEpoch int64
}

// JSONValue returns {"seq","head","prev","author","max_key_epoch"} (null when unbounded).
func (b AuditBase) JSONValue() any {
	var max any
	if b.MaxKeyEpoch > 0 {
		max = b.MaxKeyEpoch
	}
	return map[string]any{"seq": b.Seq, "head": b.Head, "prev": b.Prev, "author": b.Author, "max_key_epoch": max}
}

// SignAuditPrune signs p (its Sig is replaced) with an Ed25519 seed.
func SignAuditPrune(p AuditPrune, seed []byte) (AuditPrune, error) {
	p.Sig = ""
	sig, err := SignDetached(ContextAuditPrune, p, seed)
	if err != nil {
		return AuditPrune{}, err
	}
	p.Sig = sig
	return p, nil
}

// ParseAuditPrune structurally validates an untrusted prune document; seq is at least 1.
func ParseAuditPrune(v any) (AuditPrune, error) {
	return parseAuditPruneAs(v, "audit prune")
}

func parseAuditPruneAs(v any, what string) (AuditPrune, error) {
	obj, err := asObject(v, what)
	if err != nil {
		return AuditPrune{}, err
	}
	if err := checkVersion(obj, what); err != nil {
		return AuditPrune{}, err
	}
	if err := exactKeys(obj, []string{"v", "vault_id", "seq", "head", "prev", "author", "ts", "sig"}, what); err != nil {
		return AuditPrune{}, err
	}
	var p AuditPrune
	if p.VaultID, err = asID(obj["vault_id"], what+".vault_id"); err != nil {
		return AuditPrune{}, err
	}
	if p.Seq, err = asInt(obj["seq"], what+".seq", 1, MaxSafeInteger); err != nil {
		return AuditPrune{}, err
	}
	if p.Head, err = asB64(obj["head"], what+".head", 32); err != nil {
		return AuditPrune{}, err
	}
	if p.Prev, err = asB64(obj["prev"], what+".prev", 32); err != nil {
		return AuditPrune{}, err
	}
	if p.Author, err = asID(obj["author"], what+".author"); err != nil {
		return AuditPrune{}, err
	}
	if p.TS, err = asUint(obj["ts"], what+".ts"); err != nil {
		return AuditPrune{}, err
	}
	if p.Sig, err = asB64(obj["sig"], what+".sig", 64); err != nil {
		return AuditPrune{}, err
	}
	return p, nil
}

// pruneAuthority returns the signing key of a prune author and the highest key
// epoch its base may sit at (0: no bound). A current human owner device has no
// bound; a removed device counts only if its latest removal records a human owner,
// and only up to the key epoch it held when removed, so it can never hide history
// written after the rekey that follows its removal (entries appended between the
// removal and that rekey are at its epoch and stay within reach). Anything else is
// forbidden.
func pruneAuthority(state MembershipState, author string) (string, int64, error) {
	if d, ok := state.FindDevice(author); ok {
		if d.Role != "owner" || d.Kind != "human" {
			return "", 0, newErr(CodeForbidden, "audit prune author is not an owner device")
		}
		return d.SignPub, 0, nil
	}
	for i := len(state.Removals) - 1; i >= 0; i-- {
		r := state.Removals[i]
		if r.DeviceID != author {
			continue
		}
		if r.Role != "owner" || r.Kind != "human" {
			return "", 0, newErr(CodeForbidden, "audit prune author was not an owner device")
		}
		return r.SignPub, r.KeyEpoch, nil
	}
	return "", 0, newErr(CodeForbidden, "audit prune author is not a device of the vault")
}

// VerifyAuditBase verifies a served stream base {"checkpoint","prune"} against
// the reader's verified membership state. Both documents must be for this vault,
// signed by the same owner device, and name the same seq and head. Rejects:
// another vault or a prune that does not match its checkpoint (bad_request); a
// non-owner author or a prune not anchored on its author's own checkpoint
// (forbidden); a bad signature (invalid_signature).
func VerifyAuditBase(v any, state MembershipState) (AuditBase, error) {
	obj, err := asObject(v, "audit base")
	if err != nil {
		return AuditBase{}, err
	}
	if err := exactKeys(obj, []string{"checkpoint", "prune"}, "audit base"); err != nil {
		return AuditBase{}, err
	}
	cp, err := ParseAuditCheckpoint(obj["checkpoint"])
	if err != nil {
		return AuditBase{}, err
	}
	p, err := parseAuditPruneAs(obj["prune"], "audit base prune")
	if err != nil {
		return AuditBase{}, err
	}
	if cp.VaultID != state.VaultID || p.VaultID != state.VaultID {
		return AuditBase{}, badRequest("audit base belongs to another vault")
	}
	if p.Author != cp.Author {
		return AuditBase{}, newErr(CodeForbidden, "audit prune is not anchored on its author's own checkpoint")
	}
	if p.Seq != cp.Seq || p.Head != cp.Head {
		return AuditBase{}, badRequest("audit prune does not match its checkpoint")
	}
	signPub, maxEpoch, err := pruneAuthority(state, p.Author)
	if err != nil {
		return AuditBase{}, err
	}
	if err := VerifyObject(ContextAuditCheckpoint, cp, signPub); err != nil {
		return AuditBase{}, err
	}
	if err := VerifyObject(ContextAuditPrune, p, signPub); err != nil {
		return AuditBase{}, err
	}
	return AuditBase{Seq: p.Seq, Head: p.Head, Prev: p.Prev, Author: p.Author, MaxKeyEpoch: maxEpoch}, nil
}
