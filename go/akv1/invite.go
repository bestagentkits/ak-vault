package akv1

import "crypto/subtle"

// Owner-signed member invitations (spec §3.15, ADR 0003). Every document
// lives beside the membership chain and grants nothing by itself: membership
// still comes only from an owner-signed member_add (§4). The joiner commits to
// its device record and nonce before the inviter device reveals nonce_i in a
// signed offer, so the six-digit SAS cannot be ground by a relay.

// Invitation constants and contexts.
const (
	InviteCodePrefix    = "aki1-"
	InviteCodeContext   = "agentkit/akv1-invite"
	InviteCommitContext = "akv1/invite-commit"

	ContextInvite       = "akv1/invite"
	ContextInviteOffer  = "akv1/invite-offer"
	ContextInviteAccept = "akv1/invite-accept"
	ContextInviteCancel = "akv1/invite-cancel"

	// InviteMaxLifetimeMs bounds exp - iat (72 hours).
	InviteMaxLifetimeMs = 72 * 3_600_000
	// InviteMaxOfferAttempts is a: the most offers an inviter device signs per invitation.
	InviteMaxOfferAttempts = 5
	// InviteMaxWrongSAS is the wrong SAS entries after which the inviter cancels the invitation.
	InviteMaxWrongSAS = 3
	// InviteSkewMs is the clock skew tolerated on iat (never on exp).
	InviteSkewMs = 60_000

	InviteScopeJoin       = "join"
	InviteScopeInvitation = "invitation"
)

const inviteSecretBytes = 16

var (
	inviteRoles        = []string{RoleEditor, RoleReader}
	inviteCancelScopes = []string{InviteScopeJoin, InviteScopeInvitation}
	invitationKeys     = []string{"v", "vault_id", "invite_id", "role", "inviter", "iat", "exp", "secret_hash", "sig"}
	inviteCodeKeys     = []string{"v", "ctx", "vault_origin", "vault_id", "invite_id", "role", "secret", "trust_anchor", "inviter_sign_pub"}
	inviteJoinKeys     = []string{"v", "vault_id", "invite_id", "secret", "commit"}
	inviteRevealKeys   = []string{"v", "vault_id", "invite_id", "commit", "device", "nonce_j", "label"}
	inviteOfferKeys    = []string{"v", "vault_id", "invite_id", "initiator", "nonce_i", "commit", "attempt", "invitation", "checkpoint", "ts", "sig"}
	inviteAcceptKeys   = []string{"v", "vault_id", "invite_id", "author", "transcript_hash", "joiner_record_hash", "ts", "sig"}
	inviteCancelKeys   = []string{"v", "vault_id", "invite_id", "scope", "author", "ts", "sig"}
)

// Invitation is {"v":1,"vault_id","invite_id","role","inviter","iat","exp","secret_hash","sig"}.
type Invitation struct {
	VaultID    string
	InviteID   string
	Role       string
	Inviter    string
	IAT        int64
	Exp        int64
	SecretHash string
	Sig        string // empty for an unsigned invitation
}

// JSONValue returns the wire object ("sig" omitted when empty).
func (d Invitation) JSONValue() any {
	m := map[string]any{
		"v": int64(1), "vault_id": d.VaultID, "invite_id": d.InviteID, "role": d.Role, "inviter": d.Inviter,
		"iat": d.IAT, "exp": d.Exp, "secret_hash": d.SecretHash,
	}
	if d.Sig != "" {
		m["sig"] = d.Sig
	}
	return m
}

// InviteCode is the content of an aki1- code.
type InviteCode struct {
	VaultOrigin    string
	VaultID        string
	InviteID       string
	Role           string
	Secret         string // b64 16 bytes
	TrustAnchor    string // b64 sign_pub of the genesis author
	InviterSignPub string // b64 sign_pub of the inviting device
}

// JSONValue returns the code object.
func (c InviteCode) JSONValue() any {
	return map[string]any{
		"v": int64(1), "ctx": InviteCodeContext, "vault_origin": c.VaultOrigin, "vault_id": c.VaultID, "invite_id": c.InviteID,
		"role": c.Role, "secret": c.Secret, "trust_anchor": c.TrustAnchor, "inviter_sign_pub": c.InviterSignPub,
	}
}

// InviteJoin is the join request {"v":1,"vault_id","invite_id","secret","commit"}.
type InviteJoin struct {
	VaultID  string
	InviteID string
	Secret   string
	Commit   string
}

// JSONValue returns the wire object.
func (j InviteJoin) JSONValue() any {
	return map[string]any{"v": int64(1), "vault_id": j.VaultID, "invite_id": j.InviteID, "secret": j.Secret, "commit": j.Commit}
}

// InviteReveal is {"v":1,"vault_id","invite_id","commit","device","nonce_j","label"}.
type InviteReveal struct {
	VaultID  string
	InviteID string
	Commit   string
	Device   DeviceRecord
	NonceJ   string
	Label    string
}

// InviteOffer is the inviter-signed offer.
type InviteOffer struct {
	VaultID    string
	InviteID   string
	Initiator  string
	NonceI     string
	Commit     string
	Attempt    int64
	Invitation Invitation
	Checkpoint Checkpoint
	TS         int64
	Sig        string
}

// JSONValue returns the wire object ("sig" omitted when empty).
func (o InviteOffer) JSONValue() any {
	m := map[string]any{
		"v": int64(1), "vault_id": o.VaultID, "invite_id": o.InviteID, "initiator": o.Initiator, "nonce_i": o.NonceI,
		"commit": o.Commit, "attempt": o.Attempt, "invitation": o.Invitation.JSONValue(), "checkpoint": o.Checkpoint.JSONValue(), "ts": o.TS,
	}
	if o.Sig != "" {
		m["sig"] = o.Sig
	}
	return m
}

// InviteAccept is the invite_accept document.
type InviteAccept struct {
	VaultID          string
	InviteID         string
	Author           string
	TranscriptHash   string
	JoinerRecordHash string
	TS               int64
	Sig              string
}

// JSONValue returns the wire object ("sig" omitted when empty).
func (a InviteAccept) JSONValue() any {
	m := map[string]any{
		"v": int64(1), "vault_id": a.VaultID, "invite_id": a.InviteID, "author": a.Author,
		"transcript_hash": a.TranscriptHash, "joiner_record_hash": a.JoinerRecordHash, "ts": a.TS,
	}
	if a.Sig != "" {
		m["sig"] = a.Sig
	}
	return m
}

// InviteCancel is the cancellation document; JoinerRecordHash is set exactly for scope join.
type InviteCancel struct {
	VaultID          string
	InviteID         string
	Scope            string
	JoinerRecordHash string
	Author           string
	TS               int64
	Sig              string
}

// JSONValue returns the wire object ("sig" omitted when empty).
func (c InviteCancel) JSONValue() any {
	m := map[string]any{"v": int64(1), "vault_id": c.VaultID, "invite_id": c.InviteID, "scope": c.Scope, "author": c.Author, "ts": c.TS}
	if c.JoinerRecordHash != "" {
		m["joiner_record_hash"] = c.JoinerRecordHash
	}
	if c.Sig != "" {
		m["sig"] = c.Sig
	}
	return m
}

// ---------------------------------------------------------------------------
// Hashes

// InviteSecretHash returns b64(sha256(secret bytes)).
func InviteSecretHash(secret string) (string, error) {
	if _, err := asB64(secret, "secret", inviteSecretBytes); err != nil {
		return "", err
	}
	raw, _ := B64Decode(secret)
	return SHA256B64(raw), nil
}

// InviteJoinerRecordHash returns b64(sha256(cjson(device record))).
func InviteJoinerRecordHash(device any) (string, error) {
	d, err := parseDeviceAs(device, "device")
	if err != nil {
		return "", err
	}
	body, err := CJSON(d)
	if err != nil {
		return "", err
	}
	return SHA256B64(body), nil
}

// InviteCommitInput is the committed content of a join.
type InviteCommitInput struct {
	VaultID  string
	InviteID string
	Device   any // DeviceRecord or object
	NonceJ   string
	Label    string
}

// InviteCommit returns b64(sha256(cjson({ctx:"akv1/invite-commit", vault_id, invite_id, device, nonce_j, label}))).
func InviteCommit(in InviteCommitInput) (string, error) {
	if _, err := asID(in.VaultID, "vault_id"); err != nil {
		return "", err
	}
	if _, err := asID(in.InviteID, "invite_id"); err != nil {
		return "", err
	}
	d, err := parseInviteeDevice(in.Device, "device")
	if err != nil {
		return "", err
	}
	if _, err := asB64(in.NonceJ, "nonce_j", sasNonceBytes); err != nil {
		return "", err
	}
	if _, err := asPrintableASCII(in.Label, "label", 0, MaxDeviceLabelBytes); err != nil {
		return "", err
	}
	body, err := CJSON(map[string]any{"ctx": InviteCommitContext, "vault_id": in.VaultID, "invite_id": in.InviteID, "device": d, "nonce_j": in.NonceJ, "label": in.Label})
	if err != nil {
		return "", err
	}
	return SHA256B64(body), nil
}

// parseInviteeDevice accepts a human device whose role an invitation may carry.
func parseInviteeDevice(v any, what string) (DeviceRecord, error) {
	d, err := parseDeviceAs(v, what)
	if err != nil {
		return DeviceRecord{}, err
	}
	if d.Kind != KindHuman {
		return DeviceRecord{}, badRequest("%s must be a human device", what)
	}
	if d.Role == RoleOwner {
		return DeviceRecord{}, badRequest("%s role must be editor or reader", what)
	}
	return d, nil
}

// embeddedErr maps an embedded document's unsupported_version to bad_request.
func embeddedErr(err error, what string) error {
	if CodeOf(err) == CodeUnsupportedVersion {
		return badRequest("%s does not parse", what)
	}
	return err
}

// ---------------------------------------------------------------------------
// Invitation

// ParseInvitation structurally validates an untrusted invitation.
func ParseInvitation(v any) (Invitation, error) { return parseInvitationAs(v, "invitation") }

func parseInvitationAs(v any, what string) (Invitation, error) {
	obj, err := asObject(v, what)
	if err != nil {
		return Invitation{}, err
	}
	if err := checkVersion(obj, what); err != nil {
		return Invitation{}, err
	}
	if err := exactKeys(obj, invitationKeys, what); err != nil {
		return Invitation{}, err
	}
	var d Invitation
	if d.IAT, err = asUint(obj["iat"], what+".iat"); err != nil {
		return Invitation{}, err
	}
	if d.Exp, err = asUint(obj["exp"], what+".exp"); err != nil {
		return Invitation{}, err
	}
	if d.Exp <= d.IAT || d.Exp-d.IAT > InviteMaxLifetimeMs {
		return Invitation{}, badRequest("%s.exp must be after iat and at most 72 hours later", what)
	}
	if d.VaultID, err = asID(obj["vault_id"], what+".vault_id"); err != nil {
		return Invitation{}, err
	}
	if d.InviteID, err = asID(obj["invite_id"], what+".invite_id"); err != nil {
		return Invitation{}, err
	}
	if d.Role, err = asEnum(obj["role"], inviteRoles, what+".role"); err != nil {
		return Invitation{}, err
	}
	if d.Inviter, err = asID(obj["inviter"], what+".inviter"); err != nil {
		return Invitation{}, err
	}
	if d.SecretHash, err = asB64(obj["secret_hash"], what+".secret_hash", 32); err != nil {
		return Invitation{}, err
	}
	if d.Sig, err = asB64(obj["sig"], what+".sig", 64); err != nil {
		return Invitation{}, err
	}
	return d, nil
}

// SignInvitation signs d with the inviter's Ed25519 seed and parses the result.
func SignInvitation(d Invitation, seed []byte) (Invitation, error) {
	d.Sig = ""
	sig, err := SignDetached(ContextInvite, d, seed)
	if err != nil {
		return Invitation{}, err
	}
	d.Sig = sig
	return ParseInvitation(d)
}

// inviteOwnerDevice returns a current human owner device of state (never the
// recovery key) or forbidden.
func inviteOwnerDevice(state MembershipState, deviceID, what string) (DeviceRecord, error) {
	d, ok := state.FindDevice(deviceID)
	if !ok || d.Kind != KindHuman || d.Role != RoleOwner || deviceID == state.RecoveryAuthor {
		return DeviceRecord{}, newErr(CodeForbidden, "%s is not a current human owner device", what)
	}
	return d, nil
}

// VerifyInvitation verifies an invitation against the verified state of its
// vault, in order: shape; vault_id (bad_request); a shared vault (forbidden);
// inviter a current human owner device (forbidden); signature
// (invalid_signature); when now is set, iat at most 60 s ahead (bad_request)
// and now < exp (forbidden).
func VerifyInvitation(v any, state MembershipState, now *int64) (Invitation, error) {
	d, err := ParseInvitation(v)
	if err != nil {
		return Invitation{}, err
	}
	if d.VaultID != state.VaultID {
		return Invitation{}, badRequest("invitation belongs to another vault")
	}
	if state.VaultKind != VaultShared {
		return Invitation{}, newErr(CodeForbidden, "invitations exist only in shared vaults")
	}
	inviter, err := inviteOwnerDevice(state, d.Inviter, "invitation inviter")
	if err != nil {
		return Invitation{}, err
	}
	if err := VerifyObject(ContextInvite, d, inviter.SignPub); err != nil {
		return Invitation{}, err
	}
	if now != nil {
		if err := checkInvitationTime(d, *now); err != nil {
			return Invitation{}, err
		}
	}
	return d, nil
}

func checkInvitationTime(d Invitation, now int64) error {
	if d.IAT > now+InviteSkewMs {
		return badRequest("invitation is issued in the future")
	}
	if now >= d.Exp {
		return newErr(CodeForbidden, "invitation has expired")
	}
	return nil
}

// ---------------------------------------------------------------------------
// Invite code

func parseInviteCodeObject(obj map[string]any) (InviteCode, error) {
	const what = "invite code"
	if err := exactKeys(obj, inviteCodeKeys, what); err != nil {
		return InviteCode{}, err
	}
	if err := checkCodeHeader(obj, InviteCodeContext); err != nil {
		return InviteCode{}, err
	}
	var c InviteCode
	var err error
	origin, ok := obj["vault_origin"].(string)
	if !ok || ValidateVaultOrigin(origin) != nil {
		return InviteCode{}, badRequest("%s.vault_origin is not a canonical origin", what)
	}
	c.VaultOrigin = origin
	if c.VaultID, err = asID(obj["vault_id"], what+".vault_id"); err != nil {
		return InviteCode{}, err
	}
	if c.InviteID, err = asID(obj["invite_id"], what+".invite_id"); err != nil {
		return InviteCode{}, err
	}
	if c.Role, err = asEnum(obj["role"], inviteRoles, what+".role"); err != nil {
		return InviteCode{}, err
	}
	if c.Secret, err = asB64(obj["secret"], what+".secret", inviteSecretBytes); err != nil {
		return InviteCode{}, err
	}
	if c.TrustAnchor, err = asB64(obj["trust_anchor"], what+".trust_anchor", KeyBytes); err != nil {
		return InviteCode{}, err
	}
	if c.InviterSignPub, err = asB64(obj["inviter_sign_pub"], what+".inviter_sign_pub", KeyBytes); err != nil {
		return InviteCode{}, err
	}
	return c, nil
}

// EncodeInviteCode applies the ParseInviteCode checks and returns the code.
func EncodeInviteCode(c InviteCode) (string, error) {
	return encodeEnrollCode(InviteCodePrefix, c, func(obj map[string]any) error {
		_, err := parseInviteCodeObject(obj)
		return err
	})
}

// ParseInviteCode parses an aki1- code with the §3.8 rules (every failure
// bad_request except the code's own v). When vaultOrigin is not empty, a code
// for another origin is bad_request; a client MUST pass its configured origin.
func ParseInviteCode(code, vaultOrigin string) (InviteCode, error) {
	obj, err := decodeEnrollCode(code, InviteCodePrefix, inviteCodeKeys, InviteCodeContext)
	if err != nil {
		return InviteCode{}, err
	}
	c, err := parseInviteCodeObject(obj)
	if err != nil {
		return InviteCode{}, err
	}
	if vaultOrigin != "" && c.VaultOrigin != vaultOrigin {
		return InviteCode{}, badRequest("invite code is for another vault origin")
	}
	return c, nil
}

// ---------------------------------------------------------------------------
// Join and reveal

// ParseInviteJoin validates a join request. A device record, nonce or label
// in it is refused: the join carries only the commitment.
func ParseInviteJoin(v any) (InviteJoin, error) {
	const what = "invite join"
	obj, err := asObject(v, what)
	if err != nil {
		return InviteJoin{}, err
	}
	if err := checkVersion(obj, what); err != nil {
		return InviteJoin{}, err
	}
	if err := exactKeys(obj, inviteJoinKeys, what); err != nil {
		return InviteJoin{}, err
	}
	var j InviteJoin
	if j.VaultID, err = asID(obj["vault_id"], what+".vault_id"); err != nil {
		return InviteJoin{}, err
	}
	if j.InviteID, err = asID(obj["invite_id"], what+".invite_id"); err != nil {
		return InviteJoin{}, err
	}
	if j.Secret, err = asB64(obj["secret"], what+".secret", inviteSecretBytes); err != nil {
		return InviteJoin{}, err
	}
	if j.Commit, err = asB64(obj["commit"], what+".commit", 32); err != nil {
		return InviteJoin{}, err
	}
	return j, nil
}

// ParseInviteReveal validates a reveal.
func ParseInviteReveal(v any) (InviteReveal, error) {
	const what = "invite reveal"
	obj, err := asObject(v, what)
	if err != nil {
		return InviteReveal{}, err
	}
	if err := checkVersion(obj, what); err != nil {
		return InviteReveal{}, err
	}
	if err := exactKeys(obj, inviteRevealKeys, what); err != nil {
		return InviteReveal{}, err
	}
	var r InviteReveal
	if r.VaultID, err = asID(obj["vault_id"], what+".vault_id"); err != nil {
		return InviteReveal{}, err
	}
	if r.InviteID, err = asID(obj["invite_id"], what+".invite_id"); err != nil {
		return InviteReveal{}, err
	}
	if r.Commit, err = asB64(obj["commit"], what+".commit", 32); err != nil {
		return InviteReveal{}, err
	}
	if r.Device, err = parseInviteeDevice(obj["device"], what+".device"); err != nil {
		return InviteReveal{}, err
	}
	if r.NonceJ, err = asB64(obj["nonce_j"], what+".nonce_j", sasNonceBytes); err != nil {
		return InviteReveal{}, err
	}
	if r.Label, err = asPrintableASCII(obj["label"], what+".label", 0, MaxDeviceLabelBytes); err != nil {
		return InviteReveal{}, err
	}
	return r, nil
}

// InviteJoinView is what the owner device knows of a join before the reveal;
// the Worker attests Account and DeviceID.
type InviteJoinView struct {
	VaultID  string
	InviteID string
	Commit   string
	Account  string
	DeviceID string
}

// VerifyInviteReveal is the owner device's check before it shows any digit,
// in order: shape; vault_id and invite_id of the join (bad_request); the
// reveal names the join's commit and hashes to it (forbidden); the device is
// the join's device and account with the invited role (forbidden); the device
// is neither current nor removed and the account not a member (forbidden).
func VerifyInviteReveal(v any, join InviteJoinView, role string, state MembershipState) (InviteReveal, error) {
	r, err := ParseInviteReveal(v)
	if err != nil {
		return InviteReveal{}, err
	}
	if r.VaultID != join.VaultID || r.InviteID != join.InviteID {
		return InviteReveal{}, badRequest("reveal belongs to another invitation")
	}
	if r.Commit != join.Commit {
		return InviteReveal{}, newErr(CodeForbidden, "reveal names another commit")
	}
	got, err := InviteCommit(InviteCommitInput{VaultID: r.VaultID, InviteID: r.InviteID, Device: r.Device, NonceJ: r.NonceJ, Label: r.Label})
	if err != nil {
		return InviteReveal{}, err
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(join.Commit)) != 1 {
		return InviteReveal{}, newErr(CodeForbidden, "reveal does not match its commit")
	}
	if r.Device.DeviceID != join.DeviceID || r.Device.Account != join.Account {
		return InviteReveal{}, newErr(CodeForbidden, "reveal device is not the joining device")
	}
	if r.Device.Role != role {
		return InviteReveal{}, newErr(CodeForbidden, "reveal device role is not the invited role")
	}
	if _, ok := state.FindDevice(r.Device.DeviceID); ok || contains(state.RemovedDeviceIDs, r.Device.DeviceID) {
		return InviteReveal{}, newErr(CodeForbidden, "joining device is a current or removed device of the vault")
	}
	for _, m := range state.Members {
		if m.Account == r.Device.Account {
			return InviteReveal{}, newErr(CodeForbidden, "joining account is already a member")
		}
	}
	return r, nil
}

// ---------------------------------------------------------------------------
// Offer

// ParseInviteOffer structurally validates an untrusted offer.
func ParseInviteOffer(v any) (InviteOffer, error) {
	const what = "invite offer"
	obj, err := asObject(v, what)
	if err != nil {
		return InviteOffer{}, err
	}
	if err := checkVersion(obj, what); err != nil {
		return InviteOffer{}, err
	}
	if err := exactKeys(obj, inviteOfferKeys, what); err != nil {
		return InviteOffer{}, err
	}
	var o InviteOffer
	if o.VaultID, err = asID(obj["vault_id"], what+".vault_id"); err != nil {
		return InviteOffer{}, err
	}
	if o.InviteID, err = asID(obj["invite_id"], what+".invite_id"); err != nil {
		return InviteOffer{}, err
	}
	if o.Invitation, err = parseInvitationAs(obj["invitation"], what+".invitation"); err != nil {
		return InviteOffer{}, embeddedErr(err, what+".invitation")
	}
	if o.Checkpoint, err = ParseCheckpoint(obj["checkpoint"]); err != nil {
		return InviteOffer{}, embeddedErr(err, what+".checkpoint")
	}
	if o.Invitation.VaultID != o.VaultID || o.Invitation.InviteID != o.InviteID {
		return InviteOffer{}, badRequest("%s.invitation is another invitation", what)
	}
	if o.Checkpoint.VaultID != o.VaultID {
		return InviteOffer{}, badRequest("%s.checkpoint names another vault", what)
	}
	if o.Initiator, err = asID(obj["initiator"], what+".initiator"); err != nil {
		return InviteOffer{}, err
	}
	if o.NonceI, err = asB64(obj["nonce_i"], what+".nonce_i", sasNonceBytes); err != nil {
		return InviteOffer{}, err
	}
	if o.Commit, err = asB64(obj["commit"], what+".commit", 32); err != nil {
		return InviteOffer{}, err
	}
	if o.Attempt, err = asInt(obj["attempt"], what+".attempt", 1, InviteMaxOfferAttempts); err != nil {
		return InviteOffer{}, err
	}
	if o.TS, err = asUint(obj["ts"], what+".ts"); err != nil {
		return InviteOffer{}, err
	}
	if o.Sig, err = asB64(obj["sig"], what+".sig", 64); err != nil {
		return InviteOffer{}, err
	}
	return o, nil
}

// SignInviteOffer signs o with the inviter's seed and parses the result.
func SignInviteOffer(o InviteOffer, seed []byte) (InviteOffer, error) {
	o.Sig = ""
	sig, err := SignDetached(ContextInviteOffer, o, seed)
	if err != nil {
		return InviteOffer{}, err
	}
	o.Sig = sig
	return ParseInviteOffer(o)
}

// VerifyInviteOfferOptions configures VerifyInviteOffer.
type VerifyInviteOfferOptions struct {
	Code     InviteCode // the parsed aki1- code the joiner holds
	Commit   string     // the joiner's own commit
	Now      int64      // the joiner's clock (unix ms)
	Revealed bool       // true once the joiner revealed for this commit
}

// VerifyInviteOffer is the joiner's check before it reveals, in order: shape;
// a revealed commit takes no further offer (forbidden); vault_id and
// invite_id of the code (bad_request); initiator = kid(inviter_sign_pub)
// (forbidden); offer signature (invalid_signature); commit is its own
// (forbidden); the embedded invitation names initiator (forbidden), its
// signature (invalid_signature), secret_hash and role match the code
// (forbidden), iat not ahead (bad_request), now < exp (forbidden); offer ts in
// [iat, exp) (bad_request); the checkpoint's author is initiator (forbidden)
// and its signature (invalid_signature).
func VerifyInviteOffer(v any, opts VerifyInviteOfferOptions) (InviteOffer, error) {
	o, err := ParseInviteOffer(v)
	if err != nil {
		return InviteOffer{}, err
	}
	if opts.Revealed {
		return InviteOffer{}, newErr(CodeForbidden, "this commit was already revealed; start a new join")
	}
	code := opts.Code
	if o.VaultID != code.VaultID || o.InviteID != code.InviteID {
		return InviteOffer{}, badRequest("offer belongs to another invitation")
	}
	inviterID, err := DeviceIDFromSignPubB64(code.InviterSignPub)
	if err != nil {
		return InviteOffer{}, err
	}
	if o.Initiator != inviterID {
		return InviteOffer{}, newErr(CodeForbidden, "offer is not from the inviter")
	}
	if err := VerifyObject(ContextInviteOffer, o, code.InviterSignPub); err != nil {
		return InviteOffer{}, err
	}
	if o.Commit != opts.Commit {
		return InviteOffer{}, newErr(CodeForbidden, "offer answers another commit")
	}
	inv := o.Invitation
	if inv.Inviter != o.Initiator {
		return InviteOffer{}, newErr(CodeForbidden, "invitation is not from the inviter")
	}
	if err := VerifyObject(ContextInvite, inv, code.InviterSignPub); err != nil {
		return InviteOffer{}, err
	}
	want, err := InviteSecretHash(code.Secret)
	if err != nil {
		return InviteOffer{}, err
	}
	if inv.SecretHash != want {
		return InviteOffer{}, newErr(CodeForbidden, "invitation does not match the invite secret")
	}
	if inv.Role != code.Role {
		return InviteOffer{}, newErr(CodeForbidden, "invitation role is not the code role")
	}
	if err := checkInvitationTime(inv, opts.Now); err != nil {
		return InviteOffer{}, err
	}
	if o.TS < inv.IAT || o.TS >= inv.Exp {
		return InviteOffer{}, badRequest("offer is outside the invitation lifetime")
	}
	if o.Checkpoint.Author != o.Initiator {
		return InviteOffer{}, newErr(CodeForbidden, "offer checkpoint is not from the inviter")
	}
	if err := VerifyObject(ContextCheckpoint, o.Checkpoint, code.InviterSignPub); err != nil {
		return InviteOffer{}, err
	}
	return o, nil
}

// ---------------------------------------------------------------------------
// invite_accept and cancellation

// ParseInviteAccept structurally validates an invite_accept.
func ParseInviteAccept(v any) (InviteAccept, error) {
	const what = "invite accept"
	obj, err := asObject(v, what)
	if err != nil {
		return InviteAccept{}, err
	}
	if err := checkVersion(obj, what); err != nil {
		return InviteAccept{}, err
	}
	if err := exactKeys(obj, inviteAcceptKeys, what); err != nil {
		return InviteAccept{}, err
	}
	var a InviteAccept
	if a.VaultID, err = asID(obj["vault_id"], what+".vault_id"); err != nil {
		return InviteAccept{}, err
	}
	if a.InviteID, err = asID(obj["invite_id"], what+".invite_id"); err != nil {
		return InviteAccept{}, err
	}
	if a.Author, err = asID(obj["author"], what+".author"); err != nil {
		return InviteAccept{}, err
	}
	if a.TranscriptHash, err = asB64(obj["transcript_hash"], what+".transcript_hash", 32); err != nil {
		return InviteAccept{}, err
	}
	if a.JoinerRecordHash, err = asB64(obj["joiner_record_hash"], what+".joiner_record_hash", 32); err != nil {
		return InviteAccept{}, err
	}
	if a.TS, err = asUint(obj["ts"], what+".ts"); err != nil {
		return InviteAccept{}, err
	}
	if a.Sig, err = asB64(obj["sig"], what+".sig", 64); err != nil {
		return InviteAccept{}, err
	}
	return a, nil
}

// SignInviteAccept signs a with the inviter's seed and parses the result.
func SignInviteAccept(a InviteAccept, seed []byte) (InviteAccept, error) {
	a.Sig = ""
	sig, err := SignDetached(ContextInviteAccept, a, seed)
	if err != nil {
		return InviteAccept{}, err
	}
	a.Sig = sig
	return ParseInviteAccept(a)
}

// VerifyInviteAccept is the joiner's check, in order: shape; vault_id and
// invite_id of the code (bad_request); author = kid(inviter_sign_pub)
// (forbidden); signature (invalid_signature); transcript_hash is its own SAS
// digest and joiner_record_hash its own device record (forbidden).
func VerifyInviteAccept(v any, code InviteCode, sas SASInput) (InviteAccept, error) {
	a, err := ParseInviteAccept(v)
	if err != nil {
		return InviteAccept{}, err
	}
	if a.VaultID != code.VaultID || a.InviteID != code.InviteID {
		return InviteAccept{}, badRequest("invite_accept belongs to another invitation")
	}
	inviterID, err := DeviceIDFromSignPubB64(code.InviterSignPub)
	if err != nil {
		return InviteAccept{}, err
	}
	if a.Author != inviterID {
		return InviteAccept{}, newErr(CodeForbidden, "invite_accept is not from the inviter")
	}
	if err := VerifyObject(ContextInviteAccept, a, code.InviterSignPub); err != nil {
		return InviteAccept{}, err
	}
	digest, err := SASDigest(sas)
	if err != nil {
		return InviteAccept{}, err
	}
	if a.TranscriptHash != digest {
		return InviteAccept{}, newErr(CodeForbidden, "invite_accept binds another SAS transcript")
	}
	rh, err := InviteJoinerRecordHash(sas.Joiner)
	if err != nil {
		return InviteAccept{}, err
	}
	if a.JoinerRecordHash != rh {
		return InviteAccept{}, newErr(CodeForbidden, "invite_accept binds another device record")
	}
	return a, nil
}

// ParseInviteCancel structurally validates a cancellation.
func ParseInviteCancel(v any) (InviteCancel, error) {
	const what = "invite cancel"
	obj, err := asObject(v, what)
	if err != nil {
		return InviteCancel{}, err
	}
	if err := checkVersion(obj, what); err != nil {
		return InviteCancel{}, err
	}
	if err := exactKeys(obj, inviteCancelKeys, what, "joiner_record_hash"); err != nil {
		return InviteCancel{}, err
	}
	var c InviteCancel
	if c.Scope, err = asEnum(obj["scope"], inviteCancelScopes, what+".scope"); err != nil {
		return InviteCancel{}, err
	}
	_, hasHash := obj["joiner_record_hash"]
	if hasHash != (c.Scope == InviteScopeJoin) {
		return InviteCancel{}, badRequest("%s.joiner_record_hash is required for scope join and refused otherwise", what)
	}
	if c.VaultID, err = asID(obj["vault_id"], what+".vault_id"); err != nil {
		return InviteCancel{}, err
	}
	if c.InviteID, err = asID(obj["invite_id"], what+".invite_id"); err != nil {
		return InviteCancel{}, err
	}
	if c.Author, err = asID(obj["author"], what+".author"); err != nil {
		return InviteCancel{}, err
	}
	if c.TS, err = asUint(obj["ts"], what+".ts"); err != nil {
		return InviteCancel{}, err
	}
	if c.Sig, err = asB64(obj["sig"], what+".sig", 64); err != nil {
		return InviteCancel{}, err
	}
	if hasHash {
		if c.JoinerRecordHash, err = asB64(obj["joiner_record_hash"], what+".joiner_record_hash", 32); err != nil {
			return InviteCancel{}, err
		}
	}
	return c, nil
}

// SignInviteCancel signs c with an owner device seed and parses the result.
func SignInviteCancel(c InviteCancel, seed []byte) (InviteCancel, error) {
	c.Sig = ""
	sig, err := SignDetached(ContextInviteCancel, c, seed)
	if err != nil {
		return InviteCancel{}, err
	}
	c.Sig = sig
	return ParseInviteCancel(c)
}

// VerifyInviteCancel verifies a cancellation against the verified state:
// shape; vault_id (bad_request); author a current human owner device
// (forbidden); signature (invalid_signature).
func VerifyInviteCancel(v any, state MembershipState) (InviteCancel, error) {
	c, err := ParseInviteCancel(v)
	if err != nil {
		return InviteCancel{}, err
	}
	if c.VaultID != state.VaultID {
		return InviteCancel{}, badRequest("cancellation belongs to another vault")
	}
	author, err := inviteOwnerDevice(state, c.Author, "cancellation author")
	if err != nil {
		return InviteCancel{}, err
	}
	if err := VerifyObject(ContextInviteCancel, c, author.SignPub); err != nil {
		return InviteCancel{}, err
	}
	return c, nil
}

// ---------------------------------------------------------------------------
// Inviter device: attempts and wrong SAS entries

// Approval statuses and event types of InviteApprovalStep.
const (
	InviteApprovalOpen      = "open"
	InviteApprovalAccepted  = "accepted"
	InviteApprovalCancelled = "cancelled"

	InviteEventJoin    = "join"
	InviteEventOffer   = "offer"
	InviteEventSAS     = "sas"
	InviteEventAbandon = "abandon"
)

// InviteApprovalState is the local, never-synced state the inviter device
// keeps per invitation. Live is the commit of the one live offer ("" if none).
type InviteApprovalState struct {
	Attempts     int64
	WrongEntries int64
	Live         string
	Status       string
}

// InitialInviteApproval is the state of a new invitation.
var InitialInviteApproval = InviteApprovalState{Status: InviteApprovalOpen}

// InviteApprovalEvent is one input to InviteApprovalStep.
type InviteApprovalEvent struct {
	Type   string
	Commit string
	Match  bool
}

// InviteApprovalAction is the result of a step: Action is none, offer (with
// Attempt), accept or cancel (with Scope).
type InviteApprovalAction struct {
	Action  string
	Attempt int64
	Scope   string
}

// InviteApprovalStep is one step of the inviter device's approval state
// (spec §3.15). A join changes nothing. An offer needs an open invitation
// (forbidden), no live offer (conflict) and an unspent attempt (forbidden
// past a). A sas or abandon names the live commit (forbidden otherwise). A
// match accepts; a mismatch cancels the join, and the third mismatch cancels
// the invitation. An abandoned offer keeps its attempt spent.
func InviteApprovalStep(s InviteApprovalState, e InviteApprovalEvent) (InviteApprovalState, InviteApprovalAction, error) {
	none := InviteApprovalAction{Action: "none"}
	switch e.Type {
	case InviteEventJoin:
		return s, none, nil
	case InviteEventOffer:
		if s.Status != InviteApprovalOpen {
			return s, InviteApprovalAction{}, newErr(CodeForbidden, "invitation is closed")
		}
		if s.Live != "" {
			return s, InviteApprovalAction{}, newErr(CodeConflict, "an offer is already live for this invitation")
		}
		if s.Attempts >= InviteMaxOfferAttempts {
			return s, InviteApprovalAction{}, newErr(CodeForbidden, "every offer attempt of this invitation is spent")
		}
		if _, err := asB64(e.Commit, "commit", 32); err != nil {
			return s, InviteApprovalAction{}, err
		}
		s.Attempts++
		s.Live = e.Commit
		return s, InviteApprovalAction{Action: "offer", Attempt: s.Attempts}, nil
	case InviteEventSAS, InviteEventAbandon:
		if s.Status != InviteApprovalOpen || s.Live == "" || s.Live != e.Commit {
			return s, InviteApprovalAction{}, newErr(CodeForbidden, "no live offer for this commit")
		}
		s.Live = ""
		if e.Type == InviteEventAbandon {
			return s, none, nil
		}
		if e.Match {
			s.Status = InviteApprovalAccepted
			return s, InviteApprovalAction{Action: "accept"}, nil
		}
		s.WrongEntries++
		if s.WrongEntries >= InviteMaxWrongSAS {
			s.Status = InviteApprovalCancelled
			return s, InviteApprovalAction{Action: "cancel", Scope: InviteScopeInvitation}, nil
		}
		return s, InviteApprovalAction{Action: "cancel", Scope: InviteScopeJoin}, nil
	}
	return s, InviteApprovalAction{}, badRequest("unknown approval event")
}

// ---------------------------------------------------------------------------
// Derived state (readers)

// DeriveInvitationStatus derives an invitation's state from verified
// documents: accepted once the chain holds the member_add; else cancelled by
// a cancellation of scope invitation; else expired when now >= exp; else
// joined while any join is live; else pending. Join-scoped cancellations and
// further joins never end the invitation.
func DeriveInvitationStatus(inv Invitation, now, liveJoins int64, cancellations []InviteCancel, memberAdded bool) string {
	if memberAdded {
		return "accepted"
	}
	for _, c := range cancellations {
		if c.VaultID == inv.VaultID && c.InviteID == inv.InviteID && c.Scope == InviteScopeInvitation {
			return "cancelled"
		}
	}
	if now >= inv.Exp {
		return "expired"
	}
	if liveJoins > 0 {
		return "joined"
	}
	return "pending"
}

// ---------------------------------------------------------------------------
// Joiner, after the member_add

// VerifyInviteMembership is the joiner's second stage, in order: the chain
// verifies from trust_anchor with the offer's checkpoint as witnessed
// (forbidden / rollback); a shared vault (forbidden); a member_add after the
// checkpoint carrying exactly its own device record byte for byte, its
// account and the invited role (forbidden when absent); authored by the
// offer's initiator, a current human owner device just before it (forbidden);
// the device still current at the head (forbidden). Returns the member_add seq.
func VerifyInviteMembership(events []any, code InviteCode, offer InviteOffer, device any) (int64, error) {
	d, err := parseInviteeDevice(device, "device")
	if err != nil {
		return 0, err
	}
	record, err := CJSON(d)
	if err != nil {
		return 0, err
	}
	opts := VerifyChainOptions{
		TrustedAnchor: code.TrustAnchor, VaultID: code.VaultID,
		Witnessed: &WitnessedMembership{VaultID: code.VaultID, MembershipSeq: offer.Checkpoint.MembershipSeq, MembershipHead: offer.Checkpoint.MembershipHead},
	}
	head, err := VerifyMembershipChain(events, opts)
	if err != nil {
		return 0, err
	}
	if head.VaultKind != VaultShared {
		return 0, newErr(CodeForbidden, "invitations exist only in shared vaults")
	}
	seq := int64(-1)
	for i := offer.Checkpoint.MembershipSeq + 1; i < int64(len(events)); i++ {
		ev, err := ParseMembershipEvent(events[i])
		if err != nil {
			return 0, err
		}
		if ev.Type != EventMemberAdd {
			continue
		}
		devices, _ := ev.Body["devices"].([]any)
		found := false
		for _, x := range devices {
			if b, err := CJSON(x); err == nil && string(b) == string(record) {
				found = true
			}
		}
		if !found {
			continue
		}
		if len(devices) != 1 || ev.Body["account"] != d.Account || ev.Body["role"] != offer.Invitation.Role {
			return 0, newErr(CodeForbidden, "member_add does not add exactly the revealed device with the invited role")
		}
		if ev.Author != offer.Initiator {
			return 0, newErr(CodeForbidden, "member_add is not from the inviter")
		}
		before, err := VerifyMembershipChain(events[:i], VerifyChainOptions{TrustedAnchor: code.TrustAnchor, VaultID: code.VaultID})
		if err != nil {
			return 0, err
		}
		if _, err := inviteOwnerDevice(before, ev.Author, "member_add author"); err != nil {
			return 0, err
		}
		seq = i
		break
	}
	if seq < 0 {
		return 0, newErr(CodeForbidden, "the chain does not add this device")
	}
	current := false
	for _, x := range head.Devices {
		if b, err := CJSON(x); err == nil && string(b) == string(record) {
			current = true
		}
	}
	if !current {
		return 0, newErr(CodeForbidden, "the invited device is no longer current")
	}
	return seq, nil
}
