package akv1

// Standalone issuer documents (spec §9.9, ADR 0008 D3). A self-hosted Worker in
// standalone mode mints its own vault tokens for device keys it has enrolled.
// Keys enter its registry only through these signed documents:
//
//	bootstrap: {"v":1,"type":"issuer_bootstrap","aud","sign_pub","ts","mac","sig"}
//	  input = utf8("akv1/issuer-bootstrap") || 0x0A || cjson(doc minus sig and mac)
//	  mac   = HMAC-SHA256(utf8(bootstrap secret), input)
//	  sig   = Ed25519(sign_pub's key, input)
//	enrol:  {"v":1,"type":"issuer_enroll","aud","by","sign_pub","kind","iat","exp","sig"}
//	revoke: {"v":1,"type":"issuer_revoke","aud","by","did","iat","exp","sig"}
//	list:   {"v":1,"type":"issuer_list","aud","sign_pub","ts","sig"}, signed by
//	  sign_pub's key under "akv1/issuer-list"
//	token request: {"sign_pub","scope","ts","sig"}, signed under
//	  "akv1/vault-token-request" over cjson({aud, scope, sid, sign_pub, ts})
//
// The check order mirrors the TypeScript reference so the first failing rule,
// and therefore the error code, is identical.

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
)

// Signing contexts of the standalone issuer documents.
const (
	ContextIssuerBootstrap   = "akv1/issuer-bootstrap"
	ContextIssuerEnroll      = "akv1/issuer-enroll"
	ContextIssuerRevoke      = "akv1/issuer-revoke"
	ContextIssuerList        = "akv1/issuer-list"
	ContextVaultTokenRequest = "akv1/vault-token-request"
)

// Issuer limits (spec §9.9).
const (
	IssuerClockSkewSeconds         = 60
	IssuerDocMaxLifetimeSeconds    = 600
	IssuerBootstrapSecretMinLength = 43
	maxIssuerAudLength             = 2048
)

// IssuerKeyKinds are the key kinds a standalone issuer enrols (closed set).
var IssuerKeyKinds = []string{"human", "machine"}

// IssuerKeyVias are the ways a key enters the registry (closed set).
var IssuerKeyVias = []string{"bootstrap", "enroll"}

// IssuerTokenScopes are the scopes a token request may ask for.
var IssuerTokenScopes = []string{"vault:read", "vault:write"}

var (
	issuerBootstrapKeys   = []string{"v", "type", "aud", "sign_pub", "ts", "mac", "sig"}
	issuerEnrollKeys      = []string{"v", "type", "aud", "by", "sign_pub", "kind", "iat", "exp", "sig"}
	issuerRevokeKeys      = []string{"v", "type", "aud", "by", "did", "iat", "exp", "sig"}
	vaultTokenRequestKeys = []string{"sign_pub", "scope", "ts", "sig"}
	issuerListKeys        = []string{"v", "type", "aud", "sign_pub", "ts", "sig"}
)

// IssuerBootstrap is a parsed bootstrap document.
type IssuerBootstrap struct {
	Aud, SignPub, Mac, Sig string
	TS                     int64
}

func (d IssuerBootstrap) unsigned() map[string]any {
	return map[string]any{"v": int64(1), "type": "issuer_bootstrap", "aud": d.Aud, "sign_pub": d.SignPub, "ts": d.TS}
}

// JSONValue returns the wire object.
func (d IssuerBootstrap) JSONValue() any {
	m := d.unsigned()
	m["mac"] = d.Mac
	m["sig"] = d.Sig
	return m
}

// IssuerSignedDoc is a parsed enrolment or revocation document. Target is the
// enrolled key (sign_pub) of an enrolment and the revoked device ID of a revocation.
type IssuerSignedDoc struct {
	Type, Aud, By, Target, Kind, Sig string
	IAT, Exp                         int64
}

func (d IssuerSignedDoc) unsigned() map[string]any {
	m := map[string]any{"v": int64(1), "type": d.Type, "aud": d.Aud, "by": d.By, "iat": d.IAT, "exp": d.Exp}
	if d.Type == "issuer_enroll" {
		m["sign_pub"] = d.Target
		m["kind"] = d.Kind
	} else {
		m["did"] = d.Target
	}
	return m
}

// JSONValue returns the wire object.
func (d IssuerSignedDoc) JSONValue() any {
	m := d.unsigned()
	m["sig"] = d.Sig
	return m
}

// VaultTokenRequest is a parsed token request body.
type VaultTokenRequest struct {
	SignPub string
	Scope   []string
	TS      int64
	Sig     string
}

// JSONValue returns the wire object.
func (r VaultTokenRequest) JSONValue() any {
	scope := make([]any, len(r.Scope))
	for i, s := range r.Scope {
		scope[i] = s
	}
	return map[string]any{"sign_pub": r.SignPub, "scope": scope, "ts": r.TS, "sig": r.Sig}
}

func issuerCheckAud(v any, expected, what string) (string, error) {
	aud, err := asString(v, what+".aud", maxIssuerAudLength, 1)
	if err != nil {
		return "", err
	}
	if aud != expected {
		return "", badRequest("%s.aud is not this deployment", what)
	}
	return aud, nil
}

func issuerCheckTS(ts, now int64, what string) error {
	d := now - ts
	if d > IssuerClockSkewSeconds || d < -IssuerClockSkewSeconds {
		return newErr(CodeUnauthorized, "%s.ts is outside the accepted window", what)
	}
	return nil
}

func issuerCheckWindow(iat, exp, now int64, what string) error {
	if exp <= iat || exp-iat > IssuerDocMaxLifetimeSeconds {
		return badRequest("%s validity must be 1..%d s", what, IssuerDocMaxLifetimeSeconds)
	}
	if now < iat-IssuerClockSkewSeconds || now >= exp {
		return newErr(CodeUnauthorized, "%s is not valid now", what)
	}
	return nil
}

func issuerKeyID(v any, what string) (string, string, error) {
	pub, err := asB64(v, what, KeyBytes)
	if err != nil {
		return "", "", err
	}
	did, err := DeviceIDFromSignPubB64(pub)
	return pub, did, err
}

// IssuerBootstrapInput returns the bytes sig and mac cover: the document minus sig and mac.
func IssuerBootstrapInput(doc any) ([]byte, error) {
	m, err := asObject(doc, "issuer_bootstrap")
	if err != nil {
		return nil, err
	}
	rest := make(map[string]any, len(m))
	for k, v := range m {
		if k != "mac" {
			rest[k] = v
		}
	}
	return SigningInput(ContextIssuerBootstrap, rest)
}

func issuerBootstrapMACBytes(secret string, doc any) ([]byte, error) {
	if len(secret) < IssuerBootstrapSecretMinLength {
		return nil, badRequest("bootstrap secret too short")
	}
	input, err := IssuerBootstrapInput(doc)
	if err != nil {
		return nil, err
	}
	h := hmac.New(sha256.New, []byte(secret))
	h.Write(input)
	return h.Sum(nil), nil
}

// IssuerBootstrapMAC returns b64(HMAC-SHA256(utf8(secret), input)).
func IssuerBootstrapMAC(secret string, doc any) (string, error) {
	mac, err := issuerBootstrapMACBytes(secret, doc)
	if err != nil {
		return "", err
	}
	return B64Encode(mac), nil
}

// IssuerBootstrapSecretHash returns b64(SHA-256(utf8("akv1/issuer-bootstrap-secret") || 0x0A || utf8(secret))).
func IssuerBootstrapSecretHash(secret string) string {
	return B64Encode(SHA256(concatBytes([]byte("akv1/issuer-bootstrap-secret\n"), []byte(secret))))
}

// SignIssuerBootstrap signs a bootstrap document for the key with Ed25519 seed.
func SignIssuerBootstrap(seed []byte, secret, aud string, ts int64) (IssuerBootstrap, error) {
	pub, err := SignPublicKey(seed)
	if err != nil {
		return IssuerBootstrap{}, err
	}
	d := IssuerBootstrap{Aud: aud, SignPub: B64Encode(pub), TS: ts}
	if d.Mac, err = IssuerBootstrapMAC(secret, d.unsigned()); err != nil {
		return IssuerBootstrap{}, err
	}
	if d.Sig, err = SignDetached(ContextIssuerBootstrap, d.unsigned(), seed); err != nil {
		return IssuerBootstrap{}, err
	}
	return d, nil
}

// ParseIssuerBootstrap runs the shape, version, type, audience and time checks.
func ParseIssuerBootstrap(v any, aud string, now int64) (IssuerBootstrap, error) {
	const what = "issuer_bootstrap"
	obj, err := asObject(v, what)
	if err != nil {
		return IssuerBootstrap{}, err
	}
	if err := exactKeys(obj, issuerBootstrapKeys, what); err != nil {
		return IssuerBootstrap{}, err
	}
	if err := checkVersion(obj, what); err != nil {
		return IssuerBootstrap{}, err
	}
	if obj["type"] != "issuer_bootstrap" {
		return IssuerBootstrap{}, badRequest("%s.type is wrong", what)
	}
	var d IssuerBootstrap
	if d.Aud, err = issuerCheckAud(obj["aud"], aud, what); err != nil {
		return IssuerBootstrap{}, err
	}
	if d.SignPub, err = asB64(obj["sign_pub"], what+".sign_pub", KeyBytes); err != nil {
		return IssuerBootstrap{}, err
	}
	if d.TS, err = asInt(obj["ts"], what+".ts", 0, MaxSafeInteger); err != nil {
		return IssuerBootstrap{}, err
	}
	if d.Mac, err = asB64(obj["mac"], what+".mac", 32); err != nil {
		return IssuerBootstrap{}, err
	}
	if d.Sig, err = asB64(obj["sig"], what+".sig", 64); err != nil {
		return IssuerBootstrap{}, err
	}
	if err := issuerCheckTS(d.TS, now, what); err != nil {
		return IssuerBootstrap{}, err
	}
	return d, nil
}

// VerifyIssuerBootstrap parses the document, then checks the MAC under secret
// (CodeUnauthorized) and the key's signature (CodeInvalidSignature). It returns
// the document and the key's device ID.
func VerifyIssuerBootstrap(v any, secret, aud string, now int64) (IssuerBootstrap, string, error) {
	d, err := ParseIssuerBootstrap(v, aud, now)
	if err != nil {
		return IssuerBootstrap{}, "", err
	}
	if len(secret) < IssuerBootstrapSecretMinLength {
		return IssuerBootstrap{}, "", newErr(CodeUnauthorized, "bootstrap secret not configured")
	}
	want, err := issuerBootstrapMACBytes(secret, d.unsigned())
	if err != nil {
		return IssuerBootstrap{}, "", err
	}
	got, _ := B64Decode(d.Mac)
	if subtle.ConstantTimeCompare(want, got) != 1 {
		return IssuerBootstrap{}, "", newErr(CodeUnauthorized, "bootstrap MAC does not verify")
	}
	pub, _ := B64Decode(d.SignPub)
	if !VerifyDetached(ContextIssuerBootstrap, d.unsigned(), d.Sig, pub) {
		return IssuerBootstrap{}, "", newErr(CodeInvalidSignature, "issuer_bootstrap: signature verification failed")
	}
	did, err := DeviceIDFromSignPub(pub)
	return d, did, err
}

func signIssuerDoc(seed []byte, d IssuerSignedDoc, context string) (IssuerSignedDoc, error) {
	pub, err := SignPublicKey(seed)
	if err != nil {
		return IssuerSignedDoc{}, err
	}
	d.By = Kid(pub)
	if d.Sig, err = SignDetached(context, d.unsigned(), seed); err != nil {
		return IssuerSignedDoc{}, err
	}
	return d, nil
}

// SignIssuerEnroll signs an enrolment document with the enrolling human key's seed.
func SignIssuerEnroll(seed []byte, aud, signPub, kind string, iat, exp int64) (IssuerSignedDoc, error) {
	return signIssuerDoc(seed, IssuerSignedDoc{Type: "issuer_enroll", Aud: aud, Target: signPub, Kind: kind, IAT: iat, Exp: exp}, ContextIssuerEnroll)
}

// SignIssuerRevoke signs a revocation document with the revoking human key's seed.
func SignIssuerRevoke(seed []byte, aud, did string, iat, exp int64) (IssuerSignedDoc, error) {
	return signIssuerDoc(seed, IssuerSignedDoc{Type: "issuer_revoke", Aud: aud, Target: did, IAT: iat, Exp: exp}, ContextIssuerRevoke)
}

// ParseIssuerEnroll runs the shape, version, type, audience, self-enrolment and
// window checks. It returns the document and the new key's device ID.
func ParseIssuerEnroll(v any, aud string, now int64) (IssuerSignedDoc, string, error) {
	const what = "issuer_enroll"
	obj, err := asObject(v, what)
	if err != nil {
		return IssuerSignedDoc{}, "", err
	}
	if err := exactKeys(obj, issuerEnrollKeys, what); err != nil {
		return IssuerSignedDoc{}, "", err
	}
	if err := checkVersion(obj, what); err != nil {
		return IssuerSignedDoc{}, "", err
	}
	if obj["type"] != "issuer_enroll" {
		return IssuerSignedDoc{}, "", badRequest("%s.type is wrong", what)
	}
	d := IssuerSignedDoc{Type: "issuer_enroll"}
	if d.Aud, err = issuerCheckAud(obj["aud"], aud, what); err != nil {
		return IssuerSignedDoc{}, "", err
	}
	if d.By, err = asID(obj["by"], what+".by"); err != nil {
		return IssuerSignedDoc{}, "", err
	}
	var did string
	if d.Target, did, err = issuerKeyID(obj["sign_pub"], what+".sign_pub"); err != nil {
		return IssuerSignedDoc{}, "", err
	}
	if d.Kind, err = asEnum(obj["kind"], IssuerKeyKinds, what+".kind"); err != nil {
		return IssuerSignedDoc{}, "", err
	}
	if d.IAT, err = asInt(obj["iat"], what+".iat", 0, MaxSafeInteger); err != nil {
		return IssuerSignedDoc{}, "", err
	}
	if d.Exp, err = asInt(obj["exp"], what+".exp", 0, MaxSafeInteger); err != nil {
		return IssuerSignedDoc{}, "", err
	}
	if d.Sig, err = asB64(obj["sig"], what+".sig", 64); err != nil {
		return IssuerSignedDoc{}, "", err
	}
	if did == d.By {
		return IssuerSignedDoc{}, "", badRequest("%s: a key cannot enrol itself", what)
	}
	if err := issuerCheckWindow(d.IAT, d.Exp, now, what); err != nil {
		return IssuerSignedDoc{}, "", err
	}
	return d, did, nil
}

// ParseIssuerRevoke runs the shape, version, type, audience and window checks.
func ParseIssuerRevoke(v any, aud string, now int64) (IssuerSignedDoc, error) {
	const what = "issuer_revoke"
	obj, err := asObject(v, what)
	if err != nil {
		return IssuerSignedDoc{}, err
	}
	if err := exactKeys(obj, issuerRevokeKeys, what); err != nil {
		return IssuerSignedDoc{}, err
	}
	if err := checkVersion(obj, what); err != nil {
		return IssuerSignedDoc{}, err
	}
	if obj["type"] != "issuer_revoke" {
		return IssuerSignedDoc{}, badRequest("%s.type is wrong", what)
	}
	d := IssuerSignedDoc{Type: "issuer_revoke"}
	if d.Aud, err = issuerCheckAud(obj["aud"], aud, what); err != nil {
		return IssuerSignedDoc{}, err
	}
	if d.By, err = asID(obj["by"], what+".by"); err != nil {
		return IssuerSignedDoc{}, err
	}
	if d.Target, err = asID(obj["did"], what+".did"); err != nil {
		return IssuerSignedDoc{}, err
	}
	if d.IAT, err = asInt(obj["iat"], what+".iat", 0, MaxSafeInteger); err != nil {
		return IssuerSignedDoc{}, err
	}
	if d.Exp, err = asInt(obj["exp"], what+".exp", 0, MaxSafeInteger); err != nil {
		return IssuerSignedDoc{}, err
	}
	if d.Sig, err = asB64(obj["sig"], what+".sig", 64); err != nil {
		return IssuerSignedDoc{}, err
	}
	if err := issuerCheckWindow(d.IAT, d.Exp, now, what); err != nil {
		return IssuerSignedDoc{}, err
	}
	return d, nil
}

// VerifyIssuerSigned verifies an enrolment or revocation by signerPub (b64), the
// enrolled human key the caller looked up by `by`: kid(signerPub) must equal By
// (CodeBadRequest), then the signature (CodeInvalidSignature).
func VerifyIssuerSigned(d IssuerSignedDoc, signerPub string) error {
	pub, err := B64DecodeLength(signerPub, KeyBytes, "signer sign_pub")
	if err != nil {
		return err
	}
	if Kid(pub) != d.By {
		return badRequest("signer is not the key named by `by`")
	}
	context := ContextIssuerRevoke
	if d.Type == "issuer_enroll" {
		context = ContextIssuerEnroll
	}
	if !VerifyDetached(context, d.unsigned(), d.Sig, pub) {
		return newErr(CodeInvalidSignature, "%s: signature verification failed", d.Type)
	}
	return nil
}

func vaultTokenRequestSigned(r VaultTokenRequest, aud, sid string) map[string]any {
	scope := make([]any, len(r.Scope))
	for i, s := range r.Scope {
		scope[i] = s
	}
	return map[string]any{"aud": aud, "scope": scope, "sid": sid, "sign_pub": r.SignPub, "ts": r.TS}
}

// SignVaultTokenRequest signs a token request with the device key's seed.
func SignVaultTokenRequest(seed []byte, aud, sid string, scope []string, ts int64) (VaultTokenRequest, error) {
	pub, err := SignPublicKey(seed)
	if err != nil {
		return VaultTokenRequest{}, err
	}
	r := VaultTokenRequest{SignPub: B64Encode(pub), Scope: append([]string(nil), scope...), TS: ts}
	if r.Sig, err = SignDetached(ContextVaultTokenRequest, vaultTokenRequestSigned(r, aud, sid), seed); err != nil {
		return VaultTokenRequest{}, err
	}
	return r, nil
}

// ParseVaultTokenRequest runs the shape and time checks; it returns the body and the key's device ID.
func ParseVaultTokenRequest(v any, now int64) (VaultTokenRequest, string, error) {
	const what = "vault_token_request"
	obj, err := asObject(v, what)
	if err != nil {
		return VaultTokenRequest{}, "", err
	}
	if err := exactKeys(obj, vaultTokenRequestKeys, what); err != nil {
		return VaultTokenRequest{}, "", err
	}
	var r VaultTokenRequest
	var did string
	if r.SignPub, did, err = issuerKeyID(obj["sign_pub"], what+".sign_pub"); err != nil {
		return VaultTokenRequest{}, "", err
	}
	raw, ok := obj["scope"].([]any)
	if !ok || len(raw) == 0 || len(raw) > len(IssuerTokenScopes) {
		return VaultTokenRequest{}, "", badRequest("%s.scope must be a non-empty array", what)
	}
	seen := map[string]bool{}
	for _, s := range raw {
		sc, err := asEnum(s, IssuerTokenScopes, what+".scope[]")
		if err != nil {
			return VaultTokenRequest{}, "", err
		}
		if seen[sc] {
			return VaultTokenRequest{}, "", badRequest("%s.scope contains duplicates", what)
		}
		seen[sc] = true
		r.Scope = append(r.Scope, sc)
	}
	if r.TS, err = asInt(obj["ts"], what+".ts", 0, MaxSafeInteger); err != nil {
		return VaultTokenRequest{}, "", err
	}
	if r.Sig, err = asB64(obj["sig"], what+".sig", 64); err != nil {
		return VaultTokenRequest{}, "", err
	}
	if err := issuerCheckTS(r.TS, now, what); err != nil {
		return VaultTokenRequest{}, "", err
	}
	return r, did, nil
}

// VerifyVaultTokenRequest verifies a parsed token request's signature for enrolment sid.
func VerifyVaultTokenRequest(r VaultTokenRequest, aud, sid string) error {
	pub, err := B64Decode(r.SignPub)
	if err != nil || !VerifyDetached(ContextVaultTokenRequest, vaultTokenRequestSigned(r, aud, sid), r.Sig, pub) {
		return newErr(CodeInvalidSignature, "vault_token_request: signature verification failed")
	}
	return nil
}

// P256JWKThumbprint returns the RFC 7638 thumbprint of a P-256 public JWK,
// b64(SHA-256(cjson({crv,kty,x,y}))), the standalone issuer key's kid.
func P256JWKThumbprint(x, y string) (string, error) {
	b, err := CJSON(map[string]any{"crv": "P-256", "kty": "EC", "x": x, "y": y})
	if err != nil {
		return "", err
	}
	return SHA256B64(b), nil
}

// IssuerList is a parsed key-list request.
type IssuerList struct {
	Aud, SignPub, Sig string
	TS                int64
}

func (d IssuerList) unsigned() map[string]any {
	return map[string]any{"v": 1, "type": "issuer_list", "aud": d.Aud, "sign_pub": d.SignPub, "ts": d.TS}
}

// JSONValue returns the wire form of the document.
func (d IssuerList) JSONValue() any {
	m := d.unsigned()
	m["sig"] = d.Sig
	return m
}

// SignIssuerList signs a key-list request with an enrolled human key's seed.
func SignIssuerList(seed []byte, aud string, ts int64) (IssuerList, error) {
	pub, err := SignPublicKey(seed)
	if err != nil {
		return IssuerList{}, err
	}
	d := IssuerList{Aud: aud, SignPub: B64Encode(pub), TS: ts}
	if d.Sig, err = SignDetached(ContextIssuerList, d.unsigned(), seed); err != nil {
		return IssuerList{}, err
	}
	return d, nil
}

// VerifyIssuerList runs the shape, version, type, audience and time checks, then
// the signature by sign_pub (CodeInvalidSignature). It returns the document and
// the signer's device ID.
func VerifyIssuerList(v any, aud string, now int64) (IssuerList, string, error) {
	const what = "issuer_list"
	obj, err := asObject(v, what)
	if err != nil {
		return IssuerList{}, "", err
	}
	if err := exactKeys(obj, issuerListKeys, what); err != nil {
		return IssuerList{}, "", err
	}
	if err := checkVersion(obj, what); err != nil {
		return IssuerList{}, "", err
	}
	if obj["type"] != "issuer_list" {
		return IssuerList{}, "", badRequest("%s.type is wrong", what)
	}
	var d IssuerList
	var did string
	if d.Aud, err = issuerCheckAud(obj["aud"], aud, what); err != nil {
		return IssuerList{}, "", err
	}
	if d.SignPub, did, err = issuerKeyID(obj["sign_pub"], what+".sign_pub"); err != nil {
		return IssuerList{}, "", err
	}
	if d.TS, err = asInt(obj["ts"], what+".ts", 0, MaxSafeInteger); err != nil {
		return IssuerList{}, "", err
	}
	if d.Sig, err = asB64(obj["sig"], what+".sig", 64); err != nil {
		return IssuerList{}, "", err
	}
	if err := issuerCheckTS(d.TS, now, what); err != nil {
		return IssuerList{}, "", err
	}
	pub, _ := B64Decode(d.SignPub)
	if !VerifyDetached(ContextIssuerList, d.unsigned(), d.Sig, pub) {
		return IssuerList{}, "", newErr(CodeInvalidSignature, "%s: signature verification failed", what)
	}
	return d, did, nil
}

// IssuerSessionClaims returns the session claims of a token minted for a key of
// kind that entered the registry by via (spec §9.9): a human key gets owner_key
// with recovery_identity true only for the bootstrap-enrolled key; a machine key
// gets machine and no flag. A machine bootstrap key does not exist (CodeBadRequest).
func IssuerSessionClaims(kind, via string) (map[string]any, error) {
	if _, err := asEnum(kind, IssuerKeyKinds, "kind"); err != nil {
		return nil, err
	}
	if _, err := asEnum(via, IssuerKeyVias, "via"); err != nil {
		return nil, err
	}
	if kind == "human" {
		return map[string]any{"session_kind": "owner_key", "recovery_identity": via == "bootstrap"}, nil
	}
	if via == "bootstrap" {
		return nil, badRequest("a bootstrap key is always human")
	}
	return map[string]any{"session_kind": "machine"}, nil
}
