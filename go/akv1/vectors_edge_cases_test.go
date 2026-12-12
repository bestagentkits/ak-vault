package akv1

import (
	"crypto/ed25519"
	"path/filepath"
	"strconv"
	"testing"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

func checkEdgeCases(t *testing.T, f *rec, n *counter) {
	for _, c := range f.recs("recovery_key_display_valid") {
		eqStr(t, c.path, B64Encode(mustOK(DecodeRecoveryKey(c.str("input")))(t, c.path)), c.str("rk"))
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("recovery_key_display_invalid") {
		_, err := DecodeRecoveryKey(c.str("display"))
		expectCode(t, c, err)
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("x25519_public_key_invalid") {
		_, err := KxPublicKey(c.b64("secret"))
		expectCode(t, c, err)
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("x25519_shared_invalid") {
		_, err := X25519Shared(c.b64("secret"), c.b64("public_key"))
		expectCode(t, c, err)
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("unwrap_from_device_invalid") {
		_, err := UnwrapFromDevice(c.raw("wrap"), c.str("vault_id"), c.str("device_id"), c.b64("kx_secret"))
		expectCode(t, c, err)
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("wrap_to_device_invalid") {
		r := c.obj("recipient")
		_, err := WrapToDevice(WrapToDeviceArgs{
			VK: c.b64("vk"), VaultID: c.str("vault_id"), KeyEpoch: c.i64("key_epoch"),
			RecipientID: r.str("device_id"), RecipientKxPub: r.b64("kx_pub"),
			EphemeralSecret: c.b64("ephemeral_secret"), Nonce: c.b64("nonce"),
		})
		r.done()
		expectCode(t, c, err)
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("ed25519_valid") {
		if err := VerifyObject(c.str("context"), c.raw("object"), c.str("public_key")); err != nil {
			t.Errorf("%s: %v", c.path, err)
		}
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("ed25519_invalid") {
		expectCode(t, c, VerifyObject(c.str("context"), c.raw("object"), c.str("public_key")))
		c.done()
		n.add(1)
	}
	pw := f.obj("password_unicode")
	eqStr(t, pw.path+".unicode_version", PasswordUnicodeVersion, pw.str("unicode_version"))
	if got, want := Unicode15AssignedCount(), pw.i64("assigned_code_points"); got != want {
		t.Errorf("%s: %d assigned code points, want %d", pw.path, got, want)
	}
	for _, c := range pw.recs("valid") {
		if err := CheckPortablePassword(c.str("password"), "password"); err != nil {
			t.Errorf("%s: %v", c.path, err)
		}
		eqStr(t, c.path+" nfc", norm.NFC.String(c.str("password")), c.str("password_nfc"))
		c.done()
		n.add(1)
	}
	for _, c := range pw.recs("invalid") {
		password := c.str("password")
		if c.has("password_utf16_hex") {
			// A lone surrogate has no UTF-8 form; Go receives its WTF-8 bytes.
			password = string(wtf8FromUTF16Hex(t, c.path, c.str("password_utf16_hex")))
		}
		expectCode(t, c, CheckPortablePassword(password, "password"))
		c.done()
		n.add(1)
	}
	checkLegacyPasswordWraps(t, pw.obj("legacy_wrap_opens"))
	n.add(1)
	eq := pw.obj("equivalent")
	params := ArgonParams{T: eq.i64("t"), M: eq.i64("m"), P: eq.i64("p")}
	for _, k := range []string{"password_nfd", "password_nfc"} {
		kek := mustOK(DerivePasswordKEK(eq.str(k), eq.b64("salt"), params))(t, eq.path+"."+k)
		eqStr(t, eq.path+"."+k+" kek", B64Encode(kek), eq.str("kek"))
	}
	eq.done()
	pw.done()
	n.add(1)
}

// TestUnicode15TableMatchesStdlib cross-checks the generated table against the
// standard library's category tables when they are Unicode 15.0.0.
func TestUnicode15TableMatchesStdlib(t *testing.T) {
	if unicode.Version != PasswordUnicodeVersion {
		t.Skipf("standard library tables are Unicode %s", unicode.Version)
	}
	for r := rune(0); r <= unicode.MaxRune; r++ {
		std := unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z, unicode.C)
		if std != IsAssignedUnicode15(r) {
			t.Fatalf("U+%04X: stdlib assigned %v, table %v", r, std, !std)
		}
	}
	if !normalizesUnicode15() {
		t.Error("linked NFC tables predate Unicode 15.0")
	}
}

// TestStrictEd25519ClosesStdlibGaps documents why verifyEd25519Strict exists:
// crypto/ed25519 alone accepts the small-order and non-canonical public key
// vectors (signatures forged without any secret key). The strict wrapper
// must reject every invalid vector.
func TestStrictEd25519ClosesStdlibGaps(t *testing.T) {
	v := loadVectorJSON(t, filepath.Join(vectorsDir(t), "edge-cases.json"))
	stdlibAccepted := 0
	for _, raw := range v["ed25519_invalid"].([]any) {
		c := raw.(map[string]any)
		name := c["name"].(string)
		obj := c["object"].(map[string]any)
		msg, err := SigningInput(c["context"].(string), obj)
		if err != nil {
			t.Fatal(err)
		}
		pub, _ := B64Decode(c["public_key"].(string))
		sig, _ := B64Decode(obj["sig"].(string))
		if ed25519.Verify(ed25519.PublicKey(pub), msg, sig) {
			stdlibAccepted++
			t.Logf("crypto/ed25519 alone accepts %s", name)
		}
		if verifyEd25519Strict(pub, msg, sig) {
			t.Errorf("%s: strict verification accepted an invalid signature", name)
		}
	}
	if stdlibAccepted == 0 {
		t.Error("expected crypto/ed25519 to accept some lenient-only vectors; the strict checks would be untested")
	}
}

func TestCanonicalPointEncoding(t *testing.T) {
	cases := map[string]bool{
		"0100000000000000000000000000000000000000000000000000000000000000": true,  // identity
		"0100000000000000000000000000000000000000000000000000000000000080": false, // identity, negative zero
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": true,  // y = p-1
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff": false, // y = p-1, negative zero
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": false, // y = p
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f": false, // y = p+1
		"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff": false, // y = 2^255-1
		"0000000000000000000000000000000000000000000000000000000000000080": true,  // y = 0, x odd
	}
	for h, want := range cases {
		if got := canonicalPointEncoding(mustHex(h)); got != want {
			t.Errorf("%s: got %v want %v", h, got, want)
		}
	}
	// S must be strictly below L.
	if lessLE(ed25519L, ed25519L) || !lessLE(mustHex("ecd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010"), ed25519L) {
		t.Error("lessLE boundary is wrong")
	}
}

// checkLegacyPasswordWraps proves that a wrap and a recovery bundle sealed with
// a password CheckPortablePassword refuses still open, and that re-sealing with
// that password (what a client does after a rekey or a parameter upgrade)
// reproduces them exactly.
func checkLegacyPasswordWraps(t *testing.T, l *rec) {
	t.Helper()
	password := l.str("password")
	if CodeOf(CheckPortablePassword(password, "password")) != CodeBadRequest {
		t.Errorf("%s: CheckPortablePassword accepted the pre-pin password", l.path)
	}
	vaultID := l.str("vault_id")

	w := l.obj("wrap")
	vk, _ := mustOK3(UnwrapWithPassword(w.raw("wire"), vaultID, password))(t, w.path+" open")
	eqStr(t, w.path+" vk", B64Encode(vk), w.str("vk"))
	rewrap := mustOK(WrapWithPassword(WrapWithPasswordArgs{
		VK: w.b64("vk"), VaultID: vaultID, KeyEpoch: w.i64("key_epoch"), Password: password,
		Params: ArgonParams{T: w.i64("t"), M: w.i64("m"), P: w.i64("p")}, Salt: w.b64("salt"), Nonce: w.b64("nonce"),
	}))(t, w.path+" rewrap")
	eqJSON(t, w.path+" wire", rewrap.JSONValue(), w.raw("wire"))
	w.done()

	b := l.obj("bundle")
	opened := mustOK(OpenRecoveryBundle(OpenRecoveryBundleArgs{Bundle: b.raw("wire"), VaultID: vaultID, Password: password}))(t, b.path+" open")
	vkRec := b.obj("vk")
	vks := map[int64][]byte{}
	for k := range vkRec.m {
		e, err := strconv.ParseInt(k, 10, 64)
		if err != nil {
			t.Fatalf("%s: bad epoch key %q", vkRec.path, k)
		}
		vks[e] = vkRec.b64(k)
		eqStr(t, vkRec.path+"."+k, B64Encode(opened.VK[e]), vkRec.str(k))
	}
	if len(opened.VK) != len(vks) {
		t.Errorf("%s: opened %d epochs, want %d", b.path, len(opened.VK), len(vks))
	}
	vkRec.done()
	eqStr(t, b.path+" recovery_sign_pub", opened.RecoverySignPub, b.str("recovery_sign_pub"))
	nonces := b.obj("nonces")
	resealed := mustOK(SealRecoveryBundle(SealRecoveryBundleArgs{
		VaultID: vaultID, BundleSeq: b.i64("bundle_seq"), VK: vks, OwnerSignPub: b.str("owner_sign_pub"),
		RecoverySignSK: b.b64("recovery_sign_sk"), Checkpoint: mustOK(ParseCheckpoint(b.raw("checkpoint")))(t, b.path),
		Password: password, RK: b.b64("rk"), Params: ArgonParams{T: b.i64("t"), M: b.i64("m"), P: b.i64("p")},
		BundleKey: b.b64("bundle_key"), Salt: b.b64("salt"), NonceEnv: nonces.b64("env"), NoncePW: nonces.b64("pw"), NonceRK: nonces.b64("rk"),
	}))(t, b.path+" reseal")
	nonces.done()
	eqJSON(t, b.path+" wire", resealed, b.raw("wire"))
	b.done()
	l.done()
}

// TestCheckPortablePasswordRefusesInvalidUTF8 covers byte strings that JSON
// vectors cannot carry: stray continuation bytes, 0xff, truncated and overlong
// sequences, and a surrogate encoded as UTF-8.
func TestCheckPortablePasswordRefusesInvalidUTF8(t *testing.T) {
	for _, bad := range []string{"pass\xffword", "\xff", "pass\x80word", "pass\xe2\x82", "pass\xc0\xafword", "pass\xed\xa0\x80word", "pass\xf4\x90\x80\x80word"} {
		if err := CheckPortablePassword(bad, "password"); CodeOf(err) != CodeBadRequest {
			t.Errorf("%q: want bad_request, got %v", bad, err)
		}
	}
	if err := CheckPortablePassword("pass\U0001F600word", "password"); err != nil {
		t.Errorf("assigned emoji refused: %v", err)
	}
}

// TestSealKitBackupKeepsPrePinPassphrase proves that sealing a kit backup does
// not run CheckPortablePassword, so a client can re-seal with a passphrase the
// user chose before the Unicode 15.0 pin.
func TestSealKitBackupKeepsPrePinPassphrase(t *testing.T) {
	passphrase := "legacy backup \U0001FAE9 phrase"
	if CodeOf(CheckPortablePassword(passphrase, "backup passphrase")) != CodeBadRequest {
		t.Fatal("CheckPortablePassword accepted a Unicode 16.0 code point")
	}
	kit := KitBackupKit{VaultID: RandomID(), Account: "acct_test", VaultOrigin: "https://vault.example.test", RecoveryKey: B64Encode(GenerateRecoveryKey())}
	file := mustOK(SealKitBackup(KitBackupSealArgs{Kit: kit, RecoverySignPub: B64Encode(make([]byte, 32)), Passphrase: passphrase, Params: ArgonParams{T: 3, M: 65536, P: 1}}))(t, "seal")
	got := mustOK(OpenKitBackup(mustOK(KitBackupFileBytes(file))(t, "bytes"), passphrase, KitBackupExpected{Account: kit.Account}))(t, "open")
	if got != kit {
		t.Fatal("opened kit differs")
	}
}
