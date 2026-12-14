package akv1

import "testing"

func init() { vectorHandlers["issuer.json"] = checkIssuer }

type issuerKey struct {
	seed         []byte
	signPub, did string
}

func checkIssuer(t *testing.T, f *rec, n *counter) {
	aud, secret := f.str("aud"), f.str("bootstrap_secret")
	keys := map[string]issuerKey{}
	for _, k := range f.recs("keys") {
		key := issuerKey{seed: k.b64("sign_seed"), signPub: k.str("sign_pub"), did: k.str("did")}
		eqStr(t, k.path+".sign_pub", B64Encode(mustOK(SignPublicKey(key.seed))(t, k.path)), key.signPub)
		eqStr(t, k.path+".did", mustOK(DeviceIDFromSignPubB64(key.signPub))(t, k.path), key.did)
		keys[k.str("name")] = key
		k.done()
	}

	b := f.obj("bootstrap")
	signer := keys[b.str("signer")]
	doc := b.raw("doc")
	ts := b.obj("doc").i64("ts")
	signed := mustOK(SignIssuerBootstrap(signer.seed, secret, aud, ts))(t, "bootstrap")
	eqJSON(t, "bootstrap.doc", signed.JSONValue(), doc)
	_, did, err := VerifyIssuerBootstrap(doc, secret, aud, b.i64("now"))
	if err != nil {
		t.Errorf("bootstrap: %v", err)
	}
	eqStr(t, "bootstrap.did", did, b.str("did"))
	eqStr(t, "bootstrap.secret_hash", IssuerBootstrapSecretHash(secret), b.str("secret_hash"))
	b.done()
	n.add(1)

	for _, c := range f.recs("enrolments") {
		signer := keys[c.str("signer")]
		d := c.obj("doc")
		got := mustOK(SignIssuerEnroll(signer.seed, aud, d.str("sign_pub"), d.str("kind"), d.i64("iat"), d.i64("exp")))(t, c.path)
		eqJSON(t, c.path+".doc", got.JSONValue(), c.raw("doc"))
		parsed, did, err := ParseIssuerEnroll(c.raw("doc"), aud, c.i64("now"))
		if err == nil {
			err = VerifyIssuerSigned(parsed, signer.signPub)
		}
		if err != nil {
			t.Errorf("%s: %v", c.path, err)
		}
		eqStr(t, c.path+".did", did, c.str("did"))
		c.str("name")
		c.done()
		n.add(1)
	}

	for _, c := range f.recs("revocations") {
		signer := keys[c.str("signer")]
		d := c.obj("doc")
		got := mustOK(SignIssuerRevoke(signer.seed, aud, d.str("did"), d.i64("iat"), d.i64("exp")))(t, c.path)
		eqJSON(t, c.path+".doc", got.JSONValue(), c.raw("doc"))
		parsed, err := ParseIssuerRevoke(c.raw("doc"), aud, c.i64("now"))
		if err == nil {
			err = VerifyIssuerSigned(parsed, signer.signPub)
		}
		if err != nil {
			t.Errorf("%s: %v", c.path, err)
		}
		c.str("name")
		c.done()
		n.add(1)
	}

	for _, c := range f.recs("token_requests") {
		signer := keys[c.str("signer")]
		body := c.obj("body")
		var scope []string
		for _, s := range body.list("scope") {
			scope = append(scope, s.(string))
		}
		got := mustOK(SignVaultTokenRequest(signer.seed, aud, c.str("sid"), scope, body.i64("ts")))(t, c.path)
		eqJSON(t, c.path+".body", got.JSONValue(), c.raw("body"))
		parsed, did, err := ParseVaultTokenRequest(c.raw("body"), c.i64("now"))
		if err == nil {
			err = VerifyVaultTokenRequest(parsed, aud, c.str("sid"))
		}
		if err != nil {
			t.Errorf("%s: %v", c.path, err)
		}
		eqStr(t, c.path+".did", did, signer.did)
		c.str("name")
		c.done()
		n.add(1)
	}

	for _, c := range f.recs("list_requests") {
		signer := keys[c.str("signer")]
		got := mustOK(SignIssuerList(signer.seed, aud, c.obj("doc").i64("ts")))(t, c.path)
		eqJSON(t, c.path+".doc", got.JSONValue(), c.raw("doc"))
		_, did, err := VerifyIssuerList(c.raw("doc"), aud, c.i64("now"))
		if err != nil {
			t.Errorf("%s: %v", c.path, err)
		}
		eqStr(t, c.path+".did", did, c.str("did"))
		c.str("name")
		c.done()
		n.add(1)
	}

	for _, c := range f.recs("session_claims") {
		got := mustOK(IssuerSessionClaims(c.str("kind"), c.str("via")))(t, c.path)
		eqJSON(t, c.path+".claims", got, c.raw("claims"))
		c.str("name")
		c.done()
		n.add(1)
	}

	for _, c := range f.recs("jwk_thumbprints") {
		j := c.obj("jwk")
		eqStr(t, c.path+".kid", mustOK(P256JWKThumbprint(j.str("x"), j.str("y")))(t, c.path), c.str("kid"))
		j.done()
		c.done()
		n.add(1)
	}

	for _, c := range f.recs("bootstrap_invalid") {
		_, _, err := VerifyIssuerBootstrap(c.raw("doc"), c.str("secret"), aud, c.i64("now"))
		expectCode(t, c, err)
		c.str("name")
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("enroll_invalid") {
		d, _, err := ParseIssuerEnroll(c.raw("doc"), aud, c.i64("now"))
		if err == nil {
			err = VerifyIssuerSigned(d, c.str("signer_pub"))
		} else {
			c.str("signer_pub")
		}
		expectCode(t, c, err)
		c.str("name")
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("revoke_invalid") {
		d, err := ParseIssuerRevoke(c.raw("doc"), aud, c.i64("now"))
		if err == nil {
			err = VerifyIssuerSigned(d, c.str("signer_pub"))
		} else {
			c.str("signer_pub")
		}
		expectCode(t, c, err)
		c.str("name")
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("list_invalid") {
		_, _, err := VerifyIssuerList(c.raw("doc"), aud, c.i64("now"))
		expectCode(t, c, err)
		c.str("name")
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("session_claims_invalid") {
		_, err := IssuerSessionClaims(c.str("kind"), c.str("via"))
		expectCode(t, c, err)
		c.str("name")
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("token_request_invalid") {
		r, _, err := ParseVaultTokenRequest(c.raw("body"), c.i64("now"))
		if err == nil {
			err = VerifyVaultTokenRequest(r, aud, c.str("sid"))
		} else {
			c.str("sid")
		}
		expectCode(t, c, err)
		c.str("name")
		c.done()
		n.add(1)
	}
}
