package akv1

import (
	"strconv"
	"testing"
)

func resumeOptions(o *rec) ResumeChainOptions {
	var out ResumeChainOptions
	if o.has("trusted_anchor") {
		out.TrustedAnchor = o.str("trusted_anchor")
	}
	if o.has("vault_id") {
		out.VaultID = o.str("vault_id")
	}
	o.done()
	return out
}

// checkMembershipResume reproduces membership-resume.json: resuming from a
// verified prefix's resume point equals full replay of the whole chain.
func checkMembershipResume(t *testing.T, f *rec, n *counter) {
	chains := map[string][]any{}
	for _, c := range f.recs("chains") {
		chains[c.str("name")] = c.list("events")
		c.done()
	}
	points := map[string]any{}
	for _, p := range f.recs("resume_points") {
		events := chains[p.str("chain")]
		length := p.i64("length")
		if events == nil || length < 1 || length > int64(len(events)) {
			t.Fatalf("%s: unknown chain or length", p.path)
		}
		want := p.raw("resume_point")
		got := mustOK(VerifyMembershipChainForResume(events[:length], VerifyChainOptions{}))(t, p.path)
		eqJSON(t, p.path+" resume_point", got, want)
		state := mustOK(VerifyMembershipChain(events[:length], VerifyChainOptions{}))(t, p.path)
		eqJSON(t, p.path+" state", state, want.(map[string]any)["state"])
		points[p.str("name")] = want
		p.done()
		n.add(1)
	}
	pointAt := func(c *rec, chain string, length int64) (any, string) {
		pt, ok := points[chain+"@"+strconv.FormatInt(length, 10)]
		if !ok {
			t.Fatalf("%s: no resume point %s@%d", c.path, chain, length)
		}
		return pt, pt.(map[string]any)["state"].(map[string]any)["head"].(string)
	}
	for _, c := range f.recs("resumed") {
		chain := c.str("chain")
		from, to := c.i64("from_length"), c.i64("to_length")
		start, head := pointAt(c, chain, from)
		want, _ := pointAt(c, chain, to)
		got := mustOK(ResumeMembershipChain(start, head, chains[chain][from:to], ResumeChainOptions{}))(t, c.path)
		eqJSON(t, c.path+" resume_point", got, want)
		full := mustOK(VerifyMembershipChain(chains[chain][:to], VerifyChainOptions{}))(t, c.path)
		eqJSON(t, c.path+" full replay", full, want.(map[string]any)["state"])
		c.done()
		n.add(1)
	}
	for _, c := range f.recs("invalid") {
		chain := c.str("chain")
		from := c.i64("from_length")
		point, head := pointAt(c, chain, from)
		if c.has("resume_point") {
			point = c.raw("resume_point")
		}
		if c.has("head") {
			head = c.str("head")
		}
		events := c.list("events")
		o := c.obj("options")
		opts := resumeOptions(o)
		_, err := ResumeMembershipChain(point, head, events, opts)
		expectCode(t, c, err)
		if c.boolean("full_replay_agrees") {
			full := append(append([]any{}, chains[chain][:from]...), events...)
			_, err := VerifyMembershipChain(full, VerifyChainOptions{TrustedAnchor: opts.TrustedAnchor, VaultID: opts.VaultID})
			expectCode(t, c, err)
		}
		c.done()
		n.add(1)
	}
}
