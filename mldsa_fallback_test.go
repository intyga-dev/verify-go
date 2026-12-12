//go:build !go1.27

package verify

import (
	"encoding/json"
	"strings"
	"testing"
)

// These run only on a toolchain without crypto/mldsa (Go < 1.27): ADR 032 decision 9 says such a
// build REFUSES dual witnesses, dual DEWP leaves and ML-DSA-65 anchors with a stated reason — never
// skips them, never counts them. The parity harness (pqFallback) additionally checks every postQuantum
// vector as an upper bound.

type pqFallbackDoc struct {
	PostQuantum struct {
		Keys      []parityKey
		Approvals paritySection
		Bundles   struct{ Cases []parityCase }
	}
}

func loadPQFallback(t *testing.T) (pqFallbackDoc, map[string]parityKey) {
	t.Helper()
	var d pqFallbackDoc
	if err := json.Unmarshal(mustReadParityFile(t), &d); err != nil {
		t.Fatal(err)
	}
	keys := map[string]parityKey{}
	for _, k := range d.PostQuantum.Keys {
		keys[k.ID] = k
	}
	return d, keys
}

func TestMLDSAUnsupportedBuild(t *testing.T) {
	if MLDSASupported() {
		t.Fatal("a pre-1.27 build must report ML-DSA as unsupported")
	}
	d, keys := loadPQFallback(t)
	var dualCase *parityCase
	for i, c := range d.PostQuantum.Approvals.Cases {
		if c.Name == "pq-require-pq-satisfied-by-dual" {
			dualCase = &d.PostQuantum.Approvals.Cases[i]
		}
	}
	if dualCase == nil {
		t.Fatal("vector pq-require-pq-satisfied-by-dual missing")
	}
	raw := mapMerge(d.PostQuantum.Approvals.Expected, dualCase.Expected)
	expected := Expected{
		Target: raw["target"].(string), Nonce: raw["nonce"].(string), ActionType: raw["actionType"].(string),
		Params:    raw["params"].(map[string]interface{}),
		Approvers: ApproverTrustAnchor{PublicKeys: []string{keys["pq-alice-dual"].SpkiB64}},
	}
	if tenant, ok := raw["tenantId"].(string); ok {
		expected.TenantID = &tenant
	}
	r := VerifyApprovalReceipt(dualCase.Receipt, expected, optTime(mapMerge(d.PostQuantum.Approvals.Options, dualCase.Options)))
	if r.OK || !strings.Contains(r.Reason, MLDSAUnsupportedReason) {
		t.Errorf("dual witness on a build without ML-DSA: ok=%v reason=%q", r.OK, r.Reason)
	}
	// The dual key is still recognised by layout, and still aliases its P-256 component.
	if !IsDualPublicKey(keys["pq-alice-dual"].SpkiB64) ||
		SigningKeyAliasIdentity(keys["pq-alice-dual"].SpkiB64) != SigningKeyAliasIdentity(keys["pq-alice-dual-p256"].SpkiB64) {
		t.Error("dual key layout/aliasing must not depend on ML-DSA support")
	}

	for _, c := range d.PostQuantum.Bundles.Cases {
		var b ProofBundle
		if err := json.Unmarshal(c.Bundle, &b); err != nil {
			t.Fatal(err)
		}
		o := BundleVerifyOptions{AnchorPolicy: c.Policy, ResolveAnchorKey: func(a SignedAnchor) string { return keys[a.KeyID].SpkiB64 }}
		o.TrustedRoot, _ = c.Options["trustedRoot"].(string)
		switch c.Name {
		case "pq-dewp-dual-leaf-embedded-key-verified":
			r := VerifyBundle(b, o)
			if r.Signature.Status != "not_checked" || r.Signature.Reason != MLDSAUnsupportedReason {
				t.Errorf("dual leaf: %+v", r.Signature)
			}
			if r.Properties.SignatureVerified || r.Properties.AnchorVerified {
				t.Errorf("dual leaf / ML-DSA-65 anchor counted without ML-DSA: %+v", r.Properties)
			}
		case "pq-anchor-required-algorithms-satisfied":
			r := VerifyBundle(b, o)
			if r.OK || r.Properties.AnchorVerified {
				t.Errorf("requiredAlgorithms ML-DSA-65 met without ML-DSA: %+v", r)
			}
		}
	}
	q := VerifyAnchorQuorum(nil, "", AnchorPolicy{RequiredAnchors: 1, RequiredAlgorithms: []string{MLDSA65}}, nil, nil, ExternalAnchorKeys{})
	if q.OK || q.Reason != `anchor policy requires algorithm "ML-DSA-65", which this verifier does not support` {
		t.Errorf("requiredAlgorithms ML-DSA-65: %+v", q)
	}
}
