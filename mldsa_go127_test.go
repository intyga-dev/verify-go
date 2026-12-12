//go:build go1.27

package verify

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"strings"
	"testing"
)

func newDualPair(t *testing.T) (*ecdsa.PrivateKey, *mldsa.PrivateKey, string) {
	t.Helper()
	ec, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ml, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	pub, err := EncodeDualPublicKey(&ec.PublicKey, ml.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return ec, ml, pub
}

func TestMLDSASupportedOnGo127(t *testing.T) {
	if !MLDSASupported() {
		t.Fatal("a Go 1.27 build must report ML-DSA support")
	}
}

// TestDualSignatureRoundTrip: both halves must verify; tampering either half, the payload, or using
// DER inside the layout refuses.
func TestDualSignatureRoundTrip(t *testing.T) {
	ec, ml, pub := newDualPair(t)
	payload := `{"nonce":"n","v":"1"}`
	sig, err := SignDual(payload, ec, ml)
	if err != nil {
		t.Fatal(err)
	}
	if !VerifyDualSignature(pub, payload, sig) {
		t.Fatal("fresh dual signature does not verify")
	}
	if VerifyDualSignature(pub, payload+" ", sig) {
		t.Error("verified over a different payload")
	}
	raw, _ := base64.StdEncoding.DecodeString(sig)
	for _, at := range []int{5, 64 + 100} {
		bad := append([]byte{}, raw...)
		bad[at] ^= 0x01
		if VerifyDualSignature(pub, payload, base64.StdEncoding.EncodeToString(bad)) {
			t.Errorf("tampered byte %d verified", at)
		}
	}
	// The ES256 half alone over the payload is not a dual signature, nor is a P-256 witness under the
	// dual key.
	if VerifyDualSignature(pub, payload, base64.StdEncoding.EncodeToString(raw[:64])) {
		t.Error("64-byte signature verified")
	}
	// A dual key never verifies a plain ES256 witness.
	label := "ES256"
	w := ApprovalWitness{SignerPublicKey: pub, Signature: base64.StdEncoding.EncodeToString(raw[:64]), SigAlg: &label}
	if verifyWitness(w, pub, ApprovalReceipt{CanonicalPayload: payload}, VerifyOptions{}) == "" {
		t.Error("ES256 half verified as an ES256 witness under the dual key")
	}
	dual := DualSigAlg
	w = ApprovalWitness{SignerPublicKey: pub, Signature: sig, SigAlg: &dual}
	if why := verifyWitness(w, pub, ApprovalReceipt{CanonicalPayload: payload}, VerifyOptions{}); why != "" {
		t.Errorf("dual witness refused: %s", why)
	}
	// Under the P-256 component as trust, the dual witness refuses.
	ecSPKI, _ := x509.MarshalPKIXPublicKey(&ec.PublicKey)
	if verifyWitness(w, base64.StdEncoding.EncodeToString(ecSPKI), ApprovalReceipt{CanonicalPayload: payload}, VerifyOptions{}) == "" {
		t.Error("dual witness verified under the P-256 component alone")
	}
	// Case-variant label: unrecognised, falls back to ES256, refused under the dual key.
	lower := strings.ToLower(DualSigAlg)
	w.SigAlg = &lower
	if verifyWitness(w, pub, ApprovalReceipt{CanonicalPayload: payload}, VerifyOptions{}) == "" {
		t.Error("case-variant label verified")
	}
}

// TestMLDSA65AnchorKeys: an ML-DSA-65 anchor verifies under its 1974-byte SPKI; an ML-DSA-44 key and
// a wrong-length signature refuse under the label.
func TestMLDSA65AnchorKeys(t *testing.T) {
	anchor := SignedAnchor{AnchorInput: AnchorInput{
		DailyRoot: strings.Repeat("ab", 32), Timestamp: "2026-12-07T00:00:00.000Z", Issuer: "https://a.example",
		Algorithm: MLDSA65, SeqStart: "1", SeqEnd: "2", ChainHash: strings.Repeat("cd", 32),
	}}
	ml, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	digest := anchorDigest(anchor.AnchorInput)
	sig, err := ml.Sign(nil, digest[:], crypto.Hash(0))
	if err != nil {
		t.Fatal(err)
	}
	anchor.Signature = base64.StdEncoding.EncodeToString(sig)
	spki, _ := x509.MarshalPKIXPublicKey(ml.PublicKey())
	if !VerifyAnchorSignature(anchor, base64.StdEncoding.EncodeToString(spki)) {
		t.Fatal("ML-DSA-65 anchor does not verify")
	}
	// Signed over the hex text instead of the raw digest: refused.
	hexSig, _ := ml.Sign(nil, []byte(AnchorDigestHex(anchor.AnchorInput)), crypto.Hash(0))
	hexAnchor := anchor
	hexAnchor.Signature = base64.StdEncoding.EncodeToString(hexSig)
	if VerifyAnchorSignature(hexAnchor, base64.StdEncoding.EncodeToString(spki)) {
		t.Error("anchor signed over the hex digest verified")
	}
	ml44, _ := mldsa.GenerateKey(mldsa.MLDSA44())
	sig44, _ := ml44.Sign(nil, digest[:], crypto.Hash(0))
	spki44, _ := x509.MarshalPKIXPublicKey(ml44.PublicKey())
	a44 := anchor
	a44.Signature = base64.StdEncoding.EncodeToString(sig44)
	if VerifyAnchorSignature(a44, base64.StdEncoding.EncodeToString(spki44)) {
		t.Error("ML-DSA-44 key verified under the ML-DSA-65 label")
	}
	// An ML-DSA-65 key with trailing bytes refuses.
	if VerifyAnchorSignature(anchor, base64.StdEncoding.EncodeToString(append(append([]byte{}, spki...), 0))) {
		t.Error("ML-DSA-65 SPKI with a trailing byte verified")
	}
	// Policy: requiredAlgorithms ML-DSA-65 is supported on this build.
	r := VerifyAnchorQuorum([]SignedAnchor{anchor}, anchor.DailyRoot,
		AnchorPolicy{RequiredAnchors: 1, TrustedIssuers: []string{"https://a.example"}, Quorum: "N_OF_M", RequiredAlgorithms: []string{MLDSA65, MLDSA65}},
		func(SignedAnchor) string { return base64.StdEncoding.EncodeToString(spki) }, nil, ExternalAnchorKeys{})
	if !r.OK {
		t.Errorf("ML-DSA-65 required algorithm unmet: %+v", r)
	}
	r = VerifyAnchorQuorum([]SignedAnchor{anchor}, anchor.DailyRoot,
		AnchorPolicy{RequiredAnchors: 1, TrustedIssuers: []string{"https://a.example"}, Quorum: "N_OF_M", RequiredAlgorithms: []string{"ES256", "Ed25519", "ES256"}},
		func(SignedAnchor) string { return base64.StdEncoding.EncodeToString(spki) }, nil, ExternalAnchorKeys{})
	if r.OK || r.Reason != "no counted anchor carries required algorithm(s) ES256, Ed25519" {
		t.Errorf("missing algorithms: %+v", r)
	}
	r = VerifyAnchorQuorum([]SignedAnchor{anchor}, anchor.DailyRoot,
		AnchorPolicy{RequiredAnchors: 2, TrustedIssuers: []string{"https://a.example"}, Quorum: "N_OF_M", RequiredAlgorithms: []string{"ES256"}},
		func(SignedAnchor) string { return base64.StdEncoding.EncodeToString(spki) }, nil, ExternalAnchorKeys{})
	if r.Reason != "anchor quorum not met (1/2)" {
		t.Errorf("quorum shortfall must take precedence: %+v", r)
	}
}

// TestMLDSAPKCS8Import records what the standard library imports: a seed-only RFC 9881 PKCS#8
// (`seed [0]`) parses; the seed+expanded ("both") and expanded-only forms are refused by
// x509.ParsePKCS8PrivateKey, so readers that must accept "both" parse it themselves (sdk-go does).
func TestMLDSAPKCS8Import(t *testing.T) {
	ml, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	der, err := x509.MarshalPKCS8PrivateKey(ml)
	if err != nil {
		t.Fatal(err)
	}
	if len(der) != 54 {
		t.Errorf("seed-only PKCS#8 is %d bytes, want 54", len(der))
	}
	parsed, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		t.Fatalf("seed-only PKCS#8 refused: %v", err)
	}
	if k, ok := parsed.(*mldsa.PrivateKey); !ok || !k.Equal(ml) {
		t.Fatal("seed-only PKCS#8 did not round-trip")
	}
	// "both": privateKey OCTET STRING holds SEQUENCE { OCTET STRING seed, OCTET STRING expanded }.
	inner, _ := asn1.Marshal(struct{ Seed, Expanded []byte }{ml.Bytes(), make([]byte, 4032)})
	full, err := asn1.Marshal(struct {
		Version    int
		Algo       pkix.AlgorithmIdentifier
		PrivateKey []byte
	}{0, pkix.AlgorithmIdentifier{Algorithm: asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}}, inner})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := x509.ParsePKCS8PrivateKey(full); err == nil {
		t.Log("note: x509.ParsePKCS8PrivateKey now accepts the seed+expanded form")
	} else if !strings.Contains(err.Error(), "both seed and expanded key are not supported") {
		t.Errorf("unexpected refusal of the seed+expanded form: %v", err)
	}
}
