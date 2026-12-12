package verify

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pqKeys returns the postQuantum section's key table from the shared parity vectors.
func pqKeys(t *testing.T) map[string]struct{ SpkiB64, P256SpkiB64, MlDsaSpkiB64 string } {
	t.Helper()
	var doc struct {
		PostQuantum struct {
			Keys []struct {
				ID, SpkiB64, P256SpkiB64, MlDsaSpkiB64 string
			}
		}
	}
	b := mustReadParityFile(t)
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string]struct{ SpkiB64, P256SpkiB64, MlDsaSpkiB64 string }{}
	for _, k := range doc.PostQuantum.Keys {
		out[k.ID] = struct{ SpkiB64, P256SpkiB64, MlDsaSpkiB64 string }{k.SpkiB64, k.P256SpkiB64, k.MlDsaSpkiB64}
	}
	if len(out) == 0 {
		t.Fatal("no postQuantum keys")
	}
	return out
}

// TestDualKeyLayout pins the ADR 032 key layout checks, which need no ML-DSA implementation.
func TestDualKeyLayout(t *testing.T) {
	keys := pqKeys(t)
	dual := keys["pq-alice-dual"]
	parts, ok := ParseDualPublicKey(dual.SpkiB64)
	if !ok {
		t.Fatal("vector dual key does not parse")
	}
	if base64.StdEncoding.EncodeToString(parts.P256SPKI) != dual.P256SpkiB64 ||
		base64.StdEncoding.EncodeToString(parts.MLDSA65SPKI) != dual.MlDsaSpkiB64 {
		t.Fatal("dual key components differ from the vector's reference copies")
	}
	for _, id := range []string{"pq-alice-dual-bad-p256-prefix", "pq-alice-dual-bad-mldsa-prefix", "pq-alice-dual-wrong-length", "pq-alice-es256", "pq-anchor-mldsa65"} {
		if IsDualPublicKey(keys[id].SpkiB64) {
			t.Errorf("%s parsed as a dual key", id)
		}
	}
	// Non-canonical spellings: base64url, unpadded, embedded newline.
	url := strings.NewReplacer("+", "-", "/", "_").Replace(dual.SpkiB64)
	for name, v := range map[string]string{
		"base64url": url,
		"unpadded":  strings.TrimRight(dual.SpkiB64, "="),
		"newline":   dual.SpkiB64[:40] + "\n" + dual.SpkiB64[40:],
	} {
		if v != dual.SpkiB64 && IsDualPublicKey(v) {
			t.Errorf("%s spelling accepted", name)
		}
	}
	// Uncompressed-point byte (offset 26) must be 0x04.
	raw, _ := base64.StdEncoding.DecodeString(dual.SpkiB64)
	raw[26] = 0x03
	if _, ok := ParseDualPublicKeyBytes(raw); ok {
		t.Error("compressed-point marker accepted")
	}
	// Off-curve point.
	raw, _ = base64.StdEncoding.DecodeString(dual.SpkiB64)
	raw[60] ^= 0x01
	if _, ok := ParseDualPublicKeyBytes(raw); ok {
		t.Error("off-curve P-256 point accepted")
	}
}

// TestExactSpkiRefusesDualKey: an ES256 import of a 2065-byte dual key must refuse the trailing
// ML-DSA bytes, or a trusted dual key would verify a plain ES256 witness by its P-256 half.
func TestExactSpkiRefusesDualKey(t *testing.T) {
	keys := pqKeys(t)
	raw, _ := base64.StdEncoding.DecodeString(keys["pq-alice-dual"].SpkiB64)
	if _, err := parseSpkiP256(raw); err == nil {
		t.Fatal("parseSpkiP256 accepted a dual key")
	}
	if _, err := parseSpkiP256(raw[:P256SPKILength]); err != nil {
		t.Fatalf("P-256 component refused: %v", err)
	}
	if _, err := parseSpkiP256(append(append([]byte{}, raw[:P256SPKILength]...), 0x00)); err == nil {
		t.Fatal("parseSpkiP256 accepted one trailing byte")
	}
}

// TestDualKeyIdentity: for counting, a dual key and its P-256 component alias; for the enrolled
// device list they are different keys.
func TestDualKeyIdentity(t *testing.T) {
	keys := pqKeys(t)
	dual, p256 := keys["pq-alice-dual"].SpkiB64, keys["pq-alice-dual-p256"].SpkiB64
	if SigningKeyAliasIdentity(dual) != SigningKeyAliasIdentity(p256) {
		t.Error("dual key and its P-256 component do not alias")
	}
	if SigningKeyAliasIdentity(dual) == SigningKeyAliasIdentity(keys["pq-bob-dual"].SpkiB64) {
		t.Error("two different dual keys alias")
	}
	if enrolledKeyIdentity(dual) == enrolledKeyIdentity(p256) {
		t.Error("enrolled identity aliases a dual key with its P-256 component")
	}
	// Self-certifying DID over all 2065 bytes.
	if got := SelfCertifyingDID(dual); got != "did:intyga:key:FCZ5ZrwCDxht0vSu865gDW1zzS7xP0x8tThNCLD3mCU" {
		t.Errorf("self-certifying DID %s", got)
	}
}

func TestDualSignatureMessage(t *testing.T) {
	m := DualSignatureMessage(`{"a":1}`)
	if string(m) != "INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65\x00{\"a\":1}" {
		t.Fatalf("message %q", m)
	}
}

// TestRequiredAlgorithmsPolicyRefusals covers the caller-policy refusals, which precede any anchor.
func TestRequiredAlgorithmsPolicyRefusals(t *testing.T) {
	var malformed AnchorPolicy
	if err := json.Unmarshal([]byte(`{"requiredAnchors":1,"trustedIssuers":["x"],"quorum":"N_OF_M","requiredAlgorithms":"ML-DSA-65"}`), &malformed); err != nil {
		t.Fatal(err)
	}
	r := VerifyAnchorQuorum(nil, strings.Repeat("0", 64), malformed, nil, nil, ExternalAnchorKeys{})
	if r.OK || r.Reason != "anchor policy requiredAlgorithms must be an array of algorithm names" {
		t.Errorf("malformed: %+v", r)
	}
	var mixed AnchorPolicy
	if err := json.Unmarshal([]byte(`{"requiredAnchors":1,"requiredAlgorithms":["ES256",3]}`), &mixed); err != nil {
		t.Fatal(err)
	}
	if r := VerifyAnchorQuorum(nil, "", mixed, nil, nil, ExternalAnchorKeys{}); r.Reason != "anchor policy requiredAlgorithms must be an array of algorithm names" {
		t.Errorf("mixed: %+v", r)
	}
	unknown := AnchorPolicy{RequiredAnchors: 1, RequiredAlgorithms: []string{"ES256", "SLH-DSA-SHA2-128s"}}
	if r := VerifyAnchorQuorum(nil, "", unknown, nil, nil, ExternalAnchorKeys{}); r.Reason != `anchor policy requires algorithm "SLH-DSA-SHA2-128s", which this verifier does not support` {
		t.Errorf("unknown: %+v", r)
	}
	// Case-sensitive registry.
	lower := AnchorPolicy{RequiredAnchors: 1, RequiredAlgorithms: []string{"ml-dsa-65"}}
	if r := VerifyAnchorQuorum(nil, "", lower, nil, nil, ExternalAnchorKeys{}); !strings.Contains(r.Reason, `"ml-dsa-65", which this verifier does not support`) {
		t.Errorf("lowercase: %+v", r)
	}
}

// TestRequirePostQuantumParse: present-but-not-true values are malformed, never dropped.
func TestRequirePostQuantumParse(t *testing.T) {
	for _, v := range []string{"false", "null", `"true"`, "1"} {
		var r ApprovalRequirement
		if err := json.Unmarshal([]byte(`{"requiredApprovals":1,"requirePostQuantum":`+v+`}`), &r); err != nil {
			t.Fatal(err)
		}
		if postQuantumStructureProblem(r, true) != PostQuantumMalformedReason {
			t.Errorf("%s not refused as malformed", v)
		}
	}
	var r ApprovalRequirement
	_ = json.Unmarshal([]byte(`{"requiredApprovals":1,"requirePostQuantum":true,"requireEnrolledDevice":false}`), &r)
	// 3e before 3f: the enrolled-device refusal wins.
	if signedFlagStructureProblem(r, true) != EnrolledDeviceMalformedReason {
		t.Error("step 3e did not precede step 3f")
	}
	if _, err := CanonicalOfflineIntentPayload("t", "a", "d", map[string]interface{}{}, RequesterIdentity{DID: "did:x:y"},
		ApprovalRequirement{RequiredApprovals: 1, RequirePostQuantum: true, SignerClass: "human"}, "n", "2026-01-01T00:00:00.000Z", "2026-01-01T00:10:00.000Z"); err == nil ||
		err.Error() != PostQuantumOrdinaryOnlyReason {
		t.Errorf("offline builder accepted requirePostQuantum: %v", err)
	}
	if _, err := CanonicalIntentPayload("t", "a", "d", map[string]interface{}{}, RequesterIdentity{DID: "did:x:y"},
		ApprovalRequirement{RequiredApprovals: 1, RequirePostQuantum: true, RequireHardwareKey: true, SignerClass: "human"}, "n", "2026-01-01T00:00:00.000Z"); err == nil ||
		err.Error() != PostQuantumWithHardwareReason {
		t.Errorf("builder accepted requirePostQuantum with a hardware key: %v", err)
	}
}

func mustReadParityFile(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("vectors", "verifier-parity-vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
