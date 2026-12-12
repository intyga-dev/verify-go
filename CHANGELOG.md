# Changelog

All notable changes to `github.com/intyga-dev/verify-go` are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow [SemVer](https://semver.org/).

## [2.5.0]

- DIV 1.4.0 / DEWP 1.2.0 hybrid post-quantum witnesses (ADR 032, specification edition 1.5.0),
  pinned by the shared `postQuantum` section of `verifier-parity-vectors.json` and two new
  `intentPayloads` in `canonical-vectors.json`. Every existing receipt, leaf and vector verifies
  exactly as before.
  - `sigAlg` `ES256+ML-DSA-65` (DIV §4.4.2a): a 2065-byte dual key (P-256 SPKI ‖ ML-DSA-65 SPKI) and
    a 3373-byte signature (P1363 ECDSA ‖ pure ML-DSA-65 with an empty context), both halves over
    `"INTYGA-DUAL-SIG-V1:ES256+ML-DSA-65"` ‖ 0x00 ‖ payload and both required. The label is
    case-sensitive and verified as dual or refused, never retried as ES256. New: `DualSigAlg`,
    `DualSigTag`, `DualSignatureMessage`, `ParseDualPublicKey(Bytes)`, `IsDualPublicKey`,
    `EncodeDualPublicKey`, `VerifyDualSignature`, `SignDual`, `VerifyMLDSA65SPKI`,
    `MLDSASupported`, `MLDSAUnsupportedReason` and the length constants.
  - `ApprovalRequirement.RequirePostQuantum` (serialized only when true; ordinary intents only, never
    with a hardware requirement; DIV §5 step 3f after 3e and before the 3d floor) and
    `RequirementFloor.RequirePostQuantum`. Under it only a verified `ES256+ML-DSA-65` witness counts.
    Refusal texts `PostQuantumMalformedReason`, `PostQuantumOrdinaryOnlyReason`,
    `PostQuantumWithHardwareReason`.
  - Key identity (DIV §4.4.6): a trusted dual key never verifies a plain ES256 witness
    (`x509.ParsePKIXPublicKey` already refused trailing bytes); quorum and duplicate checks treat a
    dual key and its P-256 component as one key (`SigningKeyAliasIdentity`); enrolled-device
    matching stays exact.
  - DEWP: `ES256+ML-DSA-65` leaves verify from `signedPayload` under the embedded or a
    caller-trusted key; `ML-DSA-65` anchors (pure, empty context, raw 32-byte digest, exact
    1974-byte SPKI, 3309-byte signature); `AnchorPolicy.RequiredAlgorithms` (each listed algorithm
    needs at least one counted anchor; a malformed or unknown entry refuses).
- ML-DSA-65 comes from the standard library's `crypto/mldsa`, compiled in under a `go1.27` build
  constraint, so `go.mod` keeps `go 1.21`. A module built with an older toolchain refuses every dual
  witness, `ML-DSA-65` anchor and `ML-DSA-65` `RequiredAlgorithms` entry with
  `MLDSAUnsupportedReason`, and reports a dual DEWP leaf as `not_checked` — never skipped, never
  counted. Build with Go 1.27 or later to verify them.
- Compatibility: verifiers before 2.5.0 refuse dual witnesses and report dual DEWP leaves as
  `not_checked`, which fails `RequireSignatures`. Upgrade before relying on receipts or bundles that
  carry them.

## [2.4.1]

- Requires `golang.org/x/text` v0.22.0 (was v0.21.0). No change to this module's own code or
  behaviour.

## [2.4.0]

- Malformed witnesses are a refusal, never a silently non-verifying witness (audit A-04, 6 Nov 2026):
  a `null` element, an empty object or an empty `signature` in `signatures` refuses the whole
  artifact ("receipt carries a malformed witness…"; `delegation …` / `authority …`) from
  `VerifyApprovalReceipt`, `VerifyPlatformReceipt`, `VerifyDelegation` and `VerifyAgentAuthority`.
  A valid witness beside a null one used to verify.
- Pinned by the new shared `tenant-binding-vectors.json` cases (subsecond authority interval and
  containment, malformed and empty-signature witness beside a valid one).

## [2.3.0]

- DIV §4.3.2 "Enrolled approver devices" (targets DIV 1.3.0), pinned by the `enrolledDevice` section
  of the shared parity vectors and the new `intentPayloads` canonical vector:
  - `ApprovalRequirement.RequireEnrolledDevice` is serialized only when true, as the literal `true`.
    The offline, delegation and agent-authority builders refuse it, and every builder refuses it
    together with `RequireHardwareKey` or a non-empty `AllowedAaguids`. Parsing tells an absent field
    from a present `false`, `null` or other value, which every verifier refuses (DIV §5 step 3e).
  - `Expected.EnrolledDeviceKeys`: under the signed field, `VerifyApprovalReceipt` refuses a receipt
    without the list (nil or empty) and counts only an `ES256` witness whose trusted key is in it,
    compared by public key (SPKI and COSE spellings of one key match).
  - `RequirementFloor.RequireEnrolledDevice` (DIV §5 step 3d), and `RequirementFloor.UnmarshalJSON`,
    which refuses a floor whose boolean flag is present but not a boolean as malformed.
  - `VerifyDelegation` and `VerifyAgentAuthority` refuse any present `requireEnrolledDevice`.
  - Exported reason constants `EnrolledDevice*Reason`.

## [2.2.0]

- An explicit `null` `requester.credentialIssuerDid` in a receipt, or `null` signed
  `requirement.excludedSignerDids`, is refused as malformed with the reference's reasons instead of
  being read as absent (DIV §4.3.2). `RequesterIdentity` and `ApprovalRequirement` gained
  `UnmarshalJSON` to keep the distinction; the canonical builders refuse the same values. Pinned by
  `null-credential-issuer-refused-not-dropped` and `null-signed-excluded-signer-dids-refused-not-dropped`.
- WebAuthn assertion signatures are ASN.1 DER only, as in the reference: a raw r‖s (IEEE P1363)
  signature is refused ("WebAuthn signature does not verify against the trusted signer key") on the
  receipt path and in `VerifyWebAuthnWitness`. Bare-key ES256 witnesses still accept both encodings.
- `VerifyWebAuthnWitness(WebAuthnWitness, WebAuthnWitnessExpectation) VerifyResult`: the standalone
  §4.4.5 assertion check (mirrors `verifyWebAuthnWitness` in `@intyga/verify`), sharing the receipt
  verifiers' implementation. Fails closed on missing expectations or fields and never panics. Pinned
  by the shared `webauthnWitness` parity vectors (exact reasons).
- Refusal texts name Go's own API (`VerifyOptions{AllowExpired: true}`, `expected.Target`,
  `VerifyDelegation`, `ExpectedOrigin`, …); every other word matches the reference. The spellings are
  recorded in `packages/mcp-schemas/vectors/api-name-hints.json` (`go`), which the harness applies.
- `VerifyApprovalReceipt` and `VerifyPlatformReceipt` refuse an empty `Expected.Nonce` immediately
  before the nonce comparison ("expected.Nonce is required — it must be the challenge YOU issued (DIV
  §5 step 10)").

- Refusals now match the TypeScript reference in verdict, text and order (pinned by exact `reason`
  assertions in the shared parity vectors):
  - Identity extensions are checked after the quorum minimum and before the signer class, with
    separate texts for a malformed `credentialIssuerDid`, a malformed exclusion set and a repeated
    excluded DID ("signed requirement.excludedSignerDids must not contain duplicates").
  - The canonical builders refuse a malformed `credentialIssuerDid` or `excludedSignerDids`, as the
    reference does, instead of emitting bytes no other port reproduces.
  - Tenant binding is decided first, from the payload text, with the reference's texts; a v1 payload
    carrying `tenantId` now fails the byte comparison instead of an early check.
  - `VerifyApprovalReceipt` refuses an empty `Expected.Target` (DIV Target Isolation) and an unset
    trust anchor; the requester-DID check moved after expiry; agent `nbf`, irreversible/
    AUTO_APPROVED and delegated-chain checks run in the reference's order.
  - Candidate-key resolution, four-eyes, key-only, WebAuthn, platform, delegation and agent-authority
    texts are the reference's; the agent-authority and platform loops now report every per-witness
    failure; the requirement floor checks exclusion coverage first with the reference's text.
  - Window lengths are printed with JavaScript `toFixed(1)` rounding.

- A DID-mode resolver that throws (panics) while resolving an EXCLUDED identity's keys now refuses
  the verification instead of contributing no keys; returning no keys is unchanged.
- Requirement floors now refuse malformed `ExcludedSignerDIDs` as malformed.
- Approval requirements can bind `excludedSignerDids`, requester identities can bind a
  `credentialIssuerDid`, and relying-party floors enforce exclusion-set presence and coverage.
  Keys the DID-mode resolver returns for an excluded identity are pre-counted, so an eligible alias
  signing with one is refused as a shared key (DIV §4.4.6).
- `RequireExecutionConfirmed` now fails closed on any covered `COMMITMENT_ONLY` entry; ordinary
  inclusion verification remains compatible and reports the redaction.

## [2.1.0]

- **DEWP 1.1 §4.7 execution evidence.** `VerifyEvidenceBundle` reports `Execution` (options
  `EvidencePolicy`, `RequireExecutionConfirmed`, `ExecutionNow`, `EvidenceSkewSeconds`,
  `MaxEvidenceWindowSeconds`); `VerifyBundle` reports a single proof's check
  (`BundleVerifyOptions.EvidencePolicy`). `VerifyAuditSignatureWithEvidence` keeps evidence-source
  trust separate from approver trust; `VerifyAuditSignature` delegates to it. The approval verifier
  refuses the statement type.
- **DEWP 1.1 pre-publication review (October 2026), all within §4.7.** The statement has nine
  members: `sampledAt` (when the measurement was taken; the window is evaluated on it, and it must not
  be later than `observedAt`) and `sequence` (the source's gapless per-log counter, an integer 1..2^53−1;
  `418.0`, `418.5` and `"418"` are malformed). `ExecutionEvidencePolicy.TrustedSources` holds
  `TrustedSourceKey` values — a bare SPKI string or `{key, notBefore?, notAfter?}` — and a bounded key
  establishes trust only at the record's anchored time (earliest counting Rekor/TSA witness, §4.7.5),
  which both bundle verifiers now compute; `ExecutionEvaluationOptions.AnchoredTime` is the hook.
  Binding uses any Dispatch Record whose hash matches (an early record with another hash no longer
  unbinds; disagreeing records are `DispatchConflict`); the window is `min(evidenceDeadline, createdAt +
  MaxEvidenceWindowSeconds)` (default 24 h, `WindowCapped`), the default skew is 30 s; every Approval
  Record's nonce is reported (`not_reported`); a trusted, bound, late `contradicted` is
  `LateContradiction`; `Sources` reports per-source `First`/`Last`/`Gaps`/`Divergent`; each check
  carries `Source` and `Sequence`. `RequireExecutionConfirmed` also fails on a dispatch conflict, a gap
  or a divergence. `EvaluateExecutionEvidence` takes `ExecutionEvaluationOptions`;
  `CheckExecutionEvidenceLeaf` and `VerifyEvidenceSignature` take the anchored time.
- **§4.7 fail-closed pass (the security sweep of the reference, October 2026).** A record's anchored
  time comes only from the checkpoint its OWN inclusion proof names — the earliest counting Rekor/TSA
  witness over that root — and only when its seq lies within the range those anchors were held to
  (your `TrustedCheckpoints` record where it states one, else the bundle's first checkpoint for the
  root); the verifier never scans other checkpoints for one that "covers" the seq. A bundle that lists
  one root twice with differing `id`/`seqStart`/`seqEnd`/`entryCount`/`anchoredAt`/`chainHash`/
  `prevChainHash` fails (identical duplicates are tolerated). A `TrustedSourceKey` decoded from JSON
  with any member beside `key`/`notBefore`/`notAfter`, or with a bound that is present but not a
  string, is kept and marked malformed (`Malformed()`): its signature verifies, it establishes no
  trust, and the reason names the member or bound; an entry with no usable key is dropped. New §4.7.4
  finding `UntrustedContradiction` / `UntrustedContradicted`: a bound, in-window or late `contradicted` whose
  signature verified under a provisioned key that established no trust (never under an embedded
  key). `RequireExecutionConfirmed` now also fails on any late or untrusted contradiction.
  `VerifyAuditSignatureWithEvidence` takes the record's anchored time (nil when none) and both bundle
  verifiers run it after the anchor quorum, so `Signatures.Checks` and `Execution.Checks` agree on a
  bounded key; `VerifyBundle` reports its signature and properties on anchor divergence too. A
  negative `EvidenceSkewSeconds` / `MaxEvidenceWindowSeconds` falls back to the default.
- Keep bound, late contradictions signed by caller-provisioned keys as untrusted-contradiction
  findings when key trust is not established. Requiring confirmed execution rejects them even
  alongside a trusted confirmation; execution status and trust are unchanged.

## [2.0.0]

- Bind delegation verification to the independently expected requester; a workload cannot reuse
  another workload's otherwise valid delegation.

- **Breaking: tenant-bound DIV v2 receipts.** All five payload kinds bind an independently
  supplied, nonempty tenant identifier. A tenant expectation refuses v1; omitting it permits
  historical v1 verification only. Upgrade before the gateway begins issuing v2 receipts.
- Reconstruct v2 signing bytes without a JSON parse/serialize round trip. Shared vectors pin
  fractional parameters, requester mismatches, legacy-kind refusal and tenant-bound authority chains.
- Count quorum by distinct public-key value as well as identity, including equivalent supported
  key encodings. Delegated-agent receipt digests use UTF-16 witness ordering in every port.
- **Go import migration:** use `github.com/intyga-dev/verify-go/v2`. `Expected.TenantID` is
  `*string`: nil omits the expectation, while a pointer to an empty string is refused.
- Enforce `Expected.RequesterDID` when supplied.

## [1.2.0]

- No code change. The matched set moves together (`pnpm test:versions`); this release carries the
  DIV §5a offline-approval layer in every SDK (`docs/OFFLINE-APPROVAL-SDK.md`).

## [1.1.0]

- No code change. The matched set moves together (`pnpm test:versions`); this release carries the
  new `@intyga/sdk` CLI options and the `require-approval` Action update.

## [1.0.0]

- Verify profile-carried WebAuthn audit signatures with caller-trusted signer keys, origin and RP ID.
  Report explicit per-event signature status and key trust; add strict signature acceptance for
  single and bulk evidence. Audit signature checks do not replace full approval-receipt verification.

- **DIV/DEWP 1.0 pre-release correction (2026-09-27 review L15-L18, I7, I8):** signed timestamps use
  one strict RFC 3339 grammar (`time.RFC3339` alone accepted a comma fraction, more than nine fraction
  digits and offsets such as `+24:00`). Every verifier refuses a `canonicalPayload` that is not valid
  UTF-8 or carries an unpaired-surrogate `\u` escape, which `encoding/json` would read as U+FFFD, and
  `StableStringify` refuses invalid UTF-8. A WebAuthn `topOrigin` differing from `origin` is refused.
  `VerifyPlatformReceipt` ignores `RequireUserVerification=false`. A key mapped to two DIDs counts once
  toward a quorum. RSA-PSS anchors require a 32-byte salt and a 2048-bit modulus (was: any salt).
  Divergence evidence is held to the quorum's seq-range and witness-time rules; a Rekor entry
  establishes divergence only with `RekorSubmitterKeys` pinned. Pinned in all five languages by the `verifierInputHardening` parity vectors; no canonical bytes change for valid input.
- **DIV 1.0 pre-release correction (H1):** add `Expected.Requirement *RequirementFloor` and
  `AgentAuthorityExpectation.Requirement`, applied by `VerifyApprovalReceipt`, `VerifyDelegation` and
  `VerifyAgentAuthority`; export `WeakerRequirementReason`. The signed `requirement` is authored by
  the signers, so one approver (possibly the requester) could self-compose a 1-of-1 receipt for a
  3-of-3 four-eyes action and it verified. A weaker signed requirement is now refused before any
  signature is counted when the caller supplies its own rule (DIV §5 step 3d), on approval, offline,
  delegation and agent-authority verification; the reason starts "signed requirement is weaker than
  the relying party's policy". Omitting the floor keeps the previous behaviour, which proves only the
  quorum the signers stated. No signed byte changes; shared parity vectors pin it in all five
  languages. `AgentAuthorityExpectation` gained a field, so a positional (unkeyed) literal of it no
  longer compiles.
- **DEWP evidence verification (1.0 pre-release correction, Sep 2026):** an entry with a canonical
  preimage reads `tenantSeq` only from it (nil ⇒ no counter) and fails when its redaction counter
  disagrees; a preimage under an unknown profile fails; repeated leaves/seqs and inconsistent leaf
  counts fail; a checkpoint with no `ChainHash`/`AnchoredAt` is never anchored. New
  `EvidenceVerifyOptions.TrustedCheckpoints` and `BundleVerifyOptions.TrustedCheckpoint` take
  caller-held roots-file records (a contradicting checkpoint fails; anchors are held to the record; a
  single proof counts a Rekor/TSA anchor only against one). `IsWellFormedAnchor` requires a registered
  algorithm. Pinned by the shared `dewpEvidenceHardening` vectors.
- **DIV 1.0 pre-release correction (PK-11):** under a signed `requireHardwareKey`, a WEBAUTHN witness
  whose signed authenticatorData carries the Backup Eligible or Backup State flag no longer counts
  toward the quorum (DIV §4.4.5 rule 6) — a relying party now catches an issuer that let a synced
  passkey sign a hardware-pinned action. No signed byte changes; shared parity vectors pin it in all
  five languages.
- **Breaking (DEWP 1.0 pre-release correction):** the anchored preimage is now
  `[dailyRoot, timestamp, issuer, algorithm, seqStart, seqEnd, chainHash]`; anchors lacking the
  position fields never verify. External witness times (Rekor `integratedTime`, TSA `genTime`) must
  fall within `maxAnchorLagSeconds` (default 86400) after — or 300 s before — the checkpoint's claimed
  time; anchors must match the checkpoint's seq range, chain hash and `anchoredAt`; evidence-bundle
  chain hashes are recomputed; verdicts expose per-issuer witness times; an optional pinned Rekor
  submitter key is enforced. A supplied root is reported as `rootSource: "caller-supplied"` (was
  `"independent"`).
- A non-empty `allowedAaguids` is refused exactly like `requireHardwareKey`: bare-key witnesses do not
  count and offline proofs are rejected (DIV §4.3.2/§5a.3).

- Add opt-in RFC 3161/CMS verification and quorum/divergence integration through an isolated
  OpenSSL 3 adapter with signer-certificate pinning and explicit CRL or unchecked revocation.
- Bind Rekor trust to `RekorIssuer` for multi-issuer policies so one log cannot impersonate several
  quorum identities; legacy unscoped keys remain valid only for single-issuer policies.

- Enforce DIV §5 identity trust for multi-approver quorums; preserve DIV §4.4.2 ES256
  compatibility for absent/null/unknown witness labels, while refusing AUTO_APPROVED witnesses.
- Validate DEWP protocol, version and declared hash/serialization/Merkle algorithms before
  accepting proof or evidence bundles. Legacy numeric revisions 1/2 remain supported without
  a protocol declaration. Shared cross-language fixtures cover these contracts.

- Use pinned `golang.org/x/text` to validate Unicode NFC in independently asserted agent context;
  the Go verifier is no longer standard-library-only. `go.sum` records the module checksums.
- **Wire format: DIV v1 agent intents now sign `action`, `agent`, `session`, `nbf`, and `exp` instead of ordinary `expiresAt`; `div-agent-authority` requires `parentReceiptHash` (null for a root).** Older §5b seals lacking that key cannot verify under this pre-release profile and must be re-sealed. All canonical producers, five verifier ports and vectors must move together; the ordinary HUMAN/SERVICE intent keeps `expiresAt`.

- **Wire format: the DIV Intent Payload gained a REQUIRED `evidence` field, and it must be `null`.**
  `div-intent-verification` and `div-offline-intent` now carry `"evidence":null` in the signed bytes
  (DIV §4.3.4); `div-delegation`, `div-agent-authority` and `div-platform-intent` deliberately do
  not. `null` is signed and load-bearing, exactly as `requester.attestation`'s null is: it is the
  payload's explicit statement that the authorization was not conditioned on any external fact.
  Verification refuses a payload whose `evidence` key is absent, and refuses any non-`null` value
  rather than treating it as unconditioned — the same fail-closed-on-unknown rule as the
  `signerClass` registry, and checked before Local Payload Reconstruction so an unsupported payload
  shape does not surface as a parameter mismatch. Absent and `null` are distinguished explicitly;
  collapsing them would make the check a no-op. All golden vectors were regenerated.

- Align cross-language receipt and audit verification: platform receipts, agent-authority seals,
  self-certifying DID trust, single/multi-event bundles, embedded ES256 signatures, tenant sequence
  checks, checkpoint continuity, anchor quorum and Rekor. Shared executable fixtures cover valid
  artifacts and refusals; no wire format changes.
- Refuse unknown witness signature algorithms. Require identity-bound trust when the signed
  `requesterCannotApprove` rule is set; key-only trust cannot enforce requester identity. That
  refusal is now reported as itself: it was folded into a per-witness failure and surfaced as
  "quorum not met", so the caller was told its quorum was short when the real answer is that its
  trust anchor is the wrong shape for the signed policy. The verdict is unchanged — no witness
  could ever be counted — and the reason now matches TypeScript, Rust, Java and Python. Applies to
  both `VerifyApprovalReceipt` and `VerifyAgentAuthority`.
- Report `brokenAt` for a partially chained roots file as the first UNCHAINED index instead of a
  hardcoded 0. `brokenAt` is how an operator locates the splice, and entry 0 of a spliced file is
  usually intact. Pinned by the new `mixed-chained-and-unchained` parity vector.

- Recheck a verified delegation's expiry when it is used, under the approval call's `AsOf`, clock
  skew and explicit `AllowExpired` forensic override.
- **Refuse a Go value the canonicalizer cannot canonicalize, instead of guessing with
  `encoding/json`.** `StableStringify` fell through to `encoding/json` for any type outside the JSON
  shapes — so a `map[string]string`, a `float32` or a `uint64` in `Expected.Params` was serialized
  with UTF-8 key ordering, U+2028/U+2029 escaped, and no portable-range check, contradicting the
  shared vectors and producing bytes no other port can reproduce. It now returns an error naming the
  Go type, matching the fail-closed choice in the TypeScript, Rust, Python and Java ports.
  `[]string` — which the canonical builders pass in for `allowedAaguids` and `delegatedTo` — is
  canonicalized properly rather than refused.
- **Refuse a forward-dated offline proof or delegation (DIV §5a.3 rule 3, §5a.6 step 1).** The
  window caps bounded a proof's WIDTH but never its POSITION, so a quorum-signed proof dated years
  ahead with a compliant 60-minute (or 72-hour) window verified today and kept verifying until that
  date. The check is unconditional — the audit/`AllowExpired` override re-examines a proof that was
  valid and has lapsed, and does not reach one dated in the future.
- **Refuse a signed `requirement.requiredApprovals` below 1 (DIV §4.3.2).** §5 step 7's "at least
  `requiredApprovals`" is satisfied vacuously by 0, so the minimum is now enforced explicitly
  instead of by an undocumented floor.


Initial public release.

- Offline approval-receipt verification (ES256 and WebAuthn) against a caller-supplied trust
  anchor — no INTYGA secret and no network.
- Offline approvals (DIV §5a) behind the explicit `AllowOffline` opt-in, with the 60-minute window
  enforced at verification; `VerifyDelegation` for §5a.5 delegations, with the 72-hour window and
  the refusal to let a delegation authorize anything by itself.
- DEWP Core Profile primitives and §5.2 single-anchor signature verification, pinned by the shared
  cross-language golden vectors. §5.3 anchor-quorum evaluation and evidence-bundle parsing are
  deliberately out of scope — see the README's limits section.
