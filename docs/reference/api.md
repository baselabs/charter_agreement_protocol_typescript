# TypeScript API reference

Use this reference when integrating `@charter-agreement-protocol/verifier`.
It lists the package exports and the rules for passing options, reading
verification results, and preparing signed artifacts. The installed
`dist/index.d.ts` declares the complete exported types.

## Artifacts and chain views

| Export | Purpose |
|---|---|
| `verifyDescriptor(compact, predecessor?, options?)` | Verify a party descriptor with optional predecessor facts. |
| `verifyDescriptorChain(compacts, options?)` | Verify a full descriptor chain. |
| `signerThumbprint(key)` | Validate a verification-key declaration and return its tagged key identity. |
| `descriptorNextKeyCommitment(keys, options?)` | Commit to the active successor key set. |
| `encodeDescriptorPublication(claims, options?)` | Encode a canonical unsigned publication document. |
| `verifyDescriptorPublication(text, options?)` | Verify a publication's signed history and select the current and next pair. |
| `descriptorPublicationDigest(text)` | Hash the exact publication bytes. |
| `verifyAcceptance(compact, revisionText, descriptorCompacts, options?)` | Verify an acceptance against the named revision and the signer's descriptor history. |
| `verifyTermination(compact, revisionText, descriptorCompacts, options?)` | Verify a termination notice against the named revision and the signer's descriptor history. |
| `verifyChain(chainInput, options?)` | Verify a full chain view and return its topology and verified artifacts. |
| `verifyReceipt(compact, chainInput, options?)` | Verify a receipt signature against the supplied chain and return `ReceiptFacts`. |
| `decodeReceipt(compact, options?)` | Read canonical receipt claims and their digests without resolving a signer. |
| `inspectReceipt(compact, chainInput, grantReference?, options?)` | Return the receipt's signed segments, verified provenance, grant digest comparison, and governing agreement. |
| `governingRevision(chainInput, at, options?)` | Return the governing revision digest, `contested`, or `none` at one UTC instant, accounting for verified closure. |
| `decodeCharterRevision(text, options?)` | Decode a canonical unsigned charter revision and return its claims and content digest. |
| `revisionDigest(text, options?)` | Return the content digest of a decoded charter revision. |
| `decodePartyDescriptor(compact)` | Decode descriptor claims and digest. Check possession proofs when required, independently of the continuity signature. |
| `descriptorDigest(compact)` | Return the content digest of a decoded party descriptor. |

A `ChainInput` contains four string arrays (`revisions`, `acceptances`,
`descriptors`, and `terminations`). Supply all four, using `[]` for an
empty list. Revision parties must resolve to distinct descriptor histories.
Every supplied history must be named by a revision in the view.

A `DescriptorPredecessor` must retain its signed `lineage`. Pass the facts
from a successful `verifyDescriptor` call when verifying the next descriptor.
The verifier checks those bytes again to recover the predecessor keys.

## Caller pins

Pass `expect: { head_digest, min_revision_number }` to `verifyChain`.
Each field is optional. The head pin matches the unique accepted,
non-superseded head. A forked view or a different head returns
`chain_head_mismatch`. The minimum matches any accepted revision at or
above the supplied number. Otherwise the call returns
`chain_revision_below_minimum`.

Pass `descriptor_checkpoint` to `verifyDescriptor`,
`verifyDescriptorChain`, or `verifyDescriptorPublication`. The checkpoint
must appear in the verified history. A missing checkpoint returns
`descriptor_checkpoint_mismatch`. Publication verification also accepts
`party_id` and returns `descriptor_party_mismatch` when the verified
genesis identifies a different party. The caller retains these digests.

## Verification results

`VerifyResult` contains either `{ ok: true, facts }` or `{ ok: false, code }`.
`inspectReceipt` returns the corresponding `ReceiptInspectionResult` with
an `inspection` field on success. `ReceiptInspection` describes that
record, and `ReceiptInspectionClaims` describes its decoded claims.

Every facts record includes the reference's `not_verified` floor. That
floor covers tenancy, live policy, authority, effect ownership, execution,
billing, evaluation truth, legal validity, term satisfaction, view
completeness, counterparty view, and wall clock. Applications decide what
to do with the evidence.

Signed records include `protocol_revision`, `alg` and `envelope_digest`.
The envelope digest identifies the exact compact bytes. A content digest
identifies the artifact's claims. Unsigned revisions have `alg: null`,
and aggregate records have `protocol_revision: null`.

`verifyReceipt` returns `signature_unverifiable` for bare revision text.
A verified receipt reports `view_fork` separately from `named_revision`.
A named revision can be `accepted`, `proposed`, `absent_at_or_below_head`,
or `absent_above_head`. A deployment mismatch for a known revision returns
`receipt_claims_mismatch`. The signed outcome is the issuer's claim.
Applications must present it as such.

`signing_key_thumbprint` identifies the verified algorithm and public key.
`signing_key_descriptors` lists every position that declares that key,
with the descriptor digest, position and declared key status. The
`signer_thumbprint` field belongs to the separate
[signer scope facts](../topics/signer-scopes.md).

`verifyReceipt` and `verifyTermination` take an optional UTC
`observed_at` instant. `issuer_time_ordering` compares the signed
occurrence or effective time with that instant. The values are `before`,
`equal`, `after`, and `null` when the caller omits it.

Descriptor histories report `fork_point` and a `branch_id` on each
contested descriptor. `verifyChain` reports `descriptor_topology`
separately from charter topology. A vote pinned after a split is retained
with `credit_reason: "descriptor_contested"` and contributes no assent.
Votes pinned to the common prefix can still count.

The artifact, decode, and signing APIs return typed failures for malformed
input, including unreadable getters or proxies where those functions accept
caller objects. The exceptions to result-based handling are listed in the
[signature and encoding helpers](#signature-and-encoding-helpers).
`loadCorpus` and `reportFor` can throw on corpus failures.

## Algorithms and limits

| Export | Purpose |
|---|---|
| `algorithmRegistry()` | List supported signature registry rows as `AlgRow` values. |
| `emissions()` | List the producer algorithm and revision pairs for legacy artifacts. |
| `defaultEmissionName()` | Return the producer's default algorithm name. |
| `capabilities()` | Report runtime known-answer results for each signature registry row. |
| `algorithmRegistryDigest()` | Return the signature registry digest. |
| `CERTIFIED_INDEX_SHA256_BASE64URL`, `CERTIFIED_REGISTRY_DIGEST` | The certified corpus index hash and registry digest this build carries. |
| `Limits`, `DEFAULT_LIMITS`, `MAXIMUM_LIMITS` | Declare resource limit keys, defaults, and maximum caller overrides. |
| `Profile`, `VerificationOptions` | Declare optional `limits` and `profile` settings for verification. |

Set `limits` to a partial `Limits` object. Each override must be a
nonnegative integer within `MAXIMUM_LIMITS`. `max_artifact_set_items`
bounds each artifact list. `max_artifact_set_bytes` bounds the combined
UTF-8 lengths before decoding. Corpus chain cases can supply `limits`.
Receipt cases put them beside the nested chain input.

A profile may supply an `algorithms` array, a `revisions` range
(`{ min, max }`), or both. Omitted axes use the full registry or the
supported revisions (1, 2, 3, 8, and 9). Unsigned charter revisions use only
the revision axis. Signed artifacts are checked against the profile after
local checks and before signature verification.

Registry rows declare `issuance` as `emit` or `verify_only`. The full
profile verifies historical EdDSA and ML-DSA-44 artifacts. Producers emit
Ed25519 at legacy revision 2 and ML-DSA-65 or ML-DSA-87 at legacy revision 3.
Revision-9 descriptors declare only issuance-eligible key algorithms.

Acceptance, termination, and receipt calls re-verify their supplied
context. `verifyChain` applies the profile throughout the view. Malformed
options return `invalid_limits` or `invalid_profile`. Excluded artifacts
return `algorithm_outside_profile` or `revision_outside_profile`.

Artifact verification can return `algorithm_unsupported_on_substrate`
after its deterministic checks. Corpus reporting stops with that
diagnostic and leaves it out of verdict reports.

## Signing

| Export | Purpose |
|---|---|
| `prepareSigning(kind, kid, claims, publicKey, context, options?)` | Check framing, claims, context, profile, limits, key membership, and scope before signing. |
| `retainSigningContext(kind, context, options?)` | Capture bounded context before awaiting key custody. On success, call `value(kid, claims, publicKey)` to prepare with the same result and error order as `prepareSigning`. |
| `finishSigning(plan, signature)` | Assemble under the plan's limits and run public verification with its retained context. |
| `SigningOptions`, `SigningPlan`, `SigningKind`, `SigningRequest` | Preparation options, the prepared plan, and the typed request whose transcript the custodian signs. |
| `checkSigningClaims(kind, claims)` | Check the claims schema for `descriptor`, `acceptance`, `termination`, or `receipt`. |
| `descriptorSigningInput(kid, claims, algorithm?)`, `receiptSigningInput(kid, claims, algorithm?)` | Build the exact RFC 7515 signing input using the emission and claims checks. |
| `descriptorPossessionSigningInputs(claims, options?)` | Build one request for each active key in a descriptor that requires possession proofs. |
| `acceptanceSigningInput(kid, claims, chainInput, algorithm?)`, `terminationSigningInput(kid, claims, chainInput, algorithm?)` | Build signing inputs with the caller's chain view. |
| `partyReplacementSigningInput(kid, claims, chainInput, algorithm?)` | Frame the departing party's marked acceptance. |
| `assembleCompact(input, signature)` | Assemble a validated input and exact raw signature `Buffer` under the default limits. |
| `acceptanceRefusal(claims, chainInput)`, `terminationRefusal(claims, chainInput)` | Check claims, equivocation, and ancestry or governing coverage in the caller's view. |
| `SigningInput`, `ProducerResult`, `RefusalResult` | The framed signing bytes and the typed producer and refusal results. |

`SigningKind` is one of `descriptor`, `acceptance`, `party_replacement`,
`termination`, and `receipt`. For a descriptor, pass predecessor facts
or `null`. For all other kinds, pass a chain view. Receipt preparation
returns `signing_refused` for bare revision text or a receipt that names
a proposed or absent revision.

Pass the canonical base64url public key. `signing_key_invalid` means the
key fails the encoding or shape check. `signing_key_mismatch` means it
matches no active candidate in the caller's view. A successful plan
exposes `key: "matched"`, an `input`, and a `request`.

The request provides `purpose`, `kind`, `protocol_revision`, `kid`,
`alg`, and `transcript`. The closed purposes are `descriptor_continuity`,
`descriptor_possession`, `acceptance`, `party_replacement`,
`termination`, and `receipt`. Sign `plan.request.transcript` and pass
the raw signature to `finishSigning`.
It accepts `Uint8Array` bytes, including Node buffers and byte arrays from
another JavaScript context. `ArrayBuffer` and `DataView` inputs return
`invalid_type`.

Preparation limits cover every artifact read. For acceptance and
termination the profile covers the revision, the signer's descriptor
history, and the new artifact. The rest of the set uses the full profile.
For receipts the profile covers the whole retained set and the new artifact.
For descriptors it includes predecessor history.

Known option members are read once at entry, including inherited values
and getters. Claims use own enumerable JSON members. Input copies check
array lengths and byte sizes before allocation, then bound expanded bytes
and depth. Deep or excessively shared claims return `signing_input_invalid`.

Keep a plan unchanged. Its getters return copies of the signing bytes.
See [Rotate descriptor keys](../how-to/rotate-descriptor-keys.md) for the
possession transcript and continuity signing sequence.

The signing-input helpers and `assembleCompact` use default limits.
Set-aware helpers return `signing_input_invalid` for malformed set inputs.
The refusal helpers return `{ ok: true }`, `signing_refused`,
`signing_input_invalid`, or the set verification error. They keep the
specific refusal rule internal.

The [companion signer](https://www.npmjs.com/package/@charter-agreement-protocol/signer)
provides holder-side key custody and a wrong-key guard. It uses
`prepareSigning` before using the key and `finishSigning` afterward.
See [upgrading both packages](../how-to/upgrading.md#upgrading-the-companion-signer).

## Signature and encoding helpers

| Export | Purpose |
|---|---|
| `decodeArtifact(compact)` | Decode compact framing and identify the unchecked outer signature. Check descriptor possession proofs when required. |
| `verifySignature(message, signature, publicKeyBase64url, alg, options?)` | Check a raw signature with optional limits and algorithm filtering. |
| `canonical(value)` | Serialize canonical JSON according to RFC 8785. |
| `decodeJsonText(text, limits?)` | Decode strict I-JSON. Reject duplicate keys, noncharacters, lone surrogates, and numbers that fail round-tripping. |
| `jsonProjection(value)` | Produce the tagged report projection, preserving object member order from decoded text. |
| `encodeBase64url(bytes)` | Encode a `Buffer` as unpadded base64url. |
| `taggedDigest(domain, bytes)` | Hash bytes under a registered digest domain and return the tagged digest. |
| `CanonicalValue`, `Projection`, `DecodeResult` | The canonical JSON and projection types and the strict decoder result. |

`verifySignature` accepts plain `Uint8Array` inputs, Node buffers, and
byte arrays from another JavaScript context. It returns `false` for
malformed input, including `ArrayBuffer` and `DataView` arguments.
`canonical`, `jsonProjection`, `encodeBase64url`, and `taggedDigest`
can throw on invalid input.

## Conformance

| Export | Purpose |
|---|---|
| `reportFor(root)` | Load, check, and recompute a certified corpus. Return canonical report bytes and exit status. |
| `loadCorpus(root)` | Check the index, file digests, file set, applicability floor, and certified pin. |
| `runConformanceCase(case)` | Recompute one decoded corpus case through the public verifier and project its verdict. |
| `selfChecks()` | Run known-answer and invariant checks for hashing, ordering, base64url, timestamps, and limits. |
| `CorpusFile`, `CorpusIndex`, `ConformanceCase`, `LoadedCorpus` | The corpus input types. |
| `CaseResult`, `CaseOutcome`, `ConformanceReport`, `ReportOutput` | The verdict and report types. |

See [Conformance evidence](../topics/conformance-evidence.md) for the
certified source and the relationship between the TypeScript and Elixir
results.
