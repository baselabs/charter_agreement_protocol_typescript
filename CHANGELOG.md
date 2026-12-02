# Changelog

Use this changelog to track public changes to
`@charter-agreement-protocol/verifier` between releases.

## [3.0.0] - 2026-12-02

### Added

- Decode receipt claims independently of signature verification and report
  the verified receipt key and its descriptor positions.
- Report exact compact envelope digests and issuer-time ordering against
  caller-supplied observations.
- Check caller-pinned chain heads, accepted revision minimums, publication
  parties, and descriptor checkpoints.
- Verify descriptor possession proofs and expose purpose-specific signing
  transcripts for external custody.

### Changed

- Require a signed chain view for receipt verification and an accepted
  named revision for checked receipt preparation.
- Replace receipt `chain_conflict` with `view_fork` and `named_revision`.
- Preserve common-prefix descriptor assent and retain contested assent
  without credit.
- Report issuance eligibility separately from historical algorithm support.
- Compare exact TypeScript and Elixir reports over the paired corpus.

## [2.0.1] - 2026-12-02

### Changed

- Ship the [verifier guides and API reference](README.md#documentation) in
  the npm package.

- Store one canonical case per line in generated conformance files.
  Readers also accept the compact layout in earlier releases.

- Report fork evidence for receipts that name accepted revisions. Clarify
  that the outcome is the issuer's signed claim.

## [2.0.0] - 2026-11-27

### Added

- Inspect receipts against retained chain artifacts in Node and the browser.
  Export the original signed segments, verified provenance, grant digest
  equality, and governing agreement as JSON.

- Verify revision-8 party quorums, declared assignments, and receipt ownership.
  Prepare assignor acceptances through the same checked signing path.

- Verify per-party signer scopes on revision-8 descriptors. Retain scope
  facts on signed artifacts, exclude outside-scope votes from quorum and
  assignment assent, and refuse outside-scope signing preparation.

- Verify revision-8 descriptor commitments and unsigned current/next
  publications in Node and browser builds.

- Check the canonical limited-substrate outcomes for receipt preparation
  when the browser cannot verify the supplied ML-DSA chain.

- Expose the receipt deployment match and retained optional extension names
  through `verifyReceipt`. The browser corpus uses the public verifier and
  governing revision APIs.

### Changed

- Breaking TypeScript change: `SigningKind` and `SigningPlan.kind` include
  `"party_replacement"`. See the [upgrade steps](docs/how-to/upgrading.md#upgrading-to-2x).

- Require an accepted predecessor for every charter successor. A signed legacy
  successor of an unsigned genesis remains proposed and cannot govern.

- Retain bounded signing contexts across key callbacks while preserving
  preparation error order. Bound algorithm profiles before reading entries
  and copy byte views without invoking caller conversion methods.

- Pin the canonical CAP corpus by source commit and index SHA-256. Run
  all 931 cases through the browser bundle, including the declared
  limited-substrate outcomes and new receipt and lifecycle verdicts.

- Read CI runtime defaults and compatibility lanes only through the shared
  toolchain reader, with exact installed-version checks.

- Resumes approved npm releases on the same commit, refusing missing package
  names, retired versions and differing archive bytes. Preserves verified
  consumer files for the maintainers' GitHub release and reads npm integrity back.
- Qualifies commits only through landing CI, with exact runtime checks and a
  required site job. The maintainers' release process dispatches protected npm
  and Pages publication from the default branch after qualification.

## [1.0.0] - 2026-11-09

### Fixed

- Lets the quickstart flush its complete canonical report before process exit.
- Updates the browser workshop to pass the current direct chain context to
  the signer, fixing its stale wrapped acceptance context.

### Changed

- Stabilizes the public API under Semantic Versioning. Wire revisions 1
  through 3 and the certified corpus stay unchanged.
- Pins and checks the published Elixir 1.0 conformance reference. The release
  gate verifies packed contents, reproducible bytes, the installed
  [README quickstart](README.md#quickstart), and generated declarations.
- Refreshes documentation, security support, Node requirements and workshop
  version labels. Updates development tools and adds the Node 24.8 CI floor.
- Stages verified archives with provenance through the existing npm trusted
  publisher. Owner approval with 2FA is required to make them public.

## [0.7.0] - 2026-10-14

### Added

- `prepareSigning`, `finishSigning`, `SigningPlan`, `SigningKind`, and
  `SigningOptions` support checks before signing and retain the artifact's
  verification context, limits, and profile
  for completion. The plan exposes the signing input and whether its key is
  `matched` or `unnamed` (a receipt against a bare revision).
  Acceptance and termination profiles cover the revision, the signing party's
  descriptor history, and the new artifact. The full profile checks the rest of
  the set; caller limits cover every artifact read. Receipt profiles cover the
  whole retained set; descriptor profiles cover predecessor history.
  Plans can only be constructed through preparation. Context arrays are copied
  before use, and completion accepts `Uint8Array` signatures from any realm.
  Malformed contexts return `invalid_type`; cyclic signing claims return
  `signing_input_invalid`.
- `signing_key_invalid` reports an invalid snapshot key encoding or shape.
  `signing_key_mismatch` reports a snapshot that does not match an active candidate
  in the holder's own view.
- The certified corpus now contains 541 cases in 16 case files, including
  `signing.prepare`. Its runner calls public `prepareSigning`; tests cover
  its 107 preparation cases, closed runner options, and both compiled class floors.
- `SECURITY.md` ships in the npm package with supported versions, scope,
  reproduction commands and private reporting through GitHub's Security tab.

### Changed

- `capabilities().verifiable` requires a declared key type, a passing known-answer
  vector, and rejection of a tampered vector. Verification and preparation cache
  that result once per key algorithm.
- `verifyDescriptor` returns `invalid_type` for a predecessor with missing, null,
  empty, or non-string lineage, matching the reference.
- `verifyReceipt` returns `invalid_type` for a context such as `null`, `42`, `[]`,
  or `["x"]`, instead of `chain_invalid`.
- `acceptanceSigningInput`, `terminationSigningInput`, `acceptanceRefusal`, and
  `terminationRefusal` preserve `verifyChain`'s error for a bad set. For example, a
  malformed descriptor now returns `compact_invalid` instead of `chain_invalid`.

### Fixed

- Ed25519 public keys and signature `R` use the same point rule: canonical
  `y`, a curve point, and not small order. Mixed order is accepted. Decoding
  uses one modular exponentiation per point, with a faster fixed addition chain.
- The corpus runner checks limits first, then the profile, then operation inputs.
  Malformed limits return `invalid_limits`; malformed profiles and revision bounds
  return `invalid_profile`. A missing profile or axis uses the full profile or axis;
  an empty profile uses both full axes. An explicit null profile or axis returns
  `invalid_profile` on every surface. Malformed runner inputs return typed errors.
- JSON decoding checks limits validity, input type, byte size, then streaming
  syntax and limits. It reads the syntax needed to start a container before
  checking depth: `{` is `invalid_syntax` at depth zero, while `[bad` is
  `limit_exceeded`. The runner rejects malformed base64url input before JSON decoding.
  Byte input follows parser order too: `[` followed by an invalid UTF-8 byte
  hits depth zero first, and an invalid byte after `[1]` is `trailing_bytes`.
- Revision projections return a null binding when the binding list is empty.
  Governing queries and predecessor histories retain errors from context reads.
- Receipt verification and signing preparation apply the caller's limits to
  the retained chain context. The receipt corpus runner passes these limits through.
- The source CLI finds its bundled corpus without an explicit path, as the
  built CLI does.
- The public verdict functions return typed results for malformed inputs,
  throwing getters, and Proxies: `verifyDescriptor`, `verifyDescriptorChain`,
  `verifyAcceptance`, `verifyTermination`, `verifyChain`, `verifyReceipt`,
  `prepareSigning`, `finishSigning`, `governingRevision`, `decodeArtifact`,
  `decodeCharterRevision`, `revisionDigest`, `decodePartyDescriptor`,
  `descriptorDigest`, `checkSigningClaims`, `acceptanceRefusal`,
  `terminationRefusal`, all four signing-input producers, `assembleCompact`, and
  `decodeJsonText`. `verifySignature` returns `false` for malformed inputs.
  `canonical`, `jsonProjection`, `encodeBase64url`, `taggedDigest`, `loadCorpus`,
  and `reportFor` retain their existing return shapes and can throw on invalid
  caller input, corpus failures, or unavailable corpus verification.
- Options use ordinary property reads, including inherited and getter values,
  once at entry. Claims use own enumerable JSON members. Context copies read
  only the members the entry point uses and check all chain list types before
  bounds. Array lengths and typed byte lengths are checked before allocating
  their copies. Other typed arrays are rejected before enumeration. JSON copies
  retain at most the selected member count, count expanded bytes and depth,
  and stop at the selected limits. Deep and shared signing claims return
  `signing_input_invalid` without overflowing the stack or expanding unboundedly.
  Reported array lengths must fit the unsigned 32-bit array range; all malformed
  lengths return `invalid_type` before reading any items.
- Empty revision lists read descriptors before topology checks. The runner
  handles null and incomplete sets, nontext predecessors, and null receipt
  chains with typed errors. Case JSON preserves float lexemes during integrity
  checks and execution: `protocol_revision: 2.0` returns `signing_input_invalid`
  during signing preparation, and float profile bounds return `invalid_profile`.
- The corpus runner validates codepoints, integer text, tagged integer members,
  digest domains and byte encodings, and schema member shapes. Case JSON retains
  large integer tokens without rounding. Kind and value types must match.
  Case chain views contain exactly the four artifact lists; limits come from
  the case's top level.
- Integer claims reject float tokens before canonical encoding, including
  integral floats such as `1.0`. Signing returns `signing_input_invalid`;
  artifact verification and revision decoding return `invalid_type`.
- The signature guard requires canonical base64url public keys and accepts plain
  and cross-realm `Uint8Array` messages and signatures.
- The workshop passes only the signing party's descriptor history to acceptance
  verification. The extracted flow is tested with the site's browser shims and
  real WebCrypto and noble keys, and the bundle uses this repository's verifier
  throughout. Evidence checks reject unknown kinds. CI also checks the site's
  types and build.

## [0.6.0] - 2026-10-13

### Breaking

- `verifyDescriptor` requires a predecessor with retained signed `lineage`;
  the former `{ digest, claims }` shape returns `descriptor_chain_invalid`.
  `DescriptorPredecessor` is now exported. Pass verified facts to the next call:

  ```ts
  import { verifyDescriptor, type DescriptorPredecessor } from "@charter-agreement-protocol/verifier";
  const root = verifyDescriptor(genesisCompact);
  if (root.ok) {
    const previous: DescriptorPredecessor = root.facts;
    const next = verifyDescriptor(successorCompact, previous);
  }
  ```

  A genesis descriptor given a predecessor now returns
  `descriptor_chain_invalid` instead of verifying successfully. Both supplied
  digest aliases must match the reverified lineage. A lone successor with a
  noncanonical identity digest returns `descriptor_invalid` before the missing
  predecessor reports `descriptor_chain_invalid`.

### Changed

- Browser bundles using the shipped crypto shim now verify valid Ed25519
  signatures instead of returning `algorithm_unsupported_on_substrate`.
  ML-DSA still reports that code on this substrate. `capabilities()` no
  longer throws in a page that has no `process` object; it reports an empty
  `linkedCrypto` there.
- A runtime whose ML-DSA key objects do not report their key type, such as
  Bun, now verifies ML-DSA signatures instead of returning
  `algorithm_unsupported_on_substrate`. The runtime is asked once through the
  known-answer vector, which must verify while a tampered message must not,
  and the answer is kept. CI runs the test suite with Bun installed.
- Profile rejections were reported under another code in some cases,
  matching a change in the reference. An acceptance, termination, descriptor
  or receipt outside the profile whose `kid` names no key returned the key
  lookup code (`acceptance_invalid`, `termination_invalid`,
  `descriptor_key_invalid`) or, for a receipt in a chain view,
  `signature_invalid`; the envelope is now admitted before the key is looked
  up, so it returns the profile code. `verifyDescriptor` given
  a predecessor outside the profile returned `descriptor_chain_invalid`; it
  now returns the profile code, as `verifyDescriptorChain` does, and a
  predecessor whose signature the runtime cannot check returns
  `algorithm_unsupported_on_substrate`.
- Standalone acceptance and termination profiles now admit the supplied
  revision first, then every descriptor in the supplied history, then the
  signed artifact. Receipt profiles reach the whole reverified chain view.
  Excluded context now returns `algorithm_outside_profile` or
  `revision_outside_profile` before artifact decoding, claims or signature
  errors that previously took precedence, or instead of a successful result.
  The supplied revision is checked against the profile before the supplied
  descriptors are decoded, so an excluded revision beside a malformed
  descriptor returns `revision_outside_profile`.
- `verifyReceipt(compact, revisionText, options)` now accepts a canonical
  revision as context. Recognized claims return `governing_match: "undetermined"`
  and `chain_conflict: "none"`; `not_verified` includes `signature` because this
  context names no signing key. The receipt envelope is still admitted against
  the profile. Excluded revisions or envelopes return `revision_outside_profile`
  or `algorithm_outside_profile`; mismatched claims return
  `receipt_claims_mismatch`. Previously text context returned `chain_invalid`.
- Omitted artifact lists, and lists given as `null`, a string, an object or an
  array holding a non-string, now return `invalid_type` through
  `governingRevision`, `acceptanceRefusal`, `terminationRefusal`,
  `acceptanceSigningInput` and `terminationSigningInput`, replacing
  `chain_invalid`. `verifyChain` and
  `verifyReceipt` also require all four lists, including explicit empty lists.
- All producer build failures now return `signing_input_invalid`, including
  malformed claims, extra members, invalid timestamps and unsupported emission
  algorithms. This replaces leaked schema and artifact codes, including
  `unknown_member`, `missing_required`, `nested_invalid`, `constraint_violation`,
  `cardinality_violation`, `descriptor_invalid`, `acceptance_invalid`,
  `termination_invalid`, `receipt_invalid`, `timestamp_invalid`, `invalid_type`
  and `algorithm_unsupported`. An explicit null algorithm now rejects with
  `signing_input_invalid` instead of selecting the default algorithm.
- `npm run build` removes `dist/` before compiling, so obsolete modules are
  removed from the compiled package.
- Year 0000, including February 29, now passes timestamp parsing on every
  artifact, indexed observation and governing query, matching RFC 3339 and
  the reference. The self-check now asserts acceptance of year zero.
- Revisions repeating a party descriptor now return `revision_invalid`.
  Views with both parties in one descriptor history, or a supplied history
  that no revision names, now return `chain_invalid`. Missing descriptors
  are skipped when comparing histories, as in the reference.
- Noncanonical signed digests now return `acceptance_invalid`,
  `termination_invalid` or `receipt_invalid`, including optional detail and
  nested receipt digests. A correctly signed receipt with a noncanonical
  revision digest no longer verifies successfully.
- Malformed termination and receipt timestamps now return
  `timestamp_invalid`; reversed valid times keep their artifact-specific
  errors. Acceptance timestamps precede predecessor-shape checks, and
  revision timestamps precede binding-digest checks.
- Descriptor key encodings that fit the schema but fail canonical encoding
  or the selected algorithm's byte length now return `descriptor_invalid`.
  Duplicate key IDs and the absence of an active key reject before extension
  and timestamp checks. Noncanonical descriptor identity digests also
  return `descriptor_invalid`.
- Chain routing checks the expected envelope type and both routing
  coordinates before artifact claims: wrong types now report
  `protected_header_invalid`, while missing signer coordinates or signer
  histories report `chain_invalid`. Missing artifact lists now report
  `invalid_type`; callers must supply empty lists explicitly.
- Successor descriptor links precede key selection. An incorrect link with
  an unknown key now reports `descriptor_chain_invalid`.
  `verifyDescriptor` re-verifies the predecessor's retained `lineage`,
  ignoring caller key claims. Predecessors without valid lineage reject
  with `descriptor_chain_invalid`; null claims no longer cause a crash.
  Successful descriptor facts include lineage for subsequent calls.
- Producers reject extra termination members, including `extensions`,
  with `signing_input_invalid`. Assembly re-decodes the complete artifact; framed
  inputs with invalid claims now return `signing_input_invalid`.
- Runtime file imports can no longer replace verification or substrate
  checks. The mutable test hook is removed from source and compiled output.
  Normal signature verification asks the runtime about key support without
  running signature vectors; only a crypto exception reruns the selected
  vector. A failing signature vector no longer overrides a successful
  normal crypto call.
- JSON limits count duplicate members after accepting the separator or closer
  following each value. Malformed containers now report `invalid_syntax` before
  `limit_exceeded`, `invalid_number` or `number_not_double_expressible` when
  that separator is missing or invalid. Numeric conversion errors are delayed
  until a container separator or the end of the root value is accepted.
  An excess duplicate member now reports `limit_exceeded`; an invalid value
  beyond an item or member bound reports its parse error first.
  Nontext revision inputs now report `invalid_type`. A root number whose
  fraction or exponent starts without digits, such as `1.` or `1e+`, reports
  `invalid_syntax` instead of `trailing_bytes`, as the reference does.
- `verifySignature` returns false for messages over 1 MiB under default
  limits. Explicit null artifact lists report `invalid_type`.
  The exported `Profile` type accepts `algorithms` or `revisions` alone,
  with the omitted axis using the full supported range.

Several inputs that verified under 0.5.0 now reject: revision JSON with
whitespace or duplicate members; revisions with invalid member types,
constraints, timestamps or party counts; unknown signed claims or extra
members in closed nested objects; descriptor histories mixing parties or
successors with a missing or different party ID; chain views with fewer or
more than two party histories; malformed indexed pricing terms or receipt
observations; and artifact lists or byte totals exceeding caller limits.

- Public `verify*` functions gain optional trailing limits and profile
  arguments. Existing call signatures continue to work. `Limits`,
  `VerificationOptions`, `DEFAULT_LIMITS` and `MAXIMUM_LIMITS` are exported.
- Verified terminations close governing views at their effective instant
  when bound to the revision governing then; later receipts report a
  governing mismatch.
- Facts include `not_verified` and artifact metadata (`protocol_revision`
  and `alg` for signed artifacts). Framing decode adds `signature` to the
  unverified scope.
- Unavailable crypto substrates report `algorithm_unsupported_on_substrate`
  separately from invalid signatures, outside corpus verdict reports.
- JSON projections preserve input member order, including numeric-looking
  names. The float boxing seam used by the differential gate is unchanged.
- The vendored certified corpus contains 163 cases for verification semantics
  5 and uses the reference's expanded applicability floor. The registry digest
  and package version remain unchanged.

## [0.5.0] - 2026-09-24

The CAP 0.4.0 release-identity act, mirrored: the capability profile, the
honest capability probe, the signature registry's own identity, the
descriptor timestamp floor, and the 104-case certified corpus.

### Added

- The `chain.verify_profile` corpus surface: the capability-profile mirror
  of the reference `Chain.verify/6`. Admission walks the reference STAGE
  order (descriptors, then revisions, then acceptances and terminations);
  out-of-profile artifacts report `algorithm_outside_profile` /
  `revision_outside_profile` before any signature work; malformed profile
  specs report `invalid_type` / `invalid_profile` (strict, like the
  reference `Profile.new/1`).
- `capabilities()` returns one verifiable verdict per registry row, derived from
  pinned known-answer verification vectors identical to the reference
  probe's bytes; linked-crypto identity informational only.
- `algorithmRegistryDigest()` returns the signature algorithm registry's
  domain-separated identity, byte-equal to the reference
  `Algorithm.registry_digest/0`
  (`sha-256:bPZY8aw4NCp3kMt4bZAACFZIcBctGGuTSa6avESQlrM`); also exported
  from the package root alongside `capabilities()`.

### Changed

- `PartyDescriptor.effective_from` gains the 1..64 string-BYTE floor its
  seven sibling timestamp members carry (the reference schema-stage order:
  before key resolution and signature work; byte length, not UTF-16
  units). This aligns the remaining timestamp field.
- The vendored certified corpus is the 104-case snapshot (census digest
  `sha-256:bp_w7EUD…`; certified index identity
  `f--8DXp39J4wJkrpkD8ZTQpHkMlduX43Xvnz0HeObeA`): the three
  `chain.verify_profile` cases and the descriptor timestamp-floor witness
  join the population; agreement recomputed 104/104.

## [0.4.0] - 2026-09-17

### Added

- The producer surface (the Elixir reference `SigningInput`, now fully
  aligned): `descriptorSigningInput` / `receiptSigningInput` (build-only),
  `acceptanceSigningInput` / `terminationSigningInput` (set-aware: build
  first, then the R1 through R3 refusal checks in the reference ordering), and
  `assembleCompact` (registry-row length, framing re-decode, size gate).
  Holder-side signers use these helpers as their producer implementation.
- `governingRevision(chainInput, at)` exposes the certified governing semantics
  as a public query (a digest, or `contested`/`none`).
- `decodeCharterRevision` / `revisionDigest` and
  `decodePartyDescriptor` / `descriptorDigest` expose decode and digest
  pairs over the certified internals.

### Fixed

- Never-throw hardening across the new surface: non-JSON claims values
  (the reference `tagged/1` walk) and non-object views return typed codes;
  `assembleCompact` validates the signing-input struct (message must be
  the exact protected/payload framing); `decodePartyDescriptor` binds the
  `cap+party` typ.

## [0.3.0] - 2026-09-17

### Added

- The honest-signer refusal checks as a public surface:
  `acceptanceRefusal` / `terminationRefusal` (R1 claims-truth, R2
  no-equivocation, R3 ancestry/governing coverage) over the caller's own
  verified view. `checkSigningClaims` shares the producer build gate's
  claims checks (the reference `decode_for_signing`) with the verify paths.
  `verifyChain` facts grow the verified `acceptances`.

## [0.2.0] - 2026-09-16

### Added

- The artifact-level verification API: `verifyDescriptor`,
  `verifyDescriptorChain`, `verifyAcceptance`, `verifyTermination`,
  `verifyChain`, `verifyReceipt`, `decodeArtifact`, `verifySignature`,
  plus the registry/emission/digest primitives.

## [0.1.x] - 2026-09-15

### Added

- Initial public releases under the `charter-agreement-protocol` npm
  organization: corpus report machinery, canonical JSON, strict I-JSON
  decode, self-check battery, the `cap-verifier` CLI, and the
  `./package.json` export for consumer corpus-path resolution.
