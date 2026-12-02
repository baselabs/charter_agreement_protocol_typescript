# Conformance evidence

This page explains how the verifier checks its conformance evidence. It is
for developers assessing what agreement between the TypeScript verifier and
the Elixir reference covers.

## Certified corpus

The two implementations share no code. Their canonical reports must be
byte-identical over the certified corpus for both the source checkout and
the unpacked npm release. The reference repository also runs randomized
differential checks and requires deliberate verification mutations to
fail those checks.

The npm package ships the corpus in [`conformance/`](../../conformance/).
Its [reference metadata](../../reference.json) pins the
[canonical Elixir source](https://github.com/baselabs/charter_agreement_protocol/tree/391b63a94ae5cf4b32cd52d984a957215b829bfb/priv/conformance)
and the raw index SHA-256. The corpus contains 932 cases in 18 files.
The loader checks the index pin and every listed file digest, so a
different, self-consistent index cannot pass verification.

The vendored files put one canonical case per line. The reader also accepts
the compact layout. The published CAP 1.0.0 archive in the reference
metadata supplies the compatibility baseline.

## What the checks cover

Node and the browser bundle run the same corpus. The browser uses explicit
limited-substrate outcomes for cases that require ML-DSA verification.

Legacy revisions require assent from both parties. One qualifying notice can
close a legacy charter. Every charter successor needs an accepted predecessor.
A signed legacy successor of an unsigned genesis can lose governing status
on replay.

Revision 8 requires the revision's acceptance quorum, the applicable
predecessor quorum, and any required assignment assent. Closure requires a
termination quorum for the same governing revision, reason, and effective
instant. See the [core specification](https://github.com/baselabs/charter_agreement_protocol/blob/391b63a94ae5cf4b32cd52d984a957215b829bfb/spec/core.md).

The browser bench can inspect a receipt with its retained artifact set and
an optional grant digest. Its download contains the same JSON evidence that
`inspectReceipt` returns. Joining the signed segments with periods
reconstructs the receipt bytes.

For the fields returned by the verifier and the limits of their coverage,
see the [API reference](../reference/api.md#verification-results).
