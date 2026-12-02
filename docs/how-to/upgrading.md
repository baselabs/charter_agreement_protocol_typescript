# Upgrade the verifier

Use this guide to update an integration that already uses the verifier.
Check the [compatibility policy](../reference/compatibility.md) and the
[changelog](../../CHANGELOG.md) for your starting version. Keep the package
version with stored verification results so you can verify them again when
you upgrade.

## Upgrading to 3.0

1. Pass all four retained artifact lists to `verifyReceipt`. Use
   `decodeReceipt` when you need to read the claims before you have the
   signed artifacts. Update receipt preparation to use a chain view
   that contains the accepted revision named by the receipt.
2. Replace `chain_conflict` readers with `view_fork` and
   `named_revision`. Reverify stored receipts if the application uses
   those facts or the new key provenance. Display the outcome as the
   issuer's signed claim.
3. Hand `plan.request` to the signer. Use its `purpose` and sign the
   exact `transcript`. Use `envelope_digest` when identifying the
   exact compact and keep using the content digest for protocol pins.
4. Deploy revision-9-capable verifiers before producing descriptors with
   possession proofs. Recheck any verification profile with an explicit
   revision range. See [Rotate descriptor keys](rotate-descriptor-keys.md)
   for the issuance and publication sequence.

See the [verifier API](../reference/api.md) for the new facts and caller
pins.

## Upgrading to 2.x

Add a `"party_replacement"` branch to exhaustive switches on `SigningKind`
and `SigningPlan.kind`. This kind prepares a marked acceptance from the
departing party for a declared assignment.

## Upgrading to 2.0.1

Re-read `chain_conflict` on stored receipt results. Receipt verification
reports `"fork_evidenced"` whenever the supplied chain view is forked,
including a receipt that names an accepted revision on one branch. In 2.0.0
that receipt reported `"none"`. A receipt's outcome is the issuer's signed
claim, returned verbatim; do not present it as an observed effect. Generated
conformance files hold one canonical case per line, and the reader also
accepts the compact layout.

## Upgrading the companion signer

Pair verifier 3.0 with signer 2.0. Qualify and deploy the verifier first.
Then install the companion signer that declares verifier 3.0 and accepts
signing requests with explicit purposes.
