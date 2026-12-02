# Upgrade the verifier

Use this guide to update an integration that already uses the verifier.
Check the [compatibility policy](../reference/compatibility.md) and the
[changelog](../../CHANGELOG.md) for your starting version. Keep the package
version with stored verification results so you can verify them again when
you upgrade.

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

Check the companion signer's verifier dependency when upgrading both packages.
Signer 1.1.0 depends on verifier `^2.0.0`, so verifier 2.0.1 satisfies it
without a second copy.
