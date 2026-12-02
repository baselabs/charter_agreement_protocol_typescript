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

## Upgrading the companion signer

Check the companion signer's verifier dependency when upgrading both packages.
Signer 0.3.0 depends on verifier `^0.7.0` and resolves its own verifier if your
application uses verifier 2.x.
