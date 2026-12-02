# Signer scopes

This page describes how the verifier applies scopes on party descriptors
that declare them. Use it when you integrate signature verification or review why a
verified artifact does or does not count toward a quorum.

## Scope declarations

A descriptor at revision 8 or 9 may declare `signing_scopes`, an array of up to 64
role entries. Each entry has a `role` and up to 32 `signers`. A signer
entry has a `key_thumbprint` from an active verification key and an
`artifact_kinds` array drawn from `acceptance`, `descriptor`, `receipt`,
and `termination`.

Roles, thumbprints within each role, and kinds within each signer entry are
sorted and unique. Omission leaves the descriptor unrestricted. An empty
scope array permits no match.

`signerThumbprint` identifies a descriptor key by its algorithm and public
key bytes. Renaming its key ID preserves that identity. The predecessor must
match `descriptor` under some role for its signing key to sign a successor.

## Verification facts

Acceptances and terminations use the descriptor digest in their signed claims.
Receipts look up the issuing role in the named accepted revision. These
verifiers report `scope_status` (`not_required`, `matched`, `outside`,
or `not_verified`) and `signer_thumbprint`.

Receipts whose named revision is proposed or absent have
`not_verified` scope and a null scope thumbprint. Receipt scope is
descriptive. The verified signature has its own key provenance.

Chain verification keeps every verified acceptance. It records the first
applicable `credit_reason` in order (`descriptor_contested`,
`arbiter_not_counted`, `role_outside_quorum`, then `signer_outside_scope`). A replacement vote uses
the predecessor's acceptance rule. An ordinary vote can still count under
the predecessor's rule when a successor narrows its quorum.

A vote with a reason has `credit: "uncredited"` and contributes no quorum vote.
Every candidate party supplies ordinary assignment assent even if its role is
outside the quorum. A contested descriptor or an outside signer
cannot supply that assent.

Eligible votes have `credit: "not_required"` and a null reason.
Single-artifact acceptance verification reports contested descriptor
positions as uncredited. Other positions return `credit: "not_evaluated"`
and a null reason. Outside termination notices remain visible and contribute
no termination votes.

## Signing errors

Checked signing refuses outside scope with `signing_refused`. An outside
descriptor successor returns `descriptor_chain_invalid` in verification and
checked preparation. See the [signing API](../reference/api.md#signing).
