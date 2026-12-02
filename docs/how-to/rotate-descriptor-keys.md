# Rotate descriptor keys

Use this guide if you maintain a party descriptor and need to commit to
successor keys or verify a published current and next descriptor pair.
The guide covers both commitment and possession-proof histories.

1. Pass the next descriptor's key declarations to
   `descriptorNextKeyCommitment`. Set the current descriptor's
   `next_key_commitment` to the returned digest.
2. For a revision-9 descriptor, pass the finalized claims without
   `possession_proofs` to `descriptorPossessionSigningInputs`. For each
   request, sign its transcript with the indicated active key. Add the
   signature and key thumbprint to `possession_proofs` in request order.
   Get the thumbprint with `signerThumbprint`.
3. Prepare the descriptor with its complete claims using the
   [signing API](../reference/api.md#signing). The continuity signature
   covers the proofs. Retain the signed history and the descriptor digest.
4. Pass the signed descriptor history, party ID, and current and next
   descriptor digests to `encodeDescriptorPublication`. Use publication
   revision 9 for a history whose final descriptor requires proofs.
   Verify it with the party pin and your retained descriptor checkpoint.

A revision-8 commitment opens against the same active thumbprints whether
the successor uses revision 8 or 9. Once a parent uses revision 9, each
child must use revision 9. A new proof is required from every active
key, including a key carried forward.

If an uncommitted parent has a usable continuity key, a successor can
retire or omit a lost key. A successor cannot omit a key from a
commitment it opens. If the promised set cannot sign, start a new
genesis and follow the charter's party replacement rules. Losing the last
eligible key for the departing party can prevent replacement through
the charter.

See [Signer scopes](../topics/signer-scopes.md) for the predecessor key's
scope when it signs a successor.
