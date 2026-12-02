# Rotate descriptor keys

Use this guide if you maintain a party descriptor and need to commit to
successor keys or verify a published current and next descriptor pair.
The guide covers descriptors at protocol revision 8.

1. Pass the next descriptor's key declarations to
   `descriptorNextKeyCommitment`. Set the current descriptor's
   `next_key_commitment` to the returned digest.
2. Prepare the descriptors using the [signing API](../reference/api.md#signing)
   and retain the signed history.
3. Pass the signed descriptor history, party ID, and current and next
   descriptor digests to `encodeDescriptorPublication` in the publication
   document. Pass its canonical output to `verifyDescriptorPublication` to
   check the signatures, the selected pair, and its commitment status.

See [Signer scopes](../topics/signer-scopes.md) for the predecessor key's
scope when it signs a successor.
