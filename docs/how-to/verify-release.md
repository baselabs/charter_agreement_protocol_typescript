# Verify a release

Use this guide to check the integrity and source commit of the verifier
archive you install from npm. You need the matching GitHub release files,
the version you installed, and a GitHub CLI session that can download
attestations.

## Verify the archives

Download the archives and `SHA256SUMS` from the matching
[GitHub release](https://github.com/baselabs/charter_agreement_protocol_typescript/releases).
Run `sha256sum --check SHA256SUMS` in their directory. Compare the npm
tarball's base64-encoded SHA-512 with the value after `sha512-` in npm's
`dist.integrity`.

## Release source attestation

npm provenance identifies the default-branch workflow revision. The release
source attestation binds the qualified `release_commit` to the tarball's
digest. Compare that commit with the tag from the GitHub release. New
releases use `baselabs_charter_agreement_protocol_verifier-v<version>`.
Releases through 2.0.1 use `v<version>`.

Replace `<release-tag>` and `<version>` with the release tag and version.
Download the bundle before verifying it because GitHub's attestation API
cannot filter on custom predicate types.

```sh
published_commit=$(gh api "repos/baselabs/charter_agreement_protocol_typescript/commits/<release-tag>" -q .sha)
archive="charter-agreement-protocol-verifier-<version>.tgz"
digest=$(sha256sum < "$archive")
gh attestation download "$archive" --repo baselabs/charter_agreement_protocol_typescript &&
gh attestation verify "$archive" \
  --repo baselabs/charter_agreement_protocol_typescript \
  --bundle "sha256:${digest%% *}.jsonl" \
  --signer-workflow baselabs/charter_agreement_protocol_typescript/.github/workflows/publish.yml \
  --source-ref refs/heads/main \
  --predicate-type 'https://github.com/baselabs/charter_agreement_protocol_typescript/blob/main/README.md#release-source-attestation' \
  --format json |
  jq -e --arg commit "$published_commit" \
    'any(.[]; .verificationResult.statement.predicate.release_commit == $commit)'
```
