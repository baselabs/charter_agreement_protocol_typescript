# Contributing

This guide covers qualification, corpus updates, and release preparation
for contributors and maintainers of the TypeScript verifier. For
vulnerability reporting, use the [security policy](SECURITY.md).

## Development and qualification

Qualification runs on GitHub-hosted runners through the
[CI workflow](.github/workflows/ci.yml). The workflow runs on the
maintainers' qualification branches. The default branch moves after
`qualified` succeeds. Use the workflow's environment for builds and tests.

[The toolchain file](.tool-versions) pins the CI runtimes. The Node matrix
uses the development version and the [supported floor](docs/reference/compatibility.md).
Both lanes use the pinned Bun version. The reference job installs the
pinned Erlang and Elixir versions. CI checks each runtime after installing it.

`npm run gate` and `npm run ci` require `python3` (Python 3.11 or newer)
with PyYAML installed.

The project groups its strict library and browser typechecks, test suites,
self-checks, site build, corpus reference check, and package inspection in
these commands for the qualification environment:

```console
npm ci
npm run check
```

`npm run check:package` checks the archive contents and reproducible
bytes, runs the installed [README quickstart](README.md#quickstart) and CLI,
and checks installed declarations. It writes the inspected archive to
`artifacts/package.tgz`.

## Refresh the certified corpus

1. Use a certified commit of the canonical Elixir source. Copy its
   `priv/conformance` index and listed case files to `conformance/`
   byte-for-byte. Keep the directory in sync with the certified index.
2. Record the source commit, verification semantics, and the base64url
   SHA-256 of the raw index in [reference.json](reference.json). Update
   the compiled corpus pins in [core.ts](core.ts) to match the certified
   index. The published archive fields identify the frozen compatibility
   baseline.
3. Run qualification. The reference check compares vendored files to
   Git blobs and checks that the published corpus inputs are retained.
   Its reverse differential requires a recorded witness for every
   changed result against the published verifier.

The reference job compares exact reports over the full certified corpus
using the Elixir runner from the pinned source. It uses Elixir 1.19 or 1.20
on OTP 28 or 29 linked to OpenSSL 3.5 or newer.

For Ed25519 admission work, build in the qualification environment with
`npm run build`. Then `npm run check:ed25519 -- /path/to/elixir/repository`
compares source and built predicates against the Elixir commit pinned
in [`check-ed25519.ts`](check-ed25519.ts) on 10,000 seeded inputs and 51
named edges for both keys and R values. The check compiles a temporary
copy of the reference with the R check exposed.

`npm run bench:ed25519` measures admission and native signature costs and
runs a valid chain with 80 descriptors, 200 revisions, and 400 acceptances.
Use these commands from the qualification environment when gathering
evidence for an admission change.

## Prepare and publish a release

1. Prepare a version commit with matching `package.json` and
   `package-lock.json` versions. Stamp the [changelog](CHANGELOG.md) for
   the target version and update the site version badge. Submit the whole
   commit through maintainer qualification. The release operator creates
   the [scoped release tag](docs/how-to/verify-release.md#release-source-attestation)
   after verification.
2. Give the release operator the repository, full commit SHA, version,
   release contents, and successful `qualified` run. The operator obtains
   owner approval and dispatches [the npm publish workflow](.github/workflows/publish.yml)
   from the default branch with that SHA as `release_commit`.
3. The workflow checks default-branch history, the successful qualification,
   and the absence of the release tag before checkout. It builds the package
   from the qualified commit and uses the registry script from the workflow
   revision. It refuses unknown package names, deprecated or unpublished
   versions, and served bytes that differ from the inspected archive. First
   publication requires the owner's decision.
4. The protected upload job verifies archive checksums and stages missing
   bytes with `npm stage publish --provenance` through OIDC. A staging run
   reports `publication: staged` and the SHA-512 integrity of the staged
   archive. A failed stage fails the upload job.
5. The owner approves the stage on npmjs.com with 2FA. Dispatch the same
   workflow with the same `release_commit` after approval. npm's OIDC
   credentials cannot read stages awaiting approval, so an earlier dispatch
   can attempt staging again and fail without replacing the pending bytes.
6. An identical served version yields `publication: served` and runs
   read-back. The workflow reads the npm tarball, compares the inspected
   bytes, and verifies the signed source commit. It then exports
   `charter-agreement-protocol-verifier-<version>.tgz`, the site archive,
   and `SHA256SUMS`. The site archive contains `index.html` and
   `release.json` at its root.
7. Compare the tarball with the npm bytes, then tag the commit named by
   `release.json`. For a paired release, publish and verify the verifier
   before publishing the companion signer.

For the consumer checks, see [Verify a release](docs/how-to/verify-release.md).
The release operator dispatches [the Pages workflow](.github/workflows/pages.yml)
from the default branch to deploy the static site through the `github-pages`
environment. Both publication workflows require explicit dispatch.

## Contribution terms

Contributions are licensed under [Apache-2.0](LICENSE) as described in
section 5 of the license. Sign off every commit under the Developer
Certificate of Origin (`git commit -s`). See the
[contribution terms](IPR.md).
