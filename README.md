# @charter-agreement-protocol/verifier

[![CI](https://github.com/baselabs/charter_agreement_protocol_typescript/actions/workflows/ci.yml/badge.svg)](https://github.com/baselabs/charter_agreement_protocol_typescript/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/@charter-agreement-protocol/verifier)](https://www.npmjs.com/package/@charter-agreement-protocol/verifier)
[![Docs](https://img.shields.io/badge/docs-guides-blue)](#documentation)
[![License](https://img.shields.io/npm/l/@charter-agreement-protocol/verifier)](LICENSE)

An independent TypeScript verifier for the
[Charter Agreement Protocol](https://hex.pm/packages/charter_agreement_protocol)
(CAP). It gives developers a way to check signed charter evidence offline in
Node or a browser, including party descriptor histories, charter revisions,
acceptances, termination notices, and action receipts.

## Why use CAP with the agents you already run

Your agents already do the work. CAP keeps the agreement they work under: the exact terms each
party signed, which version is in force, and which version an action was taken under. This package
checks that record in Node or a browser, with code that shares nothing with the Elixir reference,
so the other side of an agreement can check your evidence without running your stack.

| | Your agents today | With CAP added |
|---|---|---|
| What did the other party agree to? | A PDF, an email, or a row in a database | The exact bytes each party signed with its own key |
| Which version applied on a given date? | Whatever the records say now | Worked out from the signed versions for any moment you name |
| Terms change, a party is replaced, or the agreement ends | Someone edits the record | Each step is signed, and this verifier checks each one |
| Two versions are in circulation | Usually found during a dispute | Conflicting signed versions are reported as evidence |
| What did an agent do, and under which terms? | The operator's logs | A signed receipt names the exact version; checking it shows whether that version was in force and whether the record shows conflicting versions |
| Who can check all of this | The operator, from its own systems | Anyone with Node or a browser, offline; this verifier and the Elixir one must agree on every case in a public test corpus |

**In everyday terms.** A supplier runs its agents on Elixir; its customer's systems are JavaScript.
When they disagree about which rate applied to an order, the customer checks the signed versions
and the receipt with this package and reaches the same answer the supplier's own verifier gives,
without trusting the supplier's software. The package settles which version governed; what the
customer does about the invoice stays in the customer's code.

**Where CAP adds little**

If you already run the Elixir verifier and nobody else needs to check your records in JavaScript,
this package adds a second, independent opinion, not new facts.

**Where CAP earns its place**

- The other party runs JavaScript and will not run your Elixir stack to check your records.
- A browser or Node service has to check an agreement offline, with no call back to you.
- Two implementations that share no code agreeing on every test case is the assurance you need.

**What CAP does not do**

It does not stop an agent from acting outside the terms. It checks evidence and reports what it
proves and what it does not. Your application decides what an agent may do.

**Related open protocols.** Each does one job and can be used without the others. [ABP](https://github.com/baselabs/agent_blueprint_protocol) describes an agent and its declared limits so a host can check them. [CAP](https://github.com/baselabs/charter_agreement_protocol) records what the parties agreed and which version is in force. [BAP](https://github.com/baselabs/bounded_authority_protocol) lets a service check a signed grant for each action an agent attempts. [RequestSeal](https://github.com/baselabs/request_seal) lets a receiver check which key signed each HTTP request or response and that the signed parts arrived unchanged.

## Install

```console
npm install @charter-agreement-protocol/verifier
```

## Quickstart

Recompute the verdicts in the certified conformance corpus shipped with the
package.

```js
import { reportFor } from "@charter-agreement-protocol/verifier";
import { createRequire } from "node:module";
import { dirname, join } from "node:path";

const require = createRequire(import.meta.url);
const corpusRoot = join(dirname(require.resolve("@charter-agreement-protocol/verifier/package.json")), "conformance");
const report = reportFor(corpusRoot);
console.log(report.bytes);   // canonical JSON report
process.exitCode = report.exitStatus; // 0 = all certified cases recomputed and agreed
```

## Documentation

- Tutorials: [Verify the certified corpus](docs/tutorials/verify-the-corpus.md).
- Topics: [Conformance evidence](docs/topics/conformance-evidence.md) and [Signer scopes](docs/topics/signer-scopes.md).
- How-to: [Rotate descriptor keys](docs/how-to/rotate-descriptor-keys.md), [Upgrade the verifier](docs/how-to/upgrading.md), and [Verify a release](docs/how-to/verify-release.md).
- Reference: [TypeScript API](docs/reference/api.md).

### Release source attestation

See [Release source attestation](docs/how-to/verify-release.md#release-source-attestation).

## Compatibility

See [Compatibility](docs/reference/compatibility.md) for supported Node and package versions.

## License

[Apache-2.0](LICENSE). Maintained by BaseLabs Holdings LLC. See [NOTICE](NOTICE).
