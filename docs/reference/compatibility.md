# Compatibility

Use this reference to choose a Node version or assess how a release affects
your integration. It covers runtime requirements, security support, and
changes to the public contract.

| Dependency | Supported range | Floor | Reason |
|---|---|---|---|
| Node.js | `>=24.8.0` | 24.8.0 | Native ML-DSA support in Node's crypto library |

The verifier uses Node built-ins and has zero runtime package dependencies.

## Security support

| Verifier version | Security fixes |
|---|---|
| 2.x | Supported |
| Earlier releases | [Upgrade to 2.x](../how-to/upgrading.md) |

Report vulnerabilities using the [security policy](../../SECURITY.md).

## Semantic Versioning

The public JavaScript exports, TypeScript contracts, and documented option
and error shapes follow Semantic Versioning. Removing or renaming a public
surface or changing valid-input behavior incompatibly requires a major
release. An incompatible change to a closed TypeScript union also requires
a major release.

New exports, optional options, and optional fields are minor additions.
Compatible bug and security fixes can tighten malformed-input handling.
The [changelog](../../CHANGELOG.md) records those changes. Package versions
do not change an artifact's `protocol_revision`.
