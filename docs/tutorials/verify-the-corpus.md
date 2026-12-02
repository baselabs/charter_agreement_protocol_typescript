# Verify the certified corpus

Use this tutorial to run the verifier against the corpus included in the npm
package and read the result. It is for developers trying the verifier before
integrating it.

Install the package using the [README](../../README.md#install). In that
project, invoke the installed CLI:

```console
npx cap-verifier
```

The CLI writes a canonical JSON report to standard output. Check that
`agreement` is `true`. Exit status `0` means every case agrees with the
certified expectations. Exit status `1` means a disagreement or a failure
to complete verification. Incorrect command syntax exits with status `2`.

Pass a directory explicitly when you have a separate copy of the corpus:

```console
npx cap-verifier --corpus DIRECTORY
```

The [conformance evidence](../topics/conformance-evidence.md) page explains
which corpus the verifier accepts. For a JavaScript example, see the
[quickstart](../../README.md#quickstart).
