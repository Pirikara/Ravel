# Declared licenses

**Claim.** Ravel retains each supported declaration on the correct owner,
with its evidence and with only the interpretation justified by the source
format. This scope covers recorded metadata. License detection from source
contents and conclusions about applicable terms are outside it.

## Compare declarations before expressions

Use the [input and export rules](../../reference/licenses.md) and the
[embedded identifier list](../../../internal/licensing/README.md). Record
the package or root, source field, declared value, kind, evidence location
and any independently expected canonical expression. Keep a conflict visible
even when both individual identifiers are recognized.

| Case | Acceptance condition |
| --- | --- |
| A project declares a license and its dependency has none | The dependency remains without that declaration. |
| A Composer license array and a legacy npm array contain the same strings | Apply the specified alternatives rule only to Composer. |
| A custom name, license file or classifier is present | Preserve its declared kind and value without inventing an SPDX identifier. |
| The manifest and lock disagree about the root | Preserve both observations and the unresolved SPDX declaration. |
| A matching image lock and installed metadata both declare a license | Prefer the installed declaration. Check the correlation evidence if the lock supplies missing metadata. |

Check the native declaration first, then CycloneDX's declared entries and
Ravel properties, and SPDX's `licenseDeclared`, `licenseComments` and
`licenseConcluded`. The last stays `NOASSERTION`. Check the original
evidence through [merge](merge.md). Vary order or a source location alone
and compare `diff` with a real change in declared terms.

## Evidence and next step

[Integration cases](../../../integration/licenses_test.go) cover manifests,
lockfiles, installations and archives. The [export tests](../../../internal/export/licenses_test.go)
check the representation used by consumers.

```sh
go test ./internal/licensing ./internal/export -count=1
go test ./integration -count=1 -run '^(TestLicenseLockfilesAndManifests|TestInstalledLicenseMetadata|TestJavaScriptManifestLicenseDoesNotLeakToDependencies|TestLicenseArchives)$'
```

For each new metadata source, review the expected values independently of
the parser and include a missing or conflicting case. Score preservation
and interpretation separately. A silently transferred declaration or invented
expression fails the fixed example. Prefer reviewed samples and independent
expression checks when updating the identifier list.
