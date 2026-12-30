# Contributing to Ravel

Thanks for helping make Ravel's SBOM claims more useful and more trustworthy.

## Report an issue

For a scan error, include the Ravel command, the input format and version, the expected result, the actual result, and the relevant coverage report. A small, redacted fixture makes a report much easier to reproduce. Remove credentials, private registry tokens, and proprietary package data before sharing files or command output.

For a feature request, describe the input or workflow and the evidence Ravel could use to support the new claim. See [supported inputs](docs/reference/supported-inputs.md) and [known limits](docs/reference/limitations.md) first.

## Make a change

Ravel requires Go 1.27 or newer. If Go is not installed, install [mise](https://mise.jdx.dev/), review the checked-in `mise.toml`, then run `mise trust` and `mise install` in the repository. It selects the latest Go 1.27 patch release, matching `go.mod` and CI. Run commands through `mise exec --` if mise is not activated in your shell.

Build and run the test suite with:

```sh
go build ./cmd/ravel
go test ./... -count=1
go vet ./...
```

Keep identity, dependency, origin, and coverage claims tied to source evidence. If an input cannot establish a fact, preserve that uncertainty instead of filling it in from convention. New collectors and parser changes should include representative real-format fixtures and assertions for both supported and ambiguous cases. The [development guide](docs/maintainers/development.md) describes the integration suite.

Open a pull request with a short explanation of the behavior, the evidence used, and the tests you ran. The [assurance matrix](docs/quality/assurance-matrix.md) lists focused checks for each domain. The [review questions](docs/quality/strategy.md#applying-this-in-a-change) can help describe a change in scope or evidence. CI runs the full Go test suite and `go vet` on pull requests.

Keep exploratory investigations and their measurements in the ignored `comparison/` directory. Commit repeatable checks, required input pins and reduced regression tests. See [where to keep evidence](docs/quality/strategy.md#where-to-keep-evidence).

## Update the documentation

Link new user-facing features from the [documentation index](docs/README.md). Put task instructions in `docs/guides/`, field definitions and coverage limits in `docs/reference/`, evaluation methods in `docs/benchmarks/`, and contributor procedures in `docs/maintainers/`. When a command has a dedicated guide, link to it from the [CLI guide](docs/cli.md).
