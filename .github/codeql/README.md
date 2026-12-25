# CodeQL analysis

The advanced workflow scans Go, Python, and GitHub Actions with the default
query suite. Pushes and pull requests against `main`, weekly runs, and manual
runs trigger analysis.

`testdata` contains incomplete package-manager projects used as scan inputs.
In particular, `fixtures/go-vendor-workspace/go.work` deliberately references
an absent `app` module. These inputs must not be treated as buildable projects.
Python excludes `testdata` through `codeql-config.yml`. Go uses a traced manual
build of the main module (`go build -a -p 2 ./...`), which excludes `testdata`
and nested modules. Go does not support the configuration's `paths-ignore`
filter for compiled analysis.

## Activating the workflow

Once `.github/workflows/codeql.yml` is on `main`, switch the repository from
Default setup to Advanced setup under **Settings → Advanced Security → CodeQL
analysis**, then run the **CodeQL** workflow from Actions. Default setup blocks
uploads from advanced workflows, so adding the files alone does not activate
this configuration. Confirm that all three languages finish successfully and
that the Go analysis no longer reports a failed fixture project.

See GitHub's documentation on [limiting compiled analysis to built code](https://docs.github.com/en/code-security/reference/code-scanning/troubleshoot-analysis-errors/alerts-in-generated-code)
and [switching to advanced setup](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/configure-code-scanning/configuring-advanced-setup-for-code-scanning).
