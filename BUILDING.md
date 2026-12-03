# Building

Requires Go (see the `go` line in [go.mod](go.mod)).

```bash
go build
```

This produces `gh-securityx` (`gh-securityx.exe` on Windows).

To use the local build as a `gh` extension, build it first and then install
the directory; `gh` runs the `gh-securityx` binary found there:

```bash
go build
gh extension install .
gh securityx --help
```

Rebuild after each change; the installed extension is a link to this
directory, so no reinstall is needed. Remove it with
`gh extension remove securityx`.

## Releasing

Push a `v*` tag. The [release workflow](.github/workflows/release.yml) uses
[`cli/gh-extension-precompile`](https://github.com/cli/gh-extension-precompile)
to build binaries for every platform and attach them to a GitHub release.
