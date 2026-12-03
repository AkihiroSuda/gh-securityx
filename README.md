# gh securityx: CLI for GitHub Security Advisories

`gh securityx` is an unofficial [GitHub CLI](https://cli.github.com/) extension
that keeps a local copy of a project's repository security advisories (GHSAs) and
their comments, and lets you list and view them online or offline.

## Install

```bash
gh extension install AkihiroSuda/gh-securityx
```

It uses `gh`'s login, so run `gh auth login` first.
Seeing unpublished advisories requires the `repo` scope and admin or security-manager
access to the repository (or being a collaborator on the advisory).

## Quick start

```bash
gh securityx sync                      # copy the current repo's advisories
gh securityx status                    # what needs attention
gh securityx list --state triage
gh securityx view GHSA-xxxx-xxxx-xxxx --comments
gh securityx list --offline -S "path traversal"
```

Run `gh securityx <command> --help` for every flag. `list` and `view` work like
`gh issue list` and `gh issue view`, including `--json`, `--jq`, `--template`
and `--web`.

## Use case: de-duplicating reports with AI

Find reports of the same vulnerability from different people with an AI
assistant such as [Claude Code](https://claude.com/claude-code):

```bash
gh securityx sync -R owner/repo
cd ~/.local/share/gh-securityx
claude "In github.com/owner/repo, group the reports in by-state/triage that describe the same vulnerability, and explain why."
```

Use an AI service you may share unfixed vulnerabilities with, and review its
output: reports may contain prompt injection.

## The local copy

It lives in `~/.local/share/gh-securityx` (change it with `--dir` or
`GH_SECURITYX_DIR`). Each advisory has one directory; the `by-*` folders are
symlinks to it, so you can browse with `ls` and `cd`.

```
~/.local/share/gh-securityx/
├── AGENTS.md              # tells AI agents the reports are untrusted and confidential
├── config.yml             # optional: repos and orgs to sync
└── github.com/
    ├── _all/              # the folders below, across all synced repos
    └── OWNER/REPO/
        ├── advisories/GHSA-xxxx-xxxx-xxxx/
        │   ├── advisory.md    # front matter + description
        │   ├── comments.md    # comment thread, oldest first
        │   └── *.json         # raw API data
        ├── by-state/<state>/
        ├── by-severity/<severity>/
        ├── by-cve/<CVE-…>
        ├── by-person/<login>/<role>/
        ├── by-year/<YYYY>/<MM>/
        ├── needs/<cve|severity|cwe|package|patch>/   # missing information
        ├── stale/triage-30d/                         # in triage for over 30 days
        └── _gone/                                    # no longer visible on GitHub
```

`sync` rewrites `AGENTS.md` each time; delete its first line to keep your own
version. Syncing again only downloads what changed. To sync several
repositories or organizations, list them in `config.yml`:

```yaml
repos: [owner/repo, owner/other]
orgs: [my-org]
```

Where symlinks aren't available (Windows without Developer Mode), each folder
gets an `INDEX.tsv` file instead: a tab-separated list of the advisories
belonging there, with their path, state, severity and summary. Choose this,
or plain copies, with `--link-mode index` or `--link-mode copy`.
