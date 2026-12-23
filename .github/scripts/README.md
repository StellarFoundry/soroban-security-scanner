# GitHub integration scripts

These scripts are **CI-only** helpers used by the workflows in
`.github/workflows/`. Unlike the offline tooling in `tools/`, they call the
GitHub CLI (`gh api`) and therefore need network access and a workflow token.

| Script | Purpose | Required token permission |
| ------ | ------- | ------------------------- |
| `pr_comment.py` | Create or update the single sticky pull-request summary comment from `--report` or `--body-file`. | `pull-requests: write` |
| `check_run.py` | Create a check run with inline annotations from a JSON report. | `checks: write` |

Both scripts never print or persist the token; `gh` reads it from `GH_TOKEN`.
They support `--dry-run` for local inspection.

`github_api.py` is the shared `gh api` wrapper. It reads an installation with
`get_installation` when a GitHub App caller needs the installation id (the
workflows use `GITHUB_TOKEN` and do not). Read-only requests retry transient
failures (HTTP 429/5xx, timeouts, connection resets) up to three attempts.
Mutating requests are never retried, because GitHub does not deduplicate
comment or check-run creation.

## GitHub App installations

`get_installation_id(repo)` is the safe entry point for opt-in App callers. It
validates the `OWNER/REPO` name, reads `GET repos/{owner}/{repo}/installation`,
checks that `id` is a positive bounded integer, and returns **only** that
integer. All other response fields, including any token-looking value, are
discarded. Store just the id keyed by repository: never store user tokens,
installation access tokens, PATs, refresh tokens, or private keys in files,
reports, artifacts, or logs. App-authenticated calls mint short-lived tokens
just in time and pass them only through the `gh` environment.

See [GitHub Integration](../../docs/github-integration.md#github-app-installation-opt-in)
for the permission matrix and installation flow.

Tests use a deterministic in-memory mock instead of `gh`; they need no token
and make no network calls. Run them with:

```bash
python -m unittest discover -s tests/github -v
```


## GitHub Enterprise Server

Set `SOROBAN_SCAN_GITHUB_API_URL` (for example `https://github.example.com/api/v3`)
to point both scripts at GitHub Enterprise Server. It is opt-in, validated
(HTTPS only, except loopback; no credentials, query or fragment), and the token
is still handled only by `gh` (`GH_ENTERPRISE_TOKEN` for Enterprise Server).
See [GitHub Integration](../../docs/github-integration.md#github-enterprise-server).
