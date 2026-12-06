---
name: gh-write-ops-use-rest
description: gh pr review / gh issue create can fail with a phantom "API rate limit already exceeded" from GraphQL while every primary limit reads 5000/5000, and a tight `gh pr checks` loop hits the same message — post and poll via the REST API instead
type: reference
---

`gh pr review` and `gh pr create` go through GitHub's GraphQL API, which can
return `GraphQL: API rate limit already exceeded for user ID <id>` while
`gh api rate_limit` reports every resource at `used: 0, remaining: 5000`. That
is a *secondary* (content-creation) limit, which the `/rate_limit` endpoint does
not report, so there is nothing to wait for and no counter to read.

The REST equivalents are not affected and work immediately:

```
gh api --method POST repos/<owner>/<repo>/pulls/<n>/reviews \
  -f event=APPROVE -F body=@/tmp/review.md \
  --jq '{id: .id, state: .state, url: .html_url}'

gh api --method POST repos/<owner>/<repo>/issues \
  -f title="..." -F body=@/tmp/issue.md \
  --jq '{number: .number, url: .html_url}'
```

`-F body=@<file>` reads the file as the field value, which also sidesteps the
shell-quoting problem with a markdown body containing backticks, `$` and
apostrophes. Always confirm afterwards with
`gh api repos/<owner>/<repo>/pulls/<n>/reviews --jq '.[] | {user: .user.login, state: .state}'` —
a failed GraphQL write leaves nothing behind, but you want that on the record
before telling anyone it posted.

**Polling CI hits it too (2026-11-26, PR #415).** `gh pr checks` also goes
through GraphQL. Run every few seconds while waiting on CI, it failed with
`GraphQL: API rate limit already exceeded for user ID <id>` (whether that was
the secondary limit or the GraphQL budget was not checked). Read the head
commit's check runs over REST instead, with a sleep between reads:

```
gh api "repos/<owner>/<repo>/commits/<sha>/check-runs?per_page=100" \
  --jq '.check_runs[] | "\(.name)\t\(.status)\t\(.conclusion)"'

**A watcher's exit 1 is not always a CI failure (2026-11-30, PR #420).**
`gh run watch <id> --exit-status --interval 60`, run in the background, stopped
with `failed to get jobs: HTTP 502: Server Error` while the run was still
`in_progress`. Read the run before reporting anything, then re-arm the watcher;
a dead watcher is not a reason to rerun the run:

```
gh api repos/<owner>/<repo>/actions/runs/<id> \
  --jq '{status, conclusion, run_attempt}'

gh api "repos/<owner>/<repo>/actions/runs/<id>/jobs?per_page=100" \
  --jq '.jobs[] | [.name, .status, .conclusion, .started_at, .completed_at] | @tsv'
```

On a pull request the `Code Coverage` job alone took 1h51 (main, run for the
#419 merge) and 2h41 (#421's run) that day, so a run hours old with that one
job still running is normal, not stuck.
```
