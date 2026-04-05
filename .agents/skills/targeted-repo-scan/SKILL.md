---
name: targeted-repo-scan
description: >-
  Run a full targeted repository scan through the SQLite queue. Use when asked
  to investigate one specific GitHub repo end to end until it produces
  submit-ready findings, finishes clean, is rejected before audit, or blocks on
  manual review.
---

# Targeted Repo Scan

Use this skill when the user names a specific GitHub repository and wants it driven through the full audit pipeline — from metadata fetch through validation, checkout, inventory, surface investigation, finding promotion, and (if applicable) submission prep.

The pipeline runs inside an **isolated runtime directory** with its own SQLite DB, so it never touches the main scanner database.

## Step 1 — Verify Preconditions

Before running anything, confirm the environment is ready.

```bash
echo "GITHUB_TOKEN set: ${GITHUB_TOKEN:+yes}"
echo "REVIEW_PROVIDER: ${REVIEW_PROVIDER:-not set}"
```

Required:

- `GITHUB_TOKEN` must be set and valid for the target repo (public repos need basic token; private repos need appropriate scopes).

Review provider must be configured for the desired run mode:

| Provider value | When to use |
|---|---|
| `stub` | Fast smoke tests — no real LLM calls |
| `openai_compatible` | Model-backed runs (local or remote) |
| `external_agent` | Only when the user explicitly wants agent task pickup |

If the user provides a local checkout path, verify it exists:

```bash
test -d "/absolute/path/to/repo" && echo "OK" || echo "MISSING"
```

Normalize the repo identifier — the CLI accepts `owner/repo`, full GitHub URLs, or `.git` suffixes:

- `https://github.com/owner/repo` → `owner/repo`
- `owner/repo.git` → `owner/repo`

## Step 2 — Run the Scan

This command runs the **entire pipeline end-to-end** (validation → checkout → inventory → surface plan → surface investigation → consolidation → finding stages). It can take several minutes depending on repo size and review provider latency.

```bash
node --experimental-strip-types src/cli.ts flow targeted-repo-scan \
  --repo=owner/repo \
  --local-checkout=/absolute/path/to/local/repo
```

Optional flags:

- `--run-dir=/absolute/path/to/run` — control the isolated runtime root
- `--log-dir=/absolute/path/to/logs` — override the flow log directory

If `--run-dir` is omitted, a timestamped directory is created under `state/runtime/targeted-repo-scan/`.

If a local checkout exists on disk, always pass `--local-checkout` to skip the clone step and save time.

**This is a long-running command.** Background it and monitor the terminal output. The command prints a JSON summary to stdout when it finishes.

## Step 3 — Interpret the Result

The command exits with a JSON object. The `outcome` field determines the next action.

### outcome: `findings_ready`

One or more issues reached `submit_ready` or `submitted`.

Action:
1. Report the count and IDs from `reportableIssueIds`.
2. Query the isolated DB for finding details (see Step 4).
3. Summarize each finding for the user (title, type, CVSS, confidence).
4. Ask the user whether to proceed with triage or submission.

### outcome: `clean`

The repo completed the full flow with no promoted findings, or every finding ended in `rejected` / `duplicate`.

Action:
1. Report the result to the user.
2. Mention `issueCounts` if any findings were examined and rejected.
3. Provide the `runDir` path in case the user wants to inspect logs.

### outcome: `not_accepted`

The repo never entered the audit flow. Common reasons: filtered by heuristics, missing `SECURITY.md`, weak policy signals, validation rejection.

Action:
1. Report the `reason` field to the user in plain language.
2. If `validationReason` contains `missing_security_file` or `filtered`, explain what that means.
3. Suggest alternatives if applicable (different repo, manual override).

### outcome: `blocked`

The automated flow stopped short of a terminal state. The repo is **not** clean — something needs investigation.

Action:
1. **Do NOT collapse this into "clean".** Always surface the block reason.
2. Report the `reason` field.
3. Query the isolated DB for dead-letter jobs and issue state (see Step 4).
4. Check the flow logs at `flowLogDir` for details.
5. Common block causes:
   - Dead-letter job (a stage failed after max retries)
   - Manual scope review required
   - Repro gate not satisfied
   - `repo_audit_runs.run_status = 'blocked'`

## Step 4 — Inspect the Isolated DB

The scan creates its own SQLite database at `<runDir>/state.db`. All queries in this section target that DB — **never the main `state/new-bug-bounty.db`**.

The `dbPath` field in the JSON result gives the exact path.

### List all issues with their current stage

```bash
sqlite3 <dbPath> "
  SELECT i.id, i.title, i.stage, i.status, i.confidence,
         i.cvss_score, i.suspected_issue_type, i.technical_status
  FROM possible_cvss_issues i
  ORDER BY i.cvss_score DESC;"
```

### Read full details for a specific issue

```bash
sqlite3 -json <dbPath> "SELECT * FROM possible_cvss_issues WHERE id = <ID>;"
```

Key fields: `title`, `summary`, `evidence_excerpt`, `suspected_issue_type`, `cvss_vector`, `cvss_score`, `review_notes`, `raw_metadata_json`.

### Check queue jobs for errors

```bash
sqlite3 <dbPath> "
  SELECT id, job_type, entity_type, entity_id, stage, status,
         attempt_count, last_error
  FROM queue_jobs
  WHERE status IN ('failed', 'dead_letter')
  ORDER BY updated_at DESC;"
```

### Check the repo audit run status

```bash
sqlite3 -json <dbPath> "
  SELECT id, valid_repository_id, run_status, technical_status,
         submission_posture, blocked_reason
  FROM repo_audit_runs;"
```

### Check audit surfaces

```bash
sqlite3 <dbPath> "
  SELECT id, surface_key, surface_title, status, summary
  FROM audit_surfaces
  ORDER BY id;"
```

### Read flow logs

The flow logger writes to `<flowLogDir>/`:

- `changes.md` — high-level flow events (start, repo selected, completed/quarantined)
- `steps.jsonl` — one JSON line per worker step (stage, outcome, errors)
- `repos.jsonl` — terminal state per repository
- `quarantined-repos.json` — repos that hit a block reason

```bash
cat <flowLogDir>/changes.md
```

## Troubleshooting

| Symptom | Likely cause | Fix |
|---|---|---|
| `Error: Invalid GitHub repository name` | Repo string not in `owner/repo` format | Normalize the URL before passing `--repo` |
| `Error: Local checkout path does not exist` | `--local-checkout` path is wrong or relative | Use an absolute path; verify with `ls` |
| HTTP 401 / 403 from GitHub API | `GITHUB_TOKEN` missing, expired, or lacks scope | Re-export a valid token |
| HTTP 404 from GitHub API | Repo does not exist or is private without token scope | Verify repo exists; check token permissions |
| Outcome `not_accepted` with `missing_security_file` | Repo has no `SECURITY.md` or `.github/SECURITY.md` | This repo likely has no bounty program |
| Outcome `blocked` with dead-letter job | A pipeline stage failed after max retries | Query dead-letter jobs (Step 4), read `last_error` |
| Command hangs with no output | Review provider unreachable or slow | Check `REVIEW_BASE_URL` connectivity; consider `REVIEW_PROVIDER=stub` for testing |

## Constraints

- **NEVER** confuse the isolated DB (`<runDir>/state.db`) with the main DB (`state/new-bug-bounty.db`). All queries for a targeted scan must use the isolated DB path from the JSON result.
- **NEVER** claim a `blocked` repo is clean. Always surface the block reason to the user.
- **ALWAYS** report `runDir`, `dbPath`, and `flowLogDir` to the user so they can inspect the run later.
- **ALWAYS** report the full `outcome` and `reason` — do not paraphrase away important detail.
- Do **NOT** modify scanner source code (files in `src/`).
- Do **NOT** modify the database schema or migration code.
- When the outcome is `findings_ready`, do not auto-approve findings — present them to the user for review.
