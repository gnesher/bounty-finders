# New Bug Bounty

Queue-driven GitHub bug bounty discovery and audit workflow backed by SQLite.

## What It Does

- Scans GitHub for repositories that expose security or bounty policies
- Tracks all scanned repositories in SQLite
- Promotes validated repositories into a separate `valid_repositories` table
- Creates managed local checkouts for validated repositories
- Runs repo-scoped audits with attack-surface fan-out and finding-level validation/repro gates
- Stores candidate and verified findings in `possible_cvss_issues`
- Exposes queue management and review screens through a small built-in web app
- Supports direct review providers and external CLI/IDE agent pickup

## Requirements

- Node `>=25`
- A GitHub token for scanning

## Commands

```bash
npm run db:migrate
npm run scan
npm run worker:validate
npm run worker:repo-audit
npm run worker:checkout
npm run worker:inventory
npm run worker:surface-plan
npm run worker:surface
npm run worker:consolidate
npm run worker:validate-finding
npm run worker:repro
npm run worker:scope-review
npm run worker:submission-prep
npm run worker:codex
npm run worker:codex:validate
npm run worker:codex:valid
npm run worker:codex:issues
npm run web
npm run db:stats
npm run db:import:bounty-finder
npm run db:import:csvs
npm run agent:pull
node --experimental-strip-types src/cli.ts flow targeted-repo-scan --repo=owner/repo
```

Useful one-shot variants for local testing:

```bash
node --experimental-strip-types src/cli.ts scan --once
node --experimental-strip-types src/cli.ts worker validate --once
node --experimental-strip-types src/cli.ts worker repo-audit --once
node --experimental-strip-types src/cli.ts flow targeted-repo-scan --repo=owner/repo
```

Targeted end-to-end repo scan:

```bash
node --experimental-strip-types src/cli.ts flow targeted-repo-scan \
  --repo=owner/repo \
  --local-checkout=/absolute/path/to/local/repo
```

This creates an isolated runtime directory under `state/runtime/targeted-repo-scan/`, seeds the chosen GitHub repository into the SQLite queue, runs repository validation, and then drives the targeted repo through the repo-audit flow until it reaches `submit_ready`, a clean terminal state, or a blocked/manual-review state.

Dedicated repo-audit worker modes:

```bash
# valid_repository -> repository_checkout
npm run worker:checkout

# repo inventory and surface plan
npm run worker:inventory
npm run worker:surface-plan

# attack-surface investigation fan-out
npm run worker:surface

# finding-level gates
npm run worker:validate-finding
npm run worker:repro
npm run worker:scope-review
npm run worker:submission-prep
```

Codex-driven worker modes:

```bash
# Repository validation through Codex
npm run worker:codex:validate -- --concurrency=2

# valid_repository -> issue_discovery through Codex
npm run worker:codex:valid -- --concurrency=4

# possible_cvss_issue triage/reproduce/verify through Codex
npm run worker:codex:issues -- --concurrency=2
```

## Important Environment Variables

```bash
export GITHUB_TOKEN=ghp_...
export DB_PATH=./state/new-bug-bounty.db
export WEB_PORT=4310

# Scanner
export MIN_STARS=150
export SEARCH_WINDOW_DAYS=30
export INITIAL_SCAN_CURSOR=2018-01-01T00:00:00.000Z
export ALLOW_USER_OWNED_REPOS=false

# Review execution
export REVIEW_PROVIDER=stub
# REVIEW_PROVIDER=openai_compatible
# REVIEW_PROVIDER=external_agent
export REVIEW_MODEL=gpt-5.4-mini
export REVIEW_BASE_URL=https://api.openai.com/v1
export REVIEW_API_KEY=

# Repo audit runtime
export CHECKOUT_ROOT_DIR=./state/checkouts
export AUDIT_ARTIFACT_ROOT_DIR=./state/repo-audits
export RUNTIME_MODE=docker_with_host_fallback
export RUNTIME_EXECUTION_ENABLED=false
export RUNTIME_COMMAND_TIMEOUT_MS=300000
export MAX_REPO_SURFACE_FANOUT=4

# CVSS validation (submission_prep and strict review_ready gates)
export CVSS_STRICT_SUBMIT=false
export CVSS_SCORE_TOLERANCE=0.05

# Inventory signals for surface planning (manifest/lockfile hints + priorityHints)
export INVENTORY_SIGNALS_ENABLED=true

# Optional JSON rules for scope review (see Scope rules file below)
# export SCOPE_RULES_PATH=/absolute/path/to/scope-rules.json

# Require repro-evidence.json after successful repro (normally always written; strict fails if missing)
export REPRO_ARTIFACT_STRICT=false

# Append per-job timing JSONL from repo-audit workers (optional)
# export FLOW_METRICS_JSONL=./state/flow-metrics.jsonl

# Per-stage model overrides (openai_compatible only; falls back to REVIEW_MODEL)
# export REVIEW_MODEL_REPO_AUDIT=gpt-4.1-mini
# export REVIEW_MODEL_FINDING_WORK=gpt-5.4-mini

# Codex worker execution
export CODEX_BIN=codex
export CODEX_MODEL=gpt-5.4
export CODEX_SANDBOX=workspace-write
export CODEX_TASK_ARTIFACT_DIR=./state/codex-worker
```

## Review Providers

### `stub`

Deterministic placeholder provider. Good for bootstrapping the queue and UI.

### `openai_compatible`

Calls a chat-completions compatible endpoint and expects structured JSON back.

This now covers:

- `worker:validate`
- `worker:checkout`
- `worker:inventory`
- `worker:surface-plan`
- `worker:surface`
- `worker:consolidate`
- `worker:validate-finding`
- `worker:repro`
- `worker:scope-review`
- `worker:submission-prep`

`REVIEW_API_KEY` is optional for local servers like LM Studio. If the endpoint rejects OpenAI `response_format`, the worker retries automatically without it.

### LM Studio / Qwen

If LM Studio is running locally on the default port and Qwen 3.5 is already loaded:

```bash
export REVIEW_PROVIDER=openai_compatible
export REVIEW_BASE_URL=http://127.0.0.1:1234/v1
export REVIEW_MODEL=qwen/qwen3.5-9b
unset REVIEW_API_KEY
```

Then start workers normally:

```bash
# repository validation through Qwen
npm run worker:validate

# checkout and repo planning
npm run worker:checkout
npm run worker:inventory
npm run worker:surface-plan

# parallel surface investigation
npm run worker:surface

# finding-level gates
npm run worker:validate-finding
npm run worker:repro
npm run worker:scope-review
npm run worker:submission-prep
```

Example split:

```bash
npm run scan
npm run worker:validate
npm run worker:checkout
npm run worker:inventory
npm run worker:surface-plan
npm run worker:surface
npm run worker:surface
npm run worker:validate-finding
npm run worker:repro
npm run worker:scope-review
npm run worker:submission-prep
```

LM Studio model ids vary by how the model was loaded. In your current LM Studio session the loaded id is `qwen/qwen3.5-9b`. If that changes later, use the exact model name exposed by `GET /v1/models`.

### `external_agent`

Creates agent tasks instead of calling an API directly. Pull tasks with:

```bash
npm run agent:pull
```

Claim a task:

```bash
node --experimental-strip-types src/cli.ts agent-tasks claim --id=1 --claimed-by=codex
```

Complete a task from a JSON file:

```bash
node --experimental-strip-types src/cli.ts agent-tasks complete --id=1 --result=./result.json
```

Expected result shape:

```json
{
  "decision": "advance",
  "confidence": "high",
  "summary": "Concrete, operator-facing summary.",
  "evidence": ["short fact 1", "short fact 2"],
  "suspectedIssueType": "xss",
  "cvssVector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
  "cvssScore": 6.1
}
```

## Codex Queue Workers

`worker codex` is different from `REVIEW_PROVIDER=external_agent`.

- `worker codex` claims queue jobs directly and invokes the local `codex` CLI itself.
- `external_agent` creates manual agent tasks that you pull and complete separately.

The Codex worker writes artifacts for each queue job under `state/codex-worker/`, including:

- `context.json`
- `prompt.txt`
- `response.json`
- `stdout.log`
- `stderr.log`

`worker codex` still supports repository validation and the legacy issue-discovery / review path. The new repo-audit queues are driven by the standard workers above.

Example split for the current Codex-supported queue layout:

```bash
# 1 scanner
npm run scan

# 4 Codex workers for legacy valid_repository issue discovery
npm run worker:codex:valid -- --concurrency=4

# 2 Codex workers for legacy possible_cvss_issue triage/reproduce/verify
npm run worker:codex:issues -- --concurrency=2
```

If you also want newly scanned repositories to be validated by Codex, run:

```bash
npm run worker:codex:validate -- --concurrency=1
```

## Web Dashboard

Start it with:

```bash
npm run web
```

Then open `http://127.0.0.1:4310`.

The dashboard includes:

- overview counts
- scanner status with start/stop controls
- scanned repositories
- valid repositories
- repository checkouts and audit runs
- attack-surface fan-out status
- possible CVSS issues
- queue management
- external agent tasks

The app now auto-loads `.env` from the repo root if present, so dashboard-started scanner processes inherit `GITHUB_TOKEN` without manual shell export.

## Tests

```bash
npm test
```

## CVSS scores (provisional vs validated)

- **Provisional** `cvss_score` / `cvss_vector` on `possible_cvss_issues` come from the review provider (LLM) and imports.
- **Validated** base scores are computed from the vector string using CVSS v3 base metrics (see `cvss3` package); results are stored under `raw_metadata.cvssValidation` and `findings/issue-<id>/cvss-validation.json` at submission prep.
- Set `CVSS_STRICT_SUBMIT=true` to **fail** `finding_submission_prep` (and `review_ready` in `AUDIT_MODE=full_review`) when the vector is missing, invalid, or the stated score differs from the computed base score by more than `CVSS_SCORE_TOLERANCE`.

## Scope rules file

When `SCOPE_RULES_PATH` points to a JSON file:

```json
{
  "version": 1,
  "reportingUrlIncludes": ["hackerone.com", "immunefi.com"],
  "titleForceManual": ["supply chain", "third party"]
}
```

- `reportingUrlIncludes`: if the validated repository `reportingUrl` or `programUrl` contains any substring (case-insensitive), a model `manual_scope_review` may be upgraded to `likely_in_scope`.
- `titleForceManual`: if the issue title or summary contains any substring, manual scope review is forced before calling the model.

## Repro evidence

After a successful repro gate, the worker writes `findings/issue-<id>/repro-evidence.json` (manifest of command logs and mode). `REPRO_ARTIFACT_STRICT=true` causes the job to fail if that manifest cannot be written.

## Operations: metrics and dead-letter replay

- **Flow metrics**: `runRepoAuditFlowLoop` records each step in `steps.jsonl` with a `durationMs` field when driven by the flow loop. Set `FLOW_METRICS_JSONL` to append one JSON line per completed repo-audit worker job (stage, duration, outcome).
- **Dead-letter jobs**: Query `queue_jobs` where `status='dead_letter'`, fix the underlying cause (provider, prompt, or data), then reset affected rows to `pending` with `attempt_count=0` or use `replayProviderRelatedRepoAuditFailures` / your normal retry path as documented for provider recovery.

## Legacy Import

To migrate repository-level data from the old `bounty-finder` SQLite DB:

```bash
npm run db:import:bounty-finder
```

Or point to a different source file:

```bash
node --experimental-strip-types src/cli.ts db import-bounty-finder --source=/path/to/bounty-finder.db
```

This imports:

- all legacy scanned repositories into `scanned_repositories`
- non-noise legacy findings into `valid_repositories`
- `repo_checkout` queue jobs for each imported valid repository
- the legacy scan cursor into the new `scan_state`

It does not fabricate historical CVSS issues, because the old DB did not store issue-level audit data.

## CSV Imports

To import additional valid repositories from `source-review-projects.csv` and issue-level audit data from `audit-findings-tracker.csv`:

```bash
npm run db:import:csvs
```

Defaults:

- project CSVs:
  - `/Users/guy.nesher/play/bug-bounty/bug-bounties/source-review-projects.csv`
  - `/Users/guy.nesher/play/bug-bounty/auto-finder/source-review-projects.csv`
- audit CSV:
  - `/Users/guy.nesher/play/bug-bounty/auto-finder/audit-findings-tracker.csv`

Override them if needed:

```bash
node --experimental-strip-types src/cli.ts db import-csvs \
  --projects=/path/projects-a.csv,/path/projects-b.csv \
  --audit=/path/audit-findings-tracker.csv
```
