# External agent (editor-driven) repo audit

With `REVIEW_PROVIDER=external_agent`, LLM-backed stages do not call a remote API. The worker creates an **agent task** (SQLite row + JSON bundle under `REVIEW_PROMPT_ARTIFACT_DIR`), sets the queue job to `waiting_for_agent`, and exits. You complete work in a local editor (for example Cursor), then submit JSON so the job is resumed.

This matches finding-work stages (`finding_primitive_validation`, triage, etc.) and now includes **repo audit** stages:

| Queue stage | Agent task `stage` | Result shape |
|-------------|-------------------|--------------|
| `repo_surface_plan` | `repo_surface_plan` | `repoClassification`, `threatModel`, `summary`, `surfaces[]` (see `coerceRepoSurfacePlanPayload` in `src/review-providers.ts`) |
| `repo_surface_investigation` | `surface_investigation` | `summary`, `analysisNotes`, `findings[]` (see `coerceSurfaceInvestigationPayload`) |

Repo-audit agent tasks use **`issue_id` = NULL** in `agent_tasks` (they are not tied to a `possible_cvss_issues` row).

## CLI workflow

1. Run workers with `REVIEW_PROVIDER=external_agent` and a normal repo-audit queue (checkout → inventory → surface plan → …).
2. List open tasks:  
   `node --experimental-strip-types src/cli.ts agent-tasks pull`
3. Each task includes `id`, `stage`, `queueJobId`, `promptText`, and context. Bundles are also written as `task-<id>.json` under `REVIEW_PROMPT_ARTIFACT_DIR`.
4. Produce JSON that matches the coercer for that `stage` (same fields as API/stub providers).
5. Submit:  
   `node --experimental-strip-types src/cli.ts agent-tasks complete --id=<taskId> --result=/path/to/result.json`  
   The CLI loads the task and normalizes the file with `coerceAgentTaskCompletionPayload(task.stage, json)` so repo-audit shapes are accepted (not only triage `coerceReviewPayload`).
6. The queue job returns to `pending`; run the repo-audit worker again to continue.

## Limitations

- **Full-review chunked surface investigation** (`auditMode=full_review` with multi-chunk paths) is **not** supported with `external_agent`. Use default single-chunk mode or `openai_compatible` / `codex_cli` for that path.
- Cursor does not expose a public HTTP “run this prompt” API; integration is **bundles + CLI** (or automation you build on top of the same SQLite store).

## Optional MCP automation

You can expose the same operations to Cursor via MCP: tools that call `AppStore.pullPendingAgentTasks`, `AppStore.getAgentTask`, and `AppStore.completeAgentTask` (same `dbPath` as the CLI). No first-party MCP server ships in this repo; implement a small Node MCP server in your environment if you want the agent to poll and submit without manual CLI use.
