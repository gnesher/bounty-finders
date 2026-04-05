import fs from "node:fs";
import type http from "node:http";
import path from "node:path";
import { pathToFileURL } from "node:url";

import { writeSurfaceCoverageGapArtifacts } from "./audit-gap-report.ts";
import { loadConfig } from "./config.ts";
import { runCodexWorker } from "./codex-worker.ts";
import { importBountyFinderSqlite } from "./import-bounty-finder.ts";
import { importCsvData } from "./import-csv-data.ts";
import { runLocalRepoReview } from "./local-repo-review.ts";
import { runRepoAuditFlowLoop } from "./repo-audit-flow.ts";
import { REPO_AUDIT_WORKER_STAGE_GROUPS, runRepoAuditWorker } from "./repo-audit-workers.ts";
import { AppStore } from "./store.ts";
import { ScannerService } from "./scanner.ts";
import { runTargetedRepoScan } from "./targeted-repo-scan.ts";
import { startWebServer } from "./web.ts";
import { coerceAgentTaskCompletionPayload, coerceReviewPayload } from "./review-providers.ts";
import { replayProviderRelatedRepoAuditFailures } from "./provider-failure-replay.ts";
import { runAuditWorker, runValidationWorker } from "./workers.ts";
import { toInteger } from "./utils.ts";

async function main(): Promise<void> {
  const config = loadConfig();
  const store = new AppStore(config.dbPath);
  store.migrate(config.initialScanCursor);

  const [command, subcommand, ...rest] = process.argv.slice(2);
  const once = rest.includes("--once");
  const workerId = `pid-${process.pid}`;

  try {
    if (command === "scan") {
      const scanner = new ScannerService(config, store);
      await scanner.run({ once, workerId: `scan-${workerId}` });
      return;
    }

    if (command === "worker" && subcommand === "validate") {
      await runValidationWorker(config, store, `validate-${workerId}`, { once });
      return;
    }

    if (command === "worker" && subcommand === "audit") {
      const entityType = readOptionalFlag(rest, "--entity-type") as "valid_repository" | "possible_cvss_issue" | null;
      const stages = readOptionalFlag(rest, "--stage")
        ?.split(",")
        .map((entry) => entry.trim())
        .filter(Boolean);
      await runAuditWorker(config, store, `audit-${workerId}`, { once, entityType: entityType ?? undefined, stages });
      return;
    }

    if (command === "worker" && (subcommand === "repo-audit" || subcommand === "checkout" || subcommand === "inventory" || subcommand === "surface-plan" || subcommand === "surface" || subcommand === "consolidate" || subcommand === "validate-finding" || subcommand === "repro" || subcommand === "scope-review" || subcommand === "submission-prep")) {
      const stageGroupKey =
        subcommand === "repo-audit"
          ? null
          : subcommand.replaceAll("-", "_");
      const entityType = readOptionalFlag(rest, "--entity-type") as
        | "valid_repository"
        | "repo_audit_run"
        | "audit_surface"
        | "possible_cvss_issue"
        | null;
      const stagesFromFlag = readOptionalFlag(rest, "--stage")
        ?.split(",")
        .map((entry) => entry.trim())
        .filter(Boolean);
      const stages = stagesFromFlag ?? (stageGroupKey ? REPO_AUDIT_WORKER_STAGE_GROUPS[stageGroupKey] ?? [] : []);
      const defaultJobType =
        stages.some((stage) => stage.startsWith("finding_")) || stages.includes("submit_ready")
          ? "finding_work"
          : "repo_audit";
      const jobType = readOptionalFlag(rest, "--job-type") ?? (subcommand === "repo-audit" ? undefined : defaultJobType);
      const validRepositoryId = toInteger(readOptionalFlag(rest, "--valid-repository-id") ?? undefined, NaN);
      await runRepoAuditWorker(config, store, `repo-audit-${workerId}`, {
        once,
        jobType,
        entityType: entityType ?? undefined,
        stages,
        validRepositoryId: Number.isFinite(validRepositoryId) ? validRepositoryId : undefined
      });
      return;
    }

    if (command === "worker" && subcommand === "codex") {
      const entityType = readOptionalFlag(rest, "--entity-type") as
        | "scanned_repository"
        | "valid_repository"
        | "possible_cvss_issue"
        | null;
      const jobType = readOptionalFlag(rest, "--job-type") ?? undefined;
      const stages = readOptionalFlag(rest, "--stage")
        ?.split(",")
        .map((entry) => entry.trim())
        .filter(Boolean);
      const concurrency = toInteger(readOptionalFlag(rest, "--concurrency") ?? undefined, 1);
      await runCodexWorker(config, store, `codex-${workerId}`, {
        once,
        concurrency,
        jobType,
        entityType: entityType ?? undefined,
        stages
      });
      return;
    }

    if (command === "web") {
      const server = startWebServer(config, store);
      console.log(`Web dashboard listening on http://127.0.0.1:${config.webPort}`);
      const shutdown = createWebShutdownHandler(server, store);
      process.once("SIGINT", shutdown);
      process.once("SIGTERM", shutdown);
      return;
    }

    if (command === "flow" && subcommand === "repo-audit-loop") {
      const validRepositoryId = toInteger(readOptionalFlag(rest, "--valid-repository-id") ?? undefined, NaN);
      const logDir = readOptionalFlag(rest, "--log-dir");
      await runRepoAuditFlowLoop(config, store, `repo-audit-flow-${workerId}`, {
        validRepositoryId: Number.isFinite(validRepositoryId) ? validRepositoryId : undefined,
        untilEmpty: rest.includes("--until-empty"),
        logDir
      });
      return;
    }

    if (command === "flow" && subcommand === "surface-gap-report") {
      const artifactRoot = readRequiredFlag(rest, "--artifact-root");
      const result = writeSurfaceCoverageGapArtifacts(path.resolve(artifactRoot));
      console.log(JSON.stringify({ gapsPath: result.gapsPath, zeroFindingHighPriorityKeys: result.report.zeroFindingHighPriority.map((r) => r.surfaceKey) }, null, 2));
      return;
    }

    if (command === "flow" && subcommand === "targeted-repo-scan") {
      const repo = readRequiredFlag(rest, "--repo");
      const localCheckoutPath = readOptionalFlag(rest, "--local-checkout");
      const runDir = readOptionalFlag(rest, "--run-dir");
      const logDir = readOptionalFlag(rest, "--log-dir");
      store.close();
      const result = await runTargetedRepoScan(config, `targeted-repo-scan-${workerId}`, {
        repo,
        localCheckoutPath,
        runDir,
        logDir
      });
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    if (command === "flow" && subcommand === "local-repo-review") {
      const checkoutPath = readRequiredFlag(rest, "--checkout");
      const repoName = readRequiredFlag(rest, "--repo-name");
      const runDir = readOptionalFlag(rest, "--run-dir");
      const logDir = readOptionalFlag(rest, "--log-dir");
      const fullReview = rest.includes("--full-review");
      const skipCheckoutJob = rest.includes("--skip-checkout");
      store.close();
      const result = await runLocalRepoReview(config, `local-repo-review-${workerId}`, {
        checkoutPath,
        repoName,
        fullReview,
        runDir,
        logDir,
        skipCheckoutJob
      });
      console.log(JSON.stringify(result, null, 2));
      return;
    }

    if (command === "db" && subcommand === "migrate") {
      console.log(`Database ready at ${store.getDatabasePath()}`);
      return;
    }

    if (command === "db" && subcommand === "stats") {
      console.log(JSON.stringify(store.getStats(), null, 2));
      return;
    }

    if (command === "db" && subcommand === "replay-provider-failures") {
      console.log(JSON.stringify(replayProviderRelatedRepoAuditFailures(store), null, 2));
      return;
    }

    if (command === "db" && subcommand === "replay-dead-letter") {
      const id = readRequiredFlag(rest, "--id");
      const job = store.replayDeadLetterJob(Number.parseInt(id, 10));
      console.log(JSON.stringify({ id: job.id, stage: job.stage, status: job.status, attemptCount: job.attemptCount }, null, 2));
      return;
    }

    if (command === "db" && subcommand === "import-bounty-finder") {
      const sourceDbPath =
        readOptionalFlag(rest, "--source") ?? "/Users/guy.nesher/play/bounty-finder/state/bounty-finder.db";
      store.close();
      const summary = importBountyFinderSqlite({
        sourceDbPath,
        targetDbPath: config.dbPath
      });
      console.log(JSON.stringify(summary, null, 2));
      return;
    }

    if (command === "db" && subcommand === "import-csvs") {
      const projectCsvPaths =
        readOptionalFlag(rest, "--projects")?.split(",").filter(Boolean) ?? [
          "/Users/guy.nesher/play/bug-bounty/bug-bounties/source-review-projects.csv",
          "/Users/guy.nesher/play/bug-bounty/auto-finder/source-review-projects.csv"
        ];
      const auditCsvPath =
        readOptionalFlag(rest, "--audit") ?? "/Users/guy.nesher/play/bug-bounty/auto-finder/audit-findings-tracker.csv";
      store.close();
      const summary = importCsvData({
        dbPath: config.dbPath,
        projectCsvPaths,
        auditCsvPath
      });
      console.log(JSON.stringify(summary, null, 2));
      return;
    }

    if (command === "issues" && subcommand === "approve") {
      const id = readRequiredFlag(rest, "--id");
      const issue = store.markIssueApproved(Number.parseInt(id, 10));
      console.log(JSON.stringify({ id: issue.id, stage: issue.stage, status: issue.status }, null, 2));
      return;
    }

    if (command === "issues" && subcommand === "reject") {
      const id = readRequiredFlag(rest, "--id");
      const reason = readRequiredFlag(rest, "--reason");
      const issue = store.markIssueRejected(Number.parseInt(id, 10), reason);
      console.log(JSON.stringify({ id: issue.id, stage: issue.stage, status: issue.status, reviewNotes: issue.reviewNotes }, null, 2));
      return;
    }

    if (command === "agent-tasks" && subcommand === "pull") {
      console.log(JSON.stringify(store.pullPendingAgentTasks(), null, 2));
      return;
    }

    if (command === "agent-tasks" && subcommand === "complete") {
      const id = readRequiredFlag(rest, "--id");
      const resultPath = readRequiredFlag(rest, "--result");
      const artifactPath = readOptionalFlag(rest, "--artifact");
      const taskId = Number.parseInt(id, 10);
      const task = store.getAgentTask(taskId);
      if (!task) {
        throw new Error(`Agent task ${taskId} not found.`);
      }
      const result = JSON.parse(fs.readFileSync(resultPath, "utf8")) as unknown;
      const normalized = coerceAgentTaskCompletionPayload(task.stage, result);
      const completed = store.completeAgentTask(taskId, normalized, artifactPath);
      console.log(JSON.stringify(completed, null, 2));
      return;
    }

    if (command === "agent-tasks" && subcommand === "claim") {
      const id = readRequiredFlag(rest, "--id");
      const claimedBy = readRequiredFlag(rest, "--claimed-by");
      const claimed = store.claimAgentTask(Number.parseInt(id, 10), claimedBy);
      console.log(JSON.stringify(claimed, null, 2));
      return;
    }

    printUsage();
    process.exitCode = 1;
  } finally {
    if (!(command === "web")) {
      store.close();
    }
  }
}

function readRequiredFlag(args: string[], name: string): string {
  const value = readOptionalFlag(args, name);
  if (!value) {
    throw new Error(`Missing required flag ${name}`);
  }
  return value;
}

export function readOptionalFlag(args: string[], name: string): string | null {
  for (let index = 0; index < args.length; index += 1) {
    const entry = args[index];
    if (entry === name) {
      return args[index + 1] ?? null;
    }
    if (entry.startsWith(`${name}=`)) {
      return entry.slice(name.length + 1);
    }
  }
  return null;
}

export function createWebShutdownHandler(
  server: Pick<http.Server, "close"> & Partial<Pick<http.Server, "closeAllConnections" | "closeIdleConnections">>,
  store: Pick<AppStore, "close">,
  exit: (code: number) => void = (code) => process.exit(code),
  forceExitMs = 5_000
): () => void {
  let shuttingDown = false;
  let completed = false;
  let forceTimer: NodeJS.Timeout | null = null;

  const complete = (): void => {
    if (completed) {
      return;
    }
    completed = true;
    if (forceTimer) {
      clearTimeout(forceTimer);
      forceTimer = null;
    }
    store.close();
    exit(0);
  };

  return (): void => {
    if (shuttingDown) {
      return;
    }
    shuttingDown = true;

    server.close(() => {
      complete();
    });

    server.closeIdleConnections?.();
    server.closeAllConnections?.();

    forceTimer = setTimeout(() => {
      server.closeAllConnections?.();
      complete();
    }, forceExitMs);
    forceTimer.unref?.();
  };
}

function printUsage(): void {
  console.log(`Usage:
  node --experimental-strip-types src/cli.ts scan [--once]
  node --experimental-strip-types src/cli.ts worker validate [--once]
  node --experimental-strip-types src/cli.ts worker audit [--once] [--entity-type=valid_repository|possible_cvss_issue] [--stage=issue_discovery,triage,...]
  node --experimental-strip-types src/cli.ts worker repo-audit [--once] [--job-type=repo_audit|finding_work] [--entity-type=valid_repository|repo_audit_run|audit_surface|possible_cvss_issue] [--stage=repo_checkout,...] [--valid-repository-id=<id>]
  node --experimental-strip-types src/cli.ts worker checkout [--once] [--valid-repository-id=<id>]
  node --experimental-strip-types src/cli.ts worker inventory [--once] [--valid-repository-id=<id>]
  node --experimental-strip-types src/cli.ts worker surface-plan [--once] [--valid-repository-id=<id>]
  node --experimental-strip-types src/cli.ts worker surface [--once] [--valid-repository-id=<id>]
  node --experimental-strip-types src/cli.ts worker consolidate [--once] [--valid-repository-id=<id>]
  node --experimental-strip-types src/cli.ts worker validate-finding [--once] [--valid-repository-id=<id>]
  node --experimental-strip-types src/cli.ts worker repro [--once] [--valid-repository-id=<id>]
  node --experimental-strip-types src/cli.ts worker scope-review [--once] [--valid-repository-id=<id>]
  node --experimental-strip-types src/cli.ts worker submission-prep [--once] [--valid-repository-id=<id>]
  node --experimental-strip-types src/cli.ts worker codex [--once] [--concurrency=4] [--job-type=repository_validation|issue_work] [--entity-type=scanned_repository|valid_repository|possible_cvss_issue] [--stage=repo_validation,issue_discovery,triage,...]
  node --experimental-strip-types src/cli.ts flow repo-audit-loop [--until-empty] [--valid-repository-id=<id>] [--log-dir=/path/to/logs]
  node --experimental-strip-types src/cli.ts flow surface-gap-report --artifact-root=/path/to/repo-audits/org__repo
  node --experimental-strip-types src/cli.ts flow targeted-repo-scan --repo=<owner/repo> [--local-checkout=/abs/path] [--run-dir=/path/to/run] [--log-dir=/path/to/logs]
  node --experimental-strip-types src/cli.ts flow local-repo-review --checkout=/abs/path --repo-name=owner/repo --full-review [--skip-checkout] [--run-dir=/path/to/run] [--log-dir=/path/to/logs]
  node --experimental-strip-types src/cli.ts web
  node --experimental-strip-types src/cli.ts db migrate
  node --experimental-strip-types src/cli.ts db stats
  node --experimental-strip-types src/cli.ts db replay-provider-failures
  node --experimental-strip-types src/cli.ts db replay-dead-letter --id=<id>
  node --experimental-strip-types src/cli.ts db import-bounty-finder [--source=/path/to/legacy.db]
  node --experimental-strip-types src/cli.ts db import-csvs [--projects=/path/a.csv,/path/b.csv] [--audit=/path/audit.csv]
  node --experimental-strip-types src/cli.ts issues approve --id=<id>
  node --experimental-strip-types src/cli.ts issues reject --id=<id> --reason="..."
  node --experimental-strip-types src/cli.ts agent-tasks pull
  node --experimental-strip-types src/cli.ts agent-tasks claim --id=<id> --claimed-by=<name>
  node --experimental-strip-types src/cli.ts agent-tasks complete --id=<id> --result=<path> [--artifact=<path>]`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((error) => {
    console.error(error instanceof Error ? error.stack ?? error.message : String(error));
    process.exitCode = 1;
  });
}
