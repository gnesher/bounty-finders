import fs from "node:fs";
import path from "node:path";

import type { AppConfig, PossibleCvssIssueRecord, QueueJobRecord, RepoAuditRunRecord, SubmissionPosture } from "./types.ts";
import { resolveNextStageJobs } from "./queue-transitions.ts";
import { runRepoAuditWorkerStep, type RepoAuditWorkerStepResult } from "./repo-audit-workers.ts";
import { AppStore } from "./store.ts";
import { ensureDir, nowIso, sleep, writeJsonFile } from "./utils.ts";

const ACTIVE_QUEUE_STATUSES = new Set<QueueJobRecord["status"]>(["pending", "leased", "waiting_for_agent"]);
const FLOW_JOB_TYPES = new Set(["repo_audit", "finding_work"]);
const FLOW_STAGE_ORDER = [
  "repo_checkout",
  "repo_inventory",
  "repo_surface_plan",
  "repo_surface_investigation",
  "repo_candidate_consolidation",
  "finding_primitive_validation",
  "finding_repro_plan",
  "finding_repro_execute",
  "finding_scope_review",
  "finding_submission_prep"
] as const;

export interface RepoAuditFlowLoopOptions {
  validRepositoryId?: number;
  untilEmpty?: boolean;
  logDir?: string | null;
}

interface RepoAuditFlowState {
  state: "active" | "completed" | "blocked";
  validRepositoryId: number;
  fullName: string;
  repoAuditRunId: number | null;
  activeJobCount: number;
  issueCount: number;
  reason: string;
}

export async function runRepoAuditFlowLoop(
  config: AppConfig,
  store: AppStore,
  workerId: string,
  options: RepoAuditFlowLoopOptions = {}
): Promise<void> {
  const logDir = path.resolve(options.logDir ?? path.join("state/runtime/lm-studio-flow", timestampForPath(nowIso())));
  const logger = new RepoAuditFlowLogger(logDir);
  const runtimeConfig: AppConfig = {
    ...config,
    reviewCallArtifactDir: path.join(logDir, "provider-calls")
  };

  logger.recordChange(
    "Run started",
    `provider=${runtimeConfig.reviewProvider}, model=${runtimeConfig.reviewModel}, baseUrl=${runtimeConfig.reviewBaseUrl}, untilEmpty=${String(options.untilEmpty ?? false)}, targetValidRepositoryId=${options.validRepositoryId ?? "auto"}`
  );

  let currentRootValidRepositoryId = options.validRepositoryId ?? null;
  while (true) {
    if (currentRootValidRepositoryId === null) {
      currentRootValidRepositoryId = store.selectNextRepoAuditRootValidRepositoryId();
      if (currentRootValidRepositoryId === null) {
        logger.recordChange("Run finished", "No eligible repo-audit jobs remain.");
        return;
      }

      const repository = store.getValidRepository(currentRootValidRepositoryId);
      logger.recordChange(
        "Selected repository",
        repository ? `${repository.id} ${repository.fullName}` : `valid_repository:${currentRootValidRepositoryId}`
      );
    }

    const nextStage = selectNextFlowStage(store, currentRootValidRepositoryId);
    const stepStarted = Date.now();
    const stepResult = nextStage
      ? await runRepoAuditWorkerStep(runtimeConfig, store, `${workerId}-repo-${currentRootValidRepositoryId}`, {
          validRepositoryId: currentRootValidRepositoryId,
          stages: [nextStage]
        })
      : {
          claimedJob: null,
          finalJob: null,
          outcome: "idle" as const,
          errorMessage: null
        };
    if (stepResult.claimedJob) {
      logger.recordStep(currentRootValidRepositoryId, stepResult, Date.now() - stepStarted);
    }

    if (stepResult.outcome === "completed" && stepResult.claimedJob) {
      const nextJobs = resolveNextStageJobs(store, runtimeConfig, stepResult.claimedJob);
      for (const nextJob of nextJobs) {
        store.enqueueJob(nextJob);
      }
    }

    let state = evaluateRepoAuditFlowState(config, store, currentRootValidRepositoryId);
    if (shouldWaitForActiveRepoAuditJobs(stepResult, state)) {
      await sleep(config.loopIdleMs);
      continue;
    }

    if (state.state === "active") {
      continue;
    }

    if (state.state === "blocked") {
      store.cancelActiveJobsForRootValidRepositoryId(currentRootValidRepositoryId);
      logger.recordChange("Repository quarantined", `${state.fullName}: ${state.reason}`);
    } else {
      logger.recordChange("Repository completed", `${state.fullName}: ${state.reason}`);
    }
    logger.recordRepository(state);

    if (options.validRepositoryId) {
      return;
    }
    if (!options.untilEmpty) {
      return;
    }

    currentRootValidRepositoryId = null;
  }
}

export function shouldWaitForActiveRepoAuditJobs(
  stepResult: Pick<RepoAuditWorkerStepResult, "outcome">,
  state: Pick<RepoAuditFlowState, "state">
): boolean {
  return stepResult.outcome === "idle" && state.state === "active";
}

function evaluateRepoAuditFlowState(config: AppConfig, store: AppStore, validRepositoryId: number): RepoAuditFlowState {
  const repository = store.getValidRepository(validRepositoryId);
  const fullName = repository?.fullName ?? `valid_repository:${validRepositoryId}`;
  const repoAuditRun = store.getRepoAuditRunByValidRepositoryId(validRepositoryId);
  const jobs = store
    .listQueueJobsForRootValidRepositoryId(validRepositoryId)
    .filter((job) => FLOW_JOB_TYPES.has(job.jobType));
  const activeJobs = jobs.filter((job) => ACTIVE_QUEUE_STATUSES.has(job.status));
  const deadLetterJob = jobs.find((job) => job.status === "dead_letter");
  const issues = store.listIssuesForValidRepository(validRepositoryId);

  const terminalIssueStages = new Set<PossibleCvssIssueRecord["stage"]>(
    config.auditMode === "full_review"
      ? ["review_ready", "rejected", "duplicate"]
      : ["submit_ready", "submitted", "rejected", "duplicate"]
  );

  if (deadLetterJob) {
    return blockRepoAuditFlowState(
      store,
      validRepositoryId,
      `Dead-letter job ${deadLetterJob.id} at ${deadLetterJob.stage}: ${deadLetterJob.lastError ?? "unknown error"}`
    );
  }

  if (activeJobs.length > 0) {
    return {
      state: "active",
      validRepositoryId,
      fullName,
      repoAuditRunId: repoAuditRun?.id ?? null,
      activeJobCount: activeJobs.length,
      issueCount: issues.length,
      reason: `${activeJobs.length} active job(s) remaining.`
    };
  }

  if (!repoAuditRun) {
    return {
      state: "blocked",
      validRepositoryId,
      fullName,
      repoAuditRunId: null,
      activeJobCount: 0,
      issueCount: issues.length,
      reason: "No repo audit run exists after queue processing stopped."
    };
  }

  if (issues.length === 0 && repoAuditRun.technicalStatus === "no_candidates") {
    return completeRepoAuditFlowState(store, repoAuditRun, fullName, issues, "No candidate findings were promoted.");
  }

  if (issues.length > 0 && issues.every((issue) => terminalIssueStages.has(issue.stage))) {
    const readyCount = issues.filter((issue) => issue.stage === (config.auditMode === "full_review" ? "review_ready" : "submit_ready")).length;
    return completeRepoAuditFlowState(
      store,
      repoAuditRun,
      fullName,
      issues,
      readyCount > 0
        ? config.auditMode === "full_review"
          ? `${readyCount} finding(s) are review-ready.`
          : `${readyCount} finding(s) are submit-ready.`
        : "All findings reached terminal states."
    );
  }

  if (config.auditMode !== "full_review") {
    const manualScopeIssue = issues.find(
      (issue) =>
        issue.status === "open" &&
        (issue.submissionPosture === "manual_scope_review" ||
          (issue.stage === "finding_scope_review" && issue.technicalStatus === "scope_reviewed"))
    );
    if (manualScopeIssue) {
      return blockRepoAuditFlowState(store, validRepositoryId, `Manual scope review required for issue ${manualScopeIssue.id}.`);
    }

    const reproBlockedIssue = issues.find(
      (issue) =>
        issue.status === "open" &&
        !issue.exploitReproduced &&
        (issue.stage === "finding_repro_execute" || issue.technicalStatus === "repro_planned")
    );
    if (reproBlockedIssue) {
      return blockRepoAuditFlowState(
        store,
        validRepositoryId,
        `Automatic repro did not satisfy the gate for issue ${reproBlockedIssue.id}.`
      );
    }
  }

  if (repoAuditRun.runStatus === "blocked" && repoAuditRun.blockedReason) {
    return {
      state: "blocked",
      validRepositoryId,
      fullName,
      repoAuditRunId: repoAuditRun.id,
      activeJobCount: 0,
      issueCount: issues.length,
      reason: repoAuditRun.blockedReason
    };
  }

  return blockRepoAuditFlowState(
    store,
    validRepositoryId,
    config.auditMode === "full_review"
      ? "Queue processing stopped before reaching review_ready, no_candidates, or another terminal issue state."
      : "Queue processing stopped before reaching submit_ready, no_candidates, or another terminal issue state."
  );
}

function selectNextFlowStage(store: AppStore, validRepositoryId: number): string | null {
  const jobs = store
    .listQueueJobsForRootValidRepositoryId(validRepositoryId)
    .filter((job) => FLOW_JOB_TYPES.has(job.jobType))
    .filter((job) => ACTIVE_QUEUE_STATUSES.has(job.status));

  for (const stage of FLOW_STAGE_ORDER) {
    if (jobs.some((job) => job.stage === stage)) {
      return stage;
    }
  }

  return null;
}

function completeRepoAuditFlowState(
  store: AppStore,
  repoAuditRun: RepoAuditRunRecord,
  fullName: string,
  issues: PossibleCvssIssueRecord[],
  reason: string
): RepoAuditFlowState {
  const updatedRun = store.updateRepoAuditRun(repoAuditRun.id, {
    runStatus: "completed",
    submissionPosture: deriveSubmissionPosture(repoAuditRun.submissionPosture, issues),
    blockedReason: null,
    completedAt: nowIso()
  });
  return {
    state: "completed",
    validRepositoryId: updatedRun.validRepositoryId,
    fullName,
    repoAuditRunId: updatedRun.id,
    activeJobCount: 0,
    issueCount: issues.length,
    reason
  };
}

function blockRepoAuditFlowState(store: AppStore, validRepositoryId: number, reason: string): RepoAuditFlowState {
  const repository = store.getValidRepository(validRepositoryId);
  const fullName = repository?.fullName ?? `valid_repository:${validRepositoryId}`;
  const repoAuditRun = store.getRepoAuditRunByValidRepositoryId(validRepositoryId);
  const issues = store.listIssuesForValidRepository(validRepositoryId);

  if (repoAuditRun) {
    store.updateRepoAuditRun(repoAuditRun.id, {
      runStatus: "blocked",
      blockedReason: reason,
      submissionPosture: deriveSubmissionPosture(repoAuditRun.submissionPosture, issues),
      completedAt: nowIso()
    });
  }

  return {
    state: "blocked",
    validRepositoryId,
    fullName,
    repoAuditRunId: repoAuditRun?.id ?? null,
    activeJobCount: 0,
    issueCount: issues.length,
    reason
  };
}

function deriveSubmissionPosture(
  currentSubmissionPosture: SubmissionPosture,
  issues: PossibleCvssIssueRecord[]
): SubmissionPosture {
  if (issues.some((issue) => issue.submissionPosture === "likely_in_scope" || issue.stage === "submit_ready")) {
    return "likely_in_scope";
  }
  if (issues.some((issue) => issue.submissionPosture === "manual_scope_review")) {
    return "manual_scope_review";
  }
  if (issues.some((issue) => issue.submissionPosture === "out_of_scope")) {
    return "out_of_scope";
  }
  return currentSubmissionPosture;
}

class RepoAuditFlowLogger {
  logDir: string;
  changesPath: string;
  stepsPath: string;
  reposPath: string;
  quarantinedReposPath: string;

  constructor(logDir: string) {
    this.logDir = logDir;
    this.changesPath = path.join(logDir, "changes.md");
    this.stepsPath = path.join(logDir, "steps.jsonl");
    this.reposPath = path.join(logDir, "repos.jsonl");
    this.quarantinedReposPath = path.join(logDir, "quarantined-repos.json");

    ensureDir(logDir);
    ensureDir(path.join(logDir, "provider-calls"));

    if (!fs.existsSync(this.changesPath)) {
      fs.writeFileSync(this.changesPath, "# Flow Changes\n\n", "utf8");
    }
    if (!fs.existsSync(this.quarantinedReposPath)) {
      writeJsonFile(this.quarantinedReposPath, []);
    }
  }

  recordChange(title: string, detail: string): void {
    fs.appendFileSync(this.changesPath, `## ${nowIso()} ${title}\n\n${detail}\n\n`, "utf8");
  }

  recordStep(validRepositoryId: number, result: RepoAuditWorkerStepResult, durationMs?: number): void {
    if (!result.claimedJob) {
      return;
    }

    const finalJob = result.finalJob;
    fs.appendFileSync(
      this.stepsPath,
      `${JSON.stringify({
        recordedAt: nowIso(),
        validRepositoryId,
        queueJobId: result.claimedJob.id,
        rootValidRepositoryId: result.claimedJob.rootValidRepositoryId,
        jobType: result.claimedJob.jobType,
        entityType: result.claimedJob.entityType,
        entityId: result.claimedJob.entityId,
        stage: result.claimedJob.stage,
        outcome: result.outcome,
        errorMessage: result.errorMessage,
        durationMs: durationMs ?? null,
        finalStatus: finalJob?.status ?? null,
        finalUpdatedAt: finalJob?.updatedAt ?? null,
        lastError: finalJob?.lastError ?? null
      })}\n`,
      "utf8"
    );
  }

  recordRepository(state: RepoAuditFlowState): void {
    fs.appendFileSync(
      this.reposPath,
      `${JSON.stringify({
        recordedAt: nowIso(),
        state: state.state,
        validRepositoryId: state.validRepositoryId,
        fullName: state.fullName,
        repoAuditRunId: state.repoAuditRunId,
        activeJobCount: state.activeJobCount,
        issueCount: state.issueCount,
        reason: state.reason
      })}\n`,
      "utf8"
    );

    if (state.state !== "blocked") {
      return;
    }

    const current = JSON.parse(fs.readFileSync(this.quarantinedReposPath, "utf8")) as Array<Record<string, unknown>>;
    current.push({
      recordedAt: nowIso(),
      validRepositoryId: state.validRepositoryId,
      fullName: state.fullName,
      repoAuditRunId: state.repoAuditRunId,
      reason: state.reason
    });
    writeJsonFile(this.quarantinedReposPath, current);
  }
}

function timestampForPath(value: string): string {
  return value.replace(/[-:]/g, "").replace(/\..+$/, "").replace("T", "T");
}
