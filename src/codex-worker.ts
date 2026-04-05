import fs from "node:fs";
import path from "node:path";

import type { AppConfig, QueueJobRecord, ReviewResult } from "./types.ts";
import { CODEX_CONTEXT_PLACEHOLDER, CodexCliRunner, type CodexRunner, type CodexRunnerTask } from "./codex-cli.ts";
import { analyzeScannedRepository, buildScopeSummary, evaluateScannedRepositoryActivity } from "./policy.ts";
import { coerceReviewPayload } from "./review-providers.ts";
import { AppStore } from "./store.ts";
import { sleep, sha1 } from "./utils.ts";
import { applyReviewResult } from "./workers.ts";
import { keepWorkerHeartbeatAlive } from "./worker-heartbeat.ts";

const REVIEW_STAGES = new Set(["triage", "reproduce", "verify", "submit_ready"]);

interface CodexWorkerOptions {
  once?: boolean;
  concurrency?: number;
  jobType?: string;
  entityType?: QueueJobRecord["entityType"];
  stages?: string[];
  runner?: CodexRunner;
}

type CodexTaskMode = "repository_validation" | "issue_discovery" | "issue_review";

export async function runCodexWorker(
  config: AppConfig,
  store: AppStore,
  workerId: string,
  options: CodexWorkerOptions = {}
): Promise<void> {
  const concurrency = Math.max(1, options.concurrency ?? 1);
  const runner = options.runner ?? new CodexCliRunner(config, process.cwd());
  const capabilities = deriveCapabilities(options);

  await Promise.all(
    Array.from({ length: concurrency }, (_, index) =>
      runCodexWorkerSlot(config, store, `${workerId}-${index + 1}`, capabilities, runner, options)
    )
  );
}

async function runCodexWorkerSlot(
  config: AppConfig,
  store: AppStore,
  workerId: string,
  capabilities: string[],
  runner: CodexRunner,
  options: CodexWorkerOptions
): Promise<void> {
  try {
    while (true) {
      store.recordWorkerHeartbeat(workerId, "codex", null, capabilities);
      const job = store.claimNextJob(
        workerId,
        {
          jobType: options.jobType ?? null,
          entityType: options.entityType ?? null,
          stages: options.stages ?? null
        },
        config.queueLeaseSeconds
      );

      if (!job) {
        if (options.once) {
          return;
        }
        await sleep(config.loopIdleMs);
        continue;
      }

      const stopHeartbeat = keepWorkerHeartbeatAlive(
        store,
        workerId,
        "codex",
        job.id,
        capabilities,
        job.leaseToken,
        config.queueLeaseSeconds
      );

      try {
        await processCodexJob(config, store, runner, job);
        store.completeJob(job.id, workerId, job.leaseToken);
      } catch (error) {
        if ((error as { name?: string }).name === "LeaseExpiredError") {
          continue;
        }
        handleCodexWorkerError(config, store, workerId, job, error);
      } finally {
        stopHeartbeat();
      }

      if (options.once) {
        return;
      }
    }
  } finally {
    store.deleteWorkerHeartbeat(workerId);
  }
}

async function processCodexJob(
  config: AppConfig,
  store: AppStore,
  runner: CodexRunner,
  job: QueueJobRecord
): Promise<void> {
  if (job.jobType === "repository_validation" && job.entityType === "scanned_repository") {
    await processRepositoryValidationJob(config, store, runner, job);
    return;
  }

  if (job.jobType !== "issue_work") {
    return;
  }

  if (job.entityType === "valid_repository" && job.stage === "issue_discovery") {
    await processIssueDiscoveryJob(config, store, runner, job);
    return;
  }

  if (job.entityType === "possible_cvss_issue" && REVIEW_STAGES.has(job.stage)) {
    await processIssueReviewJob(config, store, runner, job);
  }
}

async function processRepositoryValidationJob(
  config: AppConfig,
  store: AppStore,
  runner: CodexRunner,
  job: QueueJobRecord
): Promise<void> {
  const scanned = store.getScannedRepository(job.entityId);
  if (!scanned) {
    return;
  }

  const activityDecision = evaluateScannedRepositoryActivity(scanned, config);
  if (!activityDecision.accepted) {
    store.updateScannedRepositoryStatus(scanned.id, "filtered", activityDecision.reason, null);
    return;
  }

  const heuristic = analyzeScannedRepository(scanned);
  const task: CodexRunnerTask = {
    queueJob: job,
    mode: "repository_validation",
    schemaPath: path.resolve("schemas/codex-repository-validation.schema.json"),
    promptText: buildRepositoryValidationPrompt(),
    context: {
      queueJob: minimalQueueJob(job),
      repository: {
        id: scanned.id,
        githubRepositoryId: scanned.githubRepositoryId,
        fullName: scanned.fullName,
        htmlUrl: scanned.htmlUrl,
        ownerLogin: scanned.ownerLogin,
        ownerType: scanned.ownerType,
        stars: scanned.stars,
        securityFilePath: scanned.securityFilePath,
        linkedPolicyUrl: scanned.linkedPolicyUrl,
        securityText: truncateText(scanned.securityText, 8000),
        linkedPolicyText: truncateText(scanned.linkedPolicyText, 8000),
        matchedKeywords: scanned.matchedKeywords,
        signals: scanned.signals
      },
      heuristic
    }
  };

  const run = await executeCodexTask(
    config,
    store,
    runner,
    task,
    {
      issueId: null,
      coerce: coerceRepositoryValidationPayload
    }
  );

  if (run.result.decision === "reject") {
    store.updateScannedRepositoryStatus(scanned.id, "invalid_program", run.result.notes, null);
    return;
  }

  const validRepository = store.saveValidRepository({
    scannedRepositoryId: scanned.id,
    githubRepositoryId: scanned.githubRepositoryId,
    fullName: scanned.fullName,
    programName: firstNonEmpty(run.result.programName, scanned.ownerLogin),
    programUrl: firstNonEmpty(run.result.programUrl, run.result.reportingUrl, scanned.linkedPolicyUrl, scanned.htmlUrl),
    contact: firstNonEmptyNullable(run.result.contact, heuristic.contact),
    reportingUrl: firstNonEmptyNullable(run.result.reportingUrl, run.result.programUrl, heuristic.reportingUrl, scanned.linkedPolicyUrl, scanned.htmlUrl),
    rewards: run.result.rewards.length > 0 ? run.result.rewards : heuristic.rewardTypes.length > 0 ? heuristic.rewardTypes : ["*recognition"],
    programType: run.result.programType ?? heuristic.programType,
    repositoryStatus: "active",
    scopeSummary: firstNonEmptyNullable(run.result.scopeSummary, buildScopeSummary(scanned)),
    evidenceExcerpt: firstNonEmptyNullable(run.result.evidenceExcerpt, heuristic.evidenceExcerpt, scanned.securityText?.slice(0, 240)),
    rawMetadata: {
      source: "codex_repository_validation",
      codexModel: config.codexModel,
      codexConfidence: run.result.confidence,
      codexNotes: run.result.notes,
      codexArtifactDir: run.artifactDir,
      heuristic,
      matchedKeywords: scanned.matchedKeywords,
      sourceRepositoryUrl: scanned.htmlUrl
    }
  });

  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "valid_repository",
    entityId: validRepository.id,
    stage: "repo_checkout",
    priority: 50
  });
}

async function processIssueDiscoveryJob(
  config: AppConfig,
  store: AppStore,
  runner: CodexRunner,
  job: QueueJobRecord
): Promise<void> {
  const validRepository = store.getValidRepository(job.entityId);
  if (!validRepository) {
    return;
  }

  if (store.countIssuesForValidRepository(validRepository.id) > 0) {
    return;
  }

  const scanned = store.getScannedRepository(validRepository.scannedRepositoryId);
  const task: CodexRunnerTask = {
    queueJob: job,
    mode: "issue_discovery",
    schemaPath: path.resolve("schemas/codex-issue-discovery.schema.json"),
    promptText: buildIssueDiscoveryPrompt(),
    context: {
      queueJob: minimalQueueJob(job),
      validRepository,
      scannedRepository: scanned
        ? {
            id: scanned.id,
            fullName: scanned.fullName,
            htmlUrl: scanned.htmlUrl,
            securityFilePath: scanned.securityFilePath,
            linkedPolicyUrl: scanned.linkedPolicyUrl,
            securityText: truncateText(scanned.securityText, 8000),
            linkedPolicyText: truncateText(scanned.linkedPolicyText, 8000),
            matchedKeywords: scanned.matchedKeywords
          }
        : null
    }
  };

  const run = await executeCodexTask(
    config,
    store,
    runner,
    task,
    {
      issueId: null,
      coerce: coerceIssueDiscoveryPayload
    }
  );

  if (run.result.decision === "no_findings" || run.result.issues.length === 0) {
    return;
  }

  for (const candidate of run.result.issues) {
    const issue = store.createOrUpdateIssue({
      validRepositoryId: validRepository.id,
      scannedRepositoryId: validRepository.scannedRepositoryId,
      fingerprint: sha1(
        [
          "codex_issue_discovery",
          validRepository.id,
          candidate.title.trim().toLowerCase(),
          candidate.summary.trim().toLowerCase()
        ].join("|")
      ),
      title: candidate.title,
      summary: candidate.summary,
      evidenceExcerpt: candidate.evidenceExcerpt ?? validRepository.evidenceExcerpt,
      stage: "triage",
      status: "open",
      confidence: candidate.confidence,
      suspectedIssueType: candidate.suspectedIssueType,
      cvssVector: candidate.cvssVector,
      cvssScore: candidate.cvssScore,
      reviewNotes: [run.result.summary, candidate.reviewNotes].filter(Boolean).join("\n"),
      rawMetadata: {
        source: "codex_issue_discovery",
        codexModel: config.codexModel,
        codexArtifactDir: run.artifactDir,
        discoverySummary: run.result.summary
      }
    });

    store.enqueueJob({
      jobType: "issue_work",
      entityType: "possible_cvss_issue",
      entityId: issue.id,
      stage: "triage",
      priority: scorePriority(issue.confidence)
    });
  }
}

async function processIssueReviewJob(
  config: AppConfig,
  store: AppStore,
  runner: CodexRunner,
  job: QueueJobRecord
): Promise<void> {
  const issue = store.getIssue(job.entityId);
  if (!issue || issue.stage !== job.stage) {
    return;
  }

  const completedAgentTask = store.getCompletedAgentTaskForJob(job.id);
  if (completedAgentTask?.resultJson) {
    applyReviewResult(store, issue.id, coerceReviewPayload(completedAgentTask.resultJson));
    return;
  }

  const validRepository = store.getValidRepository(issue.validRepositoryId);
  if (!validRepository) {
    throw new Error(`Valid repository ${issue.validRepositoryId} not found for issue ${issue.id}.`);
  }

  const scanned = store.getScannedRepository(validRepository.scannedRepositoryId);
  const task: CodexRunnerTask = {
    queueJob: job,
    mode: "issue_review",
    schemaPath: path.resolve("schemas/codex-issue-review.schema.json"),
    promptText: buildIssueReviewPrompt(),
    context: {
      queueJob: minimalQueueJob(job),
      validRepository,
      issue,
      scannedRepository: scanned
        ? {
            id: scanned.id,
            fullName: scanned.fullName,
            htmlUrl: scanned.htmlUrl,
            securityFilePath: scanned.securityFilePath,
            linkedPolicyUrl: scanned.linkedPolicyUrl,
            securityText: truncateText(scanned.securityText, 8000),
            linkedPolicyText: truncateText(scanned.linkedPolicyText, 8000)
          }
        : null
    }
  };

  const run = await executeCodexTask(
    config,
    store,
    runner,
    task,
    {
      issueId: issue.id,
      coerce: coerceReviewPayload
    }
  );

  applyReviewResult(store, issue.id, {
    ...run.result,
    rawArtifactRef: run.artifactDir
  });
}

async function executeCodexTask<T>(
  config: AppConfig,
  store: AppStore,
  runner: CodexRunner,
  task: CodexRunnerTask,
  options: {
    issueId: number | null;
    coerce: (input: unknown) => T;
  }
): Promise<{ result: T; artifactDir: string }> {
  try {
    const run = await runner.runTask(task);
    const result = options.coerce(run.parsed);
    const llmResult = annotateLlmRunResult(result, run.runDir);
    store.recordLlmRun({
      queueJobId: task.queueJob.id,
      issueId: options.issueId,
      provider: "codex_cli",
      model: config.codexModel,
      executorType: "agent",
      promptText: run.promptText,
      resultJson: llmResult,
      errorText: null
    });
    return {
      result,
      artifactDir: run.runDir
    };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    store.recordLlmRun({
      queueJobId: task.queueJob.id,
      issueId: options.issueId,
      provider: "codex_cli",
      model: config.codexModel,
      executorType: "agent",
      promptText: task.promptText,
      resultJson: null,
      errorText: message
    });
    throw error;
  }
}

function buildRepositoryValidationPrompt(): string {
  return [
    "You are validating whether a scanned GitHub repository has a real bug bounty or vulnerability disclosure program.",
    "Read the structured context JSON at the path below before deciding.",
    `Context JSON: ${CODEX_CONTEXT_PLACEHOLDER}`,
    "",
    "Accept only when the repository clearly exposes a real reporting path, bug bounty program, or VDP that should be added to valid_repositories.",
    "Reject ambiguous marketing pages, unrelated security notes, and low-signal noise.",
    "Do not modify files or the database.",
    "Return only JSON matching the provided schema."
  ].join("\n");
}

function buildIssueDiscoveryPrompt(): string {
  return [
    "You are performing initial issue discovery for a validated bug bounty target.",
    "Read the structured context JSON at the path below before deciding.",
    `Context JSON: ${CODEX_CONTEXT_PLACEHOLDER}`,
    "",
    "Use the provided repository, policy, and local path context. If the context is too weak to justify concrete findings, return no_findings.",
    "If you identify candidate issues, keep them concrete and triageable. Do not invent exploit details you cannot support from the available context.",
    "Do not modify files or the database.",
    "Return only JSON matching the provided schema."
  ].join("\n");
}

function buildIssueReviewPrompt(): string {
  return [
    "You are reviewing a queued possible CVSS issue for a bug bounty workflow.",
    "Read the structured context JSON at the path below before deciding.",
    `Context JSON: ${CODEX_CONTEXT_PLACEHOLDER}`,
    "",
    "Inspect any referenced local files or clone paths when they exist.",
    "Advance only when the issue is strong enough to move to the next stage. Reject or mark duplicate when appropriate.",
    "Do not modify files or the database.",
    "Return only JSON matching the provided schema."
  ].join("\n");
}

function minimalQueueJob(job: QueueJobRecord): Record<string, unknown> {
  return {
    id: job.id,
    jobType: job.jobType,
    entityType: job.entityType,
    entityId: job.entityId,
    stage: job.stage,
    attemptCount: job.attemptCount,
    priority: job.priority
  };
}

function coerceRepositoryValidationPayload(input: unknown): {
  decision: "accept" | "reject";
  confidence: "low" | "medium" | "high";
  programName: string | null;
  programUrl: string | null;
  reportingUrl: string | null;
  contact: string | null;
  rewards: string[];
  programType: "bounty" | "vdp" | "hybrid" | null;
  scopeSummary: string | null;
  evidenceExcerpt: string | null;
  notes: string;
} {
  if (!input || typeof input !== "object") {
    throw new Error("Repository validation result must be an object.");
  }

  const candidate = input as Record<string, unknown>;
  const decision = candidate.decision;
  const confidence = candidate.confidence;
  const notes = candidate.notes;

  if (decision !== "accept" && decision !== "reject") {
    throw new Error("Repository validation decision must be accept or reject.");
  }
  if (confidence !== "low" && confidence !== "medium" && confidence !== "high") {
    throw new Error("Repository validation confidence must be low, medium, or high.");
  }
  if (typeof notes !== "string" || !notes.trim()) {
    throw new Error("Repository validation notes must be a non-empty string.");
  }

  return {
    decision,
    confidence,
    programName: asTrimmedNullableString(candidate.programName),
    programUrl: asTrimmedNullableString(candidate.programUrl),
    reportingUrl: asTrimmedNullableString(candidate.reportingUrl),
    contact: asTrimmedNullableString(candidate.contact),
    rewards: asStringArray(candidate.rewards),
    programType:
      candidate.programType === "bounty" || candidate.programType === "vdp" || candidate.programType === "hybrid"
        ? candidate.programType
        : null,
    scopeSummary: asTrimmedNullableString(candidate.scopeSummary),
    evidenceExcerpt: asTrimmedNullableString(candidate.evidenceExcerpt),
    notes: notes.trim()
  };
}

function coerceIssueDiscoveryPayload(input: unknown): {
  decision: "candidate_issues" | "no_findings";
  summary: string;
  issues: Array<{
    title: string;
    summary: string;
    evidenceExcerpt: string | null;
    confidence: "low" | "medium" | "high";
    suspectedIssueType: string | null;
    cvssVector: string | null;
    cvssScore: number | null;
    reviewNotes: string | null;
  }>;
} {
  if (!input || typeof input !== "object") {
    throw new Error("Issue discovery result must be an object.");
  }

  const candidate = input as Record<string, unknown>;
  const decision = candidate.decision;
  const summary = candidate.summary;
  if (decision !== "candidate_issues" && decision !== "no_findings") {
    throw new Error("Issue discovery decision must be candidate_issues or no_findings.");
  }
  if (typeof summary !== "string" || !summary.trim()) {
    throw new Error("Issue discovery summary must be a non-empty string.");
  }

  const issues = Array.isArray(candidate.issues) ? candidate.issues : [];
  return {
    decision,
    summary: summary.trim(),
    issues: issues.map((entry, index) => coerceIssueDiscoveryCandidate(entry, index))
  };
}

function coerceIssueDiscoveryCandidate(
  input: unknown,
  index: number
): {
  title: string;
  summary: string;
  evidenceExcerpt: string | null;
  confidence: "low" | "medium" | "high";
  suspectedIssueType: string | null;
  cvssVector: string | null;
  cvssScore: number | null;
  reviewNotes: string | null;
} {
  if (!input || typeof input !== "object") {
    throw new Error(`Issue discovery candidate ${index} must be an object.`);
  }

  const candidate = input as Record<string, unknown>;
  const title = candidate.title;
  const summary = candidate.summary;
  const confidence = candidate.confidence;

  if (typeof title !== "string" || !title.trim()) {
    throw new Error(`Issue discovery candidate ${index} title must be a non-empty string.`);
  }
  if (typeof summary !== "string" || !summary.trim()) {
    throw new Error(`Issue discovery candidate ${index} summary must be a non-empty string.`);
  }
  if (confidence !== "low" && confidence !== "medium" && confidence !== "high") {
    throw new Error(`Issue discovery candidate ${index} confidence must be low, medium, or high.`);
  }

  return {
    title: title.trim(),
    summary: summary.trim(),
    evidenceExcerpt: asTrimmedNullableString(candidate.evidenceExcerpt),
    confidence,
    suspectedIssueType: asTrimmedNullableString(candidate.suspectedIssueType),
    cvssVector: asTrimmedNullableString(candidate.cvssVector),
    cvssScore: typeof candidate.cvssScore === "number" ? candidate.cvssScore : null,
    reviewNotes: asTrimmedNullableString(candidate.reviewNotes)
  };
}

function asTrimmedNullableString(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  return trimmed ? trimmed : null;
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value
    .filter((entry): entry is string => typeof entry === "string")
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function annotateLlmRunResult<T>(result: T, artifactDir: string): Record<string, unknown> {
  if (!result || typeof result !== "object") {
    return {
      artifactDir
    };
  }

  return {
    ...(result as Record<string, unknown>),
    rawArtifactRef: artifactDir
  };
}

function scorePriority(confidence: "low" | "medium" | "high"): number {
  if (confidence === "high") {
    return 90;
  }
  if (confidence === "medium") {
    return 60;
  }
  return 30;
}

function handleCodexWorkerError(
  config: AppConfig,
  store: AppStore,
  workerId: string,
  job: QueueJobRecord,
  error: unknown
): void {
  const message = error instanceof Error ? error.message : String(error);
  if (job.attemptCount >= config.maxJobAttempts) {
    store.moveJobToDeadLetter(job.id, message, workerId, job.leaseToken);
    return;
  }

  store.retryJob(job.id, message, Math.min(job.attemptCount * 15, 120), workerId, job.leaseToken);
}

function deriveCapabilities(options: CodexWorkerOptions): string[] {
  if (options.jobType === "repository_validation") {
    return ["repository_validation"];
  }

  if (options.stages?.length) {
    return options.stages;
  }

  if (options.entityType === "valid_repository") {
    return ["issue_discovery"];
  }

  if (options.entityType === "possible_cvss_issue") {
    return ["triage", "reproduce", "verify", "submit_ready"];
  }

  return ["repository_validation", "issue_discovery", "triage", "reproduce", "verify", "submit_ready"];
}

function truncateText(value: string | null | undefined, maxLength: number): string | null {
  if (!value) {
    return null;
  }
  if (value.length <= maxLength) {
    return value;
  }
  return `${value.slice(0, Math.max(0, maxLength - 3))}...`;
}

function firstNonEmpty(...values: Array<string | null | undefined>): string {
  const match = values.find((value) => typeof value === "string" && value.trim().length > 0);
  return match ? match.trim() : "";
}

function firstNonEmptyNullable(...values: Array<string | null | undefined>): string | null {
  const match = values.find((value) => typeof value === "string" && value.trim().length > 0);
  return match ? match.trim() : null;
}
