import type { AppConfig, IssueStage, QueueJobRecord, ReviewResult } from "./types.ts";
import { analyzeScannedRepository, buildScopeSummary, evaluateScannedRepositoryActivity } from "./policy.ts";
import { createReviewProvider } from "./review-providers.ts";
import { AppStore } from "./store.ts";
import { sha1, sleep } from "./utils.ts";
import { keepWorkerHeartbeatAlive } from "./worker-heartbeat.ts";

const NEXT_ISSUE_STAGE: Record<string, IssueStage | null> = {
  issue_discovery: "triage",
  triage: "reproduce",
  reproduce: "verify",
  verify: "submit_ready",
  submit_ready: null
};

export async function runValidationWorker(
  config: AppConfig,
  store: AppStore,
  workerId: string,
  options: { once?: boolean } = {}
): Promise<void> {
  const provider = createReviewProvider(config, store);
  let continueRunning = true;
  const capabilities = ["repo_validation"];

  try {
    while (continueRunning) {
      store.recordWorkerHeartbeat(workerId, "validate", null, capabilities);
      const job = store.claimNextJob(
        workerId,
        {
          jobType: "repository_validation"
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
        "validate",
        job.id,
        capabilities,
        job.leaseToken,
        config.queueLeaseSeconds
      );
      try {
        await processValidationJob(config, store, provider, job);
        store.completeJob(job.id, workerId, job.leaseToken);
      } catch (error) {
        if ((error as { name?: string }).name === "LeaseExpiredError") {
          continue;
        }
        handleWorkerError(config, store, workerId, job, error);
      } finally {
        stopHeartbeat();
      }

      if (options.once) {
        continueRunning = false;
      }
    }
  } finally {
    store.deleteWorkerHeartbeat(workerId);
  }
}

export async function runAuditWorker(
  config: AppConfig,
  store: AppStore,
  workerId: string,
  options: { once?: boolean; entityType?: QueueJobRecord["entityType"]; stages?: string[] } = {}
): Promise<void> {
  const provider = createReviewProvider(config, store);
  let continueRunning = true;
  const capabilities = options.stages?.length
    ? options.stages
    : options.entityType === "valid_repository"
      ? ["issue_discovery"]
      : ["triage", "reproduce", "verify", "submit_ready"];

  try {
    while (continueRunning) {
      store.recordWorkerHeartbeat(workerId, "audit", null, capabilities);
      const job = store.claimNextJob(
        workerId,
        {
          jobType: "issue_work",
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
        "audit",
        job.id,
        capabilities,
        job.leaseToken,
        config.queueLeaseSeconds
      );
      try {
        const outcome = await processAuditJob(config, store, provider, workerId, job);
        if (outcome !== "waiting_for_agent") {
          store.completeJob(job.id, workerId, job.leaseToken);
        }
      } catch (error) {
        if ((error as { name?: string }).name === "LeaseExpiredError") {
          continue;
        }
        handleWorkerError(config, store, workerId, job, error);
      } finally {
        stopHeartbeat();
      }

      if (options.once) {
        continueRunning = false;
      }
    }
  } finally {
    store.deleteWorkerHeartbeat(workerId);
  }
}

async function processValidationJob(
  config: AppConfig,
  store: AppStore,
  provider: ReturnType<typeof createReviewProvider>,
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

  const analysis = analyzeScannedRepository(scanned);
  if (provider.validateRepository) {
    const result = await provider.validateRepository(job.id, {
      scannedRepository: scanned,
      heuristic: analysis
    });

    if (result.decision === "reject") {
      store.updateScannedRepositoryStatus(scanned.id, "invalid_program", result.notes, null);
      return;
    }

    const validRepository = store.saveValidRepository({
      scannedRepositoryId: scanned.id,
      githubRepositoryId: scanned.githubRepositoryId,
      fullName: scanned.fullName,
      programName: firstNonEmpty(result.programName, scanned.ownerLogin),
      programUrl: firstNonEmpty(result.programUrl, result.reportingUrl, scanned.linkedPolicyUrl, scanned.htmlUrl),
      contact: firstNonEmptyNullable(result.contact, analysis.contact),
      reportingUrl: firstNonEmptyNullable(result.reportingUrl, result.programUrl, analysis.reportingUrl, scanned.linkedPolicyUrl, scanned.htmlUrl),
      rewards: result.rewards.length > 0 ? result.rewards : analysis.rewardTypes.length > 0 ? analysis.rewardTypes : ["*recognition"],
      programType: result.programType ?? analysis.programType,
      repositoryStatus: "active",
      scopeSummary: firstNonEmptyNullable(result.scopeSummary, buildScopeSummary(scanned)),
      evidenceExcerpt: firstNonEmptyNullable(result.evidenceExcerpt, analysis.evidenceExcerpt, scanned.securityText?.slice(0, 240)),
      rawMetadata: {
        source: "review_provider_validation",
        providerExecutor: result.executorType,
        providerArtifactRef: result.rawArtifactRef,
        providerConfidence: result.confidence,
        providerNotes: result.notes,
        heuristic: analysis,
        matchedKeywords: scanned.matchedKeywords,
        confidenceScore: analysis.confidenceScore,
        stars: scanned.stars,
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
    return;
  }

  if (!analysis.accepted) {
    store.updateScannedRepositoryStatus(scanned.id, "invalid_program", analysis.reason ?? "invalid_program", null);
    return;
  }

  const validRepository = store.saveValidRepository({
    scannedRepositoryId: scanned.id,
    githubRepositoryId: scanned.githubRepositoryId,
    fullName: scanned.fullName,
    programName: scanned.ownerLogin,
    programUrl: scanned.linkedPolicyUrl ?? scanned.htmlUrl,
    contact: analysis.contact,
    reportingUrl: analysis.reportingUrl ?? scanned.linkedPolicyUrl ?? scanned.htmlUrl,
    rewards: analysis.rewardTypes.length > 0 ? analysis.rewardTypes : ["*recognition"],
    programType: analysis.programType,
    repositoryStatus: "active",
    scopeSummary: buildScopeSummary(scanned),
    evidenceExcerpt: analysis.evidenceExcerpt,
    rawMetadata: {
      matchedKeywords: analysis.matchedKeywords,
      confidenceScore: analysis.confidenceScore,
      stars: scanned.stars,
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

async function processAuditJob(
  config: AppConfig,
  store: AppStore,
  provider: ReturnType<typeof createReviewProvider>,
  workerId: string,
  job: QueueJobRecord
): Promise<"completed" | "waiting_for_agent"> {
  if (job.entityType === "valid_repository" && job.stage === "issue_discovery") {
    const validRepository = store.getValidRepository(job.entityId);
    if (!validRepository) {
      return "completed";
    }

    if (store.countIssuesForValidRepository(validRepository.id) > 0) {
      return "completed";
    }

    const scannedRepository = store.getScannedRepository(validRepository.scannedRepositoryId);
    if (provider.discoverIssues) {
      const discovery = await provider.discoverIssues(job.id, {
        validRepository,
        scannedRepository
      });

      if (discovery.decision === "candidate_issues") {
        for (const candidate of discovery.issues) {
          const issue = store.createOrUpdateIssue({
            validRepositoryId: validRepository.id,
            scannedRepositoryId: validRepository.scannedRepositoryId,
            fingerprint: sha1(
              [
                "provider_issue_discovery",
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
            reviewNotes: [discovery.summary, candidate.reviewNotes].filter(Boolean).join("\n"),
            rawMetadata: {
              source: "review_provider_issue_discovery",
              providerExecutor: discovery.executorType,
              providerArtifactRef: discovery.rawArtifactRef,
              discoverySummary: discovery.summary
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
      return "completed";
    }

    const issue = store.createOrUpdateIssue({
      validRepositoryId: validRepository.id,
      scannedRepositoryId: validRepository.scannedRepositoryId,
      fingerprint: sha1(`valid-repo:${validRepository.id}:initial`),
      title: `Manual security review target for ${validRepository.fullName}`,
      summary:
        "Validated bounty/disclosure repository queued for issue triage. Reviewers or agents should identify concrete reportable findings here.",
      evidenceExcerpt: validRepository.evidenceExcerpt,
      stage: "triage",
      status: "open",
      confidence: "low",
      reviewNotes: "Created automatically from issue_discovery."
    });

    store.enqueueJob({
      jobType: "issue_work",
      entityType: "possible_cvss_issue",
      entityId: issue.id,
      stage: "triage",
      priority: 25
    });

    return "completed";
  }

  if (job.entityType !== "possible_cvss_issue") {
    return "completed";
  }

  const issue = store.getIssue(job.entityId);
  if (!issue) {
    return "completed";
  }

  if (issue.stage !== job.stage) {
    return "completed";
  }

  const validRepository = store.getValidRepository(issue.validRepositoryId);
  if (!validRepository) {
    throw new Error(`Valid repository ${issue.validRepositoryId} not found for issue ${issue.id}.`);
  }

  const completedAgentTask = store.getCompletedAgentTaskForJob(job.id);
  const result = completedAgentTask?.resultJson
    ? {
        ...completedAgentTask.resultJson,
        executorType: "agent"
      }
    : await provider.runReview(job.id, {
        stage: issue.stage,
        issue,
        repository: validRepository
      });

  if (result.status === "waiting_for_agent") {
    store.markJobWaitingForAgent(job.id, workerId);
    return "waiting_for_agent";
  }

  applyReviewResult(store, issue.id, result);
  return "completed";
}

export function applyReviewResult(store: AppStore, issueId: number, result: ReviewResult): void {
  const issue = store.getIssue(issueId);
  if (!issue) {
    return;
  }

  const mergedNotes = [issue.reviewNotes, result.summary, ...result.evidence].filter(Boolean).join("\n");

  if (result.decision === "reject") {
    store.advanceIssueStage(issue.id, {
      stage: "rejected",
      status: "rejected",
      confidence: result.confidence,
      suspectedIssueType: result.suspectedIssueType,
      cvssVector: result.cvssVector,
      cvssScore: result.cvssScore,
      reviewNotes: mergedNotes
    });
    return;
  }

  if (result.decision === "duplicate") {
    store.advanceIssueStage(issue.id, {
      stage: "duplicate",
      status: "duplicate",
      confidence: result.confidence,
      suspectedIssueType: result.suspectedIssueType,
      cvssVector: result.cvssVector,
      cvssScore: result.cvssScore,
      reviewNotes: mergedNotes
    });
    return;
  }

  const nextStage = NEXT_ISSUE_STAGE[issue.stage];
  if (!nextStage) {
    store.advanceIssueStage(issue.id, {
      stage: "submit_ready",
      status: "open",
      confidence: result.confidence,
      suspectedIssueType: result.suspectedIssueType,
      cvssVector: result.cvssVector,
      cvssScore: result.cvssScore,
      reviewNotes: mergedNotes
    });
    return;
  }

  const updated = store.advanceIssueStage(issue.id, {
    stage: nextStage,
    status: "open",
    confidence: result.confidence,
    suspectedIssueType: result.suspectedIssueType,
    cvssVector: result.cvssVector,
    cvssScore: result.cvssScore,
    reviewNotes: mergedNotes
  });

  if (updated.stage !== "submit_ready") {
    store.enqueueJob({
      jobType: "issue_work",
      entityType: "possible_cvss_issue",
      entityId: updated.id,
      stage: updated.stage,
      priority: scorePriority(updated.confidence)
    });
  }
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

function firstNonEmpty(...values: Array<string | null | undefined>): string {
  for (const value of values) {
    if (typeof value === "string" && value.trim()) {
      return value;
    }
  }
  return "";
}

function firstNonEmptyNullable(...values: Array<string | null | undefined>): string | null {
  for (const value of values) {
    if (typeof value === "string" && value.trim()) {
      return value;
    }
  }
  return null;
}

function handleWorkerError(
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
