import fs from "node:fs";
import path from "node:path";

import type {
  AppConfig,
  FindingReproPlanResult,
  FindingReproExecutionResult,
  FindingScopeReviewResult,
  FindingSubmissionPrepResult,
  FindingValidationResult,
  PossibleCvssIssueRecord,
  QueueJobRecord,
  RepoInventorySummary,
  RepoAuditStage,
  RepoSurfacePlan,
  RepoSurfacePlanCompletedResult,
  ReviewConfidence,
  StageRetryPolicy,
  SurfaceFindingCandidate,
  SurfaceInvestigationCompletedResult
} from "./types.ts";
import { buildTaxonomyCoverageMarkdown, writeSurfaceCoverageGapArtifacts } from "./audit-gap-report.ts";
import { runInventorySastCommand } from "./inventory-sast.ts";
import { evaluateScannedRepositoryActivity } from "./policy.ts";
import { resolveNextStageJobs } from "./queue-transitions.ts";
import {
  ATTACK_SURFACE_TAXONOMY,
  coerceFindingReproExecutionPayload,
  coerceFindingReproPlanPayload,
  coerceFindingScopeReviewPayload,
  coerceFindingSubmissionPrepPayload,
  coerceFindingValidationPayload,
  coerceRepoSurfacePlanPayload,
  coerceSurfaceInvestigationPayload,
  createReviewProvider
} from "./review-providers.ts";
import { validateCvss31Pair } from "./cvss-validate.ts";
import {
  buildSurfaceContextChunks,
  buildArtifactRoot,
  collectInventorySignals,
  collectRepoInventory,
  isCodeFile,
  RuntimeExecutor,
  selectSurfaceFileContexts,
  validateSubmissionReport
} from "./repo-audit-runtime.ts";
import {
  loadScopeRules,
  scopeRulesForceManual,
  scopeRulesSuggestInScope,
  type ReproEvidenceManifestV1
} from "./repro-scope.ts";
import { AppStore } from "./store.ts";
import { ensureDir, ensureParentDir, nowIso, sha1, sleep } from "./utils.ts";
import { keepWorkerHeartbeatAlive } from "./worker-heartbeat.ts";

export interface RepoAuditWorkerOptions {
  once?: boolean;
  jobType?: string;
  entityType?: QueueJobRecord["entityType"];
  stages?: string[];
  validRepositoryId?: number;
}

export interface RepoAuditWorkerStepResult {
  claimedJob: QueueJobRecord | null;
  finalJob: QueueJobRecord | null;
  outcome: "idle" | "completed" | "waiting_for_agent" | "retried" | "dead_letter";
  errorMessage: string | null;
}

export async function runRepoAuditWorker(
  config: AppConfig,
  store: AppStore,
  workerId: string,
  options: RepoAuditWorkerOptions = {}
): Promise<void> {
  const provider = createReviewProvider(config, store);
  const runtime = new RuntimeExecutor(config);
  const capabilities = getRepoAuditWorkerCapabilities(options);

  try {
    while (true) {
      const step = await runRepoAuditWorkerStepInternal(config, store, runtime, provider, workerId, options, capabilities);
      if (step.outcome === "completed" && step.claimedJob) {
        const nextJobs = resolveNextStageJobs(store, config, step.claimedJob);
        for (const nextJob of nextJobs) {
          store.enqueueJob(nextJob);
        }
      }
      if (step.outcome === "idle") {
        if (options.once) {
          return;
        }
        await sleep(config.loopIdleMs);
        continue;
      }

      if (options.once) {
        return;
      }
    }
  } finally {
    store.deleteWorkerHeartbeat(workerId);
  }
}

export async function runRepoAuditWorkerStep(
  config: AppConfig,
  store: AppStore,
  workerId: string,
  options: RepoAuditWorkerOptions = {}
): Promise<RepoAuditWorkerStepResult> {
  const provider = createReviewProvider(config, store);
  const runtime = new RuntimeExecutor(config);
  const capabilities = getRepoAuditWorkerCapabilities(options);

  try {
    return await runRepoAuditWorkerStepInternal(config, store, runtime, provider, workerId, options, capabilities);
  } finally {
    store.deleteWorkerHeartbeat(workerId);
  }
}

async function runRepoAuditWorkerStepInternal(
  config: AppConfig,
  store: AppStore,
  runtime: RuntimeExecutor,
  provider: ReturnType<typeof createReviewProvider>,
  workerId: string,
  options: RepoAuditWorkerOptions,
  capabilities: string[]
): Promise<RepoAuditWorkerStepResult> {
  store.recordWorkerHeartbeat(workerId, "repo_audit", null, capabilities);
  const claimedStages = options.stages ?? getRepoAuditWorkerCapabilities(options);
  const job = store.claimNextJob(
    workerId,
    {
      jobType: options.jobType ?? null,
      entityType: options.entityType ?? null,
      rootValidRepositoryId: options.validRepositoryId ?? null,
      stages: claimedStages
    },
    config.queueLeaseSeconds
  );

  if (!job) {
    return {
      claimedJob: null,
      finalJob: null,
      outcome: "idle",
      errorMessage: null
    };
  }

  const stopHeartbeat = keepWorkerHeartbeatAlive(
    store,
    workerId,
    "repo_audit",
    job.id,
    capabilities,
    job.leaseToken,
    config.queueLeaseSeconds
  );
  const started = Date.now();
  let metricsOutcome: "completed" | "retried" | "dead_letter" | "lease_expired" | "waiting_for_agent" = "completed";
  try {
    await processRepoAuditJob(config, store, runtime, provider, workerId, job);
    const refreshed = store.getQueueJob(job.id);
    if (refreshed?.status === "waiting_for_agent") {
      metricsOutcome = "waiting_for_agent";
      return {
        claimedJob: job,
        finalJob: refreshed,
        outcome: "waiting_for_agent",
        errorMessage: null
      };
    }
    store.completeJob(job.id, workerId, job.leaseToken);
    metricsOutcome = "completed";
    return {
      claimedJob: job,
      finalJob: store.getQueueJob(job.id),
      outcome: "completed",
      errorMessage: null
    };
  } catch (error) {
    if ((error as { name?: string }).name === "LeaseExpiredError") {
      metricsOutcome = "lease_expired";
      return {
        claimedJob: job,
        finalJob: store.getQueueJob(job.id),
        outcome: "retried",
        errorMessage: (error as Error).message
      };
    }
    const message = error instanceof Error ? error.message : String(error);
    handleRepoAuditWorkerError(config, store, workerId, job, error);
    const finalJob = store.getQueueJob(job.id);
    metricsOutcome = finalJob?.status === "dead_letter" ? "dead_letter" : "retried";
    return {
      claimedJob: job,
      finalJob,
      outcome: finalJob?.status === "dead_letter" ? "dead_letter" : "retried",
      errorMessage: message
    };
  } finally {
    stopHeartbeat();
    if (config.flowMetricsJsonlPath) {
      ensureParentDir(config.flowMetricsJsonlPath);
      const line = `${JSON.stringify({
        recordedAt: nowIso(),
        queueJobId: job.id,
        stage: job.stage,
        jobType: job.jobType,
        durationMs: Date.now() - started,
        outcome: metricsOutcome
      })}\n`;
      fs.appendFileSync(config.flowMetricsJsonlPath, line, "utf8");
    }
  }
}

function getRepoAuditWorkerCapabilities(options: RepoAuditWorkerOptions): string[] {
  return options.stages?.length
    ? options.stages
    : options.entityType === "valid_repository"
      ? ["repo_checkout"]
      : ["repo_checkout", "repo_inventory", "repo_surface_plan", "repo_surface_investigation", "repo_candidate_consolidation", "finding_primitive_validation", "finding_repro_plan", "finding_repro_execute", "finding_scope_review", "finding_submission_prep"];
}

async function processRepoAuditJob(
  config: AppConfig,
  store: AppStore,
  runtime: RuntimeExecutor,
  provider: ReturnType<typeof createReviewProvider>,
  workerId: string,
  job: QueueJobRecord
): Promise<void> {
  if (job.jobType === "repo_audit") {
    if (job.entityType === "valid_repository" && job.stage === "repo_checkout") {
      await processRepoCheckoutJob(config, store, runtime, job);
      return;
    }
    if (job.entityType === "repo_audit_run" && job.stage === "repo_inventory") {
      await processRepoInventoryJob(config, store, job);
      return;
    }
    if (job.entityType === "repo_audit_run" && job.stage === "repo_surface_plan") {
      await processRepoSurfacePlanJob(config, store, provider, job, workerId);
      return;
    }
    if (job.entityType === "audit_surface" && job.stage === "repo_surface_investigation") {
      await processSurfaceInvestigationJob(config, store, provider, workerId, job);
      return;
    }
    if (job.entityType === "repo_audit_run" && job.stage === "repo_candidate_consolidation") {
      processRepoCandidateConsolidationJob(config, store, job);
      return;
    }
  }

  if (job.jobType === "finding_work" && job.entityType === "possible_cvss_issue") {
    if (job.stage === "finding_primitive_validation") {
      await processFindingValidationJob(config, store, provider, job);
      return;
    }
    if (job.stage === "finding_repro_plan") {
      await processFindingReproPlanJob(config, store, provider, job);
      return;
    }
    if (job.stage === "finding_repro_execute") {
      await processFindingReproExecutionJob(config, store, runtime, provider, job);
      return;
    }
    if (job.stage === "finding_scope_review") {
      await processFindingScopeReviewJob(config, store, provider, job);
      return;
    }
    if (job.stage === "finding_submission_prep") {
      await processFindingSubmissionPrepJob(config, store, provider, job);
      return;
    }
  }
}

async function processRepoCheckoutJob(
  config: AppConfig,
  store: AppStore,
  runtime: RuntimeExecutor,
  job: QueueJobRecord
): Promise<void> {
  const validRepository = store.getValidRepository(job.entityId);
  if (!validRepository) {
    return;
  }

  const scannedRepository = store.getScannedRepository(validRepository.scannedRepositoryId);
  if (scannedRepository) {
    const activityDecision = evaluateScannedRepositoryActivity(scannedRepository, config);
    if (!activityDecision.accepted) {
      store.updateScannedRepositoryStatus(scannedRepository.id, "filtered", activityDecision.reason, null);
      store.updateValidRepositoryStatus(validRepository.id, "paused");
      return;
    }
  }

  const checkout = await runtime.ensureCheckout(validRepository);
  const checkoutRecord = store.saveRepositoryCheckout({
    validRepositoryId: validRepository.id,
    clonePath: checkout.clonePath,
    remoteUrl: checkout.remoteUrl,
    defaultBranch: checkout.defaultBranch,
    commitSha: checkout.commitSha,
    checkoutStatus: checkout.checkoutStatus,
    runtimeCapabilities: checkout.runtimeCapabilities,
    sourceType: checkout.sourceType,
    lastFetchedAt: checkout.lastFetchedAt,
    lastError: checkout.lastError
  });

  if (checkout.checkoutStatus !== "ready") {
    store.saveRepoAuditRun({
      validRepositoryId: validRepository.id,
      repositoryCheckoutId: checkoutRecord.id,
      runStatus: "blocked",
      repoClassification: null,
      threatModel: null,
      technicalStatus: "checkout_error",
      submissionPosture: "unknown",
      blockedReason: checkout.lastError ?? `Failed to prepare checkout for ${validRepository.fullName}.`,
      artifactRoot: buildArtifactRoot(config, validRepository),
      inventorySummary: {}
    });
    throw new Error(checkout.lastError ?? `Failed to prepare checkout for ${validRepository.fullName}.`);
  }

  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: validRepository.id,
    repositoryCheckoutId: checkoutRecord.id,
    runStatus: "pending",
    repoClassification: null,
    threatModel: null,
    technicalStatus: "checkout_ready",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: buildArtifactRoot(config, validRepository),
    inventorySummary: {}
  });

  ensureDir(repoAuditRun.artifactRoot);
}

async function processRepoInventoryJob(config: AppConfig, store: AppStore, job: QueueJobRecord): Promise<void> {
  const repoAuditRun = store.getRepoAuditRun(job.entityId);
  if (!repoAuditRun) {
    return;
  }

  const checkout = store.getRepositoryCheckout(repoAuditRun.repositoryCheckoutId);
  if (!checkout) {
    throw new Error(`Checkout ${repoAuditRun.repositoryCheckoutId} not found for run ${repoAuditRun.id}.`);
  }

  let inventory = collectRepoInventory(
    checkout.clonePath,
    isFullReviewMode(config) ? Number.POSITIVE_INFINITY : config.inventoryMaxFiles
  );
  if (config.inventorySignalsEnabled) {
    inventory = { ...inventory, signals: collectInventorySignals(inventory) };
  }
  if (config.inventorySastEnabled && config.inventorySastCommand) {
    const sast = runInventorySastCommand({
      command: config.inventorySastCommand,
      checkoutPath: checkout.clonePath,
      artifactRoot: repoAuditRun.artifactRoot,
      timeoutMs: config.inventorySastTimeoutMs
    });
    inventory = { ...inventory, sast };
  }
  ensureDir(repoAuditRun.artifactRoot);
  fs.writeFileSync(path.join(repoAuditRun.artifactRoot, "inventory.json"), `${JSON.stringify(inventory, null, 2)}\n`, "utf8");
  fs.writeFileSync(
    path.join(repoAuditRun.artifactRoot, "research-plan.md"),
    buildInventoryMarkdown(checkout.clonePath, inventory),
    "utf8"
  );

  store.updateRepoAuditRun(repoAuditRun.id, {
    runStatus: "active",
    technicalStatus: "inventory_complete",
    inventorySummary: inventory
  });
}

const NON_CODE_EXTENSIONS = /\.(md|d\.ts|json|yaml|yml|toml|editorconfig|python-version|nvmrc|env\.example|prettierrc|eslintrc|gitignore|dockerignore|txt|csv|lock)$/i;

function isFullReviewMode(config: Pick<AppConfig, "auditMode">): boolean {
  return config.auditMode === "full_review";
}

function enforceCvssStrictIfNeeded(
  config: AppConfig,
  cvssVector: string | null,
  cvssScore: number | null,
  stageLabel: string
): void {
  if (!config.cvssStrictSubmit) {
    return;
  }
  const r = validateCvss31Pair(cvssVector, cvssScore, config.cvssScoreTolerance);
  if (!r.ok) {
    throw new Error(`CVSS validation failed (${stageLabel}): ${r.summaryNote ?? r.parseError ?? "unknown"}`);
  }
}

function calculateSurfaceFanout(config: AppConfig, fileCount: number): number {
  if (fileCount > 1000) {
    return Math.min(12, Math.ceil(config.maxRepoSurfaceFanout * (fileCount / 400)));
  }
  return config.maxRepoSurfaceFanout;
}

/** Boost surface priority when inventory signals align with taxonomy keys (Phase 5). */
function boostSurfacePrioritiesFromInventory(surfaces: RepoSurfacePlan[], inventory: RepoInventorySummary): RepoSurfacePlan[] {
  const hints = inventory.signals?.priorityHints ?? [];
  if (hints.length === 0) {
    return surfaces;
  }
  return surfaces.map((surface) => {
    let mult = 1;
    if (hints.includes("auth-heavy") && /auth|session|access/i.test(surface.surfaceKey)) {
      mult *= 1.12;
    }
    if (hints.includes("crypto-heavy") && /crypto|key/i.test(surface.surfaceKey)) {
      mult *= 1.12;
    }
    if (hints.includes("server-heavy") && /network|server|endpoint/i.test(surface.surfaceKey)) {
      mult *= 1.1;
    }
    if (hints.includes("exec-heavy") && /command|process|execution/i.test(surface.surfaceKey)) {
      mult *= 1.1;
    }
    if (hints.includes("route-heavy") && /input|parsing|deserialization/i.test(surface.surfaceKey)) {
      mult *= 1.08;
    }
    return { ...surface, priority: Math.max(1, Math.round(surface.priority * mult)) };
  });
}

function normalizeScopePaths(
  checkoutPath: string,
  scopePaths: string[],
  allFiles: string[]
): string[] {
  const normalized: string[] = [];
  for (const sp of scopePaths) {
    if (!sp) continue;
    const abs = path.resolve(checkoutPath, sp);
    if (fs.existsSync(abs)) {
      if (fs.statSync(abs).isFile() && !isCodeFile(sp)) {
        normalized.push(path.dirname(sp));
      } else {
        normalized.push(sp);
      }
    } else if (!sp.includes("*")) {
      const lower = sp.toLowerCase();
      const match = allFiles.find((f) => f.toLowerCase() === lower)
        ?? allFiles.find((f) => f.toLowerCase().endsWith("/" + path.basename(lower)));
      if (match) {
        if (!isCodeFile(match) && fs.existsSync(path.resolve(checkoutPath, match)) && fs.statSync(path.resolve(checkoutPath, match)).isFile()) {
          normalized.push(path.dirname(match));
        } else {
          normalized.push(match);
        }
      } else {
        normalized.push(sp);
      }
    } else {
      normalized.push(sp);
    }
  }
  const unique = [...new Set(normalized)].filter(Boolean);
  return unique;
}

async function processRepoSurfacePlanJob(
  config: AppConfig,
  store: AppStore,
  provider: ReturnType<typeof createReviewProvider>,
  job: QueueJobRecord,
  workerId: string
): Promise<void> {
  if (!provider.planRepoSurfaces) {
    throw new Error(`Review provider ${config.reviewProvider} does not support repo surface planning.`);
  }

  const repoAuditRun = store.getRepoAuditRun(job.entityId);
  if (!repoAuditRun) {
    return;
  }

  const validRepository = store.getValidRepository(repoAuditRun.validRepositoryId);
  const checkout = store.getRepositoryCheckout(repoAuditRun.repositoryCheckoutId);
  if (!validRepository || !checkout) {
    throw new Error(`Missing repository context for repo audit run ${repoAuditRun.id}.`);
  }

  const inventory = repoAuditRun.inventorySummary;
  const completedAgentTask = store.getCompletedAgentTaskForJob(job.id);
  let planResult: RepoSurfacePlanCompletedResult;
  if (completedAgentTask?.resultJson) {
    planResult = coerceRepoSurfacePlanPayload(completedAgentTask.resultJson);
  } else {
    const result = await provider.planRepoSurfaces(job.id, {
      repository: validRepository,
      checkout,
      inventory: inventory as RepoInventorySummary,
      artifactRoot: repoAuditRun.artifactRoot
    });
    if (result.status === "waiting_for_agent") {
      store.markJobWaitingForAgent(job.id, workerId);
      return;
    }
    planResult = result;
  }

  const inventoryForScaling = inventory as RepoInventorySummary;
  const allSampleFiles = inventoryForScaling.sampleFiles ?? [];
  const plannedSurfaces = boostSurfacePrioritiesFromInventory(
    planResult.surfaces
      .map((surface) => ({
        ...surface,
        scopePaths: normalizeScopePaths(checkout.clonePath, surface.scopePaths, allSampleFiles)
      }))
      .filter((surface) => surface.scopePaths.length > 0),
    inventoryForScaling
  )
    .sort((left, right) => right.priority - left.priority)
    .slice(0, isFullReviewMode(config) ? undefined : calculateSurfaceFanout(config, inventoryForScaling.fileCount))
    .filter((surface, index, surfaces) => surfaces.findIndex((entry) => entry.surfaceKey === surface.surfaceKey) === index);

  ensureDir(repoAuditRun.artifactRoot);
  fs.writeFileSync(
    path.join(repoAuditRun.artifactRoot, "surface-plan.json"),
    `${JSON.stringify({ ...planResult, surfaces: plannedSurfaces }, null, 2)}\n`,
    "utf8"
  );
  const taxonomyMd = buildTaxonomyCoverageMarkdown(plannedSurfaces, ATTACK_SURFACE_TAXONOMY);
  fs.writeFileSync(path.join(repoAuditRun.artifactRoot, "taxonomy-coverage.md"), taxonomyMd, "utf8");
  fs.writeFileSync(
    path.join(repoAuditRun.artifactRoot, "research-plan.md"),
    [
      `# ${validRepository.fullName}`,
      "",
      `Repository classification: ${planResult.repoClassification}`,
      "",
      "## Threat model",
      planResult.threatModel,
      "",
      "## Surface summary",
      planResult.summary,
      "",
      "## Planned surfaces",
      ...plannedSurfaces.map((surface) => [
        `### ${surface.surfaceTitle}`,
        `- Key: ${surface.surfaceKey}`,
        `- Priority: ${surface.priority}`,
        `- Hypothesis: ${surface.hypothesis}`,
        `- Scope: ${surface.scopePaths.join(", ") || "none"}`
      ].join("\n")),
      "",
      taxonomyMd
    ].join("\n"),
    "utf8"
  );

  store.updateRepoAuditRun(repoAuditRun.id, {
    runStatus: "active",
    repoClassification: planResult.repoClassification,
    threatModel: planResult.threatModel,
    technicalStatus: "surfaces_planned"
  });

  for (const surface of plannedSurfaces) {
    const surfaceRecord = store.saveAuditSurface({
      repoAuditRunId: repoAuditRun.id,
      surfaceKey: surface.surfaceKey,
      surfaceTitle: surface.surfaceTitle,
      scopePaths: surface.scopePaths,
      hypothesis: surface.hypothesis,
      status: "pending",
      rawMetadata: {
        priority: surface.priority
      }
    });
  }
}

async function processSurfaceInvestigationJob(
  config: AppConfig,
  store: AppStore,
  provider: ReturnType<typeof createReviewProvider>,
  workerId: string,
  job: QueueJobRecord
): Promise<void> {
  if (!provider.investigateSurface) {
    throw new Error(`Review provider ${config.reviewProvider} does not support surface investigation.`);
  }

  const surface = store.getAuditSurface(job.entityId);
  if (!surface) {
    return;
  }

  const repoAuditRun = store.getRepoAuditRun(surface.repoAuditRunId);
  if (!repoAuditRun) {
    throw new Error(`Repo audit run ${surface.repoAuditRunId} not found for surface ${surface.id}.`);
  }

  const validRepository = store.getValidRepository(repoAuditRun.validRepositoryId);
  const checkout = store.getRepositoryCheckout(repoAuditRun.repositoryCheckoutId);
  if (!validRepository || !checkout) {
    throw new Error(`Missing repository context for surface ${surface.id}.`);
  }

  if (isFullReviewMode(config) && config.reviewProvider === "external_agent") {
    throw new Error(
      "Full-review chunked surface investigation is not supported when REVIEW_PROVIDER=external_agent. Use default (single-chunk) mode or a different provider."
    );
  }

  store.updateAuditSurface(surface.id, {
    status: "in_progress",
    assignedWorker: workerId
  });

  const outcome = isFullReviewMode(config)
    ? await processFullReviewSurfaceInvestigation(
        config,
        store,
        provider,
        workerId,
        job,
        validRepository,
        checkout,
        repoAuditRun,
        surface
      )
    : await processDefaultSurfaceInvestigation(config, store, provider, workerId, job, validRepository, checkout, repoAuditRun, surface);

  if (!outcome) {
    return;
  }

  store.updateAuditSurface(surface.id, {
    status: "completed",
    assignedWorker: workerId,
    summary: outcome.summary,
    rawMetadata: {
      ...(surface.rawMetadata ?? {}),
      ...outcome.rawMetadata,
      selectedFindings: outcome.selectedFindings,
      droppedFindings: outcome.droppedFindings,
      artifactPath: outcome.artifactPath
    },
    completedAt: nowIso()
  });

  for (const finding of outcome.selectedFindings) {
    const fingerprint = sha1(
      [
        "surface-finding",
        repoAuditRun.id,
        surface.surfaceKey,
        finding.rootCauseFingerprint ?? finding.suspectedIssueType ?? finding.title.toLowerCase(),
        finding.summary.toLowerCase()
      ].join("|")
    );
    store.createOrUpdateIssue({
      validRepositoryId: validRepository.id,
      scannedRepositoryId: validRepository.scannedRepositoryId,
      repoAuditRunId: repoAuditRun.id,
      originSurfaceId: surface.id,
      fingerprint,
      title: finding.title,
      summary: finding.summary,
      evidenceExcerpt: finding.evidenceExcerpt,
      stage: "finding_primitive_validation",
      status: "open",
      confidence: finding.confidence,
      suspectedIssueType: finding.suspectedIssueType,
      cvssVector: finding.cvssVector,
      cvssScore: finding.cvssScore,
      technicalStatus: "surface_reviewed",
      submissionPosture: "unknown",
      scopeConfidence: "unknown",
      primitiveConfirmed: false,
      exploitReproduced: false,
      evidencePaths: [outcome.artifactPath],
      reviewNotes: [outcome.summary, finding.reviewNotes].filter(Boolean).join("\n"),
      rawMetadata: {
        surfaceKey: surface.surfaceKey,
        rootCauseFingerprint: finding.rootCauseFingerprint,
        artifactPath: outcome.artifactPath,
        sourcePaths: outcome.sourcePaths,
        ...(isFullReviewMode(config) ? { policyAdvisories: collectPolicyAdvisoriesForFinding(finding, outcome.sourcePaths) } : {})
      }
    });
  }

}

interface SurfaceInvestigationOutcome {
  summary: string;
  selectedFindings: SurfaceFindingCandidate[];
  droppedFindings: Array<{
    title: string;
    confidence: ReviewConfidence;
    reason: string;
  }>;
  artifactPath: string;
  sourcePaths: string[];
  rawMetadata: Record<string, unknown>;
}

async function processDefaultSurfaceInvestigation(
  config: AppConfig,
  store: AppStore,
  provider: ReturnType<typeof createReviewProvider>,
  workerId: string,
  job: QueueJobRecord,
  validRepository: ReturnType<AppStore["getValidRepository"]>,
  checkout: ReturnType<AppStore["getRepositoryCheckout"]>,
  repoAuditRun: ReturnType<AppStore["getRepoAuditRun"]>,
  surface: ReturnType<AppStore["getAuditSurface"]>
): Promise<SurfaceInvestigationOutcome | null> {
  const inventory = repoAuditRun!.inventorySummary;
  const inventoryFileCount = typeof (inventory as RepoInventorySummary).fileCount === "number"
    ? (inventory as RepoInventorySummary).fileCount
    : 0;
  const scaledMaxFiles = inventoryFileCount > 1000 ? Math.min(16, Math.ceil(10 * (inventoryFileCount / 400))) : 10;
  const scaledExcerptChars = inventoryFileCount > 1000 ? 4000 : 2400;
  const fileContexts = selectSurfaceFileContexts(
    checkout!.clonePath,
    surface!.scopePaths,
    surface!.surfaceKey,
    scaledMaxFiles,
    config.surfaceFileContextMaxFiles,
    scaledExcerptChars
  );
  const completedAgentTask = store.getCompletedAgentTaskForJob(job.id);
  let investigation: SurfaceInvestigationCompletedResult;
  if (completedAgentTask?.resultJson) {
    investigation = coerceSurfaceInvestigationPayload(completedAgentTask.resultJson);
  } else {
    const result = await provider.investigateSurface!(job.id, {
      repository: validRepository!,
      checkout: checkout!,
      repoAuditRun: repoAuditRun!,
      surface: surface!,
      inventory: inventory as RepoInventorySummary,
      chunk: {
        chunkIndex: 1,
        totalChunks: 1,
        sourcePaths: fileContexts.map((entry) => entry.path),
        fallbackUsed: false
      },
      fileContexts
    });
    if (result.status === "waiting_for_agent") {
      store.markJobWaitingForAgent(job.id, workerId);
      return null;
    }
    investigation = result;
  }
  const sourcePaths = Array.from(new Set(fileContexts.map((entry) => entry.path)));
  const minFindingPriority = scorePriority(config.minSurfaceFindingConfidence);
  const rankedFindings = investigation.findings
    .map((finding, originalIndex) => ({ finding, originalIndex }))
    .sort((left, right) => compareSurfaceFindingStrength(left.finding, left.originalIndex, right.finding, right.originalIndex));
  const keptRankedFindings: Array<{ finding: SurfaceFindingCandidate; originalIndex: number }> = [];
  const droppedFindings: Array<{ title: string; confidence: ReviewConfidence; reason: string }> = [];

  for (const entry of rankedFindings) {
    if (scorePriority(entry.finding.confidence) < minFindingPriority) {
      droppedFindings.push({
        title: entry.finding.title,
        confidence: entry.finding.confidence,
        reason: "below_min_confidence"
      });
      continue;
    }

    if (keptRankedFindings.length >= config.maxSurfaceFindingsPerSurface) {
      droppedFindings.push({
        title: entry.finding.title,
        confidence: entry.finding.confidence,
        reason: "over_surface_cap"
      });
      continue;
    }

    keptRankedFindings.push(entry);
  }

  const selectedFindings = keptRankedFindings.map((entry) => entry.finding);
  const surfaceArtifactDir = path.join(repoAuditRun!.artifactRoot, "surfaces");
  ensureDir(surfaceArtifactDir);
  const artifactPath = path.join(surfaceArtifactDir, `${surface!.surfaceKey}.json`);
  fs.writeFileSync(
    artifactPath,
    `${JSON.stringify(
      {
        fileContexts,
        rawResult: investigation,
        selectedFindings,
        droppedFindings,
        pruning: {
          minConfidence: config.minSurfaceFindingConfidence,
          maxFindings: config.maxSurfaceFindingsPerSurface
        }
      },
      null,
      2
    )}\n`,
    "utf8"
  );

  return {
    summary: investigation.summary,
    selectedFindings,
    droppedFindings,
    artifactPath,
    sourcePaths,
    rawMetadata: {
      fileContexts
    }
  };
}

async function processFullReviewSurfaceInvestigation(
  config: AppConfig,
  store: AppStore,
  provider: ReturnType<typeof createReviewProvider>,
  workerId: string,
  job: QueueJobRecord,
  validRepository: ReturnType<AppStore["getValidRepository"]>,
  checkout: ReturnType<AppStore["getRepositoryCheckout"]>,
  repoAuditRun: ReturnType<AppStore["getRepoAuditRun"]>,
  surface: ReturnType<AppStore["getAuditSurface"]>
): Promise<SurfaceInvestigationOutcome> {
  const surfaceArtifactDir = path.join(repoAuditRun!.artifactRoot, "surfaces");
  const chunkArtifactDir = path.join(surfaceArtifactDir, `${surface!.surfaceKey}-chunks`);
  ensureDir(surfaceArtifactDir);
  ensureDir(chunkArtifactDir);

  const chunks = buildSurfaceContextChunks(checkout!.clonePath, surface!.scopePaths, surface!.surfaceKey, {
    maxFilesPerChunk: 12,
    maxWalkFiles: Number.POSITIVE_INFINITY,
    maxExcerptCharsPerFile: 2400,
    maxCombinedExcerptChars: 24_000
  });
  const existingFullReview = parseFullReviewMetadata(surface!.rawMetadata);
  const processedChunkIndexes = new Set(existingFullReview.processedChunkIndexes);
  const chunkArtifactPaths = new Map<number, string>(
    existingFullReview.chunkArtifactPaths.map((entry) => [entry.chunkIndex, entry.path])
  );

  for (const chunk of chunks) {
    const chunkArtifactPath = path.join(chunkArtifactDir, `chunk-${String(chunk.chunkIndex).padStart(3, "0")}.json`);
    chunkArtifactPaths.set(chunk.chunkIndex, chunkArtifactPath);
    if (processedChunkIndexes.has(chunk.chunkIndex) && fs.existsSync(chunkArtifactPath)) {
      continue;
    }

    const result = await provider.investigateSurface!(job.id, {
      repository: validRepository!,
      checkout: checkout!,
      repoAuditRun: repoAuditRun!,
      surface: surface!,
      inventory: repoAuditRun!.inventorySummary as RepoInventorySummary,
      chunk: {
        chunkIndex: chunk.chunkIndex,
        totalChunks: chunk.totalChunks,
        sourcePaths: chunk.sourcePaths,
        fallbackUsed: chunk.fallbackUsed
      },
      fileContexts: chunk.fileContexts
    });
    fs.writeFileSync(
      chunkArtifactPath,
      `${JSON.stringify(
        {
          chunk,
          rawResult: result
        },
        null,
        2
      )}\n`,
      "utf8"
    );
    processedChunkIndexes.add(chunk.chunkIndex);
    surface = store.updateAuditSurface(surface!.id, {
      status: "in_progress",
      assignedWorker: workerId,
      rawMetadata: {
        ...(surface!.rawMetadata ?? {}),
        fullReview: {
          processedChunkIndexes: Array.from(processedChunkIndexes).sort((left, right) => left - right),
          totalChunks: chunks.length,
          chunkArtifactPaths: Array.from(chunkArtifactPaths.entries())
            .map(([chunkIndex, filePath]) => ({ chunkIndex, path: filePath }))
            .sort((left, right) => left.chunkIndex - right.chunkIndex),
          fallbackUsed: chunks.some((entry) => entry.fallbackUsed)
        }
      }
    });
  }

  const chunkArtifacts = chunks
    .map((chunk) => {
      const chunkArtifactPath = chunkArtifactPaths.get(chunk.chunkIndex);
      if (!chunkArtifactPath || !fs.existsSync(chunkArtifactPath)) {
        return null;
      }
      const parsed = JSON.parse(fs.readFileSync(chunkArtifactPath, "utf8")) as {
        chunk: {
          chunkIndex: number;
          totalChunks: number;
          sourcePaths: string[];
          fallbackUsed: boolean;
          fileContexts: Array<{ path: string; excerpt: string }>;
        };
        rawResult: {
          summary: string;
          analysisNotes: string | null;
          findings: SurfaceFindingCandidate[];
          rawArtifactRef: string | null;
        };
      };
      return {
        ...parsed,
        artifactPath: chunkArtifactPath
      };
    })
    .filter((entry): entry is NonNullable<typeof entry> => entry !== null);
  const sourcePaths = Array.from(
    new Set(chunkArtifacts.flatMap((entry) => entry.chunk.sourcePaths.filter((item) => item.trim().length > 0)))
  ).sort((left, right) => left.localeCompare(right));
  const deduped = dedupeSurfaceFindings(chunkArtifacts.flatMap((entry) => entry.rawResult.findings));
  const summary = chunkArtifacts.length > 0
    ? [
        `Reviewed ${chunkArtifacts.length}/${Math.max(chunks.length, 1)} chunk(s) for ${surface!.surfaceTitle}.`,
        ...Array.from(
          new Set(
            chunkArtifacts
              .map((entry) => entry.rawResult.summary.trim())
              .filter(Boolean)
          )
        ).slice(0, 3)
      ].join(" ")
    : `No readable file contexts were available for ${surface!.surfaceTitle}.`;
  const artifactPath = path.join(surfaceArtifactDir, `${surface!.surfaceKey}.json`);
  fs.writeFileSync(
    artifactPath,
    `${JSON.stringify(
      {
        chunks: chunkArtifacts,
        selectedFindings: deduped.selectedFindings,
        droppedFindings: deduped.droppedFindings,
        summary,
        fullReview: {
          totalChunks: chunks.length,
          processedChunkIndexes: Array.from(processedChunkIndexes).sort((left, right) => left - right),
          fallbackUsed: chunks.some((entry) => entry.fallbackUsed)
        }
      },
      null,
      2
    )}\n`,
    "utf8"
  );

  return {
    summary,
    selectedFindings: deduped.selectedFindings,
    droppedFindings: deduped.droppedFindings,
    artifactPath,
    sourcePaths,
    rawMetadata: {
      fullReview: {
        totalChunks: chunks.length,
        processedChunkIndexes: Array.from(processedChunkIndexes).sort((left, right) => left - right),
        chunkArtifactPaths: Array.from(chunkArtifactPaths.entries())
          .map(([chunkIndex, filePath]) => ({ chunkIndex, path: filePath }))
          .sort((left, right) => left.chunkIndex - right.chunkIndex),
        fallbackUsed: chunks.some((entry) => entry.fallbackUsed)
      }
    }
  };
}

function dedupeSurfaceFindings(findings: SurfaceFindingCandidate[]): {
  selectedFindings: SurfaceFindingCandidate[];
  droppedFindings: Array<{ title: string; confidence: ReviewConfidence; reason: string }>;
} {
  const rankedFindings = findings
    .map((finding, originalIndex) => ({ finding, originalIndex }))
    .sort((left, right) => compareSurfaceFindingStrength(left.finding, left.originalIndex, right.finding, right.originalIndex));
  const survivors = new Map<string, SurfaceFindingCandidate>();
  const droppedFindings: Array<{ title: string; confidence: ReviewConfidence; reason: string }> = [];

  for (const entry of rankedFindings) {
    const dedupeKey = normalizeFindingText(
      [
        entry.finding.rootCauseFingerprint ?? "",
        entry.finding.suspectedIssueType ?? "",
        entry.finding.title,
        entry.finding.summary
      ].join("|")
    );
    if (survivors.has(dedupeKey)) {
      droppedFindings.push({
        title: entry.finding.title,
        confidence: entry.finding.confidence,
        reason: "duplicate_within_surface"
      });
      continue;
    }
    survivors.set(dedupeKey, entry.finding);
  }

  return {
    selectedFindings: Array.from(survivors.values()),
    droppedFindings
  };
}

function parseFullReviewMetadata(rawMetadata: Record<string, unknown>): {
  processedChunkIndexes: number[];
  chunkArtifactPaths: Array<{ chunkIndex: number; path: string }>;
} {
  const candidate = rawMetadata.fullReview;
  if (!candidate || typeof candidate !== "object") {
    return {
      processedChunkIndexes: [],
      chunkArtifactPaths: []
    };
  }
  const record = candidate as Record<string, unknown>;
  const processedChunkIndexes = Array.isArray(record.processedChunkIndexes)
    ? record.processedChunkIndexes.filter((entry): entry is number => typeof entry === "number" && Number.isInteger(entry))
    : [];
  const chunkArtifactPaths = Array.isArray(record.chunkArtifactPaths)
    ? record.chunkArtifactPaths.flatMap((entry) => {
        if (!entry || typeof entry !== "object") {
          return [];
        }
        const chunkIndex = (entry as { chunkIndex?: unknown }).chunkIndex;
        const filePath = (entry as { path?: unknown }).path;
        if (!Number.isInteger(chunkIndex) || typeof filePath !== "string" || !filePath.trim()) {
          return [];
        }
        return [{ chunkIndex, path: filePath }];
      })
    : [];
  return {
    processedChunkIndexes,
    chunkArtifactPaths
  };
}

function collectPolicyAdvisoriesForFinding(finding: SurfaceFindingCandidate, sourcePaths: string[]): FindingPolicyDecision[] {
  const syntheticIssue = {
    id: 0,
    validRepositoryId: 0,
    scannedRepositoryId: 0,
    repoAuditRunId: null,
    originSurfaceId: null,
    fingerprint: "synthetic",
    externalIssueId: null,
    title: finding.title,
    summary: finding.summary,
    evidenceExcerpt: finding.evidenceExcerpt,
    stage: "finding_primitive_validation" as const,
    status: "open" as const,
    confidence: finding.confidence,
    suspectedIssueType: finding.suspectedIssueType,
    cvssVector: finding.cvssVector,
    cvssScore: finding.cvssScore,
    technicalStatus: "surface_reviewed" as const,
    submissionPosture: "unknown" as const,
    scopeConfidence: "unknown" as const,
    primitiveConfirmed: false,
    exploitReproduced: false,
    reportPath: null,
    reviewReportPath: null,
    evidencePaths: [],
    reviewNotes: finding.reviewNotes,
    rawMetadata: { sourcePaths },
    createdAt: nowIso(),
    updatedAt: nowIso(),
    submittedAt: null
  } satisfies PossibleCvssIssueRecord;
  const policyDecision = classifyFindingPolicy(syntheticIssue);
  return policyDecision ? [policyDecision] : [];
}

function processRepoCandidateConsolidationJob(config: AppConfig, store: AppStore, job: QueueJobRecord): void {
  const repoAuditRun = store.getRepoAuditRun(job.entityId);
  if (!repoAuditRun) {
    return;
  }

  try {
    writeSurfaceCoverageGapArtifacts(repoAuditRun.artifactRoot);
  } catch {
    // Missing artifact dirs should not block consolidation (e.g. partial test runs).
  }

  const issues = store
    .listIssuesForRepoAuditRun(repoAuditRun.id)
    .filter((issue) => issue.status === "open")
    .sort(compareIssueStrength);
  const exactSurvivors = new Map<string, PossibleCvssIssueRecord>();
  let promotedCount = 0;

  for (const issue of issues) {
    const dedupeKey = deriveFindingDedupeKey(issue);
    const existing = exactSurvivors.get(dedupeKey);
    if (existing) {
      const mergedSurvivor = mergeDuplicateIntoSurvivor(store, existing, issue, "exact", dedupeKey);
      exactSurvivors.set(dedupeKey, mergedSurvivor);
      continue;
    }

    exactSurvivors.set(dedupeKey, issue);
  }

  const fuzzySurvivors: PossibleCvssIssueRecord[] = [];
  for (const issue of exactSurvivors.values()) {
    let matchedIndex = -1;
    let matchedScore = 0;

    for (let index = 0; index < fuzzySurvivors.length; index += 1) {
      const candidate = fuzzySurvivors[index];
      if (!candidate) {
        continue;
      }
      const similarity = calculateIssueSimilarity(issue, candidate);
      if (similarity >= 0.6 && similarity > matchedScore) {
        matchedIndex = index;
        matchedScore = similarity;
      }
    }

    if (matchedIndex >= 0) {
      const survivor = fuzzySurvivors[matchedIndex]!;
      fuzzySurvivors[matchedIndex] = mergeDuplicateIntoSurvivor(
        store,
        survivor,
        issue,
        "fuzzy",
        buildFuzzyDuplicateKey(survivor, issue)
      );
      continue;
    }

    fuzzySurvivors.push(issue);
  }

  for (const issue of fuzzySurvivors) {
    const policyDecision = classifyFindingPolicy(issue);
    if (!isFullReviewMode(config) && policyDecision?.category === "non_bounty_supply_chain") {
      applyPolicyRejection(store, issue, policyDecision);
      continue;
    }
    if (isFullReviewMode(config) && policyDecision) {
      store.updateIssue(issue.id, {
        rawMetadata: appendPolicyAdvisory(issue.rawMetadata, policyDecision)
      });
    }

    promotedCount += 1;
  }

  store.updateRepoAuditRun(repoAuditRun.id, {
    runStatus: "active",
    technicalStatus: promotedCount > 0 ? `candidates_ready:${promotedCount}` : "no_candidates"
  });
}

async function processFindingValidationJob(
  config: AppConfig,
  store: AppStore,
  provider: ReturnType<typeof createReviewProvider>,
  job: QueueJobRecord
): Promise<void> {
  if (!provider.validateFinding) {
    throw new Error("Review provider does not support finding validation.");
  }

  const issue = store.getIssue(job.entityId);
  if (!issue || issue.stage !== "finding_primitive_validation") {
    return;
  }

  const preflightPolicyDecision = classifyFindingPolicy(issue);
  if (preflightPolicyDecision && !isFullReviewMode(config)) {
    applyPolicyRejection(store, issue, preflightPolicyDecision);
    return;
  }
  if (preflightPolicyDecision && isFullReviewMode(config)) {
    store.updateIssue(issue.id, {
      rawMetadata: appendPolicyAdvisory(issue.rawMetadata, preflightPolicyDecision)
    });
  }

  const context = getIssueContext(store, issue);
  const completedAgentTask = store.getCompletedAgentTaskForJob(job.id);
  let result: FindingValidationResult;
  if (completedAgentTask?.resultJson) {
    result = coerceFindingValidationPayload(completedAgentTask.resultJson);
  } else {
    const providerResult = await provider.validateFinding(job.id, {
      repository: context.validRepository,
      checkout: context.checkout,
      repoAuditRun: context.repoAuditRun,
      issue
    });
    if (providerResult.status === "waiting_for_agent") {
      store.markJobWaitingForAgent(job.id, job.workerId ?? "repo-audit");
      return;
    }
    result = providerResult;
  }

  const policyDecision = classifyFindingPolicy(issue, [result.summary, ...result.evidence]);
  if (policyDecision && !isFullReviewMode(config)) {
    applyPolicyRejection(store, issue, policyDecision, {
      confidence: result.confidence,
      suspectedIssueType: result.suspectedIssueType,
      cvssVector: result.cvssVector,
      cvssScore: result.cvssScore,
      summary: result.summary,
      evidence: result.evidence
    });
    return;
  }
  if (policyDecision && isFullReviewMode(config)) {
    store.updateIssue(issue.id, {
      rawMetadata: appendPolicyAdvisory(issue.rawMetadata, policyDecision)
    });
  }

  const mergedNotes = [issue.reviewNotes, result.summary, ...result.evidence].filter(Boolean).join("\n");
  if (result.decision === "reject") {
    store.advanceIssueStage(issue.id, {
      stage: "rejected",
      status: "rejected",
      confidence: result.confidence,
      technicalStatus: "rejected",
      reviewNotes: mergedNotes,
      suspectedIssueType: result.suspectedIssueType,
      cvssVector: result.cvssVector,
      cvssScore: result.cvssScore
    });
    return;
  }

  if (result.decision === "duplicate") {
    store.advanceIssueStage(issue.id, {
      stage: "duplicate",
      status: "duplicate",
      confidence: result.confidence,
      technicalStatus: "duplicate",
      reviewNotes: mergedNotes,
      suspectedIssueType: result.suspectedIssueType,
      cvssVector: result.cvssVector,
      cvssScore: result.cvssScore
    });
    return;
  }

  if (isFullReviewMode(config)) {
    enforceCvssStrictIfNeeded(config, result.cvssVector ?? issue.cvssVector, result.cvssScore ?? issue.cvssScore, "review_ready");
    const advancedIssue = store.advanceIssueStage(issue.id, {
      stage: "review_ready",
      status: "open",
      confidence: result.confidence,
      technicalStatus: "review_ready",
      primitiveConfirmed: result.primitiveConfirmed,
      reviewNotes: mergedNotes,
      suspectedIssueType: result.suspectedIssueType,
      cvssVector: result.cvssVector,
      cvssScore: result.cvssScore
    });
    await writeReviewReadyArtifacts(store, advancedIssue.id);
    return;
  }

  store.advanceIssueStage(issue.id, {
    stage: "finding_repro_plan",
    status: "open",
    confidence: result.confidence,
    technicalStatus: result.primitiveConfirmed ? "primitive_confirmed" : "candidate",
    primitiveConfirmed: result.primitiveConfirmed,
    reviewNotes: mergedNotes,
    suspectedIssueType: result.suspectedIssueType,
    cvssVector: result.cvssVector,
    cvssScore: result.cvssScore
  });
}

async function processFindingReproPlanJob(
  config: AppConfig,
  store: AppStore,
  provider: ReturnType<typeof createReviewProvider>,
  job: QueueJobRecord
): Promise<void> {
  if (!provider.planFindingRepro) {
    throw new Error("Review provider does not support repro planning.");
  }

  const issue = store.getIssue(job.entityId);
  if (!issue || issue.stage !== "finding_repro_plan") {
    return;
  }

  const context = getIssueContext(store, issue);
  if (!context.checkout || !context.repoAuditRun) {
    throw new Error(`Issue ${issue.id} is missing checkout or repo audit context for repro planning.`);
  }

  const completedAgentTask = store.getCompletedAgentTaskForJob(job.id);
  let result: FindingReproPlanResult;
  if (completedAgentTask?.resultJson) {
    result = coerceFindingReproPlanPayload(completedAgentTask.resultJson);
  } else {
    const providerResult = await provider.planFindingRepro(job.id, {
      repository: context.validRepository,
      checkout: context.checkout,
      repoAuditRun: context.repoAuditRun,
      issue
    });
    if (providerResult.status === "waiting_for_agent") {
      store.markJobWaitingForAgent(job.id, job.workerId ?? "repo-audit");
      return;
    }
    result = providerResult;
  }

  const artifactDir = buildFindingArtifactDir(context.repoAuditRun.artifactRoot, issue.id);
  ensureDir(artifactDir);
  fs.writeFileSync(path.join(artifactDir, "repro-plan.json"), `${JSON.stringify(result, null, 2)}\n`, "utf8");

  const rawMetadata = {
    ...issue.rawMetadata,
    reproPlan: result
  };
  store.updateIssue(issue.id, {
    technicalStatus: "repro_planned",
    reviewNotes: [issue.reviewNotes, result.summary].filter(Boolean).join("\n"),
    rawMetadata
  });

  store.advanceIssueStage(issue.id, {
    stage: "finding_repro_execute",
    status: "open",
    technicalStatus: "repro_planned"
  });
}

async function processFindingReproExecutionJob(
  config: AppConfig,
  store: AppStore,
  runtime: RuntimeExecutor,
  provider: ReturnType<typeof createReviewProvider>,
  job: QueueJobRecord
): Promise<void> {
  if (!provider.executeFindingRepro) {
    throw new Error("Review provider does not support repro execution review.");
  }

  const issue = store.getIssue(job.entityId);
  if (!issue || issue.stage !== "finding_repro_execute") {
    return;
  }

  const context = getIssueContext(store, issue);
  if (!context.checkout || !context.repoAuditRun) {
    throw new Error(`Issue ${issue.id} is missing checkout or repo audit context for repro execution.`);
  }

  const reproPlan = readReproPlan(issue.rawMetadata);
  const artifactDir = buildFindingArtifactDir(context.repoAuditRun.artifactRoot, issue.id);
  ensureDir(artifactDir);

  let runtimeResults: Array<{
    command: string;
    exitCode: number | null;
    stdout: string;
    stderr: string;
    timedOut: boolean;
    startedAt: string;
    finishedAt: string;
  }> = [];

  if (config.runtimeExecutionEnabled && reproPlan && reproPlan.suggestedCommands.length > 0) {
    runtimeResults = await runtime.runReproCommands(context.checkout.clonePath, reproPlan.suggestedCommands, artifactDir);
  }

  const completedAgentTask = store.getCompletedAgentTaskForJob(job.id);
  let result: FindingReproExecutionResult;
  if (completedAgentTask?.resultJson) {
    result = coerceFindingReproExecutionPayload(completedAgentTask.resultJson);
  } else {
    const providerResult = await provider.executeFindingRepro(job.id, {
      repository: context.validRepository,
      checkout: context.checkout,
      repoAuditRun: context.repoAuditRun,
      issue,
      reproPlan,
      runtimeResults
    });
    if (providerResult.status === "waiting_for_agent") {
      store.markJobWaitingForAgent(job.id, job.workerId ?? "repo-audit");
      return;
    }
    result = providerResult;
  }

  const executedSuccessfully =
    runtimeResults.length > 0 && runtimeResults.every((entry) => entry.exitCode === 0 && entry.timedOut === false);
  const llmOnlyHighConfidenceReproduced =
    runtimeResults.length === 0 &&
    result.decision === "advance" &&
    result.exploitReproduced &&
    result.confidence === "high";
  const reproduced = issue.exploitReproduced || executedSuccessfully || llmOnlyHighConfidenceReproduced;
  const reviewNotes = [issue.reviewNotes, result.summary, ...result.evidence].filter(Boolean).join("\n");
  const reproEvidenceMode = executedSuccessfully
    ? "runtime"
    : llmOnlyHighConfidenceReproduced
      ? "llm_only_high_confidence"
      : issue.rawMetadata.reproEvidenceMode ?? null;

  if (result.decision === "reject") {
    store.updateIssue(issue.id, {
      exploitReproduced: reproduced,
      reviewNotes,
      rawMetadata: {
        ...issue.rawMetadata,
        runtimeResults,
        reproEvidenceMode
      }
    });
    store.advanceIssueStage(issue.id, {
      stage: "rejected",
      status: "rejected",
      technicalStatus: "rejected",
      reviewNotes
    });
    return;
  }

  if (!reproduced) {
    store.updateIssue(issue.id, {
      exploitReproduced: false,
      reviewNotes: [reviewNotes, "Automatic repro gate not satisfied; manual follow-up required."].join("\n"),
      technicalStatus: "repro_planned",
      rawMetadata: {
        ...issue.rawMetadata,
        runtimeResults,
        reproEvidenceMode
      }
    });
    return;
  }

  const evidenceManifest: ReproEvidenceManifestV1 = {
    version: 1,
    recordedAt: nowIso(),
    issueId: issue.id,
    mode: executedSuccessfully ? "runtime" : "llm_only_high_confidence",
    runtimeLogPaths: reproPlan
      ? reproPlan.suggestedCommands.map((_, index) => path.join(artifactDir, `runtime-command-${index + 1}.log`))
      : [],
    commandsExecuted: reproPlan?.suggestedCommands ?? [],
    reproNotFeasibleReason: null
  };
  const reproEvidencePath = path.join(artifactDir, "repro-evidence.json");
  fs.writeFileSync(reproEvidencePath, `${JSON.stringify(evidenceManifest, null, 2)}\n`, "utf8");

  if (config.reproArtifactStrict && !fs.existsSync(reproEvidencePath)) {
    throw new Error(`Repro evidence manifest missing at ${reproEvidencePath} (REPRO_ARTIFACT_STRICT=true).`);
  }

  store.updateIssue(issue.id, {
    exploitReproduced: true,
    reviewNotes,
    rawMetadata: {
      ...issue.rawMetadata,
      runtimeResults,
      reproEvidenceMode,
      reproEvidence: {
        manifestPath: reproEvidencePath,
        ...evidenceManifest
      }
    }
  });

  store.advanceIssueStage(issue.id, {
    stage: "finding_scope_review",
    status: "open",
    technicalStatus: "repro_succeeded",
    exploitReproduced: true,
    reviewNotes
  });
}

async function processFindingScopeReviewJob(
  config: AppConfig,
  store: AppStore,
  provider: ReturnType<typeof createReviewProvider>,
  job: QueueJobRecord
): Promise<void> {
  if (!provider.reviewFindingScope) {
    throw new Error("Review provider does not support scope review.");
  }

  const issue = store.getIssue(job.entityId);
  if (!issue || issue.stage !== "finding_scope_review") {
    return;
  }

  const context = getIssueContext(store, issue);
  const scopeRules = loadScopeRules(config.scopeRulesPath);
  if (scopeRules && scopeRulesForceManual(issue, scopeRules)) {
    const reviewNotes = [issue.reviewNotes, "Scope rules (SCOPE_RULES_PATH) require manual scope review for this finding."].filter(Boolean).join("\n");
    store.updateIssue(issue.id, {
      technicalStatus: "scope_reviewed",
      submissionPosture: "manual_scope_review",
      scopeConfidence: "low",
      reviewNotes,
      rawMetadata: {
        ...issue.rawMetadata,
        scopeRulesApplied: { forcedManual: true }
      }
    });
    return;
  }

  const completedAgentTask = store.getCompletedAgentTaskForJob(job.id);
  let result: FindingScopeReviewResult;
  if (completedAgentTask?.resultJson) {
    result = coerceFindingScopeReviewPayload(completedAgentTask.resultJson);
  } else {
    const providerResult = await provider.reviewFindingScope(job.id, {
      repository: context.validRepository,
      issue
    });
    if (providerResult.status === "waiting_for_agent") {
      store.markJobWaitingForAgent(job.id, job.workerId ?? "repo-audit");
      return;
    }
    result = providerResult;
  }

  let submissionPosture = result.submissionPosture;
  let scopeRulesNote: string | null = null;
  if (
    scopeRules &&
    submissionPosture === "manual_scope_review" &&
    scopeRulesSuggestInScope(context.validRepository, scopeRules)
  ) {
    submissionPosture = "likely_in_scope";
    scopeRulesNote = "Scope rules file matched program/reporting URL; upgraded from manual_scope_review to likely_in_scope.";
  }

  const reviewNotes = [issue.reviewNotes, result.summary, ...result.evidence, scopeRulesNote].filter(Boolean).join("\n");
  if (result.decision === "reject" || submissionPosture === "out_of_scope") {
    store.advanceIssueStage(issue.id, {
      stage: "rejected",
      status: "rejected",
      confidence: result.confidence,
      technicalStatus: "rejected",
      submissionPosture: result.submissionPosture,
      scopeConfidence: result.scopeConfidence,
      reviewNotes
    });
    return;
  }

  if (submissionPosture === "manual_scope_review") {
    store.updateIssue(issue.id, {
      technicalStatus: "scope_reviewed",
      submissionPosture,
      scopeConfidence: result.scopeConfidence,
      reviewNotes
    });
    return;
  }

  store.advanceIssueStage(issue.id, {
    stage: "finding_submission_prep",
    status: "open",
    confidence: result.confidence,
    technicalStatus: "scope_reviewed",
    submissionPosture,
    scopeConfidence: result.scopeConfidence,
    reviewNotes
  });
}

async function processFindingSubmissionPrepJob(
  config: AppConfig,
  store: AppStore,
  provider: ReturnType<typeof createReviewProvider>,
  job: QueueJobRecord
): Promise<void> {
  if (!provider.prepareFindingSubmission) {
    throw new Error("Review provider does not support submission prep.");
  }

  const issue = store.getIssue(job.entityId);
  if (!issue || issue.stage !== "finding_submission_prep") {
    return;
  }

  const context = getIssueContext(store, issue);
  if (!context.checkout || !context.repoAuditRun) {
    throw new Error(`Issue ${issue.id} is missing checkout or repo audit context for submission prep.`);
  }

  const completedAgentTask = store.getCompletedAgentTaskForJob(job.id);
  let result: FindingSubmissionPrepResult;
  if (completedAgentTask?.resultJson) {
    result = coerceFindingSubmissionPrepPayload(completedAgentTask.resultJson);
  } else {
    const providerResult = await provider.prepareFindingSubmission(job.id, {
      repository: context.validRepository,
      checkout: context.checkout,
      repoAuditRun: context.repoAuditRun,
      issue
    });
    if (providerResult.status === "waiting_for_agent") {
      store.markJobWaitingForAgent(job.id, job.workerId ?? "repo-audit");
      return;
    }
    result = providerResult;
  }

  const reproPlan = readReproPlan(issue.rawMetadata);
  const artifactDir = buildFindingArtifactDir(context.repoAuditRun.artifactRoot, issue.id);
  ensureDir(artifactDir);

  const cvssResult = validateCvss31Pair(issue.cvssVector, issue.cvssScore, config.cvssScoreTolerance);
  const cvssArtifactPath = path.join(artifactDir, "cvss-validation.json");
  fs.writeFileSync(cvssArtifactPath, `${JSON.stringify(cvssResult, null, 2)}\n`, "utf8");
  if (!cvssResult.ok && config.cvssStrictSubmit) {
    throw new Error(`CVSS validation failed (submission_prep): ${cvssResult.summaryNote ?? cvssResult.parseError ?? "unknown"}`);
  }

  const submissionValidation = validateSubmissionReport({
    checkoutPath: context.checkout.clonePath,
    reportMarkdown: result.reportMarkdown,
    cvssScore: issue.cvssScore,
    sourcePaths: getIssueSourcePaths(issue),
    reproPlan
  });

  const reportPath = path.join(artifactDir, "submission-report.md");
  const validationPath = path.join(artifactDir, "submission-report.validation.json");
  fs.writeFileSync(reportPath, result.reportMarkdown, "utf8");
  fs.writeFileSync(validationPath, `${JSON.stringify(submissionValidation, null, 2)}\n`, "utf8");

  const validationWarningsSummary = submissionValidation.hasWarnings
    ? `Submission report validation warnings: ${submissionValidation.issues.map((entry) => entry.message).join(" | ")}`
    : null;
  const cvssNote =
    !config.cvssStrictSubmit && cvssResult.summaryNote && !cvssResult.ok ? cvssResult.summaryNote : null;
  store.updateIssue(issue.id, {
    reportPath,
    reviewNotes: [issue.reviewNotes, result.summary, validationWarningsSummary, cvssNote].filter(Boolean).join("\n"),
    rawMetadata: {
      ...issue.rawMetadata,
      cvssValidation: {
        ...cvssResult,
        artifactPath: cvssArtifactPath,
        validatedAt: nowIso(),
        provisionalLabel:
          "provisional scores come from the review provider; validatedBaseScore is computed from the vector via CVSS v3 base metrics."
      },
      submissionReportValidation: {
        ...submissionValidation,
        artifactPath: validationPath
      }
    }
  });
  store.advanceIssueStage(issue.id, {
    stage: "submit_ready",
    status: "open",
    technicalStatus: "submission_ready",
    reportPath
  });

  if (context.repoAuditRun) {
    store.updateRepoAuditRun(context.repoAuditRun.id, {
      runStatus: "active",
      technicalStatus: `submit_ready:${issue.id}`,
      submissionPosture: issue.submissionPosture,
      completedAt: null
    });
  }
}

function getIssueContext(
  store: AppStore,
  issue: PossibleCvssIssueRecord
): {
  validRepository: ReturnType<AppStore["getValidRepository"]>;
  repoAuditRun: ReturnType<AppStore["getRepoAuditRun"]>;
  checkout: ReturnType<AppStore["getRepositoryCheckout"]>;
  originSurface: ReturnType<AppStore["getAuditSurface"]>;
} {
  const validRepository = store.getValidRepository(issue.validRepositoryId);
  if (!validRepository) {
    throw new Error(`Valid repository ${issue.validRepositoryId} not found for issue ${issue.id}.`);
  }

  const repoAuditRun = issue.repoAuditRunId ? store.getRepoAuditRun(issue.repoAuditRunId) : store.getRepoAuditRunByValidRepositoryId(validRepository.id);
  const checkout = repoAuditRun
    ? store.getRepositoryCheckout(repoAuditRun.repositoryCheckoutId)
    : store.getRepositoryCheckoutByValidRepositoryId(validRepository.id);
  const originSurface = issue.originSurfaceId ? store.getAuditSurface(issue.originSurfaceId) : null;

  return {
    validRepository,
    repoAuditRun,
    checkout,
    originSurface
  };
}

type DuplicateMatchKind = "exact" | "fuzzy";

interface FindingPolicyDecision {
  category: "non_bounty_supply_chain" | "local_operator_tooling";
  technicalStatus: PossibleCvssIssueRecord["technicalStatus"];
  reason: string;
}

const DEDUPE_FILLER_WORDS = new Set([
  "a",
  "an",
  "and",
  "by",
  "due",
  "for",
  "from",
  "in",
  "of",
  "the",
  "to",
  "using",
  "via",
  "with",
  "within"
]);

const SHORT_SECURITY_TOKENS = new Set(["csrf", "rce", "sqli", "ssrf", "xss"]);

const NON_BOUNTY_SUPPLY_CHAIN_PATTERNS = [
  /\bunpinned\b/,
  /\bmissing sbom\b/,
  /\bno sbom\b/,
  /\boutdated github actions?\b/,
  /\boutdated actions?\b/,
  /\bgithub actions?\b.*\boutdated\b/,
  /\bgit https\b/,
  /\bversion pinning\b/,
  /\bwithout version pinning\b/,
  /\bloose version range\b/,
  /\bmissing integrity verification\b/,
  /\bmissing integrity pinning\b/,
  /\bno integrity verification\b/,
  /\bci cd\b.*\bhardening\b/,
  /\bci cd\b.*\bincompleteness\b/,
  /\bci cd\b.*\bweakness\b/,
  /\bapt install\b.*\bwithout\b.*\bpinning\b/
];

const EXPLOITABLE_SUPPLY_CHAIN_PATTERNS = [
  /\bdependency confusion\b/,
  /\bregistry precedence\b/,
  /\battacker controlled package\b/,
  /\bpackage fetch\b/,
  /\bpackage install\b/,
  /\barbitrary package\b/,
  /\bchecksum bypass\b/,
  /\bsignature bypass\b/,
  /\bmanifest bypass\b/,
  /\barchive extraction\b/,
  /\btar slip\b/,
  /\bzip slip\b/,
  /\bpath traversal\b/,
  /\bcommand injection\b/,
  /\barbitrary command\b/,
  /\bremote code execution\b/,
  /\brce\b/
];

const DEVELOPER_TOOL_PATH_PATTERN = /(^|\/)(tools|scripts|build|support|migrations?|codemods?|generators?)(\/|$)/i;
const DEVELOPER_TOOL_NAME_PATTERN = /\b(apxs|symbol[- ]extractor|build helper|migration script|code generator|codemod)\b/i;
const LOCAL_OPERATOR_ONLY_PATTERNS = [
  /\blocal code execution\b/,
  /\blocal file (read|access)\b/,
  /\bdeveloper tool\b/,
  /\bdeveloper only\b/,
  /\blocal operator\b/,
  /\bcli arguments?\b/,
  /\bcommand line\b/,
  /\bargv\b/,
  /\bpath resolve\b/,
  /\bmalicious arguments?\b/
];
const REMOTE_EXPOSURE_PATTERNS = [
  /\bhttp\b/,
  /\brequest\b/,
  /\broute\b/,
  /\bapi\b/,
  /\bserver\b/,
  /\bwebhook\b/,
  /\bnetwork\b/,
  /\bremote\b/,
  /\bexternally reachable\b/,
  /\battacker controlled url\b/,
  /\buser controlled request\b/
];

function scorePriority(confidence: ReviewConfidence): number {
  if (confidence === "high") {
    return 90;
  }
  if (confidence === "medium") {
    return 60;
  }
  return 30;
}

function compareSurfaceFindingStrength(
  left: SurfaceFindingCandidate,
  leftIndex: number,
  right: SurfaceFindingCandidate,
  rightIndex: number
): number {
  const confidenceDelta = scorePriority(right.confidence) - scorePriority(left.confidence);
  if (confidenceDelta !== 0) {
    return confidenceDelta;
  }

  const leftCvss = typeof left.cvssScore === "number" ? left.cvssScore : Number.NEGATIVE_INFINITY;
  const rightCvss = typeof right.cvssScore === "number" ? right.cvssScore : Number.NEGATIVE_INFINITY;
  if (rightCvss !== leftCvss) {
    return rightCvss - leftCvss;
  }

  const titleDelta = left.title.localeCompare(right.title);
  if (titleDelta !== 0) {
    return titleDelta;
  }

  return leftIndex - rightIndex;
}

function deriveFindingDedupeKey(issue: PossibleCvssIssueRecord): string {
  const rootCauseFingerprint = typeof issue.rawMetadata.rootCauseFingerprint === "string" ? issue.rawMetadata.rootCauseFingerprint : null;
  if (rootCauseFingerprint) {
    return `fingerprint|${normalizeFindingText(rootCauseFingerprint)}`;
  }
  const paths = getIssueSourcePaths(issue)
    .map((p) => p.replace(/\\/g, "/").toLowerCase())
    .sort();
  if (paths.length > 0) {
    const sink = `${normalizeIssueType(issue.suspectedIssueType)}|${normalizeFindingText(issue.title)}`;
    return `path|${paths.join(",")}|${sink}`;
  }
  return `${normalizeFindingText(issue.suspectedIssueType ?? "unknown")}|${normalizeFindingText(issue.title)}`;
}

function normalizePolicyText(value: string): string {
  return value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, " ")
    .trim()
    .replace(/\s+/g, " ");
}

function normalizeFindingText(value: string): string {
  return normalizePolicyText(value)
    .split(" ")
    .filter((token) => token && !DEDUPE_FILLER_WORDS.has(token))
    .join(" ");
}

function getFindingSimilarityTokens(value: string): Set<string> {
  const tokens = normalizeFindingText(value).split(" ").filter(Boolean);
  return new Set(
    tokens.filter((token) => token.length >= 3 || SHORT_SECURITY_TOKENS.has(token))
  );
}

function getIssueSourcePaths(issue: PossibleCvssIssueRecord): string[] {
  const sourcePaths = issue.rawMetadata.sourcePaths;
  if (!Array.isArray(sourcePaths)) {
    return [];
  }
  return sourcePaths.filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0);
}

function getMergedIssueIds(issue: PossibleCvssIssueRecord): number[] {
  const mergedIssueIds = issue.rawMetadata.mergedIssueIds;
  if (!Array.isArray(mergedIssueIds)) {
    return [];
  }
  return mergedIssueIds.filter((entry): entry is number => typeof entry === "number" && Number.isInteger(entry));
}

function mergeUniqueStrings(...lists: string[][]): string[] {
  return Array.from(new Set(lists.flat().filter((entry) => entry.trim().length > 0)));
}

function mergeUniqueNumbers(...lists: number[][]): number[] {
  return Array.from(new Set(lists.flat().filter((entry) => Number.isInteger(entry)))).sort((left, right) => left - right);
}

function normalizeIssueType(issueType: string | null): string {
  return normalizeFindingText(issueType ?? "unknown");
}

function compareIssueStrength(left: PossibleCvssIssueRecord, right: PossibleCvssIssueRecord): number {
  const confidenceDelta = scorePriority(right.confidence) - scorePriority(left.confidence);
  if (confidenceDelta !== 0) {
    return confidenceDelta;
  }

  const leftCvss = typeof left.cvssScore === "number" ? left.cvssScore : Number.NEGATIVE_INFINITY;
  const rightCvss = typeof right.cvssScore === "number" ? right.cvssScore : Number.NEGATIVE_INFINITY;
  if (rightCvss !== leftCvss) {
    return rightCvss - leftCvss;
  }

  return left.id - right.id;
}

function calculateJaccardSimilarity(left: Set<string>, right: Set<string>): number {
  if (left.size === 0 || right.size === 0) {
    return 0;
  }

  let intersection = 0;
  for (const token of left) {
    if (right.has(token)) {
      intersection += 1;
    }
  }

  const unionSize = new Set([...left, ...right]).size;
  return unionSize === 0 ? 0 : intersection / unionSize;
}

function calculateIssueSimilarity(left: PossibleCvssIssueRecord, right: PossibleCvssIssueRecord): number {
  if (normalizeIssueType(left.suspectedIssueType) !== normalizeIssueType(right.suspectedIssueType)) {
    return 0;
  }

  const leftTokens = getFindingSimilarityTokens(left.title);
  const rightTokens = getFindingSimilarityTokens(right.title);
  if (leftTokens.size < 2 || rightTokens.size < 2) {
    return 0;
  }

  let sharedTokenCount = 0;
  for (const token of leftTokens) {
    if (rightTokens.has(token)) {
      sharedTokenCount += 1;
    }
  }

  if (sharedTokenCount < 2) {
    return 0;
  }

  return calculateJaccardSimilarity(leftTokens, rightTokens);
}

function buildFuzzyDuplicateKey(left: PossibleCvssIssueRecord, right: PossibleCvssIssueRecord): string {
  const leftTokens = getFindingSimilarityTokens(left.title);
  const rightTokens = getFindingSimilarityTokens(right.title);
  const sharedTokens = Array.from(leftTokens).filter((token) => rightTokens.has(token)).sort();
  return `fuzzy|${normalizeIssueType(left.suspectedIssueType)}|${sharedTokens.join(" ")}`;
}

function mergeDuplicateIntoSurvivor(
  store: AppStore,
  survivor: PossibleCvssIssueRecord,
  duplicate: PossibleCvssIssueRecord,
  matchKind: DuplicateMatchKind,
  dedupeKey: string
): PossibleCvssIssueRecord {
  const mergedRawMetadata: Record<string, unknown> = {
    ...survivor.rawMetadata,
    mergedIssueIds: mergeUniqueNumbers(getMergedIssueIds(survivor), getMergedIssueIds(duplicate), [duplicate.id]),
    sourcePaths: mergeUniqueStrings(getIssueSourcePaths(survivor), getIssueSourcePaths(duplicate))
  };

  if (
    typeof mergedRawMetadata.rootCauseFingerprint !== "string" &&
    typeof duplicate.rawMetadata.rootCauseFingerprint === "string"
  ) {
    mergedRawMetadata.rootCauseFingerprint = duplicate.rawMetadata.rootCauseFingerprint;
  }

  const updatedSurvivor = store.updateIssue(survivor.id, {
    evidencePaths: mergeUniqueStrings(survivor.evidencePaths, duplicate.evidencePaths),
    reviewNotes: [survivor.reviewNotes, `Merged ${matchKind} duplicate issue ${duplicate.id}: ${duplicate.title}`]
      .filter(Boolean)
      .join("\n"),
    rawMetadata: mergedRawMetadata
  });

  store.updateIssue(duplicate.id, {
    rawMetadata: {
      ...duplicate.rawMetadata,
      duplicateOfIssueId: updatedSurvivor.id,
      duplicateMatchKind: matchKind,
      duplicateDedupeKey: dedupeKey
    }
  });
  store.advanceIssueStage(duplicate.id, {
    stage: "duplicate",
    status: "duplicate",
    technicalStatus: "duplicate",
    reviewNotes: [duplicate.reviewNotes, `Duplicate of issue ${updatedSurvivor.id} (${matchKind} dedupe).`]
      .filter(Boolean)
      .join("\n")
  });
  store.cancelActiveJobsForEntity("possible_cvss_issue", duplicate.id);
  return updatedSurvivor;
}

function buildFindingPolicyText(issue: PossibleCvssIssueRecord, extraText: string[] = []): { rawText: string; normalizedText: string } {
  const rawText = [
    issue.title,
    issue.summary,
    issue.evidenceExcerpt ?? "",
    issue.reviewNotes ?? "",
    issue.suspectedIssueType ?? "",
    ...getIssueSourcePaths(issue),
    ...extraText
  ]
    .join("\n")
    .toLowerCase();

  return {
    rawText,
    normalizedText: normalizePolicyText(rawText)
  };
}

function classifyFindingPolicy(issue: PossibleCvssIssueRecord, extraText: string[] = []): FindingPolicyDecision | null {
  const { rawText, normalizedText } = buildFindingPolicyText(issue, extraText);
  const sourcePaths = getIssueSourcePaths(issue);

  const hasSupplyChainSignal = NON_BOUNTY_SUPPLY_CHAIN_PATTERNS.some((pattern) => pattern.test(normalizedText));
  const hasExploitSignal = EXPLOITABLE_SUPPLY_CHAIN_PATTERNS.some((pattern) => pattern.test(normalizedText));
  const hasSupplyChainContext =
    /\bsupply chain\b/.test(normalizedText) ||
    /\bdependency\b/.test(normalizedText) ||
    /\bdependencies\b/.test(normalizedText) ||
    /\bpackage\b/.test(normalizedText) ||
    /\blockfile\b/.test(normalizedText) ||
    /\bsbom\b/.test(normalizedText) ||
    /\bintegrity\b/.test(normalizedText) ||
    /\bworkflow\b/.test(normalizedText) ||
    /\bactions?\b/.test(normalizedText) ||
    /\bversion\b/.test(normalizedText);
  const hasSupplyChainPath =
    sourcePaths.some((entry) => /(^|\/)(package\.json|pnpm-lock\.yaml|package-lock\.json|yarn\.lock|requirements.*|pyproject\.toml|poetry\.lock|\.github\/workflows\/)/i.test(entry)) ||
    /\bworkflow\b/.test(normalizedText);
  if ((hasSupplyChainSignal || (hasSupplyChainPath && hasSupplyChainContext)) && !hasExploitSignal) {
    return {
      category: "non_bounty_supply_chain",
      technicalStatus: "filtered_non_bounty_supply_chain",
      reason: "Filtered as non-bounty supply-chain hygiene without a concrete exploitable install, update, or package-verification path."
    };
  }

  const hasDeveloperToolPath = sourcePaths.some((entry) => DEVELOPER_TOOL_PATH_PATTERN.test(entry));
  const hasDeveloperToolSignal = hasDeveloperToolPath || DEVELOPER_TOOL_NAME_PATTERN.test(rawText);
  const hasLocalOperatorSignal = LOCAL_OPERATOR_ONLY_PATTERNS.some((pattern) => pattern.test(normalizedText));
  const hasRemoteExposureSignal = REMOTE_EXPOSURE_PATTERNS.some((pattern) => pattern.test(normalizedText));
  if (hasDeveloperToolSignal && hasLocalOperatorSignal && !hasRemoteExposureSignal) {
    return {
      category: "local_operator_tooling",
      technicalStatus: "filtered_local_operator_tooling",
      reason: "Filtered as local-operator developer tooling. The reported exploit requires a developer or operator to run a local tool with attacker-chosen arguments."
    };
  }

  return null;
}

function applyPolicyRejection(
  store: AppStore,
  issue: PossibleCvssIssueRecord,
  decision: FindingPolicyDecision,
  overrides: Partial<
    Pick<PossibleCvssIssueRecord, "confidence" | "suspectedIssueType" | "cvssVector" | "cvssScore">
  > & {
    summary?: string | null;
    evidence?: string[];
  } = {}
): PossibleCvssIssueRecord {
  store.updateIssue(issue.id, {
    rawMetadata: {
      ...issue.rawMetadata,
      filterCategory: decision.category,
      filterReason: decision.reason
    }
  });

  return store.advanceIssueStage(issue.id, {
    stage: "rejected",
    status: "rejected",
    confidence: overrides.confidence ?? issue.confidence,
    suspectedIssueType: overrides.suspectedIssueType ?? issue.suspectedIssueType,
    cvssVector: overrides.cvssVector ?? issue.cvssVector,
    cvssScore: overrides.cvssScore ?? issue.cvssScore,
    technicalStatus: decision.technicalStatus,
    reviewNotes: [issue.reviewNotes, overrides.summary ?? null, ...(overrides.evidence ?? []), decision.reason]
      .filter(Boolean)
      .join("\n")
  });
}

function buildFindingArtifactDir(artifactRoot: string, issueId: number): string {
  return path.join(artifactRoot, "findings", `issue-${issueId}`);
}

function appendPolicyAdvisory(
  rawMetadata: Record<string, unknown>,
  decision: FindingPolicyDecision
): Record<string, unknown> {
  const existing = Array.isArray(rawMetadata.policyAdvisories)
    ? rawMetadata.policyAdvisories.filter((entry): entry is Record<string, unknown> => !!entry && typeof entry === "object")
    : [];
  const next = [
    ...existing,
    {
      category: decision.category,
      technicalStatus: decision.technicalStatus,
      reason: decision.reason
    }
  ];
  const unique = next.filter((entry, index, list) =>
    list.findIndex((candidate) => candidate.category === entry.category && candidate.reason === entry.reason) === index
  );
  return {
    ...rawMetadata,
    policyAdvisories: unique
  };
}

async function writeReviewReadyArtifacts(store: AppStore, issueId: number): Promise<void> {
  const issue = store.getIssue(issueId);
  if (!issue || issue.stage !== "review_ready") {
    return;
  }

  const context = getIssueContext(store, issue);
  if (!context.repoAuditRun || !context.checkout) {
    throw new Error(`Issue ${issue.id} is missing checkout or repo audit context for review-ready reporting.`);
  }

  const artifactDir = buildFindingArtifactDir(context.repoAuditRun.artifactRoot, issue.id);
  ensureDir(artifactDir);
  const reviewReportPath = path.join(artifactDir, "issue-review.md");
  fs.writeFileSync(reviewReportPath, buildIssueReviewMarkdown(issue, context), "utf8");
  store.updateIssue(issue.id, {
    reviewReportPath
  });

  const refreshedIssue = store.getIssue(issue.id);
  if (!refreshedIssue) {
    return;
  }

  const reviewIndexPath = path.join(context.repoAuditRun.artifactRoot, "review-index.md");
  fs.writeFileSync(
    reviewIndexPath,
    buildReviewIndexMarkdown(store.listIssuesForRepoAuditRun(context.repoAuditRun.id), context.repoAuditRun.artifactRoot),
    "utf8"
  );
  store.updateRepoAuditRun(context.repoAuditRun.id, {
    runStatus: "active",
    technicalStatus: `review_ready:${refreshedIssue.id}`,
    completedAt: null
  });
}

function buildIssueReviewMarkdown(
  issue: PossibleCvssIssueRecord,
  context: ReturnType<typeof getIssueContext>
): string {
  const repoName = context.validRepository?.fullName ?? `valid_repository:${issue.validRepositoryId}`;
  const sourcePaths = getIssueSourcePaths(issue);
  const advisories = readPolicyAdvisories(issue.rawMetadata);
  const artifactLinks = Array.from(new Set(issue.evidencePaths.filter((entry) => entry.trim().length > 0)));
  const surfaceKey = typeof issue.rawMetadata.surfaceKey === "string" ? issue.rawMetadata.surfaceKey : "unknown";
  const surfaceTitle = context.originSurface?.surfaceTitle ?? surfaceKey;

  return [
    `# ${issue.title}`,
    "",
    `- Repository: ${repoName}`,
    `- Commit SHA: ${context.checkout?.commitSha ?? "unknown"}`,
    `- Issue ID: ${issue.id}`,
    `- Stage: ${issue.stage}`,
    `- Confidence: ${issue.confidence}`,
    `- Suspected issue type: ${issue.suspectedIssueType ?? "unknown"}`,
    `- Provisional CVSS: ${issue.cvssVector ?? "n/a"}${typeof issue.cvssScore === "number" ? ` (${issue.cvssScore.toFixed(1)})` : ""}`,
    `- Surface: ${surfaceTitle} (${surfaceKey})`,
    "",
    "## Summary",
    issue.summary,
    "",
    "## Evidence",
    ...(issue.reviewNotes ? issue.reviewNotes.split("\n").filter(Boolean).map((line) => `- ${line}`) : ["- none"]),
    "",
    "## Source Paths",
    ...(sourcePaths.length > 0 ? sourcePaths.map((entry) => `- ${entry}`) : ["- none"]),
    "",
    "## Advisory Policy Labels",
    ...(advisories.length > 0
      ? advisories.map((entry) => `- ${entry.category}: ${entry.reason}`)
      : ["- none"]),
    "",
    "## Linked Artifacts",
    ...(artifactLinks.length > 0 ? artifactLinks.map((entry) => `- ${entry}`) : ["- none"])
  ].join("\n");
}

function buildReviewIndexMarkdown(issues: PossibleCvssIssueRecord[], artifactRoot: string): string {
  const reviewReadyIssues = issues
    .filter((issue) => issue.stage === "review_ready")
    .sort(compareIssueStrength);
  return [
    "# Review-Ready Findings",
    "",
    ...(reviewReadyIssues.length > 0
      ? reviewReadyIssues.map((issue) => {
          const sourcePaths = getIssueSourcePaths(issue);
          const reportPath = issue.reviewReportPath ?? path.join(buildFindingArtifactDir(artifactRoot, issue.id), "issue-review.md");
          return [
            `## Issue ${issue.id}: ${issue.title}`,
            `- Confidence: ${issue.confidence}`,
            `- Provisional CVSS: ${issue.cvssVector ?? "n/a"}${typeof issue.cvssScore === "number" ? ` (${issue.cvssScore.toFixed(1)})` : ""}`,
            `- Suspected issue type: ${issue.suspectedIssueType ?? "unknown"}`,
            `- Report: ${reportPath}`,
            `- Source paths: ${sourcePaths.length > 0 ? sourcePaths.join(", ") : "none"}`
          ].join("\n");
        })
      : ["No review-ready findings yet."])
  ].join("\n\n");
}

function readPolicyAdvisories(rawMetadata: Record<string, unknown>): FindingPolicyDecision[] {
  const value = rawMetadata.policyAdvisories;
  if (!Array.isArray(value)) {
    return [];
  }
  return value.flatMap((entry) => {
    if (!entry || typeof entry !== "object") {
      return [];
    }
    const candidate = entry as Record<string, unknown>;
    if (
      (candidate.category !== "non_bounty_supply_chain" && candidate.category !== "local_operator_tooling") ||
      (candidate.technicalStatus !== "filtered_non_bounty_supply_chain" &&
        candidate.technicalStatus !== "filtered_local_operator_tooling") ||
      typeof candidate.reason !== "string"
    ) {
      return [];
    }
    return [{
      category: candidate.category,
      technicalStatus: candidate.technicalStatus,
      reason: candidate.reason
    }];
  });
}

function formatInventorySection(inventory: Record<string, unknown>, key: string, heading: string): string[] {
  const items = Array.isArray(inventory[key]) ? inventory[key] as string[] : [];
  if (items.length === 0) return [];
  return [`## ${heading}`, ...items.map((entry) => `- ${entry}`), ""];
}

function buildInventoryMarkdown(checkoutPath: string, inventory: Record<string, unknown>): string {
  return [
    `# Repository inventory`,
    "",
    `Checkout: ${checkoutPath}`,
    "",
    "## Snapshot",
    `- Files sampled: ${String(inventory.fileCount ?? 0)}`,
    `- Languages: ${Array.isArray(inventory.languages) ? inventory.languages.join(", ") : "n/a"}`,
    `- Frameworks: ${Array.isArray(inventory.frameworks) ? inventory.frameworks.join(", ") : "n/a"}`,
    `- Runtime hints: ${Array.isArray(inventory.runtimeHints) ? inventory.runtimeHints.join(", ") : "n/a"}`,
    "",
    "## Top-level entries",
    ...(Array.isArray(inventory.topLevelEntries) ? inventory.topLevelEntries.map((entry) => `- ${entry}`) : ["- none"]),
    "",
    ...formatInventorySection(inventory, "serverPaths", "Server & network paths"),
    ...formatInventorySection(inventory, "authPaths", "Auth & session paths"),
    ...formatInventorySection(inventory, "cryptoPaths", "Crypto & key management paths"),
    ...formatInventorySection(inventory, "execPaths", "Command & process execution paths"),
    ...formatInventorySection(inventory, "dbPaths", "Database & storage paths"),
    ...formatInventorySection(inventory, "routePaths", "Route & handler paths"),
    ...formatInventorySection(inventory, "riskyPaths", "Risky operation paths"),
    ...formatInventorySection(inventory, "adminPaths", "Admin & debug paths"),
    ...formatInventorySection(inventory, "exampleFixturePaths", "Example and fixture paths"),
    "## Sample files",
    ...(Array.isArray(inventory.sampleFiles) ? inventory.sampleFiles.map((entry) => `- ${entry}`) : ["- none"])
  ].join("\n");
}

function readReproPlan(rawMetadata: Record<string, unknown>): FindingReproPlanResult | null {
  const value = rawMetadata.reproPlan;
  if (!value || typeof value !== "object") {
    return null;
  }
  const candidate = value as Record<string, unknown>;
  return {
    status: "completed",
    executorType: candidate.executorType === "stub" ? "stub" : "api",
    summary: typeof candidate.summary === "string" ? candidate.summary : "",
    reproSteps: Array.isArray(candidate.reproSteps) ? candidate.reproSteps.filter((entry): entry is string => typeof entry === "string") : [],
    suggestedCommands: Array.isArray(candidate.suggestedCommands)
      ? candidate.suggestedCommands.filter((entry): entry is string => typeof entry === "string")
      : [],
    rawArtifactRef: typeof candidate.rawArtifactRef === "string" ? candidate.rawArtifactRef : null
  };
}

const STAGE_RETRY_POLICIES: Record<string, StageRetryPolicy> = {
  repo_checkout: { maxAttempts: 4, baseDelaySeconds: 15, maxDelaySeconds: 120 },
  repo_inventory: { maxAttempts: 2, baseDelaySeconds: 5, maxDelaySeconds: 30 },
  repo_surface_plan: { maxAttempts: 3, baseDelaySeconds: 30, maxDelaySeconds: 300 },
  repo_surface_investigation: { maxAttempts: 3, baseDelaySeconds: 30, maxDelaySeconds: 300 },
  repo_candidate_consolidation: { maxAttempts: 2, baseDelaySeconds: 5, maxDelaySeconds: 30 },
  finding_primitive_validation: { maxAttempts: 3, baseDelaySeconds: 30, maxDelaySeconds: 300 },
  finding_repro_plan: { maxAttempts: 3, baseDelaySeconds: 30, maxDelaySeconds: 300 },
  finding_repro_execute: { maxAttempts: 3, baseDelaySeconds: 30, maxDelaySeconds: 300 },
  finding_scope_review: { maxAttempts: 3, baseDelaySeconds: 30, maxDelaySeconds: 300 },
  finding_submission_prep: { maxAttempts: 3, baseDelaySeconds: 30, maxDelaySeconds: 300 }
};

const DEFAULT_RETRY_POLICY: StageRetryPolicy = { maxAttempts: 3, baseDelaySeconds: 30, maxDelaySeconds: 300 };

function getRetryPolicy(stage: string, globalMaxAttempts: number): StageRetryPolicy {
  const policy = STAGE_RETRY_POLICIES[stage] ?? DEFAULT_RETRY_POLICY;
  return { ...policy, maxAttempts: Math.min(policy.maxAttempts, globalMaxAttempts) };
}

function handleRepoAuditWorkerError(
  config: AppConfig,
  store: AppStore,
  workerId: string,
  job: QueueJobRecord,
  error: unknown
): void {
  const message = error instanceof Error ? error.message : String(error);
  const policy = getRetryPolicy(job.stage, config.maxJobAttempts);
  if (job.attemptCount >= policy.maxAttempts) {
    store.moveJobToDeadLetter(job.id, message, workerId, job.leaseToken);
    return;
  }
  const delay = Math.min(policy.baseDelaySeconds * Math.pow(2, job.attemptCount - 1), policy.maxDelaySeconds);
  store.retryJob(job.id, message, delay, workerId, job.leaseToken);
}

export const REPO_AUDIT_WORKER_STAGE_GROUPS: Record<string, RepoAuditStage[] | string[]> = {
  checkout: ["repo_checkout"],
  inventory: ["repo_inventory"],
  surface_plan: ["repo_surface_plan"],
  surface: ["repo_surface_investigation"],
  consolidate: ["repo_candidate_consolidation"],
  validate_finding: ["finding_primitive_validation"],
  repro: ["finding_repro_plan", "finding_repro_execute"],
  scope_review: ["finding_scope_review"],
  submission_prep: ["finding_submission_prep"]
};
