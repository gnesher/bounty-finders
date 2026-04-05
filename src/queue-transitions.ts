import type { AppConfig, QueueJobRecord, ReviewConfidence } from "./types.ts";
import type { AppStore, EnqueueJobInput } from "./store.ts";

function scoreFindingPriority(confidence: ReviewConfidence): number {
  if (confidence === "high") return 90;
  if (confidence === "medium") return 60;
  return 30;
}

function countSurfaceSelectedFindings(rawMetadata: Record<string, unknown>): number {
  const sel = rawMetadata.selectedFindings;
  return Array.isArray(sel) ? sel.length : 0;
}

function surfaceRetryPriority(rawMetadata: Record<string, unknown>): number {
  const p = rawMetadata.priority;
  return typeof p === "number" && Number.isFinite(p) ? p : 50;
}

/**
 * When all surfaces have completed once, optionally re-open high-priority surfaces that yielded
 * zero selected findings (single retry per surface, tracked via zeroFindingRetryDone).
 */
function maybeEnqueueZeroFindingSurfaceRetries(store: AppStore, config: AppConfig, repoAuditRunId: number): EnqueueJobInput[] {
  if (!config.surfaceZeroFindingRetry) {
    return [];
  }
  const minP = config.surfaceZeroFindingRetryMinPriority;
  const surfaces = store.listAuditSurfacesForRun(repoAuditRunId);
  const candidates = surfaces.filter((s) => {
    if (s.status !== "completed") {
      return false;
    }
    if (countSurfaceSelectedFindings(s.rawMetadata) > 0) {
      return false;
    }
    if (s.rawMetadata.zeroFindingRetryDone === true) {
      return false;
    }
    return surfaceRetryPriority(s.rawMetadata) >= minP;
  });
  if (candidates.length === 0) {
    return [];
  }
  const jobs: EnqueueJobInput[] = [];
  for (const surface of candidates.sort((a, b) => surfaceRetryPriority(b.rawMetadata) - surfaceRetryPriority(a.rawMetadata))) {
    store.updateAuditSurface(surface.id, {
      status: "pending",
      assignedWorker: null,
      summary: null,
      completedAt: null,
      rawMetadata: {
        ...surface.rawMetadata,
        zeroFindingRetryDone: true
      }
    });
    jobs.push({
      jobType: "repo_audit",
      entityType: "audit_surface",
      entityId: surface.id,
      stage: "repo_surface_investigation",
      priority: Math.min(95, surfaceRetryPriority(surface.rawMetadata) + 5)
    });
  }
  return jobs;
}

export function resolveNextStageJobs(store: AppStore, config: AppConfig, completedJob: QueueJobRecord): EnqueueJobInput[] {
  const stage = completedJob.stage;

  if (stage === "repo_checkout") {
    const validRepository = store.getValidRepository(completedJob.entityId);
    if (!validRepository) return [];
    const run = store.getRepoAuditRunByValidRepositoryId(validRepository.id);
    if (!run) return [];
    return [{
      jobType: "repo_audit",
      entityType: "repo_audit_run",
      entityId: run.id,
      stage: "repo_inventory",
      priority: 80
    }];
  }

  if (stage === "repo_inventory") {
    return [{
      jobType: "repo_audit",
      entityType: "repo_audit_run",
      entityId: completedJob.entityId,
      stage: "repo_surface_plan",
      priority: 70
    }];
  }

  if (stage === "repo_surface_plan") {
    const repoAuditRun = store.getRepoAuditRun(completedJob.entityId);
    if (!repoAuditRun) return [];
    const surfaces = store.listAuditSurfacesForRun(repoAuditRun.id);
    const pendingSurfaces = surfaces.filter((s) => s.status === "pending");
    if (pendingSurfaces.length === 0) {
      return [{
        jobType: "repo_audit",
        entityType: "repo_audit_run",
        entityId: repoAuditRun.id,
        stage: "repo_candidate_consolidation",
        priority: 50
      }];
    }
    return pendingSurfaces.map((surface) => ({
      jobType: "repo_audit" as const,
      entityType: "audit_surface" as const,
      entityId: surface.id,
      stage: "repo_surface_investigation",
      priority: (surface.rawMetadata.priority as number) ?? 50
    }));
  }

  if (stage === "repo_surface_investigation") {
    const surface = store.getAuditSurface(completedJob.entityId);
    if (!surface) return [];
    if (store.countActiveSurfacesForRun(surface.repoAuditRunId) > 0) return [];
    const retryJobs = maybeEnqueueZeroFindingSurfaceRetries(store, config, surface.repoAuditRunId);
    if (retryJobs.length > 0) {
      return retryJobs;
    }
    return [{
      jobType: "repo_audit",
      entityType: "repo_audit_run",
      entityId: surface.repoAuditRunId,
      stage: "repo_candidate_consolidation",
      priority: 65
    }];
  }

  if (stage === "repo_candidate_consolidation") {
    const repoAuditRun = store.getRepoAuditRun(completedJob.entityId);
    if (!repoAuditRun) return [];
    const issues = store
      .listIssuesForRepoAuditRun(repoAuditRun.id)
      .filter((issue) => issue.status === "open" && issue.stage === "finding_primitive_validation");
    return issues
      .filter((issue) => !store.getActiveQueueJob("finding_work", "possible_cvss_issue", issue.id, "finding_primitive_validation"))
      .map((issue) => ({
        jobType: "finding_work" as const,
        entityType: "possible_cvss_issue" as const,
        entityId: issue.id,
        stage: "finding_primitive_validation",
        priority: scoreFindingPriority(issue.confidence)
      }));
  }

  if (completedJob.entityType === "possible_cvss_issue") {
    const issue = store.getIssue(completedJob.entityId);
    if (!issue || issue.status !== "open") return [];

    const FINDING_NEXT_STAGE: Record<string, string | undefined> = {
      finding_primitive_validation: "finding_repro_plan",
      finding_repro_plan: "finding_repro_execute",
      finding_repro_execute: "finding_scope_review",
      finding_scope_review: "finding_submission_prep"
    };

    const nextStage = FINDING_NEXT_STAGE[stage];
    if (nextStage && issue.stage === nextStage) {
      return [{
        jobType: "finding_work",
        entityType: "possible_cvss_issue",
        entityId: issue.id,
        stage: nextStage,
        priority: scoreFindingPriority(issue.confidence)
      }];
    }
  }

  return [];
}
