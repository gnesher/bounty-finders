import type { QueueJobRecord, RepoAuditRunRecord } from "./types.ts";
import { AppStore } from "./store.ts";

const PROVIDER_FAILURE_PATTERNS = [
  /Review provider failed/i,
  /Model response did not contain valid JSON/i,
  /Model response was truncated/i,
  /Bad escaped character in JSON/i,
  /\bJSON\b/i,
  /decision must be /i,
  /summary must be a non-empty string/i
];

export interface ReplayProviderFailureSummary {
  reactivatedRunIds: number[];
  retriedJobIds: number[];
  skippedRunIds: number[];
}

export function replayProviderRelatedRepoAuditFailures(store: AppStore): ReplayProviderFailureSummary {
  const repoAuditRuns = store.listRepoAuditRuns(10_000);
  const queueJobs = store.listQueueJobs(10_000);
  const summary: ReplayProviderFailureSummary = {
    reactivatedRunIds: [],
    retriedJobIds: [],
    skippedRunIds: []
  };

  for (const repoAuditRun of repoAuditRuns) {
    if (!isReplayableBlockedRun(repoAuditRun)) {
      if (repoAuditRun.runStatus === "blocked") {
        summary.skippedRunIds.push(repoAuditRun.id);
      }
      continue;
    }

    store.updateRepoAuditRun(repoAuditRun.id, {
      runStatus: "active",
      blockedReason: null,
      completedAt: null
    });
    summary.reactivatedRunIds.push(repoAuditRun.id);
  }

  for (const queueJob of queueJobs) {
    if (!isReplayableDeadLetterJob(queueJob)) {
      continue;
    }

    store.retryJob(queueJob.id, "manual replay after provider-related failure", 0, null);
    summary.retriedJobIds.push(queueJob.id);
  }

  summary.reactivatedRunIds.sort((left, right) => left - right);
  summary.retriedJobIds.sort((left, right) => left - right);
  summary.skippedRunIds.sort((left, right) => left - right);

  return summary;
}

export function isProviderFailureMessage(message: string | null): boolean {
  if (!message) {
    return false;
  }

  return PROVIDER_FAILURE_PATTERNS.some((pattern) => pattern.test(message));
}

export function isReplayableBlockedRun(repoAuditRun: RepoAuditRunRecord): boolean {
  if (repoAuditRun.runStatus !== "blocked" || !repoAuditRun.blockedReason) {
    return false;
  }
  if (repoAuditRun.blockedReason.startsWith("stale_repository:")) {
    return false;
  }
  if (/Manual scope review required/i.test(repoAuditRun.blockedReason)) {
    return false;
  }

  return isProviderFailureMessage(repoAuditRun.blockedReason);
}

function isReplayableDeadLetterJob(queueJob: QueueJobRecord): boolean {
  if (queueJob.status !== "dead_letter") {
    return false;
  }
  if (!["repo_audit", "finding_work"].includes(queueJob.jobType)) {
    return false;
  }

  return isProviderFailureMessage(queueJob.lastError);
}
