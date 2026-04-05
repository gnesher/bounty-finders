import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

import { buildIsolatedRunConfig, sanitizeRepoName, timestampForPath } from "./isolated-run-config.ts";
import { buildArtifactRoot, RuntimeExecutor } from "./repo-audit-runtime.ts";
import { runRepoAuditFlowLoop } from "./repo-audit-flow.ts";
import { AppStore } from "./store.ts";
import type {
  AppConfig,
  PossibleCvssIssueRecord,
  RepoAuditRunRecord,
  ScannedRepositoryRecord
} from "./types.ts";
import { ensureDir, nowIso } from "./utils.ts";

export interface LocalRepoReviewOptions {
  checkoutPath: string;
  repoName: string;
  fullReview?: boolean;
  runDir?: string | null;
  logDir?: string | null;
  /**
   * When true, do not enqueue `repo_checkout`. The existing checkout path is bound synchronously
   * (same as the checkout worker’s `ensureCheckout` + DB rows) and the queue starts at `repo_inventory`.
   */
  skipCheckoutJob?: boolean;
}

export interface LocalRepoReviewResult {
  repo: string;
  runDir: string;
  dbPath: string;
  flowLogDir: string;
  scannedRepositoryId: number | null;
  validRepositoryId: number | null;
  repoAuditRunId: number | null;
  repoAuditRunStatus: RepoAuditRunRecord["runStatus"] | null;
  outcome: "review_ready" | "clean" | "blocked";
  reason: string;
  reviewReadyIssueIds: number[];
  rejectedIssueIds: number[];
  duplicateIssueIds: number[];
  issueCounts: Record<string, number>;
  reviewReportIndexPath: string | null;
}

export async function runLocalRepoReview(
  baseConfig: AppConfig,
  workerId: string,
  options: LocalRepoReviewOptions
): Promise<LocalRepoReviewResult> {
  const repo = normalizeRepoFullName(options.repoName);
  const checkoutPath = path.resolve(options.checkoutPath);
  if (!fs.existsSync(checkoutPath) || !fs.statSync(checkoutPath).isDirectory()) {
    throw new Error(`Local checkout path does not exist or is not a directory: ${checkoutPath}`);
  }
  if (!options.fullReview) {
    throw new Error("Local repo review currently requires --full-review.");
  }

  const runDir = path.resolve(options.runDir ?? defaultLocalRepoReviewRunDir(repo));
  const flowLogDir = path.resolve(options.logDir ?? path.join(runDir, "flow-logs"));
  const config: AppConfig = {
    ...buildIsolatedRunConfig(baseConfig, runDir),
    auditMode: "full_review",
    reviewProvider: "codex_cli",
    codexSandbox: "read-only",
    codexSearchEnabled: false
  };

  ensureDir(runDir);
  ensureDir(flowLogDir);

  const store = new AppStore(config.dbPath);
  store.migrate(config.initialScanCursor);

  try {
    const seeded = seedLocalRepository(store, repo, checkoutPath);

    if (options.skipCheckoutJob) {
      const repoAuditRunId = await materializeCheckoutAndAuditRunForLocalReview(config, store, seeded.validRepositoryId);
      store.enqueueJob({
        jobType: "repo_audit",
        entityType: "repo_audit_run",
        entityId: repoAuditRunId,
        stage: "repo_inventory",
        priority: 80
      });
    } else {
      store.enqueueJob({
        jobType: "repo_audit",
        entityType: "valid_repository",
        entityId: seeded.validRepositoryId,
        stage: "repo_checkout",
        priority: 90
      });
    }

    await runRepoAuditFlowLoop(config, store, `${workerId}-flow`, {
      validRepositoryId: seeded.validRepositoryId,
      logDir: flowLogDir
    });

    const repoAuditRun = store.getRepoAuditRunByValidRepositoryId(seeded.validRepositoryId);
    const issues = store.listIssuesForValidRepository(seeded.validRepositoryId);
    const reviewReadyIssueIds = issues.filter((issue) => issue.stage === "review_ready").map((issue) => issue.id);
    const reviewReportIndexPath =
      repoAuditRun && fs.existsSync(path.join(repoAuditRun.artifactRoot, "review-index.md"))
        ? path.join(repoAuditRun.artifactRoot, "review-index.md")
        : null;

    if (reviewReadyIssueIds.length > 0) {
      return buildLocalRepoReviewResult({
        repo,
        runDir,
        flowLogDir,
        scanned: store.getScannedRepository(seeded.scannedRepositoryId),
        validRepositoryId: seeded.validRepositoryId,
        repoAuditRun,
        issues,
        outcome: "review_ready",
        reason: `${reviewReadyIssueIds.length} finding(s) reached review-ready state.`,
        reviewReportIndexPath
      });
    }

    if (
      repoAuditRun?.runStatus === "completed" &&
      ((issues.length === 0 && repoAuditRun.technicalStatus === "no_candidates") ||
        issues.every((issue) => issue.stage === "rejected" || issue.stage === "duplicate"))
    ) {
      return buildLocalRepoReviewResult({
        repo,
        runDir,
        flowLogDir,
        scanned: store.getScannedRepository(seeded.scannedRepositoryId),
        validRepositoryId: seeded.validRepositoryId,
        repoAuditRun,
        issues,
        outcome: "clean",
        reason:
          issues.length === 0
            ? "No candidate findings were promoted."
            : "All promoted findings reached rejected or duplicate terminal states.",
        reviewReportIndexPath
      });
    }

    return buildLocalRepoReviewResult({
      repo,
      runDir,
      flowLogDir,
      scanned: store.getScannedRepository(seeded.scannedRepositoryId),
      validRepositoryId: seeded.validRepositoryId,
      repoAuditRun,
      issues,
      outcome: "blocked",
      reason:
        repoAuditRun?.blockedReason ??
        `Queue processing stopped before reaching a review-ready or clean terminal state for ${repo}.`,
      reviewReportIndexPath
    });
  } finally {
    store.close();
  }
}

function seedLocalRepository(
  store: AppStore,
  repo: string,
  checkoutPath: string
): { scannedRepositoryId: number; validRepositoryId: number } {
  const timestamp = nowIso();
  const [ownerLogin, repoName] = repo.split("/", 2);
  const remoteUrl = readGitValue(checkoutPath, ["config", "--get", "remote.origin.url"]);
  const htmlUrl = normalizeRepositoryUrl(remoteUrl) ?? `https://local.review/${repo}`;
  const syntheticRepositoryId = buildSyntheticRepositoryId(repo);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: syntheticRepositoryId,
    fullName: repo,
    ownerLogin: ownerLogin ?? "local",
    ownerType: "Organization",
    repoName: repoName ?? repo,
    htmlUrl,
    stars: 0,
    pushedAt: timestamp,
    updatedAt: timestamp,
    securityFilePath: null,
    securityText: null,
    linkedPolicyUrl: null,
    linkedPolicyText: null,
    matchedKeywords: [],
    signals: [],
    status: "valid_program",
    validationReason: "local_review_seed",
    lastScanWindowId: null,
    lastError: null
  });

  const validRepository = store.saveValidRepository({
    scannedRepositoryId: scanned.id,
    githubRepositoryId: syntheticRepositoryId,
    fullName: repo,
    programName: repo,
    programUrl: htmlUrl,
    contact: null,
    reportingUrl: htmlUrl,
    rewards: ["*manual_review"],
    programType: "hybrid",
    repositoryStatus: "active",
    scopeSummary: "Local full-review seed from an existing checkout.",
    evidenceExcerpt: `Local checkout seeded from ${checkoutPath}`,
    rawMetadata: {
      source: "local_review_seed",
      local_clone_path: checkoutPath,
      sourceRepositoryUrl: htmlUrl,
      localFullReview: true
    }
  });

  return {
    scannedRepositoryId: scanned.id,
    validRepositoryId: validRepository.id
  };
}

/**
 * Same persistence as `processRepoCheckoutJob` after a successful `ensureCheckout`, without running that queue job.
 * Used when the tree already exists on disk and the pipeline should start at `repo_inventory`.
 */
async function materializeCheckoutAndAuditRunForLocalReview(
  config: AppConfig,
  store: AppStore,
  validRepositoryId: number
): Promise<number> {
  const validRepository = store.getValidRepository(validRepositoryId);
  if (!validRepository) {
    throw new Error(`valid_repository ${validRepositoryId} not found for local review bootstrap.`);
  }
  const runtime = new RuntimeExecutor(config);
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
  return repoAuditRun.id;
}

function buildLocalRepoReviewResult(input: {
  repo: string;
  runDir: string;
  flowLogDir: string;
  scanned: ScannedRepositoryRecord | null;
  validRepositoryId: number | null;
  repoAuditRun: RepoAuditRunRecord | null;
  issues: PossibleCvssIssueRecord[];
  outcome: LocalRepoReviewResult["outcome"];
  reason: string;
  reviewReportIndexPath: string | null;
}): LocalRepoReviewResult {
  const issueCounts: Record<string, number> = {};
  for (const issue of input.issues) {
    issueCounts[issue.stage] = (issueCounts[issue.stage] ?? 0) + 1;
  }

  return {
    repo: input.repo,
    runDir: input.runDir,
    dbPath: path.join(input.runDir, "state.db"),
    flowLogDir: input.flowLogDir,
    scannedRepositoryId: input.scanned?.id ?? null,
    validRepositoryId: input.validRepositoryId,
    repoAuditRunId: input.repoAuditRun?.id ?? null,
    repoAuditRunStatus: input.repoAuditRun?.runStatus ?? null,
    outcome: input.outcome,
    reason: input.reason,
    reviewReadyIssueIds: input.issues.filter((issue) => issue.stage === "review_ready").map((issue) => issue.id),
    rejectedIssueIds: input.issues.filter((issue) => issue.stage === "rejected").map((issue) => issue.id),
    duplicateIssueIds: input.issues.filter((issue) => issue.stage === "duplicate").map((issue) => issue.id),
    issueCounts,
    reviewReportIndexPath: input.reviewReportIndexPath
  };
}

function buildSyntheticRepositoryId(repo: string): number {
  let hash = 0;
  for (const character of repo) {
    hash = (hash * 31 + character.charCodeAt(0)) % 2_000_000_000;
  }
  return hash + 1_000;
}

function readGitValue(checkoutPath: string, args: string[]): string | null {
  const result = spawnSync("git", ["-C", checkoutPath, ...args], {
    encoding: "utf8"
  });
  if (result.status !== 0) {
    return null;
  }
  const value = result.stdout.trim();
  return value ? value : null;
}

function normalizeRepositoryUrl(remoteUrl: string | null): string | null {
  if (!remoteUrl) {
    return null;
  }
  if (/^https?:\/\//i.test(remoteUrl)) {
    return remoteUrl.replace(/\.git$/i, "");
  }
  const sshMatch = remoteUrl.match(/^git@([^:]+):(.+?)(?:\.git)?$/i);
  if (!sshMatch) {
    return null;
  }
  return `https://${sshMatch[1]}/${sshMatch[2]}`;
}

function normalizeRepoFullName(value: string): string {
  const normalized = value.trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\.git$/i, "").replace(/^\/+|\/+$/g, "");
  if (!/^[^/\s]+\/[^/\s]+$/.test(normalized)) {
    throw new Error(`Invalid repository name: ${value}`);
  }
  return normalized;
}

function defaultLocalRepoReviewRunDir(fullName: string): string {
  return path.resolve(
    "state/runtime/local-repo-review",
    `${sanitizeRepoName(fullName)}-${timestampForPath(nowIso())}`
  );
}
