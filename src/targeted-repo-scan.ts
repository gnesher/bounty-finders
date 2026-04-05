import fs from "node:fs";
import path from "node:path";
import { GitHubClient } from "./github.ts";
import { buildIsolatedRunConfig, sanitizeRepoName, timestampForPath } from "./isolated-run-config.ts";
import { analyzeProgramText, evaluateRepositoryForSecurityScan } from "./policy.ts";
import { runRepoAuditFlowLoop } from "./repo-audit-flow.ts";
import { AppStore } from "./store.ts";
import type {
  AppConfig,
  GitHubRepository,
  PossibleCvssIssueRecord,
  RepoAuditRunRecord,
  ScannedRepositoryRecord,
  ScannedRepositoryStatus
} from "./types.ts";
import { ensureDir, nowIso } from "./utils.ts";
import { runValidationWorker } from "./workers.ts";

type MinimalGitHubClient = Pick<GitHubClient, "requestJson" | "fetchSecurityFile" | "fetchBestLinkedPolicy">;

export interface TargetedRepoScanOptions {
  repo: string;
  localCheckoutPath?: string | null;
  runDir?: string | null;
  logDir?: string | null;
}

export interface TargetedRepoScanDependencies {
  githubClient?: MinimalGitHubClient;
}

export interface TargetedRepoScanResult {
  repo: string;
  runDir: string;
  dbPath: string;
  flowLogDir: string;
  scannedRepositoryId: number | null;
  scannedStatus: ScannedRepositoryStatus | null;
  validationReason: string | null;
  validRepositoryId: number | null;
  repoAuditRunId: number | null;
  repoAuditRunStatus: RepoAuditRunRecord["runStatus"] | null;
  outcome: "findings_ready" | "clean" | "not_accepted" | "blocked";
  reason: string;
  reportableIssueIds: number[];
  rejectedIssueIds: number[];
  duplicateIssueIds: number[];
  issueCounts: Record<string, number>;
}

export async function runTargetedRepoScan(
  baseConfig: AppConfig,
  workerId: string,
  options: TargetedRepoScanOptions,
  dependencies: TargetedRepoScanDependencies = {}
): Promise<TargetedRepoScanResult> {
  const repo = normalizeRepoFullName(options.repo);
  const runDir = path.resolve(options.runDir ?? defaultTargetedRepoScanRunDir(repo));
  const flowLogDir = path.resolve(options.logDir ?? path.join(runDir, "flow-logs"));
  const config = buildIsolatedRunConfig(baseConfig, runDir);
  const githubClient = dependencies.githubClient ?? new GitHubClient(config);
  const localCheckoutPath = options.localCheckoutPath ? path.resolve(options.localCheckoutPath) : null;
  if (localCheckoutPath) {
    if (!fs.existsSync(localCheckoutPath) || !fs.statSync(localCheckoutPath).isDirectory()) {
      throw new Error(`Local checkout path does not exist or is not a directory: ${localCheckoutPath}`);
    }
  }

  ensureDir(runDir);
  ensureDir(flowLogDir);

  const store = new AppStore(config.dbPath);
  store.migrate(config.initialScanCursor);

  try {
    const seeded = await seedTargetRepository(config, store, githubClient, repo);
    if (!seeded.validationJobId) {
      return buildTargetedRepoScanResult({
        repo,
        runDir,
        flowLogDir,
        scanned: seeded.scanned,
        validRepository: null,
        repoAuditRun: null,
        issues: [],
        outcome: "not_accepted",
        reason: seeded.reason
      });
    }

    await runValidationWorker(config, store, `${workerId}-validate`, { once: true });

    const refreshedScanned = store.getScannedRepository(seeded.scanned.id);
    let validRepository = store.getValidRepositoryByScannedRepositoryId(seeded.scanned.id);
    if (!validRepository) {
      return buildTargetedRepoScanResult({
        repo,
        runDir,
        flowLogDir,
        scanned: refreshedScanned ?? seeded.scanned,
        validRepository: null,
        repoAuditRun: null,
        issues: [],
        outcome: "not_accepted",
        reason:
          refreshedScanned?.validationReason ??
          refreshedScanned?.lastError ??
          "Repository validation did not create a valid repository entry."
      });
    }

    if (localCheckoutPath) {
      validRepository = store.saveValidRepository({
        scannedRepositoryId: validRepository.scannedRepositoryId,
        githubRepositoryId: validRepository.githubRepositoryId,
        fullName: validRepository.fullName,
        programName: validRepository.programName,
        programUrl: validRepository.programUrl,
        contact: validRepository.contact,
        reportingUrl: validRepository.reportingUrl,
        rewards: validRepository.rewards,
        programType: validRepository.programType,
        repositoryStatus: validRepository.repositoryStatus,
        scopeSummary: validRepository.scopeSummary,
        evidenceExcerpt: validRepository.evidenceExcerpt,
        rawMetadata: {
          ...validRepository.rawMetadata,
          local_clone_path: localCheckoutPath
        }
      });
    }

    await runRepoAuditFlowLoop(config, store, `${workerId}-flow`, {
      validRepositoryId: validRepository.id,
      logDir: flowLogDir
    });

    const repoAuditRun = store.getRepoAuditRunByValidRepositoryId(validRepository.id);
    const issues = store.listIssuesForValidRepository(validRepository.id);
    const reportableIssueIds = issues
      .filter((issue) => issue.stage === "submit_ready" || issue.stage === "submitted")
      .map((issue) => issue.id);

    if (reportableIssueIds.length > 0) {
      return buildTargetedRepoScanResult({
        repo,
        runDir,
        flowLogDir,
        scanned: store.getScannedRepository(validRepository.scannedRepositoryId),
        validRepository,
        repoAuditRun,
        issues,
        outcome: "findings_ready",
        reason: `${reportableIssueIds.length} finding(s) reached submit-ready or submitted state.`
      });
    }

    if (
      repoAuditRun?.runStatus === "completed" &&
      ((issues.length === 0 && repoAuditRun.technicalStatus === "no_candidates") ||
        issues.every((issue) => issue.stage === "rejected" || issue.stage === "duplicate"))
    ) {
      return buildTargetedRepoScanResult({
        repo,
        runDir,
        flowLogDir,
        scanned: store.getScannedRepository(validRepository.scannedRepositoryId),
        validRepository,
        repoAuditRun,
        issues,
        outcome: "clean",
        reason:
          issues.length === 0
            ? "No candidate findings were promoted."
            : "All promoted findings reached rejected or duplicate terminal states."
      });
    }

    return buildTargetedRepoScanResult({
      repo,
      runDir,
      flowLogDir,
      scanned: store.getScannedRepository(validRepository.scannedRepositoryId),
      validRepository,
      repoAuditRun,
      issues,
      outcome: "blocked",
      reason:
        repoAuditRun?.blockedReason ??
        `Queue processing stopped before reaching a clean or reportable terminal state for ${validRepository.fullName}.`
    });
  } finally {
    store.close();
  }
}

async function seedTargetRepository(
  config: AppConfig,
  store: AppStore,
  githubClient: MinimalGitHubClient,
  fullName: string
): Promise<{ scanned: ScannedRepositoryRecord; validationJobId: number | null; reason: string }> {
  const repository = await githubClient.requestJson<GitHubRepository>(buildRepositoryUrl(fullName));
  const repoFilter = evaluateRepositoryForSecurityScan(repository, config);
  const baseRecord = {
    githubRepositoryId: repository.id,
    fullName: repository.full_name,
    ownerLogin: repository.owner.login,
    ownerType: repository.owner.type,
    repoName: repository.name,
    htmlUrl: repository.html_url,
    stars: repository.stargazers_count,
    pushedAt: repository.pushed_at,
    updatedAt: repository.updated_at,
    lastScanWindowId: null
  } as const;

  if (!repoFilter.accepted) {
    return {
      scanned: store.saveScannedRepository({
        ...baseRecord,
        securityFilePath: null,
        securityText: null,
        linkedPolicyUrl: null,
        linkedPolicyText: null,
        matchedKeywords: [],
        signals: [],
        status: "filtered",
        validationReason: repoFilter.reason,
        lastError: null
      }),
      validationJobId: null,
      reason: repoFilter.reason ?? `Repository ${fullName} was filtered before validation.`
    };
  }

  let securityFile;
  try {
    securityFile = await githubClient.fetchSecurityFile(fullName);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return {
      scanned: store.saveScannedRepository({
        ...baseRecord,
        securityFilePath: null,
        securityText: null,
        linkedPolicyUrl: null,
        linkedPolicyText: null,
        matchedKeywords: [],
        signals: [],
        status: "error",
        validationReason: "scanner_repository_fetch_failed",
        lastError: message
      }),
      validationJobId: null,
      reason: message
    };
  }

  if (!securityFile) {
    return {
      scanned: store.saveScannedRepository({
        ...baseRecord,
        securityFilePath: null,
        securityText: null,
        linkedPolicyUrl: null,
        linkedPolicyText: null,
        matchedKeywords: [],
        signals: [],
        status: "security_file_missing",
        validationReason: "missing_security_file",
        lastError: null
      }),
      validationJobId: null,
      reason: "Repository does not expose a SECURITY policy file."
    };
  }

  let linkedPolicyUrl: string | null = null;
  let linkedPolicyText: string | null = null;
  let combinedAnalysis = analyzeProgramText(securityFile.text, securityFile.path);
  if (securityFile.text.includes("http")) {
    try {
      const linked = await githubClient.fetchBestLinkedPolicy(securityFile.text);
      if (linked) {
        linkedPolicyUrl = linked.finalUrl;
        linkedPolicyText = linked.text;
        combinedAnalysis = analyzeProgramText(`${securityFile.text}\n\n${linked.text}`, securityFile.path);
      }
    } catch {
      // Keep SECURITY.md-only analysis for targeted runs.
    }
  }

  const scanned = store.saveScannedRepository({
    ...baseRecord,
    securityFilePath: securityFile.path,
    securityText: securityFile.text,
    linkedPolicyUrl,
    linkedPolicyText,
    matchedKeywords: combinedAnalysis.matchedKeywords,
    signals: combinedAnalysis.matchedKeywords,
    status: combinedAnalysis.accepted ? "candidate_program" : "invalid_program",
    validationReason: combinedAnalysis.reason,
    lastError: null
  });

  if (!combinedAnalysis.accepted) {
    return {
      scanned,
      validationJobId: null,
      reason: combinedAnalysis.reason ?? `Repository ${fullName} did not match bounty or disclosure heuristics.`
    };
  }

  const job = store.enqueueJob({
    jobType: "repository_validation",
    entityType: "scanned_repository",
    entityId: scanned.id,
    stage: "repo_validation",
    priority: combinedAnalysis.confidenceScore
  });

  return {
    scanned,
    validationJobId: job.id,
    reason: "Targeted repository scan queued for validation."
  };
}

function buildTargetedRepoScanResult(input: {
  repo: string;
  runDir: string;
  flowLogDir: string;
  scanned: ScannedRepositoryRecord | null;
  validRepository: { id: number } | null;
  repoAuditRun: RepoAuditRunRecord | null;
  issues: PossibleCvssIssueRecord[];
  outcome: TargetedRepoScanResult["outcome"];
  reason: string;
}): TargetedRepoScanResult {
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
    scannedStatus: input.scanned?.status ?? null,
    validationReason: input.scanned?.validationReason ?? null,
    validRepositoryId: input.validRepository?.id ?? null,
    repoAuditRunId: input.repoAuditRun?.id ?? null,
    repoAuditRunStatus: input.repoAuditRun?.runStatus ?? null,
    outcome: input.outcome,
    reason: input.reason,
    reportableIssueIds: input.issues
      .filter((issue) => issue.stage === "submit_ready" || issue.stage === "submitted")
      .map((issue) => issue.id),
    rejectedIssueIds: input.issues.filter((issue) => issue.stage === "rejected").map((issue) => issue.id),
    duplicateIssueIds: input.issues.filter((issue) => issue.stage === "duplicate").map((issue) => issue.id),
    issueCounts
  };
}

function buildRepositoryUrl(fullName: string): string {
  return `https://api.github.com/repos/${fullName}`;
}

function defaultTargetedRepoScanRunDir(fullName: string): string {
  return path.resolve(
    "state/runtime/targeted-repo-scan",
    `${sanitizeRepoName(fullName)}-${timestampForPath(nowIso())}`
  );
}

function normalizeRepoFullName(value: string): string {
  const normalized = value.trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\.git$/i, "").replace(/^\/+|\/+$/g, "");
  if (!/^[^/\s]+\/[^/\s]+$/.test(normalized)) {
    throw new Error(`Invalid GitHub repository name: ${value}`);
  }
  return normalized;
}
