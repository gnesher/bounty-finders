import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import assert from "node:assert/strict";

import type { AppConfig } from "../src/types.ts";
import { CodexCliRunner } from "../src/codex-cli.ts";
import { runCodexWorker } from "../src/codex-worker.ts";
import { ScannerService } from "../src/scanner.ts";
import { runRepoAuditFlowLoop, shouldWaitForActiveRepoAuditJobs } from "../src/repo-audit-flow.ts";
import { buildSurfaceContextChunks, collectRepoInventory, RuntimeExecutor, selectSurfaceFileContexts } from "../src/repo-audit-runtime.ts";
import { runRepoAuditWorker } from "../src/repo-audit-workers.ts";
import {
  coerceFindingScopeReviewPayload,
  coerceIssueDiscoveryPayload,
  coerceRepoSurfacePlanPayload,
  coerceReviewPayload,
  coerceSurfaceInvestigationPayload
} from "../src/review-providers.ts";
import { replayProviderRelatedRepoAuditFailures } from "../src/provider-failure-replay.ts";
import { AppStore } from "../src/store.ts";
import { keepWorkerHeartbeatAlive } from "../src/worker-heartbeat.ts";
import { runAuditWorker, runValidationWorker } from "../src/workers.ts";

function makeConfig(dbPath: string): AppConfig {
  return {
    dbPath,
    webPort: 4310,
    githubToken: "test-token",
    minStars: 10,
    maxRepositoryActivityAgeDays: 10_000,
    searchWindowDays: 30,
    initialScanCursor: "2024-01-01T00:00:00.000Z",
    allowUserOwnedRepositories: false,
    blockedRepositoryNameKeywords: ["test"],
    loopIdleMs: 1,
    maxRequestRetries: 1,
    queueLeaseSeconds: 60,
    maxJobAttempts: 3,
    auditMode: "default",
    reviewProvider: "stub",
    reviewModel: "stub-model",
    reviewBaseUrl: "https://example.com/v1",
    reviewApiKey: null,
    reviewRequestTimeoutMs: 30_000,
    reviewMaxCompletionTokens: 2_048,
    reviewPromptArtifactDir: path.join(path.dirname(dbPath), "agent-tasks"),
    reviewCallArtifactDir: null,
    checkoutRootDir: path.join(path.dirname(dbPath), "checkouts"),
    auditArtifactRootDir: path.join(path.dirname(dbPath), "repo-audits"),
    runtimeMode: "docker_with_host_fallback",
    runtimeExecutionEnabled: false,
    runtimeCommandTimeoutMs: 30_000,
    maxRepoSurfaceFanout: 6,
    minSurfaceFindingConfidence: "medium",
    maxSurfaceFindingsPerSurface: 3,
    codexBin: "codex",
    codexModel: "gpt-5.4",
    codexSandbox: "workspace-write",
    codexTaskArtifactDir: path.join(path.dirname(dbPath), "codex-worker"),
    codexSearchEnabled: false,
    inventoryMaxFiles: 2000,
    surfaceFileContextMaxFiles: 2000,
    cvssStrictSubmit: false,
    cvssScoreTolerance: 0.05,
    inventorySignalsEnabled: true,
    scopeRulesPath: null,
    reproArtifactStrict: false,
    flowMetricsJsonlPath: null,
    reviewModelRepoAudit: null,
    reviewModelFindingWork: null,
    surfaceZeroFindingRetry: false,
    surfaceZeroFindingRetryMinPriority: 60,
    inventorySastEnabled: false,
    inventorySastCommand: null,
    inventorySastTimeoutMs: 120_000
  };
}

function createTempDbPath(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "new-bug-bounty-"));
  return path.join(dir, "state.db");
}

function isoDaysAgo(days: number): string {
  return new Date(Date.now() - days * 24 * 60 * 60 * 1000).toISOString();
}

async function waitFor(condition: () => boolean, timeoutMs = 5_000, intervalMs = 25): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (condition()) {
      return;
    }
    await new Promise((resolve) => setTimeout(resolve, intervalMs));
  }
  throw new Error(`Timed out after ${timeoutMs}ms waiting for condition.`);
}

function createLocalCheckout(rootDir: string, repoName: string): string {
  const checkoutPath = path.join(rootDir, repoName.replaceAll("/", "__"));
  fs.mkdirSync(path.join(checkoutPath, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(checkoutPath, "package.json"),
    JSON.stringify(
      {
        name: repoName.replaceAll("/", "-"),
        dependencies: {
          express: "^5.0.0",
          react: "^19.0.0"
        }
      },
      null,
      2
    ),
    "utf8"
  );
  fs.writeFileSync(path.join(checkoutPath, "src", "auth.ts"), "export const token = 'auth';\n", "utf8");
  fs.writeFileSync(path.join(checkoutPath, "src", "admin-routes.ts"), "export const routes = ['/admin'];\n", "utf8");
  fs.writeFileSync(path.join(checkoutPath, "src", "template.ts"), "export function render(input){ return input; }\n", "utf8");
  return checkoutPath;
}

function createNoisyCheckout(rootDir: string, repoName: string): string {
  const checkoutPath = createLocalCheckout(rootDir, repoName);
  fs.mkdirSync(path.join(checkoutPath, "examples", "demo"), { recursive: true });
  fs.writeFileSync(path.join(checkoutPath, "examples", "demo", ".env"), "FLAGS_SECRET=example-token\n", "utf8");
  fs.mkdirSync(path.join(checkoutPath, "tests", "e2e"), { recursive: true });
  fs.writeFileSync(path.join(checkoutPath, "tests", "e2e", "test-fixture.json"), "{\"ok\":true}\n", "utf8");
  fs.mkdirSync(path.join(checkoutPath, "fixtures"), { recursive: true });
  fs.writeFileSync(path.join(checkoutPath, "fixtures", "sample.txt"), "fixture\n", "utf8");
  fs.mkdirSync(path.join(checkoutPath, "kats"), { recursive: true });
  fs.writeFileSync(path.join(checkoutPath, "kats", "vector.txt"), "known answer test\n", "utf8");

  fs.mkdirSync(path.join(checkoutPath, "security-audit-output", "evidence"), { recursive: true });
  fs.writeFileSync(
    path.join(checkoutPath, "security-audit-output", "evidence", "api-endpoint-secret.txt"),
    "ignored runtime artifact\n",
    "utf8"
  );
  fs.mkdirSync(path.join(checkoutPath, ".audit-venv", "lib"), { recursive: true });
  fs.writeFileSync(path.join(checkoutPath, ".audit-venv", "lib", "test-secret.txt"), "ignored venv noise\n", "utf8");
  fs.mkdirSync(path.join(checkoutPath, ".pytest_cache"), { recursive: true });
  fs.writeFileSync(path.join(checkoutPath, ".pytest_cache", "cache.txt"), "ignored pytest cache\n", "utf8");
  fs.mkdirSync(path.join(checkoutPath, ".mypy_cache"), { recursive: true });
  fs.writeFileSync(path.join(checkoutPath, ".mypy_cache", "cache.json"), "{}\n", "utf8");
  return checkoutPath;
}

function createWorkspaceCheckout(rootDir: string, repoName: string): string {
  const checkoutPath = createLocalCheckout(rootDir, repoName);
  fs.mkdirSync(path.join(checkoutPath, "packages", "flags", "src"), { recursive: true });
  fs.mkdirSync(path.join(checkoutPath, "packages", "vercel-flags-core", "src"), { recursive: true });
  fs.writeFileSync(
    path.join(checkoutPath, "packages", "flags", "package.json"),
    JSON.stringify({ name: "flags", private: true }, null, 2),
    "utf8"
  );
  fs.writeFileSync(
    path.join(checkoutPath, "packages", "vercel-flags-core", "package.json"),
    JSON.stringify({ name: "vercel-flags-core", private: true }, null, 2),
    "utf8"
  );
  fs.writeFileSync(
    path.join(checkoutPath, "packages", "flags", "src", "merge-provider-data.ts"),
    "export function mergeProviderData(target, input) { return Object.assign(target, input); }\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(checkoutPath, "packages", "vercel-flags-core", "src", "controller-fns.ts"),
    "export function controllerFns() { return 'wrong package'; }\n",
    "utf8"
  );
  return checkoutPath;
}

function hasIgnoredAuditPath(entryPath: string): boolean {
  return /(^|\/)(security-audit-output|\.audit-venv|\.pytest_cache|\.mypy_cache)(\/|$)/.test(entryPath.replaceAll("\\", "/"));
}

function seedValidRepository(
  store: AppStore,
  idSeed: number,
  fullName: string,
  checkoutPath: string
): { scannedId: number; validId: number } {
  const scanned = store.saveScannedRepository({
    githubRepositoryId: idSeed,
    fullName,
    ownerLogin: fullName.split("/")[0] ?? "owner",
    ownerType: "Organization",
    repoName: fullName.split("/")[1] ?? "repo",
    htmlUrl: `https://github.com/${fullName}`,
    stars: 500,
    pushedAt: "2024-04-01T00:00:00.000Z",
    updatedAt: "2024-04-01T00:00:00.000Z",
    securityFilePath: ".github/SECURITY.md",
    securityText: "Bug bounty via HackerOne.",
    linkedPolicyUrl: `https://hackerone.com/${(fullName.split("/")[0] ?? "owner").toLowerCase()}`,
    linkedPolicyText: "Bounties available.",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "valid_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  const valid = store.saveValidRepository({
    scannedRepositoryId: scanned.id,
    githubRepositoryId: scanned.githubRepositoryId,
    fullName: scanned.fullName,
    programName: fullName.split("/")[0] ?? "program",
    programUrl: scanned.linkedPolicyUrl ?? scanned.htmlUrl,
    contact: `mailto:security@${(fullName.split("/")[0] ?? "owner").toLowerCase()}.test`,
    reportingUrl: scanned.linkedPolicyUrl,
    rewards: ["*bounty"],
    programType: "bounty",
    repositoryStatus: "active",
    scopeSummary: fullName,
    evidenceExcerpt: "Bounties available.",
    rawMetadata: {
      local_clone_path: checkoutPath
    }
  });

  return {
    scannedId: scanned.id,
    validId: valid.id
  };
}

function seedReproExecutionFixture(store: AppStore, dbPath: string, idSeed: number, fullName: string) {
  const checkoutPath = createLocalCheckout(path.dirname(dbPath), fullName);
  const seeded = seedValidRepository(store, idSeed, fullName, checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: `https://github.com/${fullName}`,
    defaultBranch: "main",
    commitSha: "repro123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T09:00:00.000Z",
    lastError: null
  });
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: "application-service",
    threatModel: "repro gating",
    technicalStatus: "primitive_confirmed",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", fullName.replaceAll("/", "__")),
    inventorySummary: collectRepoInventory(checkoutPath)
  });
  const issue = store.createOrUpdateIssue({
    validRepositoryId: seeded.validId,
    scannedRepositoryId: seeded.scannedId,
    repoAuditRunId: repoAuditRun.id,
    originSurfaceId: null,
    fingerprint: `${fullName}-repro`,
    title: "Candidate auth weakness",
    summary: "Potential auth weakness requires reproduction review.",
    evidenceExcerpt: "auth.ts and admin-routes.ts are in scope.",
    stage: "finding_repro_execute",
    status: "open",
    confidence: "high",
    suspectedIssueType: "authz-weakness",
    cvssVector: null,
    cvssScore: 6.5,
    technicalStatus: "repro_planned",
    submissionPosture: "unknown",
    scopeConfidence: "unknown",
    primitiveConfirmed: true,
    exploitReproduced: false,
    evidencePaths: [],
    reviewNotes: "Primitive confirmed.",
    rawMetadata: {
      sourcePaths: ["src/auth.ts"],
      reproPlan: {
        summary: "Minimal repro plan ready.",
        reproSteps: ["Call the admin route.", "Observe weak access control."],
        suggestedCommands: []
      }
    }
  });

  store.enqueueJob({
    jobType: "finding_work",
    entityType: "possible_cvss_issue",
    entityId: issue.id,
    stage: "finding_repro_execute"
  });

  return { checkoutPath, seeded, checkout, repoAuditRun, issue };
}

test("validation worker promotes scanned repositories and enqueues repo checkout", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 101,
    fullName: "acme/api",
    ownerLogin: "acme",
    ownerType: "Organization",
    repoName: "api",
    htmlUrl: "https://github.com/acme/api",
    stars: 500,
    pushedAt: "2024-01-10T00:00:00.000Z",
    updatedAt: "2024-01-10T00:00:00.000Z",
    securityFilePath: ".github/SECURITY.md",
    securityText: "Report vulnerabilities through HackerOne. security@acme.test",
    linkedPolicyUrl: "https://hackerone.com/acme",
    linkedPolicyText: "Acme bug bounty program pays rewards for valid findings.",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "candidate_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  store.enqueueJob({
    jobType: "repository_validation",
    entityType: "scanned_repository",
    entityId: scanned.id,
    stage: "repo_validation"
  });

  await runValidationWorker(config, store, "validate-test", { once: true });

  const validRepositories = store.listValidRepositories();
  assert.equal(validRepositories.length, 1);
  assert.equal(validRepositories[0]?.fullName, "acme/api");

  const queuedRepoCheckout = store
    .listQueueJobs()
    .find((job) => job.jobType === "repo_audit" && job.entityType === "valid_repository" && job.stage === "repo_checkout");
  assert.ok(queuedRepoCheckout);

  store.close();
});

test("scanner filters repositories with no pushes in the last 12 months before validation", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.maxRepositoryActivityAgeDays = 365;

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);
  store.ensureScanWork(new Date(), config.searchWindowDays);
  const window = store.claimNextScanWindow();
  assert.ok(window);

  const scanner = new ScannerService(config, store);
  const securityFetches: string[] = [];
  scanner.githubClient = {
    async searchRepositories() {
      return {
        totalCount: 2,
        incompleteResults: false,
        items: [
          {
            id: 201,
            full_name: "acme/fresh-repo",
            html_url: "https://github.com/acme/fresh-repo",
            name: "fresh-repo",
            stargazers_count: 250,
            owner: { login: "acme", type: "Organization" },
            pushed_at: isoDaysAgo(30),
            updated_at: isoDaysAgo(30)
          },
          {
            id: 202,
            full_name: "acme/stale-repo",
            html_url: "https://github.com/acme/stale-repo",
            name: "stale-repo",
            stargazers_count: 250,
            owner: { login: "acme", type: "Organization" },
            pushed_at: isoDaysAgo(500),
            updated_at: isoDaysAgo(10)
          }
        ]
      };
    },
    async fetchSecurityFile(fullName: string) {
      securityFetches.push(fullName);
      return {
        path: ".github/SECURITY.md",
        text: "Bug bounty via HackerOne."
      };
    },
    async fetchBestLinkedPolicy() {
      return null;
    }
  } as unknown as ScannerService["githubClient"];

  await scanner.processWindow(window.id, {
    from: window.windowFrom,
    to: window.windowTo,
    page: window.page,
    baseFrom: window.baseFrom,
    baseTo: window.baseTo,
    depth: window.depth
  });

  const scannedRepositories = store.listScannedRepositories();
  const stale = scannedRepositories.find((entry) => entry.fullName === "acme/stale-repo");
  const fresh = scannedRepositories.find((entry) => entry.fullName === "acme/fresh-repo");
  const repoValidationJobs = store
    .listQueueJobs()
    .filter((job) => job.jobType === "repository_validation" && job.stage === "repo_validation");

  assert.deepEqual(securityFetches, ["acme/fresh-repo"]);
  assert.equal(stale?.status, "filtered");
  assert.equal(stale?.validationReason, "stale_repository:last_push_older_than_365_days");
  assert.equal(fresh?.status, "candidate_program");
  assert.equal(repoValidationJobs.length, 1);
  assert.equal(repoValidationJobs[0]?.entityId, fresh?.id);

  store.close();
});

test("scanner ignores linked policy fetch failures and falls back to SECURITY.md analysis", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);
  store.ensureScanWork(new Date(), config.searchWindowDays);
  const window = store.claimNextScanWindow();
  assert.ok(window);

  const scanner = new ScannerService(config, store);
  scanner.githubClient = {
    async searchRepositories() {
      return {
        totalCount: 1,
        incompleteResults: false,
        items: [
          {
            id: 301,
            full_name: "acme/policy-fallback",
            html_url: "https://github.com/acme/policy-fallback",
            name: "policy-fallback",
            stargazers_count: 250,
            owner: { login: "acme", type: "Organization" },
            pushed_at: isoDaysAgo(20),
            updated_at: isoDaysAgo(20)
          }
        ]
      };
    },
    async fetchSecurityFile() {
      return {
        path: ".github/SECURITY.md",
        text: "Bug bounty via HackerOne. More details: https://blocked.example/policy"
      };
    },
    async fetchBestLinkedPolicy() {
      throw new Error("GitHub request failed: 403 Forbidden for https://blocked.example/policy");
    }
  } as unknown as ScannerService["githubClient"];

  await scanner.processWindow(window.id, {
    from: window.windowFrom,
    to: window.windowTo,
    page: window.page,
    baseFrom: window.baseFrom,
    baseTo: window.baseTo,
    depth: window.depth
  });

  const scanned = store.listScannedRepositories().find((entry) => entry.fullName === "acme/policy-fallback");
  const repoValidationJobs = store
    .listQueueJobs()
    .filter((job) => job.jobType === "repository_validation" && job.stage === "repo_validation");

  assert.equal(scanned?.status, "candidate_program");
  assert.equal(scanned?.linkedPolicyUrl, null);
  assert.equal(scanned?.linkedPolicyText, null);
  assert.equal(repoValidationJobs.length, 1);
  assert.equal(repoValidationJobs[0]?.entityId, scanned?.id);

  store.close();
});

test("scanner records per-repository fetch failures and continues processing the window", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);
  store.ensureScanWork(new Date(), config.searchWindowDays);
  const window = store.claimNextScanWindow();
  assert.ok(window);

  const scanner = new ScannerService(config, store);
  scanner.githubClient = {
    async searchRepositories() {
      return {
        totalCount: 2,
        incompleteResults: false,
        items: [
          {
            id: 401,
            full_name: "acme/bad-contents",
            html_url: "https://github.com/acme/bad-contents",
            name: "bad-contents",
            stargazers_count: 250,
            owner: { login: "acme", type: "Organization" },
            pushed_at: isoDaysAgo(20),
            updated_at: isoDaysAgo(20)
          },
          {
            id: 402,
            full_name: "acme/good-contents",
            html_url: "https://github.com/acme/good-contents",
            name: "good-contents",
            stargazers_count: 250,
            owner: { login: "acme", type: "Organization" },
            pushed_at: isoDaysAgo(20),
            updated_at: isoDaysAgo(20)
          }
        ]
      };
    },
    async fetchSecurityFile(fullName: string) {
      if (fullName === "acme/bad-contents") {
        throw new Error("GitHub request failed: 403 Forbidden for https://api.github.com/repos/acme/bad-contents/contents/");
      }

      return {
        path: ".github/SECURITY.md",
        text: "Bug bounty via HackerOne."
      };
    },
    async fetchBestLinkedPolicy() {
      return null;
    }
  } as unknown as ScannerService["githubClient"];

  await scanner.processWindow(window.id, {
    from: window.windowFrom,
    to: window.windowTo,
    page: window.page,
    baseFrom: window.baseFrom,
    baseTo: window.baseTo,
    depth: window.depth
  });

  const scannedRepositories = store.listScannedRepositories();
  const failed = scannedRepositories.find((entry) => entry.fullName === "acme/bad-contents");
  const succeeded = scannedRepositories.find((entry) => entry.fullName === "acme/good-contents");
  const repoValidationJobs = store
    .listQueueJobs()
    .filter((job) => job.jobType === "repository_validation" && job.stage === "repo_validation");

  assert.equal(failed?.status, "error");
  assert.equal(failed?.validationReason, "scanner_repository_fetch_failed");
  assert.match(failed?.lastError ?? "", /403 Forbidden/);
  assert.equal(succeeded?.status, "candidate_program");
  assert.equal(repoValidationJobs.length, 1);
  assert.equal(repoValidationJobs[0]?.entityId, succeeded?.id);

  store.close();
});

test("validation worker filters stale repositories before provider validation", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.maxRepositoryActivityAgeDays = 365;

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 102,
    fullName: "acme/stale-api",
    ownerLogin: "acme",
    ownerType: "Organization",
    repoName: "stale-api",
    htmlUrl: "https://github.com/acme/stale-api",
    stars: 500,
    pushedAt: isoDaysAgo(500),
    updatedAt: isoDaysAgo(10),
    securityFilePath: ".github/SECURITY.md",
    securityText: "Report vulnerabilities through HackerOne. security@acme.test",
    linkedPolicyUrl: "https://hackerone.com/acme",
    linkedPolicyText: "Acme bug bounty program pays rewards for valid findings.",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "candidate_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  store.enqueueJob({
    jobType: "repository_validation",
    entityType: "scanned_repository",
    entityId: scanned.id,
    stage: "repo_validation"
  });

  await runValidationWorker(config, store, "validate-stale-test", { once: true });

  const refreshed = store.getScannedRepository(scanned.id);
  assert.equal(store.listValidRepositories().length, 0);
  assert.equal(refreshed?.status, "filtered");
  assert.equal(refreshed?.validationReason, "stale_repository:last_push_older_than_365_days");
  assert.equal(
    store
      .listQueueJobs()
      .filter((job) => job.jobType === "repo_audit" && job.entityType === "valid_repository" && job.stage === "repo_checkout")
      .length,
    0
  );

  store.close();
});

test("repo audit worker pauses stale valid repositories before checkout", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.maxRepositoryActivityAgeDays = 365;
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 103,
    fullName: "acme/stale-checkout",
    ownerLogin: "acme",
    ownerType: "Organization",
    repoName: "stale-checkout",
    htmlUrl: "https://github.com/acme/stale-checkout",
    stars: 500,
    pushedAt: isoDaysAgo(500),
    updatedAt: isoDaysAgo(5),
    securityFilePath: ".github/SECURITY.md",
    securityText: "Report vulnerabilities through HackerOne. security@acme.test",
    linkedPolicyUrl: "https://hackerone.com/acme",
    linkedPolicyText: "Acme bug bounty program pays rewards for valid findings.",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "valid_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  const valid = store.saveValidRepository({
    scannedRepositoryId: scanned.id,
    githubRepositoryId: scanned.githubRepositoryId,
    fullName: scanned.fullName,
    programName: "Acme",
    programUrl: scanned.linkedPolicyUrl ?? scanned.htmlUrl,
    contact: "mailto:security@acme.test",
    reportingUrl: scanned.linkedPolicyUrl,
    rewards: ["*bounty"],
    programType: "bounty",
    repositoryStatus: "active",
    scopeSummary: "acme/stale-checkout",
    evidenceExcerpt: "Bounties available.",
    rawMetadata: {}
  });

  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "valid_repository",
    entityId: valid.id,
    stage: "repo_checkout"
  });

  const originalEnsureCheckout = RuntimeExecutor.prototype.ensureCheckout;
  let ensureCheckoutCalls = 0;
  RuntimeExecutor.prototype.ensureCheckout = (async function () {
    ensureCheckoutCalls += 1;
    throw new Error("checkout should not run for stale repositories");
  }) as typeof RuntimeExecutor.prototype.ensureCheckout;

  try {
    await runRepoAuditWorker(config, store, "repo-audit-stale-test", {
      once: true,
      entityType: "valid_repository",
      stages: ["repo_checkout"]
    });
  } finally {
    RuntimeExecutor.prototype.ensureCheckout = originalEnsureCheckout;
  }

  const refreshedScanned = store.getScannedRepository(scanned.id);
  const refreshedValid = store.getValidRepository(valid.id);

  assert.equal(ensureCheckoutCalls, 0);
  assert.equal(refreshedScanned?.status, "filtered");
  assert.equal(refreshedScanned?.validationReason, "stale_repository:last_push_older_than_365_days");
  assert.equal(refreshedValid?.repositoryStatus, "paused");
  assert.equal(store.listRepoAuditRuns().length, 0);

  store.close();
});

test("openai-compatible validation worker sends json_schema without api key", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";
  config.reviewApiKey = null;
  config.reviewMaxCompletionTokens = 1234;

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 111,
    fullName: "umbrella/api",
    ownerLogin: "umbrella",
    ownerType: "Organization",
    repoName: "api",
    htmlUrl: "https://github.com/umbrella/api",
    stars: 420,
    pushedAt: "2024-01-10T00:00:00.000Z",
    updatedAt: "2024-01-10T00:00:00.000Z",
    securityFilePath: ".github/SECURITY.md",
    securityText: "Report vulnerabilities via HackerOne or security@umbrella.test",
    linkedPolicyUrl: "https://hackerone.com/umbrella",
    linkedPolicyText: "Umbrella offers bug bounty rewards for valid findings.",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "candidate_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  store.enqueueJob({
    jobType: "repository_validation",
    entityType: "scanned_repository",
    entityId: scanned.id,
    stage: "repo_validation"
  });

  const originalFetch = globalThis.fetch;
  const seenBodies: Array<Record<string, unknown>> = [];
  const seenHeaders: Array<Record<string, string>> = [];
  let callCount = 0;
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    callCount += 1;
    const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
    seenBodies.push(body);
    seenHeaders.push((init?.headers ?? {}) as Record<string, string>);

    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: "",
              reasoning_content: JSON.stringify({
                decision: "accept",
                confidence: "high",
                programName: "Umbrella",
                programUrl: "https://hackerone.com/umbrella",
                reportingUrl: "https://hackerone.com/umbrella",
                contact: "security@umbrella.test",
                rewards: ["cash"],
                programType: "bounty",
                scopeSummary: "umbrella/api",
                evidenceExcerpt: "HackerOne program with rewards.",
                notes: "Clear bug bounty program."
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  }) as typeof fetch;

  try {
    await runValidationWorker(config, store, "validate-openai-test", { once: true });
  } finally {
    globalThis.fetch = originalFetch;
  }

  assert.equal(callCount, 1);
  assert.ok("response_format" in seenBodies[0]!);
  assert.equal((seenBodies[0]?.response_format as { type?: string } | undefined)?.type, "json_schema");
  assert.equal(
    (
      seenBodies[0]?.response_format as { json_schema?: { name?: string; strict?: boolean } } | undefined
    )?.json_schema?.name,
    "repository_validation"
  );
  assert.equal(
    (
      seenBodies[0]?.response_format as { json_schema?: { name?: string; strict?: boolean } } | undefined
    )?.json_schema?.strict,
    true
  );
  assert.equal(seenBodies[0]?.max_tokens, 1024);
  assert.equal(
    (seenBodies[0]?.messages as Array<{ role: string; content: string }> | undefined)?.[0]?.content.startsWith("/no_think\n"),
    true
  );
  assert.ok(!("Authorization" in seenHeaders[0]!));
  assert.equal(store.listValidRepositories().length, 1);
  assert.equal(store.listValidRepositories()[0]?.fullName, "umbrella/api");

  store.close();
});

test("repo inventory ignores local audit noise and tags example and fixture paths", () => {
  const dbPath = createTempDbPath();
  const checkoutPath = createNoisyCheckout(path.dirname(dbPath), "acme/noisy-inventory");

  const inventory = collectRepoInventory(checkoutPath);
  const visiblePaths = [
    ...inventory.manifestFiles,
    ...inventory.authPaths,
    ...inventory.routePaths,
    ...inventory.adminPaths,
    ...inventory.riskyPaths,
    ...inventory.sampleFiles
  ];

  assert.ok(!inventory.topLevelEntries.includes("security-audit-output"));
  assert.ok(!inventory.topLevelEntries.includes(".audit-venv"));
  assert.ok(!inventory.topLevelEntries.includes(".pytest_cache"));
  assert.ok(!inventory.topLevelEntries.includes(".mypy_cache"));
  assert.equal(visiblePaths.some((entry) => hasIgnoredAuditPath(entry)), false);
  assert.ok(inventory.exampleFixturePaths.includes("examples/demo/.env"));
  assert.ok(inventory.exampleFixturePaths.some((entry) => entry.startsWith("tests/")));
  assert.ok(inventory.exampleFixturePaths.some((entry) => entry.startsWith("fixtures/")));
  assert.ok(inventory.exampleFixturePaths.some((entry) => entry.startsWith("kats/")));
});

test("runtime executor hides ignored directories from runtime capabilities", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createNoisyCheckout(path.dirname(dbPath), "acme/runtime-capabilities");
  const seeded = seedValidRepository(store, 4401, "acme/runtime-capabilities", checkoutPath);
  const validRepository = store.getValidRepository(seeded.validId);
  assert.ok(validRepository);

  const runtime = new RuntimeExecutor(config);
  const checkout = await runtime.ensureCheckout(validRepository!);
  const topLevelEntries = Array.isArray(checkout.runtimeCapabilities.topLevelEntries)
    ? (checkout.runtimeCapabilities.topLevelEntries as string[])
    : [];

  assert.equal(checkout.checkoutStatus, "ready");
  assert.ok(topLevelEntries.includes("examples"));
  assert.ok(!topLevelEntries.includes("security-audit-output"));
  assert.ok(!topLevelEntries.includes(".audit-venv"));
  assert.ok(!topLevelEntries.includes(".pytest_cache"));
  assert.ok(!topLevelEntries.includes(".mypy_cache"));

  store.close();
});

test("surface file context selection skips ignored scope paths", () => {
  const dbPath = createTempDbPath();
  const checkoutPath = createNoisyCheckout(path.dirname(dbPath), "acme/context-selection");

  const contexts = selectSurfaceFileContexts(
    checkoutPath,
    ["security-audit-output/evidence/api-endpoint-secret.txt", "src/template.ts"],
    "template"
  );

  const contextPaths = contexts.map((entry) => entry.path);
  assert.ok(contextPaths.includes("src/template.ts"), "should include the valid scope path");
  assert.ok(!contextPaths.some((p) => p.startsWith("security-audit-output/")), "should skip ignored scope paths");
});

test("surface file context selection resolves glob scopes while excluding binary media files", () => {
  const dbPath = createTempDbPath();
  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/glob-selection");

  fs.mkdirSync(path.join(checkoutPath, "docs", "membership"), { recursive: true });
  fs.writeFileSync(
    path.join(checkoutPath, "docs", "membership", "01-verify-membership.png"),
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x01, 0x02, 0x03])
  );
  fs.mkdirSync(path.join(checkoutPath, "go", "testdata", "fuzz", "FuzzVerifyNonMembership"), { recursive: true });
  fs.writeFileSync(
    path.join(checkoutPath, "go", "testdata", "fuzz", "FuzzVerifyNonMembership", "seed.txt"),
    "non-membership seed\n",
    "utf8"
  );
  fs.mkdirSync(path.join(checkoutPath, "rust", "src"), { recursive: true });
  fs.writeFileSync(
    path.join(checkoutPath, "rust", "src", "nonmembership.rs"),
    "pub fn verify_non_membership() -> bool { true }\n",
    "utf8"
  );

  const contexts = selectSurfaceFileContexts(
    checkoutPath,
    ["go/testdata/fuzz/FuzzVerifyNonMembership/*", "docs/membership/*.png", "rust/src/nonmembership.rs"],
    "non-membership-proof-validation"
  );

  assert.deepEqual(
    contexts.map((entry) => entry.path),
    [
      "rust/src/nonmembership.rs",
      "go/testdata/fuzz/FuzzVerifyNonMembership/seed.txt"
    ]
  );
  assert.ok(contexts.every((entry) => entry.excerpt.length > 0));
});

test("surface file context selection redacts secret-like text files while preserving the path", () => {
  const dbPath = createTempDbPath();
  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/redacted-secret-context");

  fs.mkdirSync(path.join(checkoutPath, "config"), { recursive: true });
  fs.writeFileSync(
    path.join(checkoutPath, "config", "server.pem"),
    [
      "-----BEGIN RSA PRIVATE KEY-----",
      "MIIG4gIBAAKCAYEAroOogvsj/fZDZY8XFdkl6dJmky0lRvnWMmpeH41Bla6U1qLZ",
      "-----END RSA PRIVATE KEY-----"
    ].join("\n"),
    "utf8"
  );

  const contexts = selectSurfaceFileContexts(checkoutPath, ["config/server.pem"], "tls-secrets");

  assert.deepEqual(contexts.map((entry) => entry.path), ["config/server.pem"]);
  assert.equal(contexts[0]?.excerpt, "[REDACTED secret material: PEM private key]");
});

test("surface file context fallback stays in source files when scope misses", () => {
  const dbPath = createTempDbPath();
  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/fallback-selection");

  fs.mkdirSync(path.join(checkoutPath, "docs"), { recursive: true });
  fs.writeFileSync(path.join(checkoutPath, "docs", "template-guide.md"), "# template\n", "utf8");
  fs.writeFileSync(
    path.join(checkoutPath, "docs", "template-guide.png"),
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x00, 0x01, 0x02, 0x03])
  );

  const contexts = selectSurfaceFileContexts(checkoutPath, ["missing/scope/*"], "template");

  assert.deepEqual(
    contexts.map((entry) => entry.path),
    ["src/template.ts"]
  );
});

test("surface context chunking covers the full scoped file set without repo-wide truncation", () => {
  const dbPath = createTempDbPath();
  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/full-review-chunks");

  fs.mkdirSync(path.join(checkoutPath, "src", "cluster"), { recursive: true });
  for (let index = 0; index < 14; index += 1) {
    fs.writeFileSync(
      path.join(checkoutPath, "src", "cluster", `worker-${index}.ts`),
      `export const worker${index} = "${"x".repeat(2600)}";\n`,
      "utf8"
    );
  }

  const chunks = buildSurfaceContextChunks(checkoutPath, ["src/cluster"], "cluster-workers", {
    maxFilesPerChunk: 12,
    maxWalkFiles: Number.POSITIVE_INFINITY,
    maxExcerptCharsPerFile: 2400,
    maxCombinedExcerptChars: 24_000
  });

  assert.equal(chunks.length, 2);
  assert.equal(
    new Set(chunks.flatMap((chunk) => chunk.sourcePaths)).size,
    14,
    "all scoped files should be covered across chunks"
  );
  for (const chunk of chunks) {
    assert.ok(chunk.fileContexts.length <= 12);
    assert.ok(chunk.fileContexts.reduce((sum, entry) => sum + entry.excerpt.length, 0) <= 24_000);
  }
});

test("worker heartbeats renew leased jobs", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.queueLeaseSeconds = 1;
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const job = store.enqueueJob({
    jobType: "repo_audit",
    entityType: "valid_repository",
    entityId: 999,
    stage: "repo_checkout",
    priority: 1
  });
  const claimed = store.claimNextJob("heartbeat-worker", { jobType: "repo_audit" }, config.queueLeaseSeconds);
  assert.ok(claimed);

  const stopHeartbeat = keepWorkerHeartbeatAlive(
    store,
    "heartbeat-worker",
    "repo_audit",
    claimed!.id,
    ["repo_checkout"],
    claimed!.leaseToken,
    config.queueLeaseSeconds,
    50
  );

  await new Promise((resolve) => setTimeout(resolve, 1200));
  stopHeartbeat();

  const refreshed = store.getQueueJob(claimed!.id);
  assert.equal(refreshed?.status, "leased");
  assert.equal(refreshed?.workerId, "heartbeat-worker");
  assert.ok(refreshed?.leaseExpiresAt && Date.parse(refreshed.leaseExpiresAt) > Date.now() - 500);

  store.close();
});

test("CodexCliRunner streams live task logs before completion", async () => {
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), "codex-live-logs-"));
  const config = makeConfig(path.join(rootDir, "state.db"));
  const scriptPath = path.join(rootDir, "fake-codex.js");
  const schemaPath = path.join(rootDir, "schema.json");

  fs.writeFileSync(
    scriptPath,
    `#!/usr/bin/env node
const fs = require("node:fs");
const args = process.argv.slice(2);
let outputPath = null;
for (let index = 0; index < args.length; index += 1) {
  if (args[index] === "-o") {
    outputPath = args[index + 1];
    index += 1;
  }
}
if (!outputPath) {
  process.stderr.write("missing output path\\n");
  process.exit(1);
}
let prompt = "";
process.stdin.setEncoding("utf8");
process.stdin.on("data", (chunk) => {
  prompt += chunk;
});
process.stdin.on("end", () => {
  process.stderr.write("booting\\n");
  setTimeout(() => {
    process.stdout.write("working\\n");
    setTimeout(() => {
      fs.writeFileSync(outputPath, JSON.stringify({ status: "ok", promptLength: prompt.length }) + "\\n", "utf8");
      process.stderr.write("done\\n");
      process.exit(0);
    }, 250);
  }, 250);
});
`,
    "utf8"
  );
  fs.chmodSync(scriptPath, 0o755);
  fs.writeFileSync(schemaPath, "{}\n", "utf8");

  config.codexBin = scriptPath;
  config.codexTaskArtifactDir = path.join(rootDir, "codex-worker");
  config.codexSandbox = "read-only";

  const runner = new CodexCliRunner(config, process.cwd());
  const runPromise = runner.runTask({
    queueJob: { id: 42 },
    mode: "repo_surface_plan",
    schemaPath,
    promptText: "stream this prompt",
    context: { repository: "acme/app" }
  });

  const liveStatePath = path.join(config.codexTaskArtifactDir, "live", "repo_surface_plan-job-42.json");
  await waitFor(() => fs.existsSync(liveStatePath));
  await waitFor(() => {
    const status = JSON.parse(fs.readFileSync(liveStatePath, "utf8")) as { status: string; stderrBytes: number };
    return status.status === "running" && status.stderrBytes > 0;
  });

  const runningStatus = JSON.parse(fs.readFileSync(liveStatePath, "utf8")) as {
    status: string;
    stderrPath: string;
  };
  assert.equal(runningStatus.status, "running");
  assert.match(fs.readFileSync(runningStatus.stderrPath, "utf8"), /booting/);

  const run = await runPromise;
  const completedStatus = JSON.parse(fs.readFileSync(liveStatePath, "utf8")) as {
    status: string;
    stdoutBytes: number;
    stderrBytes: number;
    completedAt: string | null;
  };

  assert.equal(completedStatus.status, "completed");
  assert.ok(completedStatus.stdoutBytes > 0);
  assert.ok(completedStatus.stderrBytes > 0);
  assert.ok(completedStatus.completedAt);
  assert.equal(run.statusPath, path.join(run.runDir, "run-status.json"));
  assert.equal(run.liveStatePath, liveStatePath);
  assert.match(fs.readFileSync(run.stdoutPath ?? "", "utf8"), /working/);
  assert.match(fs.readFileSync(run.stderrPath ?? "", "utf8"), /booting/);
  assert.match(fs.readFileSync(run.stderrPath ?? "", "utf8"), /done/);
});

test("full-review primitive validation lands issues in review_ready and writes markdown reports", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.auditMode = "full_review";
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/full-review-report");
  const seeded = seedValidRepository(store, 7771, "acme/full-review-report", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/full-review-report",
    defaultBranch: "main",
    commitSha: "review123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-04-02T00:00:00.000Z"
  });
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: "monorepo service",
    threatModel: "Remote attackers target public API boundaries.",
    technicalStatus: "candidates_ready:1",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__full-review-report"),
    inventorySummary: {
      fileCount: 2,
      sampleFiles: ["src/auth.ts"],
      languages: ["typescript"]
    }
  });
  const surface = store.saveAuditSurface({
    repoAuditRunId: repoAuditRun.id,
    surfaceKey: "auth-session-access",
    surfaceTitle: "Authentication and session flows",
    scopePaths: ["src/auth.ts"],
    hypothesis: "Authentication boundaries may allow account compromise.",
    status: "completed",
    rawMetadata: {}
  });
  const issue = store.createOrUpdateIssue({
    validRepositoryId: seeded.validId,
    scannedRepositoryId: seeded.scannedId,
    repoAuditRunId: repoAuditRun.id,
    originSurfaceId: surface.id,
    fingerprint: "full-review-issue",
    title: "Token confusion in session handoff",
    summary: "A session handoff path can accept attacker-controlled tokens without binding them to the initiating user.",
    evidenceExcerpt: "src/auth.ts",
    stage: "finding_primitive_validation",
    status: "open",
    confidence: "medium",
    suspectedIssueType: "auth-bypass",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    cvssScore: 8.8,
    technicalStatus: "surface_reviewed",
    submissionPosture: "unknown",
    scopeConfidence: "unknown",
    primitiveConfirmed: false,
    exploitReproduced: false,
    evidencePaths: [path.join(repoAuditRun.artifactRoot, "surfaces", "auth-session-access.json")],
    reviewNotes: "Initial candidate from auth surface.",
    rawMetadata: {
      sourcePaths: ["src/auth.ts"],
      surfaceKey: "auth-session-access"
    }
  });
  store.enqueueJob({
    jobType: "finding_work",
    entityType: "possible_cvss_issue",
    entityId: issue.id,
    stage: "finding_primitive_validation",
    priority: 60
  });

  await runRepoAuditWorker(config, store, "full-review-worker", {
    once: true,
    jobType: "finding_work",
    entityType: "possible_cvss_issue",
    stages: ["finding_primitive_validation"]
  });

  const refreshedIssue = store.getIssue(issue.id);
  assert.equal(refreshedIssue?.stage, "review_ready");
  assert.equal(refreshedIssue?.technicalStatus, "review_ready");
  assert.ok(refreshedIssue?.reviewReportPath);
  assert.match(fs.readFileSync(refreshedIssue!.reviewReportPath!, "utf8"), /Token confusion in session handoff/);
  assert.match(
    fs.readFileSync(path.join(repoAuditRun.artifactRoot, "review-index.md"), "utf8"),
    /Issue \d+: Token confusion in session handoff/
  );

  store.close();
});

test("audit worker advances a stub-reviewed issue to submit_ready", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 202,
    fullName: "globex/platform",
    ownerLogin: "globex",
    ownerType: "Organization",
    repoName: "platform",
    htmlUrl: "https://github.com/globex/platform",
    stars: 700,
    pushedAt: "2024-02-10T00:00:00.000Z",
    updatedAt: "2024-02-10T00:00:00.000Z",
    securityFilePath: ".github/SECURITY.md",
    securityText: "Our bug bounty program is managed via HackerOne.",
    linkedPolicyUrl: "https://hackerone.com/globex",
    linkedPolicyText: "Globex pays bounties for responsible disclosure.",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "valid_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  const valid = store.saveValidRepository({
    scannedRepositoryId: scanned.id,
    githubRepositoryId: scanned.githubRepositoryId,
    fullName: scanned.fullName,
    programName: "globex",
    programUrl: scanned.linkedPolicyUrl ?? scanned.htmlUrl,
    contact: "mailto:security@globex.test",
    reportingUrl: scanned.linkedPolicyUrl,
    rewards: ["*bounty"],
    programType: "bounty",
    repositoryStatus: "active",
    scopeSummary: "globex/platform",
    evidenceExcerpt: "Globex pays bounties",
    rawMetadata: {}
  });

  store.enqueueJob({
    jobType: "issue_work",
    entityType: "valid_repository",
    entityId: valid.id,
    stage: "issue_discovery"
  });

  await runAuditWorker(config, store, "audit-test-1", { once: true });
  await runAuditWorker(config, store, "audit-test-2", { once: true });
  await runAuditWorker(config, store, "audit-test-3", { once: true });
  await runAuditWorker(config, store, "audit-test-4", { once: true });

  const issue = store.listIssues()[0];
  assert.ok(issue);
  assert.equal(issue?.stage, "submit_ready");
  assert.equal(issue?.status, "open");
  assert.ok(typeof issue?.cvssScore === "number");

  store.close();
});

test("openai-compatible discovery worker creates triage issues", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";
  config.reviewApiKey = null;

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 212,
    fullName: "wayne/portal",
    ownerLogin: "wayne",
    ownerType: "Organization",
    repoName: "portal",
    htmlUrl: "https://github.com/wayne/portal",
    stars: 700,
    pushedAt: "2024-02-10T00:00:00.000Z",
    updatedAt: "2024-02-10T00:00:00.000Z",
    securityFilePath: ".github/SECURITY.md",
    securityText: "Bug bounty via Bugcrowd.",
    linkedPolicyUrl: "https://bugcrowd.com/wayne",
    linkedPolicyText: "Wayne pays bounties for valid findings.",
    matchedKeywords: ["bugcrowd"],
    signals: ["bugcrowd"],
    status: "valid_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  const valid = store.saveValidRepository({
    scannedRepositoryId: scanned.id,
    githubRepositoryId: scanned.githubRepositoryId,
    fullName: scanned.fullName,
    programName: "Wayne",
    programUrl: scanned.linkedPolicyUrl ?? scanned.htmlUrl,
    contact: "security@wayne.test",
    reportingUrl: scanned.linkedPolicyUrl,
    rewards: ["cash"],
    programType: "bounty",
    repositoryStatus: "active",
    scopeSummary: "wayne/portal",
    evidenceExcerpt: "Wayne pays bounties.",
    rawMetadata: {}
  });

  store.enqueueJob({
    jobType: "issue_work",
    entityType: "valid_repository",
    entityId: valid.id,
    stage: "issue_discovery"
  });

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                decision: "candidate_issues",
                summary: "Likely auth boundary weakness worth triage.",
                issues: [
                  {
                    title: "Potential auth bypass in portal admin routes",
                    summary: "The exposed portal structure suggests inconsistent route protection.",
                    evidenceExcerpt: "Security policy references a portal and auth flows.",
                    confidence: "medium",
                    suspectedIssueType: "auth-bypass",
                    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                    cvssScore: 9.1,
                    reviewNotes: "Start by reviewing route-level authorization."
                  }
                ]
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    )) as typeof fetch;

  try {
    await runAuditWorker(config, store, "audit-openai-test", {
      once: true,
      entityType: "valid_repository",
      stages: ["issue_discovery"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const issues = store.listIssues();
  assert.equal(issues.length, 1);
  assert.equal(issues[0]?.title, "Potential auth bypass in portal admin routes");
  assert.equal(issues[0]?.stage, "triage");
  assert.ok(
    store
      .listQueueJobs(20)
      .some((job) => job.entityType === "possible_cvss_issue" && job.entityId === issues[0]?.id && job.stage === "triage")
  );

  store.close();
});

test("completing an external agent task resumes the waiting queue job", () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 303,
    fullName: "initech/core",
    ownerLogin: "initech",
    ownerType: "Organization",
    repoName: "core",
    htmlUrl: "https://github.com/initech/core",
    stars: 900,
    pushedAt: "2024-03-10T00:00:00.000Z",
    updatedAt: "2024-03-10T00:00:00.000Z",
    securityFilePath: ".github/SECURITY.md",
    securityText: "Bug bounty reports are welcome.",
    linkedPolicyUrl: "https://bugcrowd.com/initech",
    linkedPolicyText: "Valid reports are bounty eligible.",
    matchedKeywords: ["bug_bounty", "bugcrowd"],
    signals: ["bug_bounty", "bugcrowd"],
    status: "valid_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  const valid = store.saveValidRepository({
    scannedRepositoryId: scanned.id,
    githubRepositoryId: scanned.githubRepositoryId,
    fullName: scanned.fullName,
    programName: "initech",
    programUrl: scanned.linkedPolicyUrl ?? scanned.htmlUrl,
    contact: "mailto:security@initech.test",
    reportingUrl: scanned.linkedPolicyUrl,
    rewards: ["*bounty"],
    programType: "bounty",
    repositoryStatus: "active",
    scopeSummary: "initech/core",
    evidenceExcerpt: "Valid reports are bounty eligible.",
    rawMetadata: {}
  });

  const issue = store.createOrUpdateIssue({
    validRepositoryId: valid.id,
    scannedRepositoryId: scanned.id,
    fingerprint: "issue-303",
    title: "Potential issue",
    summary: "Needs external review",
    evidenceExcerpt: "Review me",
    stage: "triage",
    status: "open",
    confidence: "low"
  });

  const job = store.enqueueJob({
    jobType: "issue_work",
    entityType: "possible_cvss_issue",
    entityId: issue.id,
    stage: "triage"
  });
  store.markJobWaitingForAgent(job.id, "audit-worker");

  const task = store.createAgentTask({
    queueJobId: job.id,
    issueId: issue.id,
    stage: "triage",
    promptText: "Review this issue",
    context: { issueId: issue.id },
    schemaVersion: "v1"
  });

  store.completeAgentTask(task.id, {
    status: "completed",
    executorType: "agent",
    decision: "advance",
    confidence: "medium",
    summary: "Looks actionable.",
    evidence: ["Strong signal."],
    suspectedIssueType: "xss",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
    cvssScore: 6.1,
    rawArtifactRef: null
  }, null);

  const resumedJob = store.getQueueJob(job.id);
  assert.equal(resumedJob?.status, "pending");

  store.close();
});

test("external agent defers repo surface plan then completes after agent task JSON", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "external_agent";

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/ext-agent-plan");
  const seeded = seedValidRepository(store, 5501, "acme/ext-agent-plan", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/ext-agent-plan",
    defaultBranch: "main",
    commitSha: "plan789",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T08:00:00.000Z",
    lastError: null
  });
  const artifactRoot = path.join(path.dirname(dbPath), "repo-audits", "acme__ext-agent-plan");
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: null,
    threatModel: null,
    technicalStatus: "inventory_complete",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot,
    inventorySummary: collectRepoInventory(checkoutPath)
  });

  const job = store.enqueueJob({
    jobType: "repo_audit",
    entityType: "repo_audit_run",
    entityId: repoAuditRun.id,
    stage: "repo_surface_plan"
  });

  await runRepoAuditWorker(config, store, "ext-agent-plan-1", {
    once: true,
    jobType: "repo_audit",
    entityType: "repo_audit_run",
    stages: ["repo_surface_plan"]
  });

  assert.equal(store.getQueueJob(job.id)?.status, "waiting_for_agent");

  const openTask = store.getOpenAgentTaskForJob(job.id);
  assert.ok(openTask);
  assert.equal(openTask.stage, "repo_surface_plan");

  const planPayload = coerceRepoSurfacePlanPayload({
    repoClassification: "application-service",
    threatModel: "tenant boundary testing",
    summary: "Plan from editor.",
    surfaces: [
      {
        surfaceKey: "network-server-endpoints",
        surfaceTitle: "HTTP API",
        scopePaths: ["src/template.ts"],
        hypothesis: "Handlers parse user input.",
        priority: 90
      }
    ],
    executorType: "agent"
  });

  store.completeAgentTask(openTask.id, planPayload as unknown as Record<string, unknown>, null);

  assert.equal(store.getQueueJob(job.id)?.status, "pending");

  await runRepoAuditWorker(config, store, "ext-agent-plan-2", {
    once: true,
    jobType: "repo_audit",
    entityType: "repo_audit_run",
    stages: ["repo_surface_plan"]
  });

  assert.equal(store.getQueueJob(job.id)?.status, "done");

  assert.ok(fs.existsSync(path.join(artifactRoot, "surface-plan.json")));
  const surfaces = store.listAuditSurfacesForRun(repoAuditRun.id);
  assert.equal(surfaces.length, 1);
  assert.equal(surfaces[0]?.surfaceKey, "network-server-endpoints");

  store.close();
});

test("stale worker heartbeats are pruned and expired leases are requeued", () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  store.recordWorkerHeartbeat("fresh-worker", "audit", null, ["triage"]);
  store.recordWorkerHeartbeat("stale-worker", "audit", null, ["verify"]);
  store.db
    .prepare("UPDATE worker_heartbeats SET last_heartbeat_at = ? WHERE worker_id = ?")
    .run("2020-01-01T00:00:00.000Z", "stale-worker");

  const job = store.enqueueJob({
    jobType: "issue_work",
    entityType: "valid_repository",
    entityId: 1,
    stage: "issue_discovery"
  });

  const claimed = store.claimNextJob("worker-to-expire", { jobType: "issue_work" }, 0);
  assert.equal(claimed?.id, job.id);

  const workers = store.listWorkers();
  assert.deepEqual(
    workers.map((worker) => worker.workerId),
    ["fresh-worker"]
  );

  const stats = store.getStats();
  assert.equal(stats.pendingJobs, 1);

  const refreshedJob = store.getQueueJob(job.id);
  assert.equal(refreshedJob?.status, "pending");
  assert.equal(refreshedJob?.workerId, null);
  assert.equal(refreshedJob?.leaseExpiresAt, null);

  store.close();
});

test("completing a retried job clears the previous last_error", () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const job = store.enqueueJob({
    jobType: "issue_work",
    entityType: "valid_repository",
    entityId: 1,
    stage: "issue_discovery"
  });

  const claimed = store.claimNextJob("complete-test", { jobType: "issue_work" }, 60);
  assert.equal(claimed?.id, job.id);

  store.retryJob(job.id, "temporary parse failure", 0, "complete-test");
  store.completeJob(job.id, "complete-test");

  const completed = store.getQueueJob(job.id);
  assert.equal(completed?.status, "done");
  assert.equal(completed?.lastError, null);

  store.close();
});

test("provider failure replay reactivates provider-blocked repo audits and retries dead-letter queue jobs", () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const replayableCheckoutPath = createLocalCheckout(path.dirname(dbPath), "acme/replayable");
  const replayable = seedValidRepository(store, 9311, "acme/replayable", replayableCheckoutPath);
  const replayableCheckout = store.saveRepositoryCheckout({
    validRepositoryId: replayable.validId,
    clonePath: replayableCheckoutPath,
    remoteUrl: "https://github.com/acme/replayable",
    defaultBranch: "main",
    commitSha: "replay123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T09:00:00.000Z",
    lastError: null
  });
  const replayableRun = store.saveRepoAuditRun({
    validRepositoryId: replayable.validId,
    repositoryCheckoutId: replayableCheckout.id,
    runStatus: "blocked",
    repoClassification: "application-service",
    threatModel: "provider replay",
    technicalStatus: "surfaces_planned",
    submissionPosture: "unknown",
    blockedReason:
      'Dead-letter job 6030 at repo_surface_investigation: Review provider failed with 400: {"error":"The number of tokens to keep from the initial prompt is greater than the context length (n_keep: 42053>= n_ctx: 32768)."}',
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__replayable"),
    inventorySummary: {}
  });
  const replayableSurface = store.saveAuditSurface({
    repoAuditRunId: replayableRun.id,
    surfaceKey: "surface-a",
    surfaceTitle: "Surface A",
    scopePaths: ["src/template.ts"],
    hypothesis: "template path",
    status: "pending",
    rawMetadata: {}
  });
  const replayableJob = store.enqueueJob({
    jobType: "repo_audit",
    entityType: "audit_surface",
    entityId: replayableSurface.id,
    stage: "repo_surface_investigation",
    priority: 90
  });
  store.moveJobToDeadLetter(replayableJob.id, "Model response did not contain valid JSON.", null);

  const manualCheckoutPath = createLocalCheckout(path.dirname(dbPath), "acme/manual");
  const manual = seedValidRepository(store, 9312, "acme/manual", manualCheckoutPath);
  const manualCheckout = store.saveRepositoryCheckout({
    validRepositoryId: manual.validId,
    clonePath: manualCheckoutPath,
    remoteUrl: "https://github.com/acme/manual",
    defaultBranch: "main",
    commitSha: "manual123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T09:00:00.000Z",
    lastError: null
  });
  const manualRun = store.saveRepoAuditRun({
    validRepositoryId: manual.validId,
    repositoryCheckoutId: manualCheckout.id,
    runStatus: "blocked",
    repoClassification: "application-service",
    threatModel: "manual scope",
    technicalStatus: "candidates_ready:1",
    submissionPosture: "manual_scope_review",
    blockedReason: "Manual scope review required for issue 999.",
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__manual"),
    inventorySummary: {}
  });

  const staleCheckoutPath = createLocalCheckout(path.dirname(dbPath), "acme/stale");
  const stale = seedValidRepository(store, 9313, "acme/stale", staleCheckoutPath);
  const staleCheckout = store.saveRepositoryCheckout({
    validRepositoryId: stale.validId,
    clonePath: staleCheckoutPath,
    remoteUrl: "https://github.com/acme/stale",
    defaultBranch: "main",
    commitSha: "stale123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T09:00:00.000Z",
    lastError: null
  });
  const staleRun = store.saveRepoAuditRun({
    validRepositoryId: stale.validId,
    repositoryCheckoutId: staleCheckout.id,
    runStatus: "blocked",
    repoClassification: "application-service",
    threatModel: "stale repo",
    technicalStatus: "surfaces_planned",
    submissionPosture: "unknown",
    blockedReason: "stale_repository:missing_pushed_at",
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__stale"),
    inventorySummary: {}
  });

  const legacyJob = store.enqueueJob({
    jobType: "repository_validation",
    entityType: "scanned_repository",
    entityId: 12345,
    stage: "repo_validation",
    priority: 80
  });
  store.moveJobToDeadLetter(legacyJob.id, "fetch failed", null);

  const summary = replayProviderRelatedRepoAuditFailures(store);

  assert.deepEqual(summary.reactivatedRunIds, [replayableRun.id]);
  assert.deepEqual(summary.retriedJobIds, [replayableJob.id]);
  assert.ok(summary.skippedRunIds.includes(manualRun.id));
  assert.ok(summary.skippedRunIds.includes(staleRun.id));

  const refreshedRun = store.getRepoAuditRun(replayableRun.id);
  assert.equal(refreshedRun?.runStatus, "active");
  assert.equal(refreshedRun?.blockedReason, null);
  assert.equal(refreshedRun?.completedAt, null);

  assert.equal(store.getQueueJob(replayableJob.id)?.status, "pending");
  assert.equal(store.getRepoAuditRun(manualRun.id)?.runStatus, "blocked");
  assert.equal(store.getRepoAuditRun(staleRun.id)?.runStatus, "blocked");
  assert.equal(store.getQueueJob(legacyJob.id)?.status, "dead_letter");

  store.close();
});

test("updating a repo audit run can clear nullable fields", () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const rootDir = path.dirname(dbPath);
  const seeded = seedValidRepository(store, 9301, "acme/nullable-run", createLocalCheckout(rootDir, "acme/nullable-run"));
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: path.join(rootDir, "checkouts", "acme__nullable-run"),
    remoteUrl: "https://github.com/acme/nullable-run",
    defaultBranch: "main",
    commitSha: "abc123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-28T20:00:00.000Z",
    lastError: null
  });
  const run = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "blocked",
    repoClassification: "sdk",
    threatModel: "prototype pollution",
    technicalStatus: "surfaces_planned",
    submissionPosture: "manual_scope_review",
    blockedReason: "temporary blocker",
    artifactRoot: path.join(rootDir, "repo-audits", "acme__nullable-run"),
    inventorySummary: { fileCount: 1 },
    completedAt: "2026-03-28T20:10:00.000Z"
  });

  const updated = store.updateRepoAuditRun(run.id, {
    runStatus: "active",
    submissionPosture: "unknown",
    blockedReason: null,
    completedAt: null
  });

  assert.equal(updated.runStatus, "active");
  assert.equal(updated.submissionPosture, "unknown");
  assert.equal(updated.blockedReason, null);
  assert.equal(updated.completedAt, null);

  store.close();
});

test("selectNextRepoAuditRootValidRepositoryId prefers in-progress roots over fresh repo checkouts", () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const rootDir = path.dirname(dbPath);
  const activeRepo = seedValidRepository(store, 9302, "acme/in-progress", createLocalCheckout(rootDir, "acme/in-progress"));
  const freshRepo = seedValidRepository(store, 9303, "acme/fresh", createLocalCheckout(rootDir, "acme/fresh"));

  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: activeRepo.validId,
    clonePath: path.join(rootDir, "checkouts", "acme__in-progress"),
    remoteUrl: "https://github.com/acme/in-progress",
    defaultBranch: "main",
    commitSha: "abc123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-28T20:00:00.000Z",
    lastError: null
  });
  const run = store.saveRepoAuditRun({
    validRepositoryId: activeRepo.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: "sdk",
    threatModel: "prototype pollution",
    technicalStatus: "inventory_complete",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(rootDir, "repo-audits", "acme__in-progress"),
    inventorySummary: {}
  });

  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "repo_audit_run",
    entityId: run.id,
    stage: "repo_surface_plan"
  });
  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "valid_repository",
    entityId: freshRepo.validId,
    stage: "repo_checkout"
  });

  assert.equal(store.selectNextRepoAuditRootValidRepositoryId(), activeRepo.validId);

  store.close();
});

test("codex worker validates repositories in parallel and enqueues repo checkout", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const repositories = [
    store.saveScannedRepository({
      githubRepositoryId: 401,
      fullName: "acme/app",
      ownerLogin: "acme",
      ownerType: "Organization",
      repoName: "app",
      htmlUrl: "https://github.com/acme/app",
      stars: 250,
      pushedAt: "2024-03-10T00:00:00.000Z",
      updatedAt: "2024-03-10T00:00:00.000Z",
      securityFilePath: ".github/SECURITY.md",
      securityText: "Report security issues through HackerOne.",
      linkedPolicyUrl: "https://hackerone.com/acme",
      linkedPolicyText: "Bug bounty with rewards.",
      matchedKeywords: ["bug_bounty", "hackerone"],
      signals: ["bug_bounty", "hackerone"],
      status: "candidate_program",
      validationReason: null,
      lastScanWindowId: 1
    }),
    store.saveScannedRepository({
      githubRepositoryId: 402,
      fullName: "globex/service",
      ownerLogin: "globex",
      ownerType: "Organization",
      repoName: "service",
      htmlUrl: "https://github.com/globex/service",
      stars: 275,
      pushedAt: "2024-03-11T00:00:00.000Z",
      updatedAt: "2024-03-11T00:00:00.000Z",
      securityFilePath: ".github/SECURITY.md",
      securityText: "Vulnerability disclosure policy with security@globex.test.",
      linkedPolicyUrl: "https://bugcrowd.com/globex",
      linkedPolicyText: "Rewards offered for valid reports.",
      matchedKeywords: ["bugcrowd"],
      signals: ["bugcrowd"],
      status: "candidate_program",
      validationReason: null,
      lastScanWindowId: 1
    })
  ];

  for (const repository of repositories) {
    store.enqueueJob({
      jobType: "repository_validation",
      entityType: "scanned_repository",
      entityId: repository.id,
      stage: "repo_validation"
    });
  }

  let calls = 0;
  await runCodexWorker(config, store, "codex-test", {
    once: true,
    concurrency: 2,
    jobType: "repository_validation",
    runner: {
      async runTask(task) {
        calls += 1;
        const repository = task.context.repository as { fullName: string };
        return {
          promptText: task.promptText,
          parsed: {
            decision: "accept",
            confidence: "high",
            programName: repository.fullName.split("/")[0],
            programUrl: "https://platform.example/program",
            reportingUrl: "https://platform.example/report",
            contact: "mailto:security@example.test",
            rewards: ["*bounty"],
            programType: "bounty",
            scopeSummary: repository.fullName,
            evidenceExcerpt: `Validated ${repository.fullName}`,
            notes: "Accepted by fake Codex runner."
          },
          runDir: path.join(path.dirname(dbPath), `codex-run-${calls}`),
          promptPath: "",
          contextPath: "",
          outputPath: "",
          stdoutPath: null,
          stderrPath: null
        };
      }
    }
  });

  assert.equal(calls, 2);
  assert.equal(store.listValidRepositories().length, 2);
  assert.equal(
    store
      .listQueueJobs(20)
      .filter((job) => job.jobType === "repo_audit" && job.entityType === "valid_repository" && job.stage === "repo_checkout")
      .length,
    2
  );

  store.close();
});

test("codex repository validation worker filters stale repositories before task execution", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.maxRepositoryActivityAgeDays = 365;
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 499,
    fullName: "acme/stale-codex-repo",
    ownerLogin: "acme",
    ownerType: "Organization",
    repoName: "stale-codex-repo",
    htmlUrl: "https://github.com/acme/stale-codex-repo",
    stars: 275,
    pushedAt: isoDaysAgo(500),
    updatedAt: isoDaysAgo(5),
    securityFilePath: ".github/SECURITY.md",
    securityText: "Bug bounty with rewards.",
    linkedPolicyUrl: "https://hackerone.com/acme",
    linkedPolicyText: "Rewards offered for valid reports.",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "candidate_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  store.enqueueJob({
    jobType: "repository_validation",
    entityType: "scanned_repository",
    entityId: scanned.id,
    stage: "repo_validation"
  });

  let calls = 0;
  await runCodexWorker(config, store, "codex-stale-test", {
    once: true,
    jobType: "repository_validation",
    runner: {
      async runTask() {
        calls += 1;
        return {
          promptText: "",
          parsed: {},
          runDir: path.join(path.dirname(dbPath), "unexpected-codex-run"),
          promptPath: "",
          contextPath: "",
          outputPath: "",
          stdoutPath: null,
          stderrPath: null
        };
      }
    }
  });

  const refreshed = store.getScannedRepository(scanned.id);
  assert.equal(calls, 0);
  assert.equal(store.listValidRepositories().length, 0);
  assert.equal(refreshed?.status, "filtered");
  assert.equal(refreshed?.validationReason, "stale_repository:last_push_older_than_365_days");

  store.close();
});

test("codex worker creates triage issues from valid repositories", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 501,
    fullName: "initech/api",
    ownerLogin: "initech",
    ownerType: "Organization",
    repoName: "api",
    htmlUrl: "https://github.com/initech/api",
    stars: 600,
    pushedAt: "2024-03-12T00:00:00.000Z",
    updatedAt: "2024-03-12T00:00:00.000Z",
    securityFilePath: ".github/SECURITY.md",
    securityText: "Bug bounty via HackerOne.",
    linkedPolicyUrl: "https://hackerone.com/initech",
    linkedPolicyText: "Bounties available.",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "valid_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  const valid = store.saveValidRepository({
    scannedRepositoryId: scanned.id,
    githubRepositoryId: scanned.githubRepositoryId,
    fullName: scanned.fullName,
    programName: "Initech",
    programUrl: scanned.linkedPolicyUrl ?? scanned.htmlUrl,
    contact: "mailto:security@initech.test",
    reportingUrl: scanned.linkedPolicyUrl,
    rewards: ["*bounty"],
    programType: "bounty",
    repositoryStatus: "active",
    scopeSummary: "initech/api",
    evidenceExcerpt: "Bounties available.",
    rawMetadata: {}
  });

  store.enqueueJob({
    jobType: "issue_work",
    entityType: "valid_repository",
    entityId: valid.id,
    stage: "issue_discovery"
  });

  await runCodexWorker(config, store, "codex-discovery-test", {
    once: true,
    jobType: "issue_work",
    entityType: "valid_repository",
    stages: ["issue_discovery"],
    runner: {
      async runTask(task) {
        return {
          promptText: task.promptText,
          parsed: {
            decision: "candidate_issues",
            summary: "Initial candidates found.",
            issues: [
              {
                title: "Potential auth bypass in API",
                summary: "The API surface suggests inconsistent auth checks.",
                evidenceExcerpt: "Auth middleware appears optional in some routes.",
                confidence: "medium",
                suspectedIssueType: "auth-bypass",
                cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
                cvssScore: 9.1,
                reviewNotes: "Start with route-level verification."
              }
            ]
          },
          runDir: path.join(path.dirname(dbPath), "codex-discovery-run"),
          promptPath: "",
          contextPath: "",
          outputPath: "",
          stdoutPath: null,
          stderrPath: null
        };
      }
    }
  });

  const issues = store.listIssues();
  assert.equal(issues.length, 1);
  assert.equal(issues[0]?.stage, "triage");
  assert.equal(issues[0]?.confidence, "medium");
  assert.ok(
    store
      .listQueueJobs(20)
      .some((job) => job.entityType === "possible_cvss_issue" && job.entityId === issues[0]?.id && job.stage === "triage")
  );

  store.close();
});

test("repo audit worker fans out surfaces and advances stub findings to submit_ready", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const localClonePath = path.join(path.dirname(dbPath), "local-checkout");
  fs.mkdirSync(localClonePath, { recursive: true });
  fs.writeFileSync(
    path.join(localClonePath, "package.json"),
    JSON.stringify(
      {
        name: "repo-audit-test",
        scripts: {
          test: "echo test"
        },
        dependencies: {
          express: "^5.0.0"
        }
      },
      null,
      2
    ),
    "utf8"
  );
  fs.mkdirSync(path.join(localClonePath, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(localClonePath, "src", "auth.ts"),
    "export function login(token){ return token; }\n",
    "utf8"
  );
  fs.writeFileSync(
    path.join(localClonePath, "src", "admin-routes.ts"),
    "export const routes = ['/admin/users'];\n",
    "utf8"
  );

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 777,
    fullName: "umbrella/repo-audit",
    ownerLogin: "umbrella",
    ownerType: "Organization",
    repoName: "repo-audit",
    htmlUrl: "https://github.com/umbrella/repo-audit",
    stars: 800,
    pushedAt: "2024-03-12T00:00:00.000Z",
    updatedAt: "2024-03-12T00:00:00.000Z",
    securityFilePath: ".github/SECURITY.md",
    securityText: "Bug bounty via HackerOne.",
    linkedPolicyUrl: "https://hackerone.com/umbrella",
    linkedPolicyText: "Bounties available.",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "valid_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  const valid = store.saveValidRepository({
    scannedRepositoryId: scanned.id,
    githubRepositoryId: scanned.githubRepositoryId,
    fullName: scanned.fullName,
    programName: "Umbrella",
    programUrl: scanned.linkedPolicyUrl ?? scanned.htmlUrl,
    contact: "mailto:security@umbrella.test",
    reportingUrl: scanned.linkedPolicyUrl,
    rewards: ["*bounty"],
    programType: "bounty",
    repositoryStatus: "active",
    scopeSummary: "umbrella/repo-audit",
    evidenceExcerpt: "Bounties available.",
    rawMetadata: {
      local_clone_path: localClonePath
    }
  });

  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "valid_repository",
    entityId: valid.id,
    stage: "repo_checkout"
  });

  for (let index = 0; index < 20; index += 1) {
    await runRepoAuditWorker(config, store, `repo-audit-test-${index}`, { once: true });
  }

  const checkouts = store.listRepositoryCheckouts();
  const runs = store.listRepoAuditRuns();
  const surfaces = store.listAuditSurfaces();
  const issues = store.listIssues();

  assert.equal(checkouts.length, 1);
  assert.equal(checkouts[0]?.sourceType, "existing_local_path");
  assert.equal(runs.length, 1);
  assert.ok(runs[0]?.repoClassification);
  assert.ok(runs[0]?.threatModel);
  assert.ok(surfaces.length >= 1);
  assert.ok(issues.length >= 1);
  assert.ok(issues.some((issue) => issue.stage === "submit_ready"));

  store.close();
});

test("repo candidate consolidation dedupes exact and fuzzy matches while merging finding context", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/dedupe");
  const seeded = seedValidRepository(store, 4410, "acme/dedupe", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/dedupe",
    defaultBranch: "main",
    commitSha: "abc123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T08:00:00.000Z",
    lastError: null
  });
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: "web-application",
    threatModel: "dom-xss",
    technicalStatus: "surfaces_planned",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__dedupe"),
    inventorySummary: collectRepoInventory(checkoutPath)
  });

  const issue1 = store.createOrUpdateIssue({
    validRepositoryId: seeded.validId,
    scannedRepositoryId: seeded.scannedId,
    repoAuditRunId: repoAuditRun.id,
    originSurfaceId: null,
    fingerprint: "dedupe-1",
    title: "Trusted Types bypass via UpgradeHelper innerHTML sink",
    summary: "innerHTML allows a Trusted Types bypass in UpgradeHelper.",
    evidenceExcerpt: "innerHTML = unsafeValue",
    stage: "finding_primitive_validation",
    status: "open",
    confidence: "high",
    suspectedIssueType: "cross-site scripting",
    cvssVector: null,
    cvssScore: 8.1,
    technicalStatus: "surface_reviewed",
    submissionPosture: "unknown",
    scopeConfidence: "unknown",
    primitiveConfirmed: false,
    exploitReproduced: false,
    evidencePaths: ["findings/issue-1.md"],
    reviewNotes: "Primary candidate.",
    rawMetadata: {
      rootCauseFingerprint: "UpgradeHelper innerHTML trusted types bypass",
      sourcePaths: ["src/upgrade-helper.ts"]
    }
  });
  const issue2 = store.createOrUpdateIssue({
    validRepositoryId: seeded.validId,
    scannedRepositoryId: seeded.scannedId,
    repoAuditRunId: repoAuditRun.id,
    originSurfaceId: null,
    fingerprint: "dedupe-2",
    title: "Trusted Types bypass in UpgradeHelper sink",
    summary: "Same sink via slightly different wording.",
    evidenceExcerpt: "innerHTML = secondValue",
    stage: "finding_primitive_validation",
    status: "open",
    confidence: "medium",
    suspectedIssueType: "cross-site scripting",
    cvssVector: null,
    cvssScore: 7.1,
    technicalStatus: "surface_reviewed",
    submissionPosture: "unknown",
    scopeConfidence: "unknown",
    primitiveConfirmed: false,
    exploitReproduced: false,
    evidencePaths: ["findings/issue-2.md"],
    reviewNotes: "Same root cause from another surface.",
    rawMetadata: {
      rootCauseFingerprint: "upgradehelper innerhtml trusted types bypass.",
      sourcePaths: ["src/upgrade-helper-legacy.ts"]
    }
  });
  const issue3 = store.createOrUpdateIssue({
    validRepositoryId: seeded.validId,
    scannedRepositoryId: seeded.scannedId,
    repoAuditRunId: repoAuditRun.id,
    originSurfaceId: null,
    fingerprint: "dedupe-3",
    title: "Trusted Types bypass via innerHTML sink in UpgradeHelper",
    summary: "Reworded duplicate title without a fingerprint.",
    evidenceExcerpt: "innerHTML = thirdValue",
    stage: "finding_primitive_validation",
    status: "open",
    confidence: "medium",
    suspectedIssueType: "cross-site scripting",
    cvssVector: null,
    cvssScore: 7.4,
    technicalStatus: "surface_reviewed",
    submissionPosture: "unknown",
    scopeConfidence: "unknown",
    primitiveConfirmed: false,
    exploitReproduced: false,
    evidencePaths: ["findings/issue-3.md"],
    reviewNotes: "Rephrased title.",
    rawMetadata: {
      sourcePaths: ["src/upgrade-helper-compat.ts"]
    }
  });

  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "repo_audit_run",
    entityId: repoAuditRun.id,
    stage: "repo_candidate_consolidation"
  });

  await runRepoAuditWorker(config, store, "dedupe-consolidation-test", {
    once: true,
    jobType: "repo_audit",
    entityType: "repo_audit_run",
    stages: ["repo_candidate_consolidation"]
  });

  const refreshed1 = store.getIssue(issue1.id);
  const refreshed2 = store.getIssue(issue2.id);
  const refreshed3 = store.getIssue(issue3.id);
  const validationJobs = store
    .listQueueJobs()
    .filter((job) => job.entityType === "possible_cvss_issue" && job.stage === "finding_primitive_validation" && job.status === "pending");

  assert.equal(refreshed1?.status, "open");
  assert.equal(refreshed2?.status, "duplicate");
  assert.equal(refreshed3?.status, "duplicate");
  assert.deepEqual(refreshed1?.rawMetadata.mergedIssueIds, [issue2.id, issue3.id]);
  assert.deepEqual(refreshed1?.rawMetadata.sourcePaths, [
    "src/upgrade-helper.ts",
    "src/upgrade-helper-legacy.ts",
    "src/upgrade-helper-compat.ts"
  ]);
  assert.deepEqual(refreshed1?.evidencePaths, ["findings/issue-1.md", "findings/issue-2.md", "findings/issue-3.md"]);
  assert.equal(refreshed2?.rawMetadata.duplicateOfIssueId, issue1.id);
  assert.equal(refreshed2?.rawMetadata.duplicateMatchKind, "exact");
  assert.equal(refreshed3?.rawMetadata.duplicateOfIssueId, issue1.id);
  assert.equal(refreshed3?.rawMetadata.duplicateMatchKind, "fuzzy");
  assert.deepEqual(validationJobs.map((job) => job.entityId), [issue1.id]);

  store.close();
});

test("repo candidate consolidation filters non-bounty supply-chain hygiene without enqueuing validation", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/supply-chain-noise");
  const seeded = seedValidRepository(store, 4411, "acme/supply-chain-noise", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/supply-chain-noise",
    defaultBranch: "main",
    commitSha: "abc123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T08:05:00.000Z",
    lastError: null
  });
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: "library",
    threatModel: "supply-chain",
    technicalStatus: "surfaces_planned",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__supply-chain-noise"),
    inventorySummary: collectRepoInventory(checkoutPath)
  });
  const issue = store.createOrUpdateIssue({
    validRepositoryId: seeded.validId,
    scannedRepositoryId: seeded.scannedId,
    repoAuditRunId: repoAuditRun.id,
    originSurfaceId: null,
    fingerprint: "supply-chain-noise",
    title: "Unpinned dependencies and missing SBOM in release workflow",
    summary: "The package.json uses loose version ranges and the release workflow has no SBOM generation.",
    evidenceExcerpt: "dependencies: ^1.0.0, workflow release.yml",
    stage: "finding_primitive_validation",
    status: "open",
    confidence: "medium",
    suspectedIssueType: "supply chain",
    cvssVector: null,
    cvssScore: null,
    technicalStatus: "surface_reviewed",
    submissionPosture: "unknown",
    scopeConfidence: "unknown",
    primitiveConfirmed: false,
    exploitReproduced: false,
    evidencePaths: [],
    reviewNotes: "Generic CI hardening issue.",
    rawMetadata: {
      sourcePaths: ["package.json", ".github/workflows/release.yml"]
    }
  });

  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "repo_audit_run",
    entityId: repoAuditRun.id,
    stage: "repo_candidate_consolidation"
  });

  await runRepoAuditWorker(config, store, "supply-chain-consolidation-test", {
    once: true,
    jobType: "repo_audit",
    entityType: "repo_audit_run",
    stages: ["repo_candidate_consolidation"]
  });

  const refreshedIssue = store.getIssue(issue.id);
  const validationJobs = store
    .listQueueJobs()
    .filter((job) => job.entityType === "possible_cvss_issue" && job.stage === "finding_primitive_validation" && job.status === "pending");
  const refreshedRun = store.getRepoAuditRun(repoAuditRun.id);

  assert.equal(refreshedIssue?.stage, "rejected");
  assert.equal(refreshedIssue?.technicalStatus, "filtered_non_bounty_supply_chain");
  assert.equal(refreshedIssue?.rawMetadata.filterCategory, "non_bounty_supply_chain");
  assert.equal(validationJobs.length, 0);
  assert.equal(refreshedRun?.technicalStatus, "no_candidates");

  store.close();
});

test("repo candidate consolidation keeps exploitable supply-chain findings in the validation pipeline", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/supply-chain-real");
  const seeded = seedValidRepository(store, 4412, "acme/supply-chain-real", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/supply-chain-real",
    defaultBranch: "main",
    commitSha: "abc123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T08:10:00.000Z",
    lastError: null
  });
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: "library",
    threatModel: "supply-chain",
    technicalStatus: "surfaces_planned",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__supply-chain-real"),
    inventorySummary: collectRepoInventory(checkoutPath)
  });
  const issue = store.createOrUpdateIssue({
    validRepositoryId: seeded.validId,
    scannedRepositoryId: seeded.scannedId,
    repoAuditRunId: repoAuditRun.id,
    originSurfaceId: null,
    fingerprint: "supply-chain-real",
    title: "Dependency confusion via internal package resolution",
    summary: "The build can fetch attacker-controlled packages from the public registry because internal registry precedence is missing.",
    evidenceExcerpt: "registry precedence falls back to the public registry",
    stage: "finding_primitive_validation",
    status: "open",
    confidence: "high",
    suspectedIssueType: "supply chain",
    cvssVector: null,
    cvssScore: 7.8,
    technicalStatus: "surface_reviewed",
    submissionPosture: "unknown",
    scopeConfidence: "unknown",
    primitiveConfirmed: false,
    exploitReproduced: false,
    evidencePaths: [],
    reviewNotes: "Concrete attacker-controlled package resolution path.",
    rawMetadata: {
      sourcePaths: ["package.json", ".npmrc"]
    }
  });

  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "repo_audit_run",
    entityId: repoAuditRun.id,
    stage: "repo_candidate_consolidation"
  });

  await runRepoAuditWorker(config, store, "supply-chain-real-consolidation-test", {
    once: true,
    jobType: "repo_audit",
    entityType: "repo_audit_run",
    stages: ["repo_candidate_consolidation"]
  });

  const refreshedIssue = store.getIssue(issue.id);
  const validationJobs = store
    .listQueueJobs()
    .filter((job) => job.entityType === "possible_cvss_issue" && job.stage === "finding_primitive_validation" && job.status === "pending");

  assert.equal(refreshedIssue?.stage, "finding_primitive_validation");
  assert.equal(refreshedIssue?.status, "open");
  assert.equal(validationJobs.length, 1);
  assert.equal(validationJobs[0]?.entityId, issue.id);

  store.close();
});

test("repo surface plan prompt excludes supply-chain hygiene and local-only tooling", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createNoisyCheckout(path.dirname(dbPath), "acme/surface-plan-guidance");
  const seeded = seedValidRepository(store, 4413, "acme/surface-plan-guidance", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/surface-plan-guidance",
    defaultBranch: "main",
    commitSha: "ghi789",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T08:15:00.000Z",
    lastError: null
  });
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: null,
    threatModel: null,
    technicalStatus: "inventory_complete",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__surface-plan-guidance"),
    inventorySummary: collectRepoInventory(checkoutPath)
  });

  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "repo_audit_run",
    entityId: repoAuditRun.id,
    stage: "repo_surface_plan"
  });

  const originalFetch = globalThis.fetch;
  const seenBodies: Array<Record<string, unknown>> = [];
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
    seenBodies.push(body);
    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                repoClassification: "application-service",
                threatModel: "appsec",
                summary: "Minimal plan.",
                surfaces: []
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  }) as typeof fetch;

  try {
    await runRepoAuditWorker(config, store, "surface-plan-guidance-test", {
      once: true,
      jobType: "repo_audit",
      entityType: "repo_audit_run",
      stages: ["repo_surface_plan"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const userPrompt =
    ((seenBodies[0]?.messages as Array<{ role?: string; content?: string }> | undefined)?.find((entry) => entry.role === "user")
      ?.content ?? "");

  assert.match(userPrompt, /Do not create surfaces for supply-chain hygiene topics/);
  assert.match(userPrompt, /Only keep install\/update\/package surfaces when there is a concrete attacker-controlled boundary/);
  assert.match(userPrompt, /Do not create surfaces for developer-only CLI tools, build helpers, migration scripts, or code generators/);
  assert.match(userPrompt, /Each surface must use a unique surfaceKey/);
  assert.match(userPrompt, /higher values mean higher priority/);

  store.close();
});

test("repo surface plan dedupes duplicate surface keys after prioritizing surfaces", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";
  config.reviewCallArtifactDir = path.join(path.dirname(dbPath), "provider-calls");

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/surface-plan-dedupe");
  const seeded = seedValidRepository(store, 4414, "acme/surface-plan-dedupe", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/surface-plan-dedupe",
    defaultBranch: "main",
    commitSha: "dup123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T08:30:00.000Z",
    lastError: null
  });
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: null,
    threatModel: null,
    technicalStatus: "inventory_complete",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__surface-plan-dedupe"),
    inventorySummary: collectRepoInventory(checkoutPath)
  });

  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "repo_audit_run",
    entityId: repoAuditRun.id,
    stage: "repo_surface_plan"
  });

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(
      JSON.stringify({
        choices: [
          {
            finish_reason: "stop",
            message: {
              content: JSON.stringify({
                repoClassification: "application-service",
                threatModel: "Focus on auth and runtime boundaries.",
                summary: "Duplicate surface keys should collapse to the strongest unique plan.",
                surfaces: [
                  {
                    surfaceKey: "auth-session-flows",
                    surfaceTitle: "Lower-priority duplicate auth surface",
                    scopePaths: ["src/admin-routes.ts"],
                    hypothesis: "Duplicate that should be discarded.",
                    priority: 60
                  },
                  {
                    surfaceKey: "network-server-endpoints",
                    surfaceTitle: "HTTP controller surface",
                    scopePaths: ["src/template.ts"],
                    hypothesis: "Network-exposed handlers should be investigated first.",
                    priority: 95
                  },
                  {
                    surfaceKey: "auth-session-flows",
                    surfaceTitle: "Higher-priority auth surface",
                    scopePaths: ["src/auth.ts"],
                    hypothesis: "Keep the strongest auth/session surface for investigation.",
                    priority: 90
                  }
                ]
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    )) as typeof fetch;

  try {
    await runRepoAuditWorker(config, store, "surface-plan-dedupe-test", {
      once: true,
      jobType: "repo_audit",
      entityType: "repo_audit_run",
      stages: ["repo_surface_plan"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const surfaces = store.listAuditSurfacesForRun(repoAuditRun.id);
  const queuedInvestigationJobs = store
    .listQueueJobs(20, { entityType: "audit_surface", status: "pending" })
    .filter((entry) => entry.stage === "repo_surface_investigation");
  const planArtifact = JSON.parse(fs.readFileSync(path.join(repoAuditRun.artifactRoot, "surface-plan.json"), "utf8")) as {
    surfaces: Array<{ surfaceKey: string; priority: number; surfaceTitle: string }>;
  };

  assert.deepEqual(
    surfaces.map((surface) => ({ surfaceKey: surface.surfaceKey, scopePaths: surface.scopePaths })),
    [
      { surfaceKey: "network-server-endpoints", scopePaths: ["src/template.ts"] },
      { surfaceKey: "auth-session-flows", scopePaths: ["src/auth.ts"] }
    ]
  );
  assert.deepEqual(
    queuedInvestigationJobs.map((entry) => entry.priority),
    [95, 90]
  );
  assert.deepEqual(
    planArtifact.surfaces.map((surface) => ({ surfaceKey: surface.surfaceKey, priority: surface.priority, surfaceTitle: surface.surfaceTitle })),
    [
      { surfaceKey: "network-server-endpoints", priority: 95, surfaceTitle: "HTTP controller surface" },
      { surfaceKey: "auth-session-flows", priority: 90, surfaceTitle: "Higher-priority auth surface" }
    ]
  );

  store.close();
});

test("surface investigation prompt includes stricter guidance and drops low-confidence findings", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createNoisyCheckout(path.dirname(dbPath), "acme/surface-guidance");
  const seeded = seedValidRepository(store, 4402, "acme/surface-guidance", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/surface-guidance",
    defaultBranch: "main",
    commitSha: "abc123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T07:30:00.000Z",
    lastError: null
  });
  const inventory = collectRepoInventory(checkoutPath);
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: "application-service",
    threatModel: "secret exposure",
    technicalStatus: "surfaces_planned",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__surface-guidance"),
    inventorySummary: inventory
  });
  const surface = store.saveAuditSurface({
    repoAuditRunId: repoAuditRun.id,
    surfaceKey: "secrets-config",
    surfaceTitle: "Configuration & Secrets Exposure",
    scopePaths: ["examples/demo/.env", "security-audit-output/evidence/api-endpoint-secret.txt"],
    hypothesis: "Hardcoded example credentials may look active.",
    status: "pending",
    rawMetadata: {}
  });

  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "audit_surface",
    entityId: surface.id,
    stage: "repo_surface_investigation"
  });

  const originalFetch = globalThis.fetch;
  const seenBodies: Array<Record<string, unknown>> = [];
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
    seenBodies.push(body);
    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                summary: "Example credentials found in a non-production path.",
                findings: [
                  {
                    title: "Example credential placeholder",
                    summary: "The example .env contains a secret-like value that needs validation.",
                    evidenceExcerpt: "FLAGS_SECRET=example-token",
                    confidence: "low",
                    suspectedIssueType: "information-disclosure",
                    cvssVector: null,
                    cvssScore: null,
                    reviewNotes: "Only actionable if the credential is active or production-relevant.",
                    rootCauseFingerprint: "example-placeholder-credential"
                  }
                ]
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  }) as typeof fetch;

  try {
    await runRepoAuditWorker(config, store, "surface-guidance-test", {
      once: true,
      jobType: "repo_audit",
      entityType: "audit_surface",
      stages: ["repo_surface_investigation"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const userPrompt =
    ((seenBodies[0]?.messages as Array<{ role?: string; content?: string }> | undefined)?.find((entry) => entry.role === "user")
      ?.content ?? "");
  const issues = store.listIssues();
  const refreshedSurface = store.getAuditSurface(surface.id);

  assert.match(userPrompt, /Ignore local audit\/runtime artifacts and caches/);
  assert.match(userPrompt, /Only return findings where all of the following are true:/);
  assert.match(userPrompt, /If no findings meet this bar, return an empty findings array/);
  assert.match(userPrompt, /Do not flag placeholder or example credentials/);
  assert.match(userPrompt, /Do not report supply-chain hygiene findings/);
  assert.match(userPrompt, /Do not treat developer-only CLI tools, build helpers, migration scripts, or code generators as attack surfaces/);
  assert.match(userPrompt, /"exampleFixturePaths"/);
  assert.match(userPrompt, /examples\/demo\/\.env/);
  assert.equal(issues.length, 0);
  assert.deepEqual(refreshedSurface?.rawMetadata.droppedFindings, [
    {
      title: "Example credential placeholder",
      confidence: "low",
      reason: "below_min_confidence"
    }
  ]);

  store.close();
});

test("surface investigation caps findings to the strongest survivors and records dropped entries", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/surface-cap");
  const seeded = seedValidRepository(store, 4404, "acme/surface-cap", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/surface-cap",
    defaultBranch: "main",
    commitSha: "ghi789",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T07:40:00.000Z",
    lastError: null
  });
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: "application-service",
    threatModel: "authz",
    technicalStatus: "surfaces_planned",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__surface-cap"),
    inventorySummary: collectRepoInventory(checkoutPath)
  });
  const surface = store.saveAuditSurface({
    repoAuditRunId: repoAuditRun.id,
    surfaceKey: "auth-admin",
    surfaceTitle: "Auth and admin",
    scopePaths: ["src/auth.ts", "src/admin-routes.ts"],
    hypothesis: "Auth and admin flows may expose access-control weaknesses.",
    status: "pending",
    rawMetadata: {}
  });

  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "audit_surface",
    entityId: surface.id,
    stage: "repo_surface_investigation"
  });

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                summary: "Several auth candidates found.",
                findings: [
                  {
                    title: "High confidence auth bypass",
                    summary: "A direct admin route allows bypass.",
                    evidenceExcerpt: "src/admin-routes.ts",
                    confidence: "high",
                    suspectedIssueType: "access control",
                    cvssVector: null,
                    cvssScore: 8.3,
                    reviewNotes: "Strongest finding.",
                    rootCauseFingerprint: "auth-bypass"
                  },
                  {
                    title: "Second strong auth weakness",
                    summary: "A second auth path is risky.",
                    evidenceExcerpt: "src/auth.ts",
                    confidence: "high",
                    suspectedIssueType: "access control",
                    cvssVector: null,
                    cvssScore: 7.4,
                    reviewNotes: "Should survive the cap.",
                    rootCauseFingerprint: "auth-weakness"
                  },
                  {
                    title: "Medium confidence header issue",
                    summary: "Header handling may be bypassable.",
                    evidenceExcerpt: "src/auth.ts",
                    confidence: "medium",
                    suspectedIssueType: "access control",
                    cvssVector: null,
                    cvssScore: 6.8,
                    reviewNotes: "Third strongest.",
                    rootCauseFingerprint: "header-issue"
                  },
                  {
                    title: "Overflow candidate for cap",
                    summary: "Another candidate should be dropped by the surface cap.",
                    evidenceExcerpt: "src/auth.ts",
                    confidence: "medium",
                    suspectedIssueType: "access control",
                    cvssVector: null,
                    cvssScore: 5.2,
                    reviewNotes: "Should be dropped.",
                    rootCauseFingerprint: "cap-drop"
                  }
                ]
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    )) as typeof fetch;

  try {
    await runRepoAuditWorker(config, store, "surface-cap-test", {
      once: true,
      jobType: "repo_audit",
      entityType: "audit_surface",
      stages: ["repo_surface_investigation"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const issues = store.listIssues().sort((left, right) => left.title.localeCompare(right.title));
  const refreshedSurface = store.getAuditSurface(surface.id);

  assert.equal(issues.length, 3);
  assert.deepEqual(
    issues.map((entry) => entry.title),
    ["High confidence auth bypass", "Medium confidence header issue", "Second strong auth weakness"]
  );
  assert.deepEqual(refreshedSurface?.rawMetadata.droppedFindings, [
    {
      title: "Overflow candidate for cap",
      confidence: "medium",
      reason: "over_surface_cap"
    }
  ]);

  store.close();
});

test("repo surface plan retries once with a smaller bounded response after finish_reason length", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";
  config.reviewCallArtifactDir = path.join(path.dirname(dbPath), "provider-calls");

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/surface-plan-retry");
  fs.mkdirSync(path.join(checkoutPath, "src", "routes"), { recursive: true });
  for (let index = 0; index < 12; index += 1) {
    fs.writeFileSync(
      path.join(checkoutPath, "src", "routes", `admin-route-${index}.ts`),
      `export const route${index} = '/admin/${index}';\n`,
      "utf8"
    );
  }
  const seeded = seedValidRepository(store, 4405, "acme/surface-plan-retry", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/surface-plan-retry",
    defaultBranch: "main",
    commitSha: "retry123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T09:00:00.000Z",
    lastError: null
  });
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: null,
    threatModel: null,
    technicalStatus: "inventory_complete",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__surface-plan-retry"),
    inventorySummary: collectRepoInventory(checkoutPath)
  });
  const job = store.enqueueJob({
    jobType: "repo_audit",
    entityType: "repo_audit_run",
    entityId: repoAuditRun.id,
    stage: "repo_surface_plan"
  });

  const originalFetch = globalThis.fetch;
  const seenBodies: Array<Record<string, unknown>> = [];
  let callCount = 0;
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    callCount += 1;
    const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
    seenBodies.push(body);

    if (callCount === 1) {
      return new Response(
        JSON.stringify({
          choices: [
            {
              finish_reason: "length",
              message: {
                content:
                  '{"repoClassification":"application-service","threatModel":"Large plan","summary":"Truncated","surfaces":[{"surfaceKey":"auth","surfaceTitle":"Auth","scopePaths":["src/auth.ts"],"hypothesis":"'
              }
            }
          ]
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }

    return new Response(
      JSON.stringify({
        choices: [
          {
            finish_reason: "stop",
            message: {
              content: JSON.stringify({
                repoClassification: "application-service",
                threatModel: "Focused on auth and admin boundaries.",
                summary: "Compact retry succeeded.",
                surfaces: [
                  {
                    surfaceKey: "auth-session-flows",
                    surfaceTitle: "Authentication and session flows",
                    scopePaths: ["src/auth.ts"],
                    hypothesis: "Auth handling may expose a bypass.",
                    priority: 90
                  }
                ]
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  }) as typeof fetch;

  try {
    await runRepoAuditWorker(config, store, "surface-plan-retry-test", {
      once: true,
      jobType: "repo_audit",
      entityType: "repo_audit_run",
      stages: ["repo_surface_plan"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const artifactPath = path.join(config.reviewCallArtifactDir ?? "", `job-${job.id}.json`);
  const providerArtifact = JSON.parse(fs.readFileSync(artifactPath, "utf8")) as {
    attempts: Array<{ attemptMode: string; retryReason: string | null }>;
  };
  const prompts = seenBodies.map((body) =>
    ((body.messages as Array<{ role?: string; content?: string }> | undefined)?.find((entry) => entry.role === "user")?.content ??
      "")
  );

  assert.equal(seenBodies.length, 2);
  assert.ok(prompts[1]!.length < prompts[0]!.length);
  assert.equal(
    (
      seenBodies[0]?.response_format as {
        json_schema?: { schema?: { properties?: { surfaces?: { maxItems?: number; items?: { properties?: { scopePaths?: { maxItems?: number } } } } } } };
      } | undefined
    )?.json_schema?.schema?.properties?.surfaces?.maxItems,
    config.maxRepoSurfaceFanout
  );
  assert.equal(
    (
      seenBodies[0]?.response_format as {
        json_schema?: { schema?: { properties?: { surfaces?: { items?: { properties?: { scopePaths?: { maxItems?: number } } } } } } };
      } | undefined
    )?.json_schema?.schema?.properties?.surfaces?.items?.properties?.scopePaths?.maxItems,
    4
  );
  assert.deepEqual(
    providerArtifact.attempts.map((entry) => ({ attemptMode: entry.attemptMode, retryReason: entry.retryReason })),
    [
      { attemptMode: "normal", retryReason: "finish_reason_length" },
      { attemptMode: "compact_retry", retryReason: null }
    ]
  );
  assert.equal(store.getQueueJob(job.id)?.status, "done");

  store.close();
});

test("surface investigation retries once after length truncation and never sends raw PEM content", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";
  config.reviewCallArtifactDir = path.join(path.dirname(dbPath), "provider-calls");

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/surface-truncation-retry");
  fs.mkdirSync(path.join(checkoutPath, "config"), { recursive: true });
  fs.mkdirSync(path.join(checkoutPath, "src", "handlers"), { recursive: true });
  for (let index = 0; index < 2; index += 1) {
    fs.writeFileSync(
      path.join(checkoutPath, "src", "handlers", `tls-handler-${index}.ts`),
      `export function tlsHandler${index}() { return 'handler-${index}'; }\n`,
      "utf8"
    );
  }
  fs.writeFileSync(
    path.join(checkoutPath, "config", "server.pem"),
    [
      "-----BEGIN RSA PRIVATE KEY-----",
      "MIIG4gIBAAKCAYEAroOogvsj/fZDZY8XFdkl6dJmky0lRvnWMmpeH41Bla6U1qLZ",
      "-----END RSA PRIVATE KEY-----"
    ].join("\n"),
    "utf8"
  );

  const seeded = seedValidRepository(store, 4406, "acme/surface-truncation-retry", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/surface-truncation-retry",
    defaultBranch: "main",
    commitSha: "pem123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T09:05:00.000Z",
    lastError: null
  });
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: "application-service",
    threatModel: "TLS secret exposure",
    technicalStatus: "surfaces_planned",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__surface-truncation-retry"),
    inventorySummary: collectRepoInventory(checkoutPath)
  });
  const surface = store.saveAuditSurface({
    repoAuditRunId: repoAuditRun.id,
    surfaceKey: "tls-material",
    surfaceTitle: "TLS material",
    scopePaths: [
      "config/server.pem",
      "src/auth.ts",
      "src/admin-routes.ts",
      "src/template.ts",
      "src/handlers/tls-handler-0.ts",
      "src/handlers/tls-handler-1.ts"
    ],
    hypothesis: "Secret material may be committed in scope.",
    status: "pending",
    rawMetadata: {}
  });
  const job = store.enqueueJob({
    jobType: "repo_audit",
    entityType: "audit_surface",
    entityId: surface.id,
    stage: "repo_surface_investigation"
  });

  const originalFetch = globalThis.fetch;
  const seenBodies: Array<Record<string, unknown>> = [];
  let callCount = 0;
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    callCount += 1;
    const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
    seenBodies.push(body);

    if (callCount === 1) {
      return new Response(
        JSON.stringify({
          choices: [
            {
              finish_reason: "length",
              message: {
                content:
                  '{"summary":"Secret material found","findings":[{"title":"Hardcoded private key","summary":"The repository contains a private key.","evidenceExcerpt":"-----BEGIN RSA PRIVATE KEY-----\\nMIIG4gIBAAK'
              }
            }
          ]
        }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    }

    return new Response(
      JSON.stringify({
        choices: [
          {
            finish_reason: "stop",
            message: {
              content: JSON.stringify({
                summary: "No externally reachable finding from the scoped TLS material.",
                analysisNotes:
                  "Reviewed the PEM path plus adjacent handler files and auth/config code. The key material is present on disk, but the scoped code does not expose it to remote callers or load it from attacker-controlled input, so there is no externally reachable exploit path from this surface.",
                findings: []
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  }) as typeof fetch;

  try {
    await runRepoAuditWorker(config, store, "surface-truncation-retry-test", {
      once: true,
      jobType: "repo_audit",
      entityType: "audit_surface",
      stages: ["repo_surface_investigation"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const artifactPath = path.join(config.reviewCallArtifactDir ?? "", `job-${job.id}.json`);
  const providerArtifact = JSON.parse(fs.readFileSync(artifactPath, "utf8")) as {
    attempts: Array<{ attemptMode: string; retryReason: string | null }>;
  };
  const prompts = seenBodies.map((body) =>
    ((body.messages as Array<{ role?: string; content?: string }> | undefined)?.find((entry) => entry.role === "user")?.content ??
      "")
  );
  const issues = store.listIssues();

  assert.equal(seenBodies.length, 2);
  assert.match(prompts[0]!, /\[REDACTED secret material: PEM private key\]/);
  assert.doesNotMatch(prompts[0]!, /BEGIN RSA PRIVATE KEY/);
  assert.ok(prompts[1]!.length < prompts[0]!.length);
  assert.equal(
    (
      seenBodies[0]?.response_format as {
        json_schema?: { schema?: { properties?: { findings?: { maxItems?: number; items?: { properties?: { evidenceExcerpt?: { maxLength?: number } } } } } } };
      } | undefined
    )?.json_schema?.schema?.properties?.findings?.maxItems,
    config.maxSurfaceFindingsPerSurface
  );
  assert.equal(
    (
      seenBodies[0]?.response_format as {
        json_schema?: { schema?: { properties?: { findings?: { items?: { properties?: { evidenceExcerpt?: { maxLength?: number } } } } } } };
      } | undefined
    )?.json_schema?.schema?.properties?.findings?.items?.properties?.evidenceExcerpt?.maxLength,
    220
  );
  assert.deepEqual(
    providerArtifact.attempts.map((entry) => ({ attemptMode: entry.attemptMode, retryReason: entry.retryReason })),
    [
      { attemptMode: "normal", retryReason: "finish_reason_length" },
      { attemptMode: "compact_retry", retryReason: null }
    ]
  );
  assert.equal(issues.length, 0);
  assert.equal(store.getQueueJob(job.id)?.status, "done");

  store.close();
});

test("finding repro execution requires high-confidence LLM confirmation when runtime results are absent", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const fixture = seedReproExecutionFixture(store, dbPath, 4405, "acme/repro-high-confidence");

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                decision: "advance",
                confidence: "high",
                summary: "Static evidence is strong enough to advance.",
                evidence: ["The code path is direct and the sink is externally reachable."],
                exploitReproduced: true
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    )) as typeof fetch;

  try {
    await runRepoAuditWorker(config, store, "repro-high-confidence-test", {
      once: true,
      jobType: "finding_work",
      entityType: "possible_cvss_issue",
      stages: ["finding_repro_execute"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const refreshedIssue = store.getIssue(fixture.issue.id);
  const nextJob = store
    .listQueueJobs()
    .find((job) => job.entityId === fixture.issue.id && job.stage === "finding_scope_review" && job.status === "pending");

  assert.equal(refreshedIssue?.stage, "finding_scope_review");
  assert.equal(refreshedIssue?.technicalStatus, "repro_succeeded");
  assert.equal(refreshedIssue?.rawMetadata.reproEvidenceMode, "llm_only_high_confidence");
  assert.ok(nextJob);

  store.close();
});

test("finding repro execution keeps medium-confidence LLM-only findings at repro_planned", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const fixture = seedReproExecutionFixture(store, dbPath, 4406, "acme/repro-medium-confidence");

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                decision: "advance",
                confidence: "medium",
                summary: "The static evidence is suggestive but not conclusive.",
                evidence: ["No runtime execution output was available."],
                exploitReproduced: true
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    )) as typeof fetch;

  try {
    await runRepoAuditWorker(config, store, "repro-medium-confidence-test", {
      once: true,
      jobType: "finding_work",
      entityType: "possible_cvss_issue",
      stages: ["finding_repro_execute"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const refreshedIssue = store.getIssue(fixture.issue.id);
  const nextJob = store
    .listQueueJobs()
    .find((job) => job.entityId === fixture.issue.id && job.stage === "finding_scope_review" && job.status === "pending");

  assert.equal(refreshedIssue?.stage, "finding_repro_execute");
  assert.equal(refreshedIssue?.technicalStatus, "repro_planned");
  assert.match(refreshedIssue?.reviewNotes ?? "", /Automatic repro gate not satisfied/);
  assert.equal(nextJob, undefined);

  store.close();
});

test("finding repro execution still rejects when the provider returns reject without runtime evidence", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const fixture = seedReproExecutionFixture(store, dbPath, 4409, "acme/repro-reject");

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                decision: "reject",
                confidence: "high",
                summary: "The evidence is insufficient to reproduce the issue.",
                evidence: ["No concrete proof of exploitability was shown."],
                exploitReproduced: false
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    )) as typeof fetch;

  try {
    await runRepoAuditWorker(config, store, "repro-reject-test", {
      once: true,
      jobType: "finding_work",
      entityType: "possible_cvss_issue",
      stages: ["finding_repro_execute"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const refreshedIssue = store.getIssue(fixture.issue.id);

  assert.equal(refreshedIssue?.stage, "rejected");
  assert.equal(refreshedIssue?.technicalStatus, "rejected");

  store.close();
});

test("finding repro execution still advances when runtime commands succeed", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";
  config.runtimeExecutionEnabled = true;

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const fixture = seedReproExecutionFixture(store, dbPath, 4407, "acme/repro-runtime");
  store.updateIssue(fixture.issue.id, {
    rawMetadata: {
      ...fixture.issue.rawMetadata,
      reproPlan: {
        summary: "Read the source file for confirmation.",
        reproSteps: ["Inspect the relevant source file."],
        suggestedCommands: ["cat src/auth.ts"]
      }
    }
  });

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                decision: "advance",
                confidence: "medium",
                summary: "Runtime output confirms the code path.",
                evidence: ["The command completed successfully."],
                exploitReproduced: false
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    )) as typeof fetch;

  try {
    await runRepoAuditWorker(config, store, "repro-runtime-test", {
      once: true,
      jobType: "finding_work",
      entityType: "possible_cvss_issue",
      stages: ["finding_repro_execute"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const refreshedIssue = store.getIssue(fixture.issue.id);

  assert.equal(refreshedIssue?.stage, "finding_scope_review");
  assert.equal(refreshedIssue?.technicalStatus, "repro_succeeded");
  assert.equal(refreshedIssue?.rawMetadata.reproEvidenceMode, "runtime");
  assert.ok(Array.isArray(refreshedIssue?.rawMetadata.runtimeResults));

  store.close();
});

test("submission prep validates report consistency, writes validation artifact, and still advances", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createWorkspaceCheckout(path.dirname(dbPath), "acme/submission-validation");
  const seeded = seedValidRepository(store, 4408, "acme/submission-validation", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/submission-validation",
    defaultBranch: "main",
    commitSha: "sub123",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T09:10:00.000Z",
    lastError: null
  });
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: "monorepo",
    threatModel: "prototype pollution",
    technicalStatus: "scope_reviewed",
    submissionPosture: "likely_in_scope",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__submission-validation"),
    inventorySummary: collectRepoInventory(checkoutPath)
  });
  const issue = store.createOrUpdateIssue({
    validRepositoryId: seeded.validId,
    scannedRepositoryId: seeded.scannedId,
    repoAuditRunId: repoAuditRun.id,
    originSurfaceId: null,
    fingerprint: "submission-validation",
    title: "Prototype pollution via mergeProviderData",
    summary: "Attacker-controlled provider data reaches Object.assign without key filtering.",
    evidenceExcerpt: "packages/flags/src/merge-provider-data.ts",
    stage: "finding_submission_prep",
    status: "open",
    confidence: "high",
    suspectedIssueType: "prototype pollution",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:H/A:N",
    cvssScore: 5.3,
    technicalStatus: "scope_reviewed",
    submissionPosture: "likely_in_scope",
    scopeConfidence: "high",
    primitiveConfirmed: true,
    exploitReproduced: true,
    evidencePaths: [],
    reviewNotes: "Ready for submission prep.",
    rawMetadata: {
      sourcePaths: ["packages/flags/src/merge-provider-data.ts"],
      reproPlan: {
        summary: "Read the merge path and inspect the vulnerable file.",
        reproSteps: ["Open the flags package source file."],
        suggestedCommands: ["cat packages/flags/src/not-real.ts"]
      }
    }
  });

  store.enqueueJob({
    jobType: "finding_work",
    entityType: "possible_cvss_issue",
    entityId: issue.id,
    stage: "finding_submission_prep"
  });

  const originalFetch = globalThis.fetch;
  const seenBodies: Array<Record<string, unknown>> = [];
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
    seenBodies.push(body);
    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                summary: "Submission report drafted.",
                reportMarkdown: [
                  "# Prototype Pollution",
                  "",
                  "Severity: Critical",
                  "",
                  "Package: `vercel-flags-core`",
                  "",
                  "Location: `packages/vercel-flags-core/src/controller-fns.ts`",
                  "",
                  "Use `cat packages/flags/src/not-real.ts` to inspect the vulnerable code.",
                  ""
                ].join("\n")
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  }) as typeof fetch;

  try {
    await runRepoAuditWorker(config, store, "submission-validation-test", {
      once: true,
      jobType: "finding_work",
      entityType: "possible_cvss_issue",
      stages: ["finding_submission_prep"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const userPrompt =
    ((seenBodies[0]?.messages as Array<{ role?: string; content?: string }> | undefined)?.find((entry) => entry.role === "user")
      ?.content ?? "");
  const refreshedIssue = store.getIssue(issue.id);
  const validation = refreshedIssue?.rawMetadata.submissionReportValidation as Record<string, unknown> | undefined;
  const validationArtifactPath = typeof validation?.artifactPath === "string" ? validation.artifactPath : null;

  assert.match(userPrompt, /Cite only files, packages, and reproduction details that are present in the supplied evidence/);
  assert.match(userPrompt, /"sourcePaths"/);
  assert.match(userPrompt, /packages\/flags\/src\/merge-provider-data\.ts/);
  assert.match(userPrompt, /"reproPlan"/);
  assert.equal(refreshedIssue?.stage, "submit_ready");
  assert.ok(validation);
  assert.equal(validation?.hasWarnings, true);
  assert.match(refreshedIssue?.reviewNotes ?? "", /Submission report validation warnings:/);
  assert.ok(Array.isArray(validation?.issues));
  assert.match(JSON.stringify(validation?.issues ?? []), /source context|missing repository path|severity/i);
  assert.ok(validationArtifactPath);
  assert.ok(fs.existsSync(validationArtifactPath ?? ""));

  store.close();
});

test("finding validation prompt includes example-path backstop and sees source paths", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createNoisyCheckout(path.dirname(dbPath), "acme/finding-guidance");
  const seeded = seedValidRepository(store, 4403, "acme/finding-guidance", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/finding-guidance",
    defaultBranch: "main",
    commitSha: "def456",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T07:35:00.000Z",
    lastError: null
  });
  const inventory = collectRepoInventory(checkoutPath);
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: "application-service",
    threatModel: "secret exposure",
    technicalStatus: "candidates_ready:1",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__finding-guidance"),
    inventorySummary: inventory
  });
  const issue = store.createOrUpdateIssue({
    validRepositoryId: seeded.validId,
    scannedRepositoryId: seeded.scannedId,
    repoAuditRunId: repoAuditRun.id,
    originSurfaceId: null,
    fingerprint: "example-only-finding",
    title: "Hardcoded secret in example file",
    summary: "An example .env file contains a secret-like value.",
    evidenceExcerpt: "FLAGS_SECRET=example-token",
    stage: "finding_primitive_validation",
    status: "open",
    confidence: "high",
    suspectedIssueType: "information-disclosure",
    cvssVector: null,
    cvssScore: null,
    technicalStatus: "surface_reviewed",
    submissionPosture: "unknown",
    scopeConfidence: "unknown",
    primitiveConfirmed: false,
    exploitReproduced: false,
    evidencePaths: [],
    reviewNotes: "The finding only points to example/demo/.env.",
    rawMetadata: {
      sourcePaths: ["examples/demo/.env"]
    }
  });

  store.enqueueJob({
    jobType: "finding_work",
    entityType: "possible_cvss_issue",
    entityId: issue.id,
    stage: "finding_primitive_validation"
  });

  const originalFetch = globalThis.fetch;
  const seenBodies: Array<Record<string, unknown>> = [];
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
    seenBodies.push(body);
    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                decision: "reject",
                confidence: "high",
                summary: "The evidence only shows a non-production example credential.",
                evidence: ["sourcePaths: examples/demo/.env"],
                suspectedIssueType: null,
                cvssVector: null,
                cvssScore: null,
                primitiveConfirmed: false
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  }) as typeof fetch;

  try {
    await runRepoAuditWorker(config, store, "finding-guidance-test", {
      once: true,
      jobType: "finding_work",
      entityType: "possible_cvss_issue",
      stages: ["finding_primitive_validation"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const userPrompt =
    ((seenBodies[0]?.messages as Array<{ role?: string; content?: string }> | undefined)?.find((entry) => entry.role === "user")
      ?.content ?? "");
  const refreshedIssue = store.getIssue(issue.id);

  assert.match(userPrompt, /Reject candidates that rely only on local audit artifacts or non-production example, test, fixture, or KAT material\./);
  assert.match(userPrompt, /Reject findings about developer-only CLI tools, build helpers, migration scripts, or code generators/);
  assert.match(userPrompt, /Reject supply-chain hygiene findings such as unpinned dependencies, missing SBOMs, outdated CI actions/);
  assert.match(userPrompt, /"sourcePaths"/);
  assert.match(userPrompt, /examples\/demo\/\.env/);
  assert.equal(refreshedIssue?.stage, "rejected");

  store.close();
});

test("finding validation backstop rejects local-operator tooling without calling the provider", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const checkoutPath = createLocalCheckout(path.dirname(dbPath), "acme/local-tool");
  const seeded = seedValidRepository(store, 4414, "acme/local-tool", checkoutPath);
  const checkout = store.saveRepositoryCheckout({
    validRepositoryId: seeded.validId,
    clonePath: checkoutPath,
    remoteUrl: "https://github.com/acme/local-tool",
    defaultBranch: "main",
    commitSha: "jkl012",
    checkoutStatus: "ready",
    runtimeCapabilities: {},
    sourceType: "existing_local_path",
    lastFetchedAt: "2026-03-29T08:20:00.000Z",
    lastError: null
  });
  const repoAuditRun = store.saveRepoAuditRun({
    validRepositoryId: seeded.validId,
    repositoryCheckoutId: checkout.id,
    runStatus: "active",
    repoClassification: "sdk",
    threatModel: "developer tooling",
    technicalStatus: "candidates_ready:1",
    submissionPosture: "unknown",
    blockedReason: null,
    artifactRoot: path.join(path.dirname(dbPath), "repo-audits", "acme__local-tool"),
    inventorySummary: collectRepoInventory(checkoutPath)
  });
  const issue = store.createOrUpdateIssue({
    validRepositoryId: seeded.validId,
    scannedRepositoryId: seeded.scannedId,
    repoAuditRunId: repoAuditRun.id,
    originSurfaceId: null,
    fingerprint: "local-tooling",
    title: "apxs local code execution via system()",
    summary: "The apxs developer tool executes local commands when the operator passes malicious arguments.",
    evidenceExcerpt: "argv -> system()",
    stage: "finding_primitive_validation",
    status: "open",
    confidence: "high",
    suspectedIssueType: "command injection",
    cvssVector: null,
    cvssScore: 7.5,
    technicalStatus: "surface_reviewed",
    submissionPosture: "unknown",
    scopeConfidence: "unknown",
    primitiveConfirmed: false,
    exploitReproduced: false,
    evidencePaths: [],
    reviewNotes: "Requires a developer to run apxs with malicious CLI arguments.",
    rawMetadata: {
      sourcePaths: ["support/apxs.in"]
    }
  });

  store.enqueueJob({
    jobType: "finding_work",
    entityType: "possible_cvss_issue",
    entityId: issue.id,
    stage: "finding_primitive_validation"
  });

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () => {
    throw new Error("validateFinding should not call the provider for clear local-operator tooling noise.");
  }) as typeof fetch;

  try {
    await runRepoAuditWorker(config, store, "local-tooling-validation-test", {
      once: true,
      jobType: "finding_work",
      entityType: "possible_cvss_issue",
      stages: ["finding_primitive_validation"]
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const refreshedIssue = store.getIssue(issue.id);
  assert.equal(refreshedIssue?.stage, "rejected");
  assert.equal(refreshedIssue?.technicalStatus, "filtered_local_operator_tooling");
  assert.equal(refreshedIssue?.rawMetadata.filterCategory, "local_operator_tooling");

  store.close();
});

test("repo audit flow loop completes one targeted repo without touching other pending repos", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const rootDir = path.dirname(dbPath);
  const target = seedValidRepository(store, 9001, "acme/target", createLocalCheckout(rootDir, "acme/target"));
  const untouched = seedValidRepository(store, 9002, "acme/untouched", createLocalCheckout(rootDir, "acme/untouched"));

  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "valid_repository",
    entityId: target.validId,
    stage: "repo_checkout"
  });
  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "valid_repository",
    entityId: untouched.validId,
    stage: "repo_checkout"
  });
  const legacyJob = store.enqueueJob({
    jobType: "issue_work",
    entityType: "valid_repository",
    entityId: target.validId,
    stage: "issue_discovery"
  });
  store.moveJobToDeadLetter(legacyJob.id, "legacy flow noise", null);

  const logDir = path.join(rootDir, "flow-targeted-logs");
  await runRepoAuditFlowLoop(config, store, "flow-targeted", {
    validRepositoryId: target.validId,
    logDir
  });

  const targetRun = store.getRepoAuditRunByValidRepositoryId(target.validId);
  const untouchedRun = store.getRepoAuditRunByValidRepositoryId(untouched.validId);
  const untouchedJobs = store.listQueueJobsForRootValidRepositoryId(untouched.validId);
  const repoLogLines = fs
    .readFileSync(path.join(logDir, "repos.jsonl"), "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as { validRepositoryId: number; state: string });

  assert.equal(targetRun?.runStatus, "completed");
  assert.equal(untouchedRun, null);
  assert.ok(untouchedJobs.some((job) => job.stage === "repo_checkout" && job.status === "pending"));
  assert.ok(untouchedJobs.every((job) => job.rootValidRepositoryId === untouched.validId));
  assert.deepEqual(repoLogLines.map((entry) => entry.validRepositoryId), [target.validId]);

  store.close();
});

test("openai-compatible validation captures raw artifacts and parses wrapped JSON", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";
  config.reviewCallArtifactDir = path.join(path.dirname(dbPath), "provider-calls");

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 9111,
    fullName: "umbrella/wrapped-json",
    ownerLogin: "umbrella",
    ownerType: "Organization",
    repoName: "wrapped-json",
    htmlUrl: "https://github.com/umbrella/wrapped-json",
    stars: 420,
    pushedAt: "2024-01-10T00:00:00.000Z",
    updatedAt: "2024-01-10T00:00:00.000Z",
    securityFilePath: ".github/SECURITY.md",
    securityText: "Report vulnerabilities via HackerOne or security@umbrella.test",
    linkedPolicyUrl: "https://hackerone.com/umbrella",
    linkedPolicyText: "Umbrella offers bug bounty rewards for valid findings.",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "candidate_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  store.enqueueJob({
    jobType: "repository_validation",
    entityType: "scanned_repository",
    entityId: scanned.id,
    stage: "repo_validation"
  });

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: [
                "Validation result:",
                "```json",
                JSON.stringify({
                  decision: "accept",
                  confidence: "high",
                  programName: "Umbrella",
                  programUrl: "https://hackerone.com/umbrella",
                  reportingUrl: "https://hackerone.com/umbrella",
                  contact: "security@umbrella.test",
                  rewards: ["cash"],
                  programType: "bounty",
                  scopeSummary: "umbrella/wrapped-json",
                  evidenceExcerpt: "HackerOne program with rewards.",
                  notes: "Clear bug bounty program."
                }),
                "```",
                "done"
              ].join("\n")
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    )) as typeof fetch;

  try {
    await runValidationWorker(config, store, "validate-openai-artifact-test", { once: true });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const llmRun = store.listRecentLlmRuns(1)[0];
  const artifactPath = String(llmRun?.resultJson?.rawArtifactRef ?? "");
  assert.equal(store.listValidRepositories().length, 1);
  assert.ok(artifactPath.endsWith(".json"));
  assert.ok(fs.existsSync(artifactPath));

  const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf8")) as {
    attempts: Array<{
      usedResponseFormat: boolean;
      requestBody: { response_format?: { type?: string; json_schema?: { name?: string } } };
    }>;
    parsedContent: Record<string, unknown>;
  };
  assert.equal(artifact.attempts.length, 1);
  assert.equal(artifact.attempts[0]?.usedResponseFormat, true);
  assert.equal(artifact.attempts[0]?.requestBody.response_format?.type, "json_schema");
  assert.equal(artifact.attempts[0]?.requestBody.response_format?.json_schema?.name, "repository_validation");
  assert.equal(artifact.parsedContent.decision, "accept");

  store.close();
});

test("openai-compatible validation times out stalled provider calls", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";
  config.reviewRequestTimeoutMs = 5;
  config.reviewCallArtifactDir = path.join(path.dirname(dbPath), "provider-calls");

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 9112,
    fullName: "umbrella/stalled-provider",
    ownerLogin: "umbrella",
    ownerType: "Organization",
    repoName: "stalled-provider",
    htmlUrl: "https://github.com/umbrella/stalled-provider",
    stars: 420,
    pushedAt: "2024-01-10T00:00:00.000Z",
    updatedAt: "2024-01-10T00:00:00.000Z",
    securityFilePath: ".github/SECURITY.md",
    securityText: "Report vulnerabilities via HackerOne or security@umbrella.test",
    linkedPolicyUrl: "https://hackerone.com/umbrella",
    linkedPolicyText: "Umbrella offers bug bounty rewards for valid findings.",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "candidate_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  const job = store.enqueueJob({
    jobType: "repository_validation",
    entityType: "scanned_repository",
    entityId: scanned.id,
    stage: "repo_validation"
  });

  const originalFetch = globalThis.fetch;
  const stalledFetch: typeof fetch = (_url: string | URL | Request, init?: RequestInit) =>
    new Promise((_resolve, reject) => {
      const signal = init?.signal;
      if (signal?.aborted) {
        reject(signal.reason ?? new DOMException("Aborted", "AbortError"));
        return;
      }
      signal?.addEventListener(
        "abort",
        () => reject(signal.reason ?? new DOMException("Aborted", "AbortError")),
        { once: true }
      );
    });
  globalThis.fetch = stalledFetch;

  try {
    await runValidationWorker(config, store, "validate-openai-timeout-test", { once: true });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const refreshedJob = store.getQueueJob(job.id);
  const llmRun = store.listRecentLlmRuns(1)[0];
  const artifactPath = path.join(config.reviewCallArtifactDir ?? "", `job-${job.id}.json`);
  const providerArtifact = JSON.parse(
    fs.readFileSync(artifactPath, "utf8")
  ) as { parseError: string | null };

  assert.equal(store.listValidRepositories().length, 0);
  assert.equal(refreshedJob?.status, "pending");
  assert.equal(refreshedJob?.lastError, "Review provider request timed out after 5ms.");
  assert.equal(llmRun?.errorText, "Review provider request timed out after 5ms.");
  assert.ok(fs.existsSync(artifactPath));
  assert.equal(providerArtifact.parseError, "Review provider request timed out after 5ms.");

  store.close();
});

test("openai-compatible validation sends the repository schema in a single request", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";
  config.reviewMaxCompletionTokens = 512;

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 9113,
    fullName: "umbrella/truncated-provider",
    ownerLogin: "umbrella",
    ownerType: "Organization",
    repoName: "truncated-provider",
    htmlUrl: "https://github.com/umbrella/truncated-provider",
    stars: 420,
    pushedAt: "2024-01-10T00:00:00.000Z",
    updatedAt: "2024-01-10T00:00:00.000Z",
    securityFilePath: ".github/SECURITY.md",
    securityText: "Report vulnerabilities via HackerOne or security@umbrella.test",
    linkedPolicyUrl: "https://hackerone.com/umbrella",
    linkedPolicyText: "Umbrella offers bug bounty rewards for valid findings.",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "candidate_program",
    validationReason: null,
    lastScanWindowId: 1
  });

  store.enqueueJob({
    jobType: "repository_validation",
    entityType: "scanned_repository",
    entityId: scanned.id,
    stage: "repo_validation"
  });

  const originalFetch = globalThis.fetch;
  const seenBodies: Array<Record<string, unknown>> = [];
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as Record<string, unknown>;
    seenBodies.push(body);

    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify({
                decision: "accept",
                confidence: "high",
                programName: "Umbrella",
                programUrl: "https://hackerone.com/umbrella",
                reportingUrl: "https://hackerone.com/umbrella",
                contact: "security@umbrella.test",
                rewards: ["cash"],
                programType: "bounty",
                scopeSummary: "umbrella/truncated-provider",
                evidenceExcerpt: "HackerOne program with rewards.",
                notes: "Recovered from truncated JSON."
              })
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  }) as typeof fetch;

  try {
    await runValidationWorker(config, store, "validate-openai-truncation-test", { once: true });
  } finally {
    globalThis.fetch = originalFetch;
  }

  assert.equal(seenBodies.length, 1);
  assert.equal(seenBodies[0]?.max_tokens, 512);
  assert.equal((seenBodies[0]?.response_format as { type?: string } | undefined)?.type, "json_schema");
  assert.equal(
    (
      seenBodies[0]?.response_format as {
        json_schema?: { name?: string; schema?: { required?: string[] } };
      } | undefined
    )?.json_schema?.name,
    "repository_validation"
  );
  assert.deepEqual(
    (
      seenBodies[0]?.response_format as {
        json_schema?: { name?: string; schema?: { required?: string[] } };
      } | undefined
    )?.json_schema?.schema?.required,
    [
      "decision",
      "confidence",
      "programName",
      "programUrl",
      "reportingUrl",
      "contact",
      "rewards",
      "programType",
      "scopeSummary",
      "evidenceExcerpt",
      "notes"
    ]
  );
  assert.equal(store.listValidRepositories().length, 1);
  assert.equal(store.listValidRepositories()[0]?.fullName, "umbrella/truncated-provider");

  store.close();
});

test("provider coercers normalize LM Studio enum casing and separators", () => {
  const review = coerceReviewPayload({
    decision: "Advance",
    confidence: "High",
    summary: "Looks actionable.",
    evidence: ["Strong signal."]
  });
  const discovery = coerceIssueDiscoveryPayload({
    decision: "Candidate Issues",
    summary: "Initial pass found one candidate.",
    issues: [
      {
        title: "Prototype pollution candidate",
        summary: "mergeProviderData may accept __proto__ keys.",
        confidence: "Medium"
      }
    ]
  });
  const surface = coerceSurfaceInvestigationPayload({
    summary: "One concrete candidate.",
    findings: [
      {
        title: "Prototype pollution via merge",
        summary: "Provider data merge accepts __proto__ keys.",
        confidence: "High"
      }
    ]
  });
  const scope = coerceFindingScopeReviewPayload({
    decision: "Advance",
    confidence: "High",
    summary: "Repo appears in scope.",
    submissionPosture: "Likely In Scope",
    scopeConfidence: "Medium"
  });

  assert.equal(review.decision, "advance");
  assert.equal(review.confidence, "high");
  assert.equal(discovery.decision, "candidate_issues");
  assert.equal(discovery.issues[0]?.confidence, "medium");
  assert.equal(surface.findings[0]?.confidence, "high");
  assert.equal(scope.submissionPosture, "likely_in_scope");
  assert.equal(scope.scopeConfidence, "medium");
});

test("repo audit flow waits instead of blocking when work exists but nothing is claimable yet", () => {
  assert.equal(shouldWaitForActiveRepoAuditJobs({ outcome: "idle" }, { state: "active" }), true);
  assert.equal(shouldWaitForActiveRepoAuditJobs({ outcome: "completed" }, { state: "active" }), false);
  assert.equal(shouldWaitForActiveRepoAuditJobs({ outcome: "idle" }, { state: "blocked" }), false);
});

test("repo audit flow loop quarantines a blocked repo and continues in queue order", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  config.reviewProvider = "openai_compatible";
  config.reviewModel = "qwen/qwen3.5-9b";
  config.reviewBaseUrl = "http://127.0.0.1:1234/v1";

  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const rootDir = path.dirname(dbPath);
  const blocked = seedValidRepository(store, 9201, "alpha/blocked", createLocalCheckout(rootDir, "alpha/blocked"));
  const complete = seedValidRepository(store, 9202, "beta/complete", createLocalCheckout(rootDir, "beta/complete"));

  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "valid_repository",
    entityId: blocked.validId,
    stage: "repo_checkout"
  });
  store.enqueueJob({
    jobType: "repo_audit",
    entityType: "valid_repository",
    entityId: complete.validId,
    stage: "repo_checkout"
  });

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as {
      messages?: Array<{ content?: string }>;
    };
    const systemPrompt = String(body.messages?.[0]?.content ?? "");
    const userPrompt = String(body.messages?.[1]?.content ?? "");
    const isBlockedRepo = userPrompt.includes("\"fullName\": \"alpha/blocked\"");

    let payload: Record<string, unknown>;
    if (systemPrompt.includes("creating a repo audit plan")) {
      payload = {
        repoClassification: "application-service",
        threatModel: "Review auth and admin paths.",
        summary: "One surface planned.",
        surfaces: [
          {
            surfaceKey: "auth-admin",
            surfaceTitle: "Auth and admin",
            scopePaths: ["src/auth.ts", "src/admin-routes.ts"],
            hypothesis: "Auth and admin routes may expose access-control weaknesses.",
            priority: 90
          }
        ]
      };
    } else if (systemPrompt.includes("investigating one attack surface")) {
      payload = {
        summary: "One candidate finding.",
        findings: [
          {
            title: "Candidate auth weakness",
            summary: "Potential auth weakness requires validation.",
            evidenceExcerpt: "auth.ts and admin-routes.ts are in scope.",
            confidence: "medium",
            suspectedIssueType: "authz-weakness",
            cvssVector: null,
            cvssScore: null,
            reviewNotes: "Validate primitive first.",
            rootCauseFingerprint: isBlockedRepo ? "blocked-root" : "complete-root"
          }
        ]
      };
    } else if (systemPrompt.includes("validating one candidate vulnerability")) {
      payload = {
        decision: "advance",
        confidence: "medium",
        summary: "Primitive confirmed.",
        evidence: ["Primitive looks concrete."],
        suspectedIssueType: "authz-weakness",
        cvssVector: null,
        cvssScore: 6.5,
        primitiveConfirmed: true
      };
    } else if (systemPrompt.includes("creating a minimal reproduction plan")) {
      payload = {
        summary: "Minimal repro plan ready.",
        reproSteps: ["Call the admin route.", "Observe weak access control."],
        suggestedCommands: []
      };
    } else if (systemPrompt.includes("reviewing reproduction evidence")) {
      payload = {
        decision: "advance",
        confidence: "high",
        summary: "Reproduction accepted.",
        evidence: ["Static evidence accepted for the test."],
        exploitReproduced: true
      };
    } else if (systemPrompt.includes("deciding whether a reproduced finding is likely in scope")) {
      payload = isBlockedRepo
        ? {
            decision: "advance",
            confidence: "medium",
            summary: "Manual scope review required.",
            evidence: ["Program policy needs manual confirmation."],
            submissionPosture: "manual_scope_review",
            scopeConfidence: "low"
          }
        : {
            decision: "advance",
            confidence: "high",
            summary: "Finding is likely in scope.",
            evidence: ["Program policy is compatible with submission."],
            submissionPosture: "likely_in_scope",
            scopeConfidence: "high"
          };
    } else if (systemPrompt.includes("preparing an operator-facing bug bounty report draft")) {
      payload = {
        summary: "Submission draft prepared.",
        reportMarkdown: "# Draft\n\nDetails."
      };
    } else {
      throw new Error(`Unexpected system prompt: ${systemPrompt}`);
    }

    return new Response(
      JSON.stringify({
        choices: [
          {
            message: {
              content: JSON.stringify(payload)
            }
          }
        ]
      }),
      { status: 200, headers: { "content-type": "application/json" } }
    );
  }) as typeof fetch;

  const logDir = path.join(rootDir, "flow-queue-order-logs");
  try {
    await runRepoAuditFlowLoop(config, store, "flow-until-empty", {
      untilEmpty: true,
      logDir
    });
  } finally {
    globalThis.fetch = originalFetch;
  }

  const blockedRun = store.getRepoAuditRunByValidRepositoryId(blocked.validId);
  const completeRun = store.getRepoAuditRunByValidRepositoryId(complete.validId);
  const reposLog = fs
    .readFileSync(path.join(logDir, "repos.jsonl"), "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as { validRepositoryId: number; state: string });
  const stepsLog = fs
    .readFileSync(path.join(logDir, "steps.jsonl"), "utf8")
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as { validRepositoryId: number });
  const firstCompleteStepIndex = stepsLog.findIndex((entry) => entry.validRepositoryId === complete.validId);
  const quarantined = JSON.parse(fs.readFileSync(path.join(logDir, "quarantined-repos.json"), "utf8")) as Array<{
    validRepositoryId: number;
  }>;

  assert.equal(blockedRun?.runStatus, "blocked");
  assert.match(blockedRun?.blockedReason ?? "", /Manual scope review required/);
  assert.equal(completeRun?.runStatus, "completed");
  assert.deepEqual(
    reposLog.map((entry) => [entry.validRepositoryId, entry.state]),
    [
      [blocked.validId, "blocked"],
      [complete.validId, "completed"]
    ]
  );
  assert.ok(firstCompleteStepIndex > 0);
  assert.ok(stepsLog.slice(firstCompleteStepIndex).every((entry) => entry.validRepositoryId === complete.validId));
  assert.deepEqual(quarantined.map((entry) => entry.validRepositoryId), [blocked.validId]);

  store.close();
});
