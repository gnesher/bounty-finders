import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, type ChildProcess } from "node:child_process";
import test from "node:test";
import assert from "node:assert/strict";

import type { AppConfig } from "../src/types.ts";
import { AppStore } from "../src/store.ts";
import { RuntimeController } from "../src/runtime-controller.ts";
import { buildDashboardSnapshot, renderOverviewContent, renderOverviewPage, renderQueue, startWebServer } from "../src/web.ts";

function createTempDbPath(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "new-bug-bounty-web-"));
  return path.join(dir, "state.db");
}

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

class TestRuntimeController extends RuntimeController {
  protected override spawnScannerProcess(logFd: number): ChildProcess {
    return spawn(
      process.execPath,
      ["-e", "setInterval(() => {}, 1000);"],
      {
        cwd: this.workspaceRoot,
        env: process.env,
        detached: true,
        stdio: ["ignore", logFd, logFd]
      }
    );
  }
}

async function waitFor(assertion: () => void, timeoutMs = 2_000): Promise<void> {
  const startedAt = Date.now();
  for (;;) {
    try {
      assertion();
      return;
    } catch (error) {
      if (Date.now() - startedAt >= timeoutMs) {
        throw error;
      }
      await new Promise((resolve) => setTimeout(resolve, 25));
    }
  }
}

test("dashboard snapshot and live overview render operational data", () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 9001,
    fullName: "acme/live-dashboard",
    ownerLogin: "acme",
    ownerType: "Organization",
    repoName: "live-dashboard",
    htmlUrl: "https://github.com/acme/live-dashboard",
    stars: 250,
    pushedAt: "2026-03-28T10:00:00.000Z",
    updatedAt: "2026-03-28T10:00:00.000Z",
    securityFilePath: ".github/SECURITY.md",
    securityText: "Bug bounty via HackerOne",
    linkedPolicyUrl: "https://hackerone.com/acme",
    linkedPolicyText: "Valid reports are rewarded",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "candidate_program",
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
    scopeSummary: "acme/live-dashboard",
    evidenceExcerpt: "Valid reports are rewarded",
    rawMetadata: {}
  });

  const issue = store.createOrUpdateIssue({
    validRepositoryId: valid.id,
    scannedRepositoryId: scanned.id,
    fingerprint: "dashboard-issue",
    title: "Potential dashboard issue",
    summary: "Needs triage",
    evidenceExcerpt: "Evidence",
    stage: "triage",
    status: "open",
    confidence: "medium"
  });

  store.createOrUpdateIssue({
    validRepositoryId: valid.id,
    scannedRepositoryId: scanned.id,
    fingerprint: "dashboard-submit-ready",
    title: "Ready to submit issue",
    summary: "Submission package prepared.",
    evidenceExcerpt: "Evidence",
    stage: "submit_ready",
    status: "open",
    confidence: "high",
    technicalStatus: "submission_ready",
    submissionPosture: "likely_in_scope"
  });

  const job = store.enqueueJob({
    jobType: "issue_work",
    entityType: "possible_cvss_issue",
    entityId: issue.id,
    stage: "triage",
    priority: 50
  });
  store.recordWorkerHeartbeat("scan-pid-123", "scan", 1, ["github_scan"]);
  store.recordWorkerHeartbeat("codex-pid-456", "codex", job.id, ["triage"]);
  store.recordLlmRun({
    queueJobId: job.id,
    issueId: issue.id,
    provider: "codex_cli",
    model: "gpt-5.4",
    executorType: "agent",
    promptText: "test",
    resultJson: { decision: "advance" },
    errorText: null
  });

  const runtime = new RuntimeController(config, store, path.dirname(dbPath));
  const snapshot = buildDashboardSnapshot(store, runtime);

  assert.equal(snapshot.scanner.status, "external");
  assert.ok(snapshot.recentQueueEvents.length > 0);
  assert.ok(snapshot.recentLlmRuns.length > 0);
  assert.ok(snapshot.queueBreakdown.length > 0);

  const content = renderOverviewContent(snapshot);
  assert.match(content, /Queue Lanes/);
  assert.match(content, /Recent Queue Activity/);
  assert.match(content, /Recent LLM Runs/);
  assert.match(content, /Ready to Submit/);
  assert.match(content, /Ready to submit issue/);
  assert.match(content, /<time data-iso=/);

  const page = renderOverviewPage(snapshot);
  assert.match(page, /toggle-live-refresh/);
  assert.match(page, /overview-content/);
  assert.match(page, /Auto-refreshing every 5 seconds/);
  assert.match(page, /__localizeDateTimes/);

  store.close();
});

test("queue display orders rows by pipeline progression and shows cancelled as rejected", () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const earliest = store.enqueueJob({
    jobType: "repo_audit",
    entityType: "valid_repository",
    entityId: 1,
    stage: "repo_checkout",
    priority: 10
  });
  const middle = store.enqueueJob({
    jobType: "finding_work",
    entityType: "possible_cvss_issue",
    entityId: 2,
    stage: "finding_repro_execute",
    priority: 10
  });
  const latest = store.enqueueJob({
    jobType: "finding_work",
    entityType: "possible_cvss_issue",
    entityId: 3,
    stage: "submit_ready",
    priority: 10
  });
  store.cancelJob(middle.id);

  const html = renderQueue(store.listQueueJobs(20));

  assert.ok(html.indexOf(`>${latest.id}</td>`) < html.indexOf(`>${middle.id}</td>`));
  assert.ok(html.indexOf(`>${middle.id}</td>`) < html.indexOf(`>${earliest.id}</td>`));
  assert.match(html, /rejected/);
  assert.doesNotMatch(html, /Cancel<\/button>/);
  assert.match(html, /Reject<\/button>/);

  store.close();
});

test("issues page shows only open issues", async () => {
  const dbPath = createTempDbPath();
  const config = { ...makeConfig(dbPath), webPort: 0 };
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const scanned = store.saveScannedRepository({
    githubRepositoryId: 9002,
    fullName: "acme/issues-view",
    ownerLogin: "acme",
    ownerType: "Organization",
    repoName: "issues-view",
    htmlUrl: "https://github.com/acme/issues-view",
    stars: 125,
    pushedAt: "2026-03-28T10:00:00.000Z",
    updatedAt: "2026-03-28T10:00:00.000Z",
    securityFilePath: ".github/SECURITY.md",
    securityText: "Bug bounty via HackerOne",
    linkedPolicyUrl: "https://hackerone.com/acme",
    linkedPolicyText: "Valid reports are rewarded",
    matchedKeywords: ["bug_bounty", "hackerone"],
    signals: ["bug_bounty", "hackerone"],
    status: "candidate_program",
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
    scopeSummary: scanned.fullName,
    evidenceExcerpt: "Valid reports are rewarded",
    rawMetadata: {}
  });

  store.createOrUpdateIssue({
    validRepositoryId: valid.id,
    scannedRepositoryId: scanned.id,
    fingerprint: "open-issue",
    title: "Open issue",
    summary: "Still actionable",
    evidenceExcerpt: "Evidence",
    stage: "submit_ready",
    status: "open",
    confidence: "high"
  });
  store.createOrUpdateIssue({
    validRepositoryId: valid.id,
    scannedRepositoryId: scanned.id,
    fingerprint: "rejected-issue",
    title: "Rejected issue",
    summary: "Should stay off the page",
    evidenceExcerpt: "Evidence",
    stage: "rejected",
    status: "rejected",
    confidence: "low"
  });
  store.createOrUpdateIssue({
    validRepositoryId: valid.id,
    scannedRepositoryId: scanned.id,
    fingerprint: "submitted-issue",
    title: "Submitted issue",
    summary: "Already handled",
    evidenceExcerpt: "Evidence",
    stage: "submitted",
    status: "submitted",
    confidence: "high"
  });

  const server = startWebServer(config, store);
  await new Promise<void>((resolve) => server.once("listening", () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === "object");

  const response = await fetch(`http://127.0.0.1:${address.port}/issues`);
  const html = await response.text();

  assert.match(html, /Open issue/);
  assert.doesNotMatch(html, /Rejected issue/);
  assert.doesNotMatch(html, /Submitted issue/);

  await new Promise<void>((resolve, reject) => server.close((error) => (error ? reject(error) : resolve())));
  store.close();
});

test("scanner controller persists detached scanner ownership across controller instances", async () => {
  const dbPath = createTempDbPath();
  const config = makeConfig(dbPath);
  const store = new AppStore(dbPath);
  store.migrate(config.initialScanCursor);

  const workspaceRoot = path.dirname(dbPath);
  const runtime = new TestRuntimeController(config, store, workspaceRoot);
  const started = runtime.startScanner();

  assert.equal(started.status, "running");
  assert.equal(started.managedByDashboard, true);
  assert.ok(started.managedPid && started.managedPid > 0);
  assert.ok(fs.existsSync(path.join(workspaceRoot, "state/runtime/scanner.pid.json")));

  const secondStore = new AppStore(dbPath);
  secondStore.migrate(config.initialScanCursor);
  const secondRuntime = new RuntimeController(config, secondStore, workspaceRoot);
  const persisted = secondRuntime.getScannerState();

  assert.equal(persisted.status, "running");
  assert.equal(persisted.managedByDashboard, true);
  assert.equal(persisted.managedPid, started.managedPid);

  const stopped = secondRuntime.stopScanner();
  assert.equal(stopped.status, "stopped");
  assert.equal(stopped.managedByDashboard, false);

  await waitFor(() => {
    assert.equal(
      fs.existsSync(path.join(workspaceRoot, "state/runtime/scanner.pid.json")),
      false
    );
    assert.throws(() => process.kill(started.managedPid!, 0), /ESRCH/);
  });

  secondStore.close();
  store.close();
});
