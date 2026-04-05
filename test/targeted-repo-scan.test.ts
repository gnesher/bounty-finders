import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import assert from "node:assert/strict";

import { AppStore } from "../src/store.ts";
import { runTargetedRepoScan } from "../src/targeted-repo-scan.ts";
import type { AppConfig, GitHubRepository } from "../src/types.ts";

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

function createLocalCheckout(rootDir: string, repoName: string): string {
  const checkoutPath = path.join(rootDir, repoName.replaceAll("/", "__"));
  fs.mkdirSync(path.join(checkoutPath, "src"), { recursive: true });
  fs.writeFileSync(
    path.join(checkoutPath, "package.json"),
    JSON.stringify(
      {
        name: repoName.replaceAll("/", "-"),
        dependencies: {
          express: "^5.0.0"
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

function makeRepository(fullName: string): GitHubRepository {
  const [owner, name] = fullName.split("/");
  return {
    id: 9911,
    full_name: fullName,
    html_url: `https://github.com/${fullName}`,
    name: name ?? "repo",
    stargazers_count: 500,
    owner: {
      login: owner ?? "owner",
      type: "Organization"
    },
    pushed_at: "2026-03-25T00:00:00.000Z",
    updated_at: "2026-03-25T00:00:00.000Z"
  };
}

test("targeted repo scan produces submit-ready findings in an isolated run directory", async () => {
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), "targeted-repo-ready-"));
  const baseConfig = makeConfig(path.join(rootDir, "base.db"));
  const checkoutPath = createLocalCheckout(rootDir, "acme/targeted-ready");

  const result = await runTargetedRepoScan(
    baseConfig,
    "targeted-ready-worker",
    {
      repo: "acme/targeted-ready",
      localCheckoutPath: checkoutPath,
      runDir: path.join(rootDir, "run")
    },
    {
      githubClient: {
        async requestJson<T>() {
          return makeRepository("acme/targeted-ready") as T;
        },
        async fetchSecurityFile() {
          return {
            path: ".github/SECURITY.md",
            text: "Bug bounty via HackerOne. Contact security@acme.test."
          };
        },
        async fetchBestLinkedPolicy() {
          return null;
        }
      }
    }
  );

  assert.equal(result.outcome, "findings_ready");
  assert.equal(result.repoAuditRunStatus, "completed");
  assert.ok(result.reportableIssueIds.length >= 1);
  assert.ok(fs.existsSync(result.dbPath));
  assert.ok(fs.existsSync(result.flowLogDir));

  const store = new AppStore(result.dbPath);
  store.migrate(baseConfig.initialScanCursor);
  const validRepository = result.validRepositoryId ? store.getValidRepository(result.validRepositoryId) : null;
  const issues = result.validRepositoryId ? store.listIssuesForValidRepository(result.validRepositoryId) : [];

  assert.equal(validRepository?.rawMetadata.local_clone_path, path.resolve(checkoutPath));
  assert.ok(issues.some((issue) => issue.stage === "submit_ready"));

  store.close();
});

test("targeted repo scan can finish clean when provider returns no surviving findings", async () => {
  const rootDir = fs.mkdtempSync(path.join(os.tmpdir(), "targeted-repo-clean-"));
  const baseConfig = makeConfig(path.join(rootDir, "base.db"));
  baseConfig.reviewProvider = "openai_compatible";
  baseConfig.reviewModel = "qwen/qwen3.5-9b";
  baseConfig.reviewBaseUrl = "http://127.0.0.1:1234/v1";
  const checkoutPath = createLocalCheckout(rootDir, "acme/targeted-clean");

  const originalFetch = globalThis.fetch;
  globalThis.fetch = (async (_url: string | URL | Request, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}")) as {
      response_format?: { json_schema?: { name?: string } };
    };
    const schemaName = body.response_format?.json_schema?.name;
    let payload: Record<string, unknown>;

    if (schemaName === "repository_validation") {
      payload = {
        decision: "accept",
        confidence: "high",
        programName: "Acme",
        programUrl: "https://hackerone.com/acme",
        reportingUrl: "https://hackerone.com/acme",
        contact: "mailto:security@acme.test",
        rewards: ["cash"],
        programType: "bounty",
        scopeSummary: "acme/targeted-clean",
        evidenceExcerpt: "Clear bug bounty program.",
        notes: "Accepted for targeted audit."
      };
    } else if (schemaName === "repo_surface_plan") {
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
    } else if (schemaName === "surface_investigation") {
      payload = {
        summary: "No candidate findings survived investigation.",
        analysisNotes:
          "Reviewed the auth and admin surface, traced the visible handlers, and did not find a concrete externally reachable exploit path worth promoting into the validation queue.",
        findings: []
      };
    } else {
      throw new Error(`Unexpected provider schema request: ${schemaName ?? "unknown"}`);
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

  try {
    const result = await runTargetedRepoScan(
      baseConfig,
      "targeted-clean-worker",
      {
        repo: "acme/targeted-clean",
        localCheckoutPath: checkoutPath,
        runDir: path.join(rootDir, "run")
      },
      {
        githubClient: {
          async requestJson<T>() {
            return makeRepository("acme/targeted-clean") as T;
          },
          async fetchSecurityFile() {
            return {
              path: ".github/SECURITY.md",
              text: "Bug bounty via HackerOne. Contact security@acme.test."
            };
          },
          async fetchBestLinkedPolicy() {
            return null;
          }
        }
      }
    );

    assert.equal(result.outcome, "clean");
    assert.equal(result.repoAuditRunStatus, "completed");
    assert.equal(result.reportableIssueIds.length, 0);
    assert.match(result.reason, /No candidate findings were promoted|rejected or duplicate/);

    const store = new AppStore(result.dbPath);
    store.migrate(baseConfig.initialScanCursor);
    const issues = result.validRepositoryId ? store.listIssuesForValidRepository(result.validRepositoryId) : [];

    assert.equal(issues.length, 0);

    store.close();
  } finally {
    globalThis.fetch = originalFetch;
  }
});
