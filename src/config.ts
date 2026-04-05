import fs from "node:fs";
import path from "node:path";

import type { AppConfig, ReviewConfidence, ReviewExecutorType } from "./types.ts";

function parseBoolean(value: string | undefined, fallback: boolean): boolean {
  if (!value) {
    return fallback;
  }

  const normalized = value.trim().toLowerCase();
  if (["1", "true", "yes", "on"].includes(normalized)) {
    return true;
  }
  if (["0", "false", "no", "off"].includes(normalized)) {
    return false;
  }
  return fallback;
}

function parseReviewProvider(value: string | undefined): ReviewExecutorType {
  if (value === "openai_compatible" || value === "external_agent" || value === "stub" || value === "codex_cli") {
    return value;
  }
  return "stub";
}

function parseReviewConfidence(value: string | undefined, fallback: ReviewConfidence): ReviewConfidence {
  if (value === "low" || value === "medium" || value === "high") {
    return value;
  }
  return fallback;
}

function parseKeywordList(value: string | undefined): string[] {
  if (!value) {
    return ["test", "tests", "example", "examples", "sample", "samples", "template", "demo"];
  }

  return Array.from(
    new Set(
      value
        .split(",")
        .map((entry) => entry.trim().toLowerCase())
        .filter(Boolean)
    )
  );
}

function parseIso(value: string | undefined, fallback: string): string {
  if (!value) {
    return fallback;
  }

  const parsed = Date.parse(value);
  return Number.isFinite(parsed) ? new Date(parsed).toISOString() : fallback;
}

export function loadConfig(): AppConfig {
  loadEnvFile(path.resolve(".env"));
  const dbPath = process.env.DB_PATH ?? "./state/new-bug-bounty.db";

  return {
    dbPath,
    webPort: Number.parseInt(process.env.WEB_PORT ?? "4310", 10),
    githubToken: process.env.GITHUB_TOKEN ?? null,
    minStars: Number.parseInt(process.env.MIN_STARS ?? "150", 10),
    maxRepositoryActivityAgeDays: Number.parseInt(process.env.MAX_REPOSITORY_ACTIVITY_AGE_DAYS ?? "365", 10),
    searchWindowDays: Number.parseInt(process.env.SEARCH_WINDOW_DAYS ?? "30", 10),
    initialScanCursor: parseIso(process.env.INITIAL_SCAN_CURSOR, "2018-01-01T00:00:00.000Z"),
    allowUserOwnedRepositories: parseBoolean(process.env.ALLOW_USER_OWNED_REPOS, false),
    blockedRepositoryNameKeywords: parseKeywordList(process.env.REPO_NAME_BLOCKLIST),
    loopIdleMs: Number.parseInt(process.env.LOOP_IDLE_MS ?? "2000", 10),
    maxRequestRetries: Number.parseInt(process.env.MAX_REQUEST_RETRIES ?? "2", 10),
    queueLeaseSeconds: Number.parseInt(process.env.QUEUE_LEASE_SECONDS ?? "300", 10),
    maxJobAttempts: Number.parseInt(process.env.MAX_JOB_ATTEMPTS ?? "4", 10),
    auditMode: process.env.AUDIT_MODE === "full_review" ? "full_review" : "default",
    reviewProvider: parseReviewProvider(process.env.REVIEW_PROVIDER),
    reviewModel: process.env.REVIEW_MODEL ?? "gpt-5.4-mini",
    reviewBaseUrl: process.env.REVIEW_BASE_URL ?? "https://api.openai.com/v1",
    reviewApiKey: process.env.REVIEW_API_KEY ?? null,
    reviewRequestTimeoutMs: Number.parseInt(process.env.REVIEW_REQUEST_TIMEOUT_MS ?? "240000", 10),
    reviewMaxCompletionTokens: Number.parseInt(process.env.REVIEW_MAX_COMPLETION_TOKENS ?? "3200", 10),
    reviewPromptArtifactDir: path.resolve(process.env.REVIEW_PROMPT_ARTIFACT_DIR ?? "./state/agent-tasks"),
    reviewCallArtifactDir: process.env.REVIEW_CALL_ARTIFACT_DIR
      ? path.resolve(process.env.REVIEW_CALL_ARTIFACT_DIR)
      : null,
    checkoutRootDir: path.resolve(process.env.CHECKOUT_ROOT_DIR ?? "./state/checkouts"),
    auditArtifactRootDir: path.resolve(process.env.AUDIT_ARTIFACT_ROOT_DIR ?? "./state/repo-audits"),
    runtimeMode: process.env.RUNTIME_MODE === "host_only" ? "host_only" : "docker_with_host_fallback",
    runtimeExecutionEnabled: parseBoolean(process.env.RUNTIME_EXECUTION_ENABLED, false),
    runtimeCommandTimeoutMs: Number.parseInt(process.env.RUNTIME_COMMAND_TIMEOUT_MS ?? "300000", 10),
    maxRepoSurfaceFanout: Number.parseInt(process.env.MAX_REPO_SURFACE_FANOUT ?? "6", 10),
    minSurfaceFindingConfidence: parseReviewConfidence(process.env.MIN_SURFACE_FINDING_CONFIDENCE, "medium"),
    maxSurfaceFindingsPerSurface: Number.parseInt(process.env.MAX_SURFACE_FINDINGS_PER_SURFACE ?? "3", 10),
    codexBin: process.env.CODEX_BIN ?? "codex",
    codexModel: process.env.CODEX_MODEL ?? process.env.REVIEW_MODEL ?? "gpt-5.4",
    codexSandbox:
      process.env.CODEX_SANDBOX === "read-only" || process.env.CODEX_SANDBOX === "danger-full-access"
        ? process.env.CODEX_SANDBOX
        : "workspace-write",
    codexTaskArtifactDir: path.resolve(process.env.CODEX_TASK_ARTIFACT_DIR ?? "./state/codex-worker"),
    codexSearchEnabled: parseBoolean(process.env.CODEX_SEARCH, false),
    inventoryMaxFiles: Number.parseInt(process.env.INVENTORY_MAX_FILES ?? "2000", 10),
    surfaceFileContextMaxFiles: Number.parseInt(process.env.SURFACE_FILE_CONTEXT_MAX_FILES ?? "2000", 10),
    cvssStrictSubmit: parseBoolean(process.env.CVSS_STRICT_SUBMIT, false),
    cvssScoreTolerance: Number.parseFloat(process.env.CVSS_SCORE_TOLERANCE ?? "0.05"),
    inventorySignalsEnabled: parseBoolean(process.env.INVENTORY_SIGNALS_ENABLED, true),
    scopeRulesPath: process.env.SCOPE_RULES_PATH ? path.resolve(process.env.SCOPE_RULES_PATH) : null,
    reproArtifactStrict: parseBoolean(process.env.REPRO_ARTIFACT_STRICT, false),
    flowMetricsJsonlPath: process.env.FLOW_METRICS_JSONL ? path.resolve(process.env.FLOW_METRICS_JSONL) : null,
    reviewModelRepoAudit: process.env.REVIEW_MODEL_REPO_AUDIT?.trim() || null,
    reviewModelFindingWork: process.env.REVIEW_MODEL_FINDING_WORK?.trim() || null,
    surfaceZeroFindingRetry: parseBoolean(process.env.SURFACE_ZERO_FINDING_RETRY, false),
    surfaceZeroFindingRetryMinPriority: Number.parseInt(process.env.SURFACE_ZERO_FINDING_RETRY_MIN_PRIORITY ?? "60", 10),
    inventorySastEnabled: parseBoolean(process.env.INVENTORY_SAST_ENABLED, false),
    inventorySastCommand: process.env.INVENTORY_SAST_COMMAND?.trim() || null,
    inventorySastTimeoutMs: Number.parseInt(process.env.INVENTORY_SAST_TIMEOUT_MS ?? "120000", 10)
  };
}

function loadEnvFile(filePath: string): void {
  if (!fs.existsSync(filePath)) {
    return;
  }

  for (const rawLine of fs.readFileSync(filePath, "utf8").split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }

    const normalized = line.startsWith("export ") ? line.slice("export ".length).trim() : line;
    const separatorIndex = normalized.indexOf("=");
    if (separatorIndex <= 0) {
      continue;
    }

    const key = normalized.slice(0, separatorIndex).trim();
    if (!key || process.env[key] !== undefined) {
      continue;
    }

    let value = normalized.slice(separatorIndex + 1).trim();
    if (
      value.length >= 2 &&
      ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'")))
    ) {
      value = value.slice(1, -1);
    }

    process.env[key] = value;
  }
}
