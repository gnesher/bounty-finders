import { DatabaseSync } from "node:sqlite";

import type {
  AgentTaskRecord,
  AuditSurfaceRecord,
  PossibleCvssIssueRecord,
  QueueHistoryRecord,
  QueueJobRecord,
  QueueStatus,
  RepoAuditRunRecord,
  RepositoryCheckoutRecord,
  ScannedRepositoryRecord,
  ScannedRepositoryStatus,
  ScanWindowRow,
  ValidRepositoryRecord,
  WorkerHeartbeatRecord
} from "./types.ts";
import { addDays, addSeconds, ensureParentDir, generateLeaseToken, jsonStringify, minIsoDate, nowIso, parseJson } from "./utils.ts";

export class LeaseExpiredError extends Error {
  constructor(jobId: number) {
    super(`Lease expired for job ${jobId} — another worker may have claimed it.`);
    this.name = "LeaseExpiredError";
  }
}

const ACTIVE_WORKER_WINDOW_SECONDS = 600;
const STALE_WORKER_PRUNE_SECONDS = 900;

interface SaveScannedRepositoryInput {
  githubRepositoryId: number;
  fullName: string;
  ownerLogin: string;
  ownerType: string;
  repoName: string;
  htmlUrl: string;
  stars: number;
  pushedAt: string | null;
  updatedAt: string;
  securityFilePath: string | null;
  securityText: string | null;
  linkedPolicyUrl: string | null;
  linkedPolicyText: string | null;
  matchedKeywords: string[];
  signals: string[];
  status: ScannedRepositoryStatus;
  validationReason: string | null;
  lastScanWindowId: number | null;
  lastError?: string | null;
}

interface SaveValidRepositoryInput {
  scannedRepositoryId: number;
  githubRepositoryId: number;
  fullName: string;
  programName: string;
  programUrl: string;
  contact: string | null;
  reportingUrl: string | null;
  rewards: string[];
  programType: "bounty" | "vdp" | "hybrid";
  repositoryStatus: "active" | "paused";
  scopeSummary: string | null;
  evidenceExcerpt: string | null;
  rawMetadata: Record<string, unknown>;
}

interface CreateIssueInput {
  validRepositoryId: number;
  scannedRepositoryId: number;
  repoAuditRunId?: number | null;
  originSurfaceId?: number | null;
  fingerprint: string;
  externalIssueId?: string | null;
  title: string;
  summary: string;
  evidenceExcerpt: string | null;
  stage: PossibleCvssIssueRecord["stage"];
  status: PossibleCvssIssueRecord["status"];
  confidence: PossibleCvssIssueRecord["confidence"];
  suspectedIssueType?: string | null;
  cvssVector?: string | null;
  cvssScore?: number | null;
  technicalStatus?: PossibleCvssIssueRecord["technicalStatus"];
  submissionPosture?: PossibleCvssIssueRecord["submissionPosture"];
  scopeConfidence?: PossibleCvssIssueRecord["scopeConfidence"];
  primitiveConfirmed?: boolean;
  exploitReproduced?: boolean;
  reportPath?: string | null;
  reviewReportPath?: string | null;
  evidencePaths?: string[];
  reviewNotes?: string | null;
  rawMetadata?: Record<string, unknown>;
}

interface SaveRepositoryCheckoutInput {
  validRepositoryId: number;
  clonePath: string;
  remoteUrl: string;
  defaultBranch: string | null;
  commitSha: string | null;
  checkoutStatus: RepositoryCheckoutRecord["checkoutStatus"];
  runtimeCapabilities: Record<string, unknown>;
  sourceType: RepositoryCheckoutRecord["sourceType"];
  lastFetchedAt: string | null;
  lastError?: string | null;
}

interface SaveRepoAuditRunInput {
  validRepositoryId: number;
  repositoryCheckoutId: number;
  runStatus: RepoAuditRunRecord["runStatus"];
  repoClassification: string | null;
  threatModel: string | null;
  technicalStatus: string | null;
  submissionPosture: RepoAuditRunRecord["submissionPosture"];
  blockedReason: string | null;
  artifactRoot: string;
  inventorySummary: Record<string, unknown>;
  completedAt?: string | null;
}

interface SaveAuditSurfaceInput {
  repoAuditRunId: number;
  surfaceKey: string;
  surfaceTitle: string;
  scopePaths: string[];
  hypothesis: string;
  status: AuditSurfaceRecord["status"];
  assignedWorker?: string | null;
  summary?: string | null;
  rawMetadata?: Record<string, unknown>;
  completedAt?: string | null;
}

export interface EnqueueJobInput {
  jobType: string;
  entityType: QueueJobRecord["entityType"];
  entityId: number;
  rootValidRepositoryId?: number | null;
  stage: string;
  priority?: number;
  payload?: Record<string, unknown>;
  delaySeconds?: number;
}

interface QueueListFilter {
  status?: QueueStatus;
  entityType?: QueueJobRecord["entityType"];
  rootValidRepositoryId?: number | null;
}

interface JobClaimFilter {
  jobType?: string | null;
  entityType?: QueueJobRecord["entityType"] | null;
  rootValidRepositoryId?: number | null;
  stages?: string[] | null;
}

export class AppStore {
  db: DatabaseSync;
  dbPath: string;
  closed: boolean;

  constructor(dbPath: string) {
    this.dbPath = dbPath;
    this.closed = false;
    ensureParentDir(dbPath);
    this.db = new DatabaseSync(dbPath);
    this.db.exec("PRAGMA journal_mode = WAL");
    this.db.exec("PRAGMA busy_timeout = 5000");
    this.db.exec("PRAGMA synchronous = NORMAL");
    this.db.exec("PRAGMA foreign_keys = ON");
  }

  migrate(initialScanCursor: string): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS scan_state (
        id INTEGER PRIMARY KEY CHECK (id = 1),
        next_base_from TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS scan_windows (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        base_from TEXT NOT NULL,
        base_to TEXT NOT NULL,
        window_from TEXT NOT NULL,
        window_to TEXT NOT NULL,
        depth INTEGER NOT NULL,
        page INTEGER NOT NULL DEFAULT 1,
        total_count INTEGER,
        retry_count INTEGER NOT NULL DEFAULT 0,
        status TEXT NOT NULL CHECK (status IN ('pending', 'processing', 'split', 'done')),
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS scanned_repositories (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        github_repository_id INTEGER NOT NULL UNIQUE,
        full_name TEXT NOT NULL,
        owner_login TEXT NOT NULL,
        owner_type TEXT NOT NULL,
        repo_name TEXT NOT NULL,
        html_url TEXT NOT NULL,
        stars INTEGER NOT NULL,
        pushed_at TEXT,
        updated_at_remote TEXT NOT NULL,
        security_file_path TEXT,
        security_text TEXT,
        linked_policy_url TEXT,
        linked_policy_text TEXT,
        matched_keywords_json TEXT NOT NULL DEFAULT '[]',
        signals_json TEXT NOT NULL DEFAULT '[]',
        status TEXT NOT NULL,
        validation_reason TEXT,
        last_scan_window_id INTEGER,
        last_scanned_at TEXT NOT NULL,
        last_error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS valid_repositories (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        scanned_repository_id INTEGER NOT NULL UNIQUE REFERENCES scanned_repositories(id) ON DELETE CASCADE,
        github_repository_id INTEGER NOT NULL UNIQUE,
        full_name TEXT NOT NULL,
        program_name TEXT NOT NULL,
        program_url TEXT NOT NULL,
        contact TEXT,
        reporting_url TEXT,
        rewards_json TEXT NOT NULL DEFAULT '[]',
        program_type TEXT NOT NULL,
        repository_status TEXT NOT NULL,
        scope_summary TEXT,
        evidence_excerpt TEXT,
        raw_metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS repository_checkouts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        valid_repository_id INTEGER NOT NULL UNIQUE REFERENCES valid_repositories(id) ON DELETE CASCADE,
        clone_path TEXT NOT NULL,
        remote_url TEXT NOT NULL,
        default_branch TEXT,
        commit_sha TEXT,
        checkout_status TEXT NOT NULL,
        runtime_capabilities_json TEXT NOT NULL DEFAULT '{}',
        source_type TEXT NOT NULL,
        last_fetched_at TEXT,
        last_error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS repo_audit_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        valid_repository_id INTEGER NOT NULL UNIQUE REFERENCES valid_repositories(id) ON DELETE CASCADE,
        repository_checkout_id INTEGER NOT NULL REFERENCES repository_checkouts(id) ON DELETE CASCADE,
        run_status TEXT NOT NULL,
        repo_classification TEXT,
        threat_model TEXT,
        technical_status TEXT,
        submission_posture TEXT NOT NULL DEFAULT 'unknown',
        blocked_reason TEXT,
        artifact_root TEXT NOT NULL,
        inventory_summary_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT
      );

      CREATE TABLE IF NOT EXISTS audit_surfaces (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        repo_audit_run_id INTEGER NOT NULL REFERENCES repo_audit_runs(id) ON DELETE CASCADE,
        surface_key TEXT NOT NULL,
        surface_title TEXT NOT NULL,
        scope_paths_json TEXT NOT NULL DEFAULT '[]',
        hypothesis TEXT NOT NULL,
        status TEXT NOT NULL,
        assigned_worker TEXT,
        summary TEXT,
        raw_metadata_json TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT
      );

      CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_surfaces_unique
      ON audit_surfaces(repo_audit_run_id, surface_key);

      CREATE TABLE IF NOT EXISTS possible_cvss_issues (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        valid_repository_id INTEGER NOT NULL REFERENCES valid_repositories(id) ON DELETE CASCADE,
        scanned_repository_id INTEGER NOT NULL REFERENCES scanned_repositories(id) ON DELETE CASCADE,
        repo_audit_run_id INTEGER REFERENCES repo_audit_runs(id) ON DELETE SET NULL,
        origin_surface_id INTEGER REFERENCES audit_surfaces(id) ON DELETE SET NULL,
        fingerprint TEXT NOT NULL UNIQUE,
        external_issue_id TEXT,
        title TEXT NOT NULL,
        summary TEXT NOT NULL,
        evidence_excerpt TEXT,
        stage TEXT NOT NULL,
        status TEXT NOT NULL,
        confidence TEXT NOT NULL,
        suspected_issue_type TEXT,
        cvss_vector TEXT,
        cvss_score REAL,
        technical_status TEXT NOT NULL DEFAULT 'candidate',
        submission_posture TEXT NOT NULL DEFAULT 'unknown',
        scope_confidence TEXT NOT NULL DEFAULT 'unknown',
        primitive_confirmed INTEGER NOT NULL DEFAULT 0,
        exploit_reproduced INTEGER NOT NULL DEFAULT 0,
        report_path TEXT,
        review_report_path TEXT,
        evidence_paths_json TEXT NOT NULL DEFAULT '[]',
        review_notes TEXT,
        raw_metadata_json TEXT NOT NULL DEFAULT '{}',
        submitted_at TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS queue_jobs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        job_type TEXT NOT NULL,
        entity_type TEXT NOT NULL,
        root_valid_repository_id INTEGER,
        entity_id INTEGER NOT NULL,
        stage TEXT NOT NULL,
        status TEXT NOT NULL,
        priority INTEGER NOT NULL DEFAULT 0,
        payload_json TEXT NOT NULL DEFAULT '{}',
        attempt_count INTEGER NOT NULL DEFAULT 0,
        available_at TEXT NOT NULL,
        lease_expires_at TEXT,
        worker_id TEXT,
        last_error TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE UNIQUE INDEX IF NOT EXISTS idx_queue_jobs_active
      ON queue_jobs(job_type, entity_type, entity_id, stage)
      WHERE status IN ('pending', 'leased', 'waiting_for_agent');

      CREATE TABLE IF NOT EXISTS queue_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        queue_job_id INTEGER NOT NULL REFERENCES queue_jobs(id) ON DELETE CASCADE,
        action TEXT NOT NULL,
        detail TEXT,
        worker_id TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS worker_heartbeats (
        worker_id TEXT PRIMARY KEY,
        worker_type TEXT NOT NULL,
        current_job_id INTEGER,
        capabilities_json TEXT NOT NULL DEFAULT '[]',
        last_heartbeat_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS llm_runs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        queue_job_id INTEGER REFERENCES queue_jobs(id) ON DELETE SET NULL,
        issue_id INTEGER REFERENCES possible_cvss_issues(id) ON DELETE SET NULL,
        provider TEXT NOT NULL,
        model TEXT NOT NULL,
        executor_type TEXT NOT NULL,
        prompt_text TEXT NOT NULL,
        result_json TEXT,
        error_text TEXT,
        created_at TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS agent_tasks (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        queue_job_id INTEGER NOT NULL REFERENCES queue_jobs(id) ON DELETE CASCADE,
        issue_id INTEGER REFERENCES possible_cvss_issues(id) ON DELETE CASCADE,
        stage TEXT NOT NULL,
        status TEXT NOT NULL,
        prompt_text TEXT NOT NULL,
        context_json TEXT NOT NULL DEFAULT '{}',
        schema_version TEXT NOT NULL,
        claimed_by TEXT,
        result_json TEXT,
        raw_artifact_path TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        completed_at TEXT
      );

      CREATE INDEX IF NOT EXISTS idx_scanned_repositories_status ON scanned_repositories(status);
      CREATE INDEX IF NOT EXISTS idx_repository_checkouts_status ON repository_checkouts(checkout_status, updated_at);
      CREATE INDEX IF NOT EXISTS idx_repo_audit_runs_status ON repo_audit_runs(run_status, updated_at);
      CREATE INDEX IF NOT EXISTS idx_audit_surfaces_status ON audit_surfaces(status, updated_at);
      CREATE INDEX IF NOT EXISTS idx_possible_cvss_issues_stage ON possible_cvss_issues(stage, status);
      CREATE INDEX IF NOT EXISTS idx_queue_jobs_status_available ON queue_jobs(status, available_at, priority DESC);
      CREATE INDEX IF NOT EXISTS idx_agent_tasks_status ON agent_tasks(status, created_at);
    `);
    this.ensureColumn("possible_cvss_issues", "repo_audit_run_id", "INTEGER");
    this.ensureColumn("possible_cvss_issues", "origin_surface_id", "INTEGER");
    this.ensureColumn("possible_cvss_issues", "external_issue_id", "TEXT");
    this.ensureColumn("possible_cvss_issues", "technical_status", "TEXT NOT NULL DEFAULT 'candidate'");
    this.ensureColumn("possible_cvss_issues", "submission_posture", "TEXT NOT NULL DEFAULT 'unknown'");
    this.ensureColumn("possible_cvss_issues", "scope_confidence", "TEXT NOT NULL DEFAULT 'unknown'");
    this.ensureColumn("possible_cvss_issues", "primitive_confirmed", "INTEGER NOT NULL DEFAULT 0");
    this.ensureColumn("possible_cvss_issues", "exploit_reproduced", "INTEGER NOT NULL DEFAULT 0");
    this.ensureColumn("possible_cvss_issues", "report_path", "TEXT");
    this.ensureColumn("possible_cvss_issues", "review_report_path", "TEXT");
    this.ensureColumn("possible_cvss_issues", "evidence_paths_json", "TEXT NOT NULL DEFAULT '[]'");
    this.ensureColumn("possible_cvss_issues", "raw_metadata_json", "TEXT NOT NULL DEFAULT '{}'");
    this.ensureColumn("queue_jobs", "root_valid_repository_id", "INTEGER");
    this.ensureColumn("queue_jobs", "lease_token", "TEXT");
    this.ensureColumn("queue_jobs", "leased_at", "TEXT");
    this.ensureColumn("queue_jobs", "completed_at", "TEXT");
    this.db.exec(
      "CREATE INDEX IF NOT EXISTS idx_queue_jobs_root_status_available ON queue_jobs(root_valid_repository_id, status, available_at, priority DESC)"
    );

    this.db.exec(`
      CREATE TRIGGER IF NOT EXISTS check_queue_job_status_insert
      BEFORE INSERT ON queue_jobs
      BEGIN
        SELECT RAISE(ABORT, 'invalid queue job status')
        WHERE NEW.status NOT IN ('pending','leased','waiting_for_agent','done','failed','dead_letter','cancelled');
      END;

      CREATE TRIGGER IF NOT EXISTS check_queue_job_status_update
      BEFORE UPDATE OF status ON queue_jobs
      BEGIN
        SELECT RAISE(ABORT, 'invalid queue job status')
        WHERE NEW.status NOT IN ('pending','leased','waiting_for_agent','done','failed','dead_letter','cancelled');
      END;
    `);

    const existing = this.db.prepare("SELECT next_base_from AS nextBaseFrom FROM scan_state WHERE id = 1").get() as
      | { nextBaseFrom: string }
      | undefined;

    if (!existing) {
      this.db
        .prepare("INSERT INTO scan_state (id, next_base_from, updated_at) VALUES (1, ?, ?)")
        .run(initialScanCursor, nowIso());
    }

    this.migrateLegacyAuditPipeline();
    this.backfillQueueRootValidRepositoryIds();
    this.migrateAgentTasksIssueIdNullable();
  }

  /** Older DBs required issue_id for every agent task; repo-audit stages use NULL for non-issue work. */
  migrateAgentTasksIssueIdNullable(): void {
    const info = this.db.prepare("SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'agent_tasks'").get() as
      | { sql: string }
      | undefined;
    if (!info?.sql.includes("issue_id INTEGER NOT NULL")) {
      return;
    }

    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db.exec(`
        CREATE TABLE agent_tasks_new (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          queue_job_id INTEGER NOT NULL REFERENCES queue_jobs(id) ON DELETE CASCADE,
          issue_id INTEGER REFERENCES possible_cvss_issues(id) ON DELETE CASCADE,
          stage TEXT NOT NULL,
          status TEXT NOT NULL,
          prompt_text TEXT NOT NULL,
          context_json TEXT NOT NULL DEFAULT '{}',
          schema_version TEXT NOT NULL,
          claimed_by TEXT,
          result_json TEXT,
          raw_artifact_path TEXT,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          completed_at TEXT
        );
        INSERT INTO agent_tasks_new (
          id, queue_job_id, issue_id, stage, status, prompt_text, context_json, schema_version,
          claimed_by, result_json, raw_artifact_path, created_at, updated_at, completed_at
        )
        SELECT
          id, queue_job_id, issue_id, stage, status, prompt_text, context_json, schema_version,
          claimed_by, result_json, raw_artifact_path, created_at, updated_at, completed_at
        FROM agent_tasks;
      `);
      this.db.exec("DROP TABLE agent_tasks");
      this.db.exec("ALTER TABLE agent_tasks_new RENAME TO agent_tasks");
      this.db.exec("CREATE INDEX IF NOT EXISTS idx_agent_tasks_status ON agent_tasks(status, created_at)");
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  close(): void {
    if (this.closed) {
      return;
    }

    this.db.close();
    this.closed = true;
  }

  getDatabasePath(): string {
    return this.dbPath;
  }

  setScanCursor(nextBaseFrom: string): void {
    this.db.prepare("UPDATE scan_state SET next_base_from = ?, updated_at = ? WHERE id = 1").run(nextBaseFrom, nowIso());
  }

  ensureScanWork(now: Date, searchWindowDays: number): boolean {
    const outstanding = this.db
      .prepare("SELECT COUNT(*) AS count FROM scan_windows WHERE status IN ('pending', 'processing')")
      .get() as { count: number };
    if (outstanding.count > 0) {
      return true;
    }

    const state = this.db.prepare("SELECT next_base_from AS nextBaseFrom FROM scan_state WHERE id = 1").get() as {
      nextBaseFrom: string;
    };

    if (Date.parse(state.nextBaseFrom) >= now.getTime()) {
      return false;
    }

    const nextBaseTo = minIsoDate(addDays(state.nextBaseFrom, searchWindowDays), now.toISOString());
    const nextBaseFrom = addSeconds(nextBaseTo, 1);
    const timestamp = nowIso();

    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db
        .prepare("UPDATE scan_state SET next_base_from = ?, updated_at = ? WHERE id = 1")
        .run(nextBaseFrom, timestamp);
      this.db
        .prepare(
          `INSERT INTO scan_windows
           (base_from, base_to, window_from, window_to, depth, page, total_count, retry_count, status, updated_at)
           VALUES (?, ?, ?, ?, 0, 1, NULL, 0, 'pending', ?)`
        )
        .run(state.nextBaseFrom, nextBaseTo, state.nextBaseFrom, nextBaseTo, timestamp);
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }

    return true;
  }

  claimNextScanWindow(): ScanWindowRow | null {
    const timestamp = nowIso();
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare(
          `SELECT
             id,
             base_from AS baseFrom,
             base_to AS baseTo,
             window_from AS windowFrom,
             window_to AS windowTo,
             depth,
             page,
             total_count AS totalCount,
             retry_count AS retryCount,
             status
           FROM scan_windows
           WHERE status IN ('processing', 'pending')
           ORDER BY
             CASE status WHEN 'processing' THEN 0 ELSE 1 END,
             base_from ASC,
             window_from ASC,
             depth ASC,
             id ASC
           LIMIT 1`
        )
        .get() as ScanWindowRow | undefined;

      if (!row) {
        this.db.exec("COMMIT");
        return null;
      }

      this.db.prepare("UPDATE scan_windows SET status = 'processing', updated_at = ? WHERE id = ?").run(timestamp, row.id);
      this.db.exec("COMMIT");
      return {
        ...row,
        status: "processing"
      };
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  splitScanWindow(
    id: number,
    totalCount: number,
    left: { baseFrom: string; baseTo: string; windowFrom: string; windowTo: string },
    right: { baseFrom: string; baseTo: string; windowFrom: string; windowTo: string },
    depth: number
  ): void {
    const timestamp = nowIso();
    this.db.exec("BEGIN IMMEDIATE");
    try {
      this.db
        .prepare("UPDATE scan_windows SET status = 'split', total_count = ?, retry_count = 0, updated_at = ? WHERE id = ?")
        .run(totalCount, timestamp, id);
      const insertChild = this.db.prepare(
        `INSERT INTO scan_windows
         (base_from, base_to, window_from, window_to, depth, page, total_count, retry_count, status, updated_at)
         VALUES (?, ?, ?, ?, ?, 1, NULL, 0, 'pending', ?)`
      );
      insertChild.run(left.baseFrom, left.baseTo, left.windowFrom, left.windowTo, depth, timestamp);
      insertChild.run(right.baseFrom, right.baseTo, right.windowFrom, right.windowTo, depth, timestamp);
      this.db.exec("COMMIT");
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  retryScanWindow(id: number, totalCount: number | null): void {
    this.db
      .prepare(
        `UPDATE scan_windows
         SET total_count = COALESCE(?, total_count),
             retry_count = retry_count + 1,
             status = 'pending',
             updated_at = ?
         WHERE id = ?`
      )
      .run(totalCount, nowIso(), id);
  }

  advanceScanWindowPage(id: number, page: number, totalCount: number): void {
    this.db
      .prepare(
        "UPDATE scan_windows SET page = ?, total_count = ?, retry_count = 0, status = 'processing', updated_at = ? WHERE id = ?"
      )
      .run(page, totalCount, nowIso(), id);
  }

  completeScanWindow(id: number, totalCount: number): void {
    this.db
      .prepare("UPDATE scan_windows SET total_count = ?, retry_count = 0, status = 'done', updated_at = ? WHERE id = ?")
      .run(totalCount, nowIso(), id);
  }

  getOverview(): {
    scannedRepositories: number;
    validRepositories: number;
    repositoryCheckouts: number;
    repoAuditRuns: number;
    auditSurfaces: number;
    possibleCvssIssues: number;
    activeWorkers: number;
    queueDepth: Array<{ stage: string; status: string; count: number }>;
  } {
    this.reapExpiredJobLeases();
    this.pruneStaleWorkerHeartbeats();
    const counts = this.db
      .prepare(
        `SELECT
           (SELECT COUNT(*) FROM scanned_repositories) AS scannedRepositories,
           (SELECT COUNT(*) FROM valid_repositories) AS validRepositories,
           (SELECT COUNT(*) FROM repository_checkouts) AS repositoryCheckouts,
           (SELECT COUNT(*) FROM repo_audit_runs) AS repoAuditRuns,
           (SELECT COUNT(*) FROM audit_surfaces) AS auditSurfaces,
           (SELECT COUNT(*) FROM possible_cvss_issues) AS possibleCvssIssues,
           (SELECT COUNT(*) FROM worker_heartbeats WHERE last_heartbeat_at >= ?) AS activeWorkers`
      )
      .get(addSeconds(nowIso(), -ACTIVE_WORKER_WINDOW_SECONDS)) as {
      scannedRepositories: number;
      validRepositories: number;
      repositoryCheckouts: number;
      repoAuditRuns: number;
      auditSurfaces: number;
      possibleCvssIssues: number;
      activeWorkers: number;
    };

    const queueDepth = this.db
      .prepare(
        `SELECT stage, status, COUNT(*) AS count
         FROM queue_jobs
         WHERE status IN ('pending', 'leased', 'waiting_for_agent', 'failed', 'dead_letter')
         GROUP BY stage, status
         ORDER BY stage ASC, status ASC`
      )
      .all() as Array<{ stage: string; status: string; count: number }>;

    return {
      ...counts,
      queueDepth
    };
  }

  getScanWindowSummary(): {
    nextBaseFrom: string | null;
    stateUpdatedAt: string | null;
    counts: Array<{ status: string; count: number }>;
    activeWindows: Array<{
      id: number;
      status: string;
      windowFrom: string;
      windowTo: string;
      page: number;
      depth: number;
      totalCount: number | null;
      updatedAt: string;
    }>;
  } {
    const state = this.db
      .prepare("SELECT next_base_from AS nextBaseFrom, updated_at AS updatedAt FROM scan_state WHERE id = 1")
      .get() as { nextBaseFrom: string; updatedAt: string } | undefined;

    const counts = this.db
      .prepare(
        `SELECT status, COUNT(*) AS count
         FROM scan_windows
         GROUP BY status
         ORDER BY status ASC`
      )
      .all() as Array<{ status: string; count: number }>;

    const activeWindows = this.db
      .prepare(
        `SELECT
           id,
           status,
           window_from AS windowFrom,
           window_to AS windowTo,
           page,
           depth,
           total_count AS totalCount,
           updated_at AS updatedAt
         FROM scan_windows
         WHERE status IN ('pending', 'processing')
         ORDER BY CASE status WHEN 'processing' THEN 0 ELSE 1 END, updated_at DESC, id ASC
         LIMIT 10`
      )
      .all() as Array<{
      id: number;
      status: string;
      windowFrom: string;
      windowTo: string;
      page: number;
      depth: number;
      totalCount: number | null;
      updatedAt: string;
    }>;

    return {
      nextBaseFrom: state?.nextBaseFrom ?? null,
      stateUpdatedAt: state?.updatedAt ?? null,
      counts,
      activeWindows
    };
  }

  getScannedRepositoryStatusCounts(): Array<{ status: string; count: number }> {
    return this.db
      .prepare(
        `SELECT status, COUNT(*) AS count
         FROM scanned_repositories
         GROUP BY status
         ORDER BY status ASC`
      )
      .all() as Array<{ status: string; count: number }>;
  }

  getIssueStageSummary(): Array<{ stage: string; status: string; count: number }> {
    return this.db
      .prepare(
        `SELECT stage, status, COUNT(*) AS count
         FROM possible_cvss_issues
         GROUP BY stage, status
         ORDER BY stage ASC, status ASC`
      )
      .all() as Array<{ stage: string; status: string; count: number }>;
  }

  getRepoAuditRunSummary(): Array<{ runStatus: string; count: number }> {
    return this.db
      .prepare(
        `SELECT run_status AS runStatus, COUNT(*) AS count
         FROM repo_audit_runs
         GROUP BY run_status
         ORDER BY run_status ASC`
      )
      .all() as Array<{ runStatus: string; count: number }>;
  }

  getAuditSurfaceSummary(): Array<{ status: string; count: number }> {
    return this.db
      .prepare(
        `SELECT status, COUNT(*) AS count
         FROM audit_surfaces
         GROUP BY status
         ORDER BY status ASC`
      )
      .all() as Array<{ status: string; count: number }>;
  }

  getQueueBreakdown(): Array<{ entityType: string; stage: string; status: string; count: number }> {
    this.reapExpiredJobLeases();
    return this.db
      .prepare(
        `SELECT entity_type AS entityType, stage, status, COUNT(*) AS count
         FROM queue_jobs
         GROUP BY entity_type, stage, status
         ORDER BY entity_type ASC, stage ASC, status ASC`
      )
      .all() as Array<{ entityType: string; stage: string; status: string; count: number }>;
  }

  saveScannedRepository(input: SaveScannedRepositoryInput): ScannedRepositoryRecord {
    const timestamp = nowIso();
    this.db
      .prepare(
        `INSERT INTO scanned_repositories (
           github_repository_id,
           full_name,
           owner_login,
           owner_type,
           repo_name,
           html_url,
           stars,
           pushed_at,
           updated_at_remote,
           security_file_path,
           security_text,
           linked_policy_url,
           linked_policy_text,
           matched_keywords_json,
           signals_json,
           status,
           validation_reason,
           last_scan_window_id,
           last_scanned_at,
           last_error,
           created_at,
           updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(github_repository_id) DO UPDATE SET
           full_name = excluded.full_name,
           owner_login = excluded.owner_login,
           owner_type = excluded.owner_type,
           repo_name = excluded.repo_name,
           html_url = excluded.html_url,
           stars = excluded.stars,
           pushed_at = excluded.pushed_at,
           updated_at_remote = excluded.updated_at_remote,
           security_file_path = excluded.security_file_path,
           security_text = excluded.security_text,
           linked_policy_url = excluded.linked_policy_url,
           linked_policy_text = excluded.linked_policy_text,
           matched_keywords_json = excluded.matched_keywords_json,
           signals_json = excluded.signals_json,
           status = excluded.status,
           validation_reason = excluded.validation_reason,
           last_scan_window_id = excluded.last_scan_window_id,
           last_scanned_at = excluded.last_scanned_at,
           last_error = excluded.last_error,
           updated_at = excluded.updated_at`
      )
      .run(
        input.githubRepositoryId,
        input.fullName,
        input.ownerLogin,
        input.ownerType,
        input.repoName,
        input.htmlUrl,
        input.stars,
        input.pushedAt,
        input.updatedAt,
        input.securityFilePath,
        input.securityText,
        input.linkedPolicyUrl,
        input.linkedPolicyText,
        jsonStringify(input.matchedKeywords),
        jsonStringify(input.signals),
        input.status,
        input.validationReason,
        input.lastScanWindowId,
        timestamp,
        input.lastError ?? null,
        timestamp,
        timestamp
      );

    return this.getScannedRepositoryByGitHubRepositoryId(input.githubRepositoryId)!;
  }

  getScannedRepository(id: number): ScannedRepositoryRecord | null {
    const row = this.db.prepare("SELECT * FROM scanned_repositories WHERE id = ?").get(id) as Record<string, unknown> | undefined;
    return row ? mapScannedRepository(row) : null;
  }

  getScannedRepositoryByGitHubRepositoryId(githubRepositoryId: number): ScannedRepositoryRecord | null {
    const row = this.db
      .prepare("SELECT * FROM scanned_repositories WHERE github_repository_id = ?")
      .get(githubRepositoryId) as Record<string, unknown> | undefined;
    return row ? mapScannedRepository(row) : null;
  }

  getScannedRepositoryByFullName(fullName: string): ScannedRepositoryRecord | null {
    const row = this.db
      .prepare("SELECT * FROM scanned_repositories WHERE full_name = ? ORDER BY id ASC LIMIT 1")
      .get(fullName) as Record<string, unknown> | undefined;
    return row ? mapScannedRepository(row) : null;
  }

  listScannedRepositories(limit = 100): ScannedRepositoryRecord[] {
    return (this.db
      .prepare("SELECT * FROM scanned_repositories ORDER BY updated_at DESC LIMIT ?")
      .all(limit) as Record<string, unknown>[]).map(mapScannedRepository);
  }

  updateScannedRepositoryStatus(
    id: number,
    status: ScannedRepositoryStatus,
    validationReason: string | null,
    lastError: string | null
  ): void {
    this.db
      .prepare(
        "UPDATE scanned_repositories SET status = ?, validation_reason = ?, last_error = ?, updated_at = ? WHERE id = ?"
      )
      .run(status, validationReason, lastError, nowIso(), id);
  }

  updateValidRepositoryStatus(id: number, repositoryStatus: ValidRepositoryRecord["repositoryStatus"]): void {
    this.db.prepare("UPDATE valid_repositories SET repository_status = ?, updated_at = ? WHERE id = ?").run(
      repositoryStatus,
      nowIso(),
      id
    );
  }

  saveValidRepository(input: SaveValidRepositoryInput): ValidRepositoryRecord {
    const timestamp = nowIso();
    this.db
      .prepare(
        `INSERT INTO valid_repositories (
           scanned_repository_id,
           github_repository_id,
           full_name,
           program_name,
           program_url,
           contact,
           reporting_url,
           rewards_json,
           program_type,
           repository_status,
           scope_summary,
           evidence_excerpt,
           raw_metadata_json,
           created_at,
           updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(scanned_repository_id) DO UPDATE SET
           github_repository_id = excluded.github_repository_id,
           full_name = excluded.full_name,
           program_name = excluded.program_name,
           program_url = excluded.program_url,
           contact = excluded.contact,
           reporting_url = excluded.reporting_url,
           rewards_json = excluded.rewards_json,
           program_type = excluded.program_type,
           repository_status = excluded.repository_status,
           scope_summary = excluded.scope_summary,
           evidence_excerpt = excluded.evidence_excerpt,
           raw_metadata_json = excluded.raw_metadata_json,
           updated_at = excluded.updated_at`
      )
      .run(
        input.scannedRepositoryId,
        input.githubRepositoryId,
        input.fullName,
        input.programName,
        input.programUrl,
        input.contact,
        input.reportingUrl,
        jsonStringify(input.rewards),
        input.programType,
        input.repositoryStatus,
        input.scopeSummary,
        input.evidenceExcerpt,
        jsonStringify(input.rawMetadata),
        timestamp,
        timestamp
      );

    this.db
      .prepare("UPDATE scanned_repositories SET status = 'valid_program', validation_reason = NULL, updated_at = ? WHERE id = ?")
      .run(timestamp, input.scannedRepositoryId);

    return this.getValidRepositoryByScannedRepositoryId(input.scannedRepositoryId)!;
  }

  getValidRepository(id: number): ValidRepositoryRecord | null {
    const row = this.db.prepare("SELECT * FROM valid_repositories WHERE id = ?").get(id) as Record<string, unknown> | undefined;
    return row ? mapValidRepository(row) : null;
  }

  getValidRepositoryByScannedRepositoryId(scannedRepositoryId: number): ValidRepositoryRecord | null {
    const row = this.db
      .prepare("SELECT * FROM valid_repositories WHERE scanned_repository_id = ?")
      .get(scannedRepositoryId) as Record<string, unknown> | undefined;
    return row ? mapValidRepository(row) : null;
  }

  listValidRepositories(limit = 100): ValidRepositoryRecord[] {
    return (this.db
      .prepare("SELECT * FROM valid_repositories ORDER BY updated_at DESC LIMIT ?")
      .all(limit) as Record<string, unknown>[]).map(mapValidRepository);
  }

  saveRepositoryCheckout(input: SaveRepositoryCheckoutInput): RepositoryCheckoutRecord {
    const timestamp = nowIso();
    this.db
      .prepare(
        `INSERT INTO repository_checkouts (
           valid_repository_id,
           clone_path,
           remote_url,
           default_branch,
           commit_sha,
           checkout_status,
           runtime_capabilities_json,
           source_type,
           last_fetched_at,
           last_error,
           created_at,
           updated_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(valid_repository_id) DO UPDATE SET
           clone_path = excluded.clone_path,
           remote_url = excluded.remote_url,
           default_branch = excluded.default_branch,
           commit_sha = excluded.commit_sha,
           checkout_status = excluded.checkout_status,
           runtime_capabilities_json = excluded.runtime_capabilities_json,
           source_type = excluded.source_type,
           last_fetched_at = excluded.last_fetched_at,
           last_error = excluded.last_error,
           updated_at = excluded.updated_at`
      )
      .run(
        input.validRepositoryId,
        input.clonePath,
        input.remoteUrl,
        input.defaultBranch,
        input.commitSha,
        input.checkoutStatus,
        jsonStringify(input.runtimeCapabilities),
        input.sourceType,
        input.lastFetchedAt,
        input.lastError ?? null,
        timestamp,
        timestamp
      );

    return this.getRepositoryCheckoutByValidRepositoryId(input.validRepositoryId)!;
  }

  getRepositoryCheckout(id: number): RepositoryCheckoutRecord | null {
    const row = this.db.prepare("SELECT * FROM repository_checkouts WHERE id = ?").get(id) as Record<string, unknown> | undefined;
    return row ? mapRepositoryCheckout(row) : null;
  }

  getRepositoryCheckoutByValidRepositoryId(validRepositoryId: number): RepositoryCheckoutRecord | null {
    const row = this.db
      .prepare("SELECT * FROM repository_checkouts WHERE valid_repository_id = ?")
      .get(validRepositoryId) as Record<string, unknown> | undefined;
    return row ? mapRepositoryCheckout(row) : null;
  }

  listRepositoryCheckouts(limit = 100): RepositoryCheckoutRecord[] {
    return (this.db
      .prepare("SELECT * FROM repository_checkouts ORDER BY updated_at DESC LIMIT ?")
      .all(limit) as Record<string, unknown>[]).map(mapRepositoryCheckout);
  }

  saveRepoAuditRun(input: SaveRepoAuditRunInput): RepoAuditRunRecord {
    const timestamp = nowIso();
    this.db
      .prepare(
        `INSERT INTO repo_audit_runs (
           valid_repository_id,
           repository_checkout_id,
           run_status,
           repo_classification,
           threat_model,
           technical_status,
           submission_posture,
           blocked_reason,
           artifact_root,
           inventory_summary_json,
           created_at,
           updated_at,
           completed_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(valid_repository_id) DO UPDATE SET
           repository_checkout_id = excluded.repository_checkout_id,
           run_status = excluded.run_status,
           repo_classification = excluded.repo_classification,
           threat_model = excluded.threat_model,
           technical_status = excluded.technical_status,
           submission_posture = excluded.submission_posture,
           blocked_reason = excluded.blocked_reason,
           artifact_root = excluded.artifact_root,
           inventory_summary_json = excluded.inventory_summary_json,
           updated_at = excluded.updated_at,
           completed_at = excluded.completed_at`
      )
      .run(
        input.validRepositoryId,
        input.repositoryCheckoutId,
        input.runStatus,
        input.repoClassification,
        input.threatModel,
        input.technicalStatus,
        input.submissionPosture,
        input.blockedReason,
        input.artifactRoot,
        jsonStringify(input.inventorySummary),
        timestamp,
        timestamp,
        input.completedAt ?? null
      );

    return this.getRepoAuditRunByValidRepositoryId(input.validRepositoryId)!;
  }

  getRepoAuditRun(id: number): RepoAuditRunRecord | null {
    const row = this.db.prepare("SELECT * FROM repo_audit_runs WHERE id = ?").get(id) as Record<string, unknown> | undefined;
    return row ? mapRepoAuditRun(row) : null;
  }

  getRepoAuditRunByValidRepositoryId(validRepositoryId: number): RepoAuditRunRecord | null {
    const row = this.db
      .prepare("SELECT * FROM repo_audit_runs WHERE valid_repository_id = ?")
      .get(validRepositoryId) as Record<string, unknown> | undefined;
    return row ? mapRepoAuditRun(row) : null;
  }

  listRepoAuditRuns(limit = 100): RepoAuditRunRecord[] {
    return (this.db
      .prepare("SELECT * FROM repo_audit_runs ORDER BY updated_at DESC LIMIT ?")
      .all(limit) as Record<string, unknown>[]).map(mapRepoAuditRun);
  }

  updateRepoAuditRun(
    id: number,
    changes: Partial<
      Pick<
        RepoAuditRunRecord,
        "runStatus" | "repoClassification" | "threatModel" | "technicalStatus" | "submissionPosture" | "blockedReason" | "inventorySummary" | "completedAt"
      >
    >
  ): RepoAuditRunRecord {
    const existing = this.getRepoAuditRun(id);
    if (!existing) {
      throw new Error(`Repo audit run ${id} not found.`);
    }
    const hasChange = <K extends keyof typeof changes>(key: K): boolean =>
      Object.prototype.hasOwnProperty.call(changes, key);

    this.db
      .prepare(
        `UPDATE repo_audit_runs
         SET run_status = ?, repo_classification = ?, threat_model = ?, technical_status = ?, submission_posture = ?,
             blocked_reason = ?, inventory_summary_json = ?, updated_at = ?, completed_at = ?
         WHERE id = ?`
      )
      .run(
        hasChange("runStatus") ? changes.runStatus : existing.runStatus,
        hasChange("repoClassification") ? changes.repoClassification : existing.repoClassification,
        hasChange("threatModel") ? changes.threatModel : existing.threatModel,
        hasChange("technicalStatus") ? changes.technicalStatus : existing.technicalStatus,
        hasChange("submissionPosture") ? changes.submissionPosture : existing.submissionPosture,
        hasChange("blockedReason") ? changes.blockedReason : existing.blockedReason,
        jsonStringify(hasChange("inventorySummary") ? changes.inventorySummary : existing.inventorySummary),
        nowIso(),
        hasChange("completedAt") ? changes.completedAt : existing.completedAt,
        id
      );

    return this.getRepoAuditRun(id)!;
  }

  saveAuditSurface(input: SaveAuditSurfaceInput): AuditSurfaceRecord {
    const timestamp = nowIso();
    this.db
      .prepare(
        `INSERT INTO audit_surfaces (
           repo_audit_run_id,
           surface_key,
           surface_title,
           scope_paths_json,
           hypothesis,
           status,
           assigned_worker,
           summary,
           raw_metadata_json,
           created_at,
           updated_at,
           completed_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(repo_audit_run_id, surface_key) DO UPDATE SET
           surface_title = excluded.surface_title,
           scope_paths_json = excluded.scope_paths_json,
           hypothesis = excluded.hypothesis,
           status = excluded.status,
           assigned_worker = excluded.assigned_worker,
           summary = excluded.summary,
           raw_metadata_json = excluded.raw_metadata_json,
           updated_at = excluded.updated_at,
           completed_at = excluded.completed_at`
      )
      .run(
        input.repoAuditRunId,
        input.surfaceKey,
        input.surfaceTitle,
        jsonStringify(input.scopePaths),
        input.hypothesis,
        input.status,
        input.assignedWorker ?? null,
        input.summary ?? null,
        jsonStringify(input.rawMetadata ?? {}),
        timestamp,
        timestamp,
        input.completedAt ?? null
      );

    return this.getAuditSurfaceByKey(input.repoAuditRunId, input.surfaceKey)!;
  }

  getAuditSurface(id: number): AuditSurfaceRecord | null {
    const row = this.db.prepare("SELECT * FROM audit_surfaces WHERE id = ?").get(id) as Record<string, unknown> | undefined;
    return row ? mapAuditSurface(row) : null;
  }

  getAuditSurfaceByKey(repoAuditRunId: number, surfaceKey: string): AuditSurfaceRecord | null {
    const row = this.db
      .prepare("SELECT * FROM audit_surfaces WHERE repo_audit_run_id = ? AND surface_key = ?")
      .get(repoAuditRunId, surfaceKey) as Record<string, unknown> | undefined;
    return row ? mapAuditSurface(row) : null;
  }

  listAuditSurfaces(limit = 200): AuditSurfaceRecord[] {
    return (this.db
      .prepare("SELECT * FROM audit_surfaces ORDER BY updated_at DESC LIMIT ?")
      .all(limit) as Record<string, unknown>[]).map(mapAuditSurface);
  }

  listAuditSurfacesForRun(repoAuditRunId: number): AuditSurfaceRecord[] {
    return (this.db
      .prepare("SELECT * FROM audit_surfaces WHERE repo_audit_run_id = ? ORDER BY created_at ASC, id ASC")
      .all(repoAuditRunId) as Record<string, unknown>[]).map(mapAuditSurface);
  }

  updateAuditSurface(
    id: number,
    changes: Partial<Pick<AuditSurfaceRecord, "status" | "assignedWorker" | "summary" | "rawMetadata" | "completedAt">>
  ): AuditSurfaceRecord {
    const existing = this.getAuditSurface(id);
    if (!existing) {
      throw new Error(`Audit surface ${id} not found.`);
    }

    this.db
      .prepare(
        `UPDATE audit_surfaces
         SET status = ?, assigned_worker = ?, summary = ?, raw_metadata_json = ?, updated_at = ?, completed_at = ?
         WHERE id = ?`
      )
      .run(
        changes.status ?? existing.status,
        changes.assignedWorker ?? existing.assignedWorker,
        changes.summary ?? existing.summary,
        jsonStringify(changes.rawMetadata ?? existing.rawMetadata),
        nowIso(),
        changes.completedAt ?? existing.completedAt,
        id
      );

    return this.getAuditSurface(id)!;
  }

  countActiveSurfacesForRun(repoAuditRunId: number): number {
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS count
         FROM audit_surfaces
         WHERE repo_audit_run_id = ?
           AND status IN ('pending', 'in_progress')`
      )
      .get(repoAuditRunId) as { count: number };
    return row.count;
  }

  listIssuesForRepoAuditRun(repoAuditRunId: number): PossibleCvssIssueRecord[] {
    return (this.db
      .prepare("SELECT * FROM possible_cvss_issues WHERE repo_audit_run_id = ? ORDER BY updated_at DESC, id DESC")
      .all(repoAuditRunId) as Record<string, unknown>[]).map(mapIssue);
  }

  createOrUpdateIssue(input: CreateIssueInput): PossibleCvssIssueRecord {
    const timestamp = nowIso();
    this.db
      .prepare(
        `INSERT INTO possible_cvss_issues (
           valid_repository_id,
           scanned_repository_id,
           repo_audit_run_id,
           origin_surface_id,
           fingerprint,
           external_issue_id,
           title,
           summary,
           evidence_excerpt,
           stage,
           status,
           confidence,
           suspected_issue_type,
           cvss_vector,
           cvss_score,
           technical_status,
           submission_posture,
           scope_confidence,
           primitive_confirmed,
           exploit_reproduced,
           report_path,
           review_report_path,
           evidence_paths_json,
           review_notes,
           raw_metadata_json,
           submitted_at,
           created_at,
           updated_at
         ) VALUES (
           ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?
         )
         ON CONFLICT(fingerprint) DO UPDATE SET
           repo_audit_run_id = excluded.repo_audit_run_id,
           origin_surface_id = excluded.origin_surface_id,
           external_issue_id = excluded.external_issue_id,
           title = excluded.title,
           summary = excluded.summary,
           evidence_excerpt = excluded.evidence_excerpt,
           stage = excluded.stage,
           status = excluded.status,
           confidence = excluded.confidence,
           suspected_issue_type = excluded.suspected_issue_type,
           cvss_vector = excluded.cvss_vector,
           cvss_score = excluded.cvss_score,
           technical_status = excluded.technical_status,
           submission_posture = excluded.submission_posture,
           scope_confidence = excluded.scope_confidence,
           primitive_confirmed = excluded.primitive_confirmed,
           exploit_reproduced = excluded.exploit_reproduced,
           report_path = excluded.report_path,
           review_report_path = excluded.review_report_path,
           evidence_paths_json = excluded.evidence_paths_json,
           review_notes = excluded.review_notes,
           raw_metadata_json = excluded.raw_metadata_json,
           updated_at = excluded.updated_at`
      )
      .run(
        input.validRepositoryId,
        input.scannedRepositoryId,
        input.repoAuditRunId ?? null,
        input.originSurfaceId ?? null,
        input.fingerprint,
        input.externalIssueId ?? null,
        input.title,
        input.summary,
        input.evidenceExcerpt ?? null,
        input.stage,
        input.status,
        input.confidence,
        input.suspectedIssueType ?? null,
        input.cvssVector ?? null,
        input.cvssScore ?? null,
        input.technicalStatus ?? "candidate",
        input.submissionPosture ?? "unknown",
        input.scopeConfidence ?? "unknown",
        input.primitiveConfirmed ? 1 : 0,
        input.exploitReproduced ? 1 : 0,
        input.reportPath ?? null,
        input.reviewReportPath ?? null,
        jsonStringify(input.evidencePaths ?? []),
        input.reviewNotes ?? null,
        jsonStringify(input.rawMetadata ?? {}),
        timestamp,
        timestamp
      );

    return this.getIssueByFingerprint(input.fingerprint)!;
  }

  getIssue(id: number): PossibleCvssIssueRecord | null {
    const row = this.db.prepare("SELECT * FROM possible_cvss_issues WHERE id = ?").get(id) as Record<string, unknown> | undefined;
    return row ? mapIssue(row) : null;
  }

  getIssueByFingerprint(fingerprint: string): PossibleCvssIssueRecord | null {
    const row = this.db
      .prepare("SELECT * FROM possible_cvss_issues WHERE fingerprint = ?")
      .get(fingerprint) as Record<string, unknown> | undefined;
    return row ? mapIssue(row) : null;
  }

  updateIssue(
    issueId: number,
    changes: Partial<
      Pick<
        PossibleCvssIssueRecord,
        | "title"
        | "summary"
        | "evidenceExcerpt"
        | "technicalStatus"
        | "submissionPosture"
        | "scopeConfidence"
        | "primitiveConfirmed"
        | "exploitReproduced"
        | "reportPath"
        | "reviewReportPath"
        | "evidencePaths"
        | "reviewNotes"
        | "rawMetadata"
      >
    >
  ): PossibleCvssIssueRecord {
    const existing = this.getIssue(issueId);
    if (!existing) {
      throw new Error(`Issue ${issueId} not found.`);
    }

    this.db
      .prepare(
        `UPDATE possible_cvss_issues
         SET title = ?, summary = ?, evidence_excerpt = ?, technical_status = ?, submission_posture = ?, scope_confidence = ?,
             primitive_confirmed = ?, exploit_reproduced = ?, report_path = ?, review_report_path = ?, evidence_paths_json = ?, review_notes = ?,
             raw_metadata_json = ?, updated_at = ?
         WHERE id = ?`
      )
      .run(
        changes.title ?? existing.title,
        changes.summary ?? existing.summary,
        changes.evidenceExcerpt ?? existing.evidenceExcerpt,
        changes.technicalStatus ?? existing.technicalStatus,
        changes.submissionPosture ?? existing.submissionPosture,
        changes.scopeConfidence ?? existing.scopeConfidence,
        (changes.primitiveConfirmed ?? existing.primitiveConfirmed) ? 1 : 0,
        (changes.exploitReproduced ?? existing.exploitReproduced) ? 1 : 0,
        changes.reportPath ?? existing.reportPath,
        changes.reviewReportPath ?? existing.reviewReportPath,
        jsonStringify(changes.evidencePaths ?? existing.evidencePaths),
        changes.reviewNotes ?? existing.reviewNotes,
        jsonStringify(changes.rawMetadata ?? existing.rawMetadata),
        nowIso(),
        issueId
      );

    return this.getIssue(issueId)!;
  }

  listIssues(limit = 200): PossibleCvssIssueRecord[] {
    return (this.db
      .prepare("SELECT * FROM possible_cvss_issues ORDER BY updated_at DESC LIMIT ?")
      .all(limit) as Record<string, unknown>[]).map(mapIssue);
  }

  listOpenIssues(limit = 200): PossibleCvssIssueRecord[] {
    return (this.db
      .prepare(
        `SELECT *
         FROM possible_cvss_issues
         WHERE status = 'open'
         ORDER BY updated_at DESC, id DESC
         LIMIT ?`
      )
      .all(limit) as Record<string, unknown>[]).map(mapIssue);
  }

  listReadyToSubmitIssues(limit = 20): PossibleCvssIssueRecord[] {
    return (this.db
      .prepare(
        `SELECT *
         FROM possible_cvss_issues
         WHERE stage = 'submit_ready'
           AND status = 'open'
         ORDER BY updated_at DESC, id DESC
         LIMIT ?`
      )
      .all(limit) as Record<string, unknown>[]).map(mapIssue);
  }

  listIssuesForValidRepository(validRepositoryId: number): PossibleCvssIssueRecord[] {
    return (this.db
      .prepare("SELECT * FROM possible_cvss_issues WHERE valid_repository_id = ? ORDER BY updated_at DESC, id DESC")
      .all(validRepositoryId) as Record<string, unknown>[]).map(mapIssue);
  }

  countIssuesForValidRepository(validRepositoryId: number): number {
    const row = this.db
      .prepare("SELECT COUNT(*) AS count FROM possible_cvss_issues WHERE valid_repository_id = ?")
      .get(validRepositoryId) as { count: number };
    return row.count;
  }

  advanceIssueStage(
    issueId: number,
    changes: Partial<
      Pick<
        PossibleCvssIssueRecord,
        | "stage"
        | "status"
        | "confidence"
        | "suspectedIssueType"
        | "cvssVector"
        | "cvssScore"
        | "technicalStatus"
        | "submissionPosture"
        | "scopeConfidence"
        | "primitiveConfirmed"
        | "exploitReproduced"
        | "reportPath"
        | "reviewReportPath"
        | "evidencePaths"
        | "reviewNotes"
      >
    >
  ): PossibleCvssIssueRecord {
    const existing = this.getIssue(issueId);
    if (!existing) {
      throw new Error(`Issue ${issueId} not found.`);
    }

    this.db
      .prepare(
        `UPDATE possible_cvss_issues
         SET stage = ?, status = ?, confidence = ?, suspected_issue_type = ?, cvss_vector = ?, cvss_score = ?,
             technical_status = ?, submission_posture = ?, scope_confidence = ?, primitive_confirmed = ?, exploit_reproduced = ?,
             report_path = ?, review_report_path = ?, evidence_paths_json = ?, review_notes = ?, updated_at = ?, submitted_at = ?
         WHERE id = ?`
      )
      .run(
        changes.stage ?? existing.stage,
        changes.status ?? existing.status,
        changes.confidence ?? existing.confidence,
        changes.suspectedIssueType ?? existing.suspectedIssueType,
        changes.cvssVector ?? existing.cvssVector,
        changes.cvssScore ?? existing.cvssScore,
        changes.technicalStatus ?? existing.technicalStatus,
        changes.submissionPosture ?? existing.submissionPosture,
        changes.scopeConfidence ?? existing.scopeConfidence,
        (changes.primitiveConfirmed ?? existing.primitiveConfirmed) ? 1 : 0,
        (changes.exploitReproduced ?? existing.exploitReproduced) ? 1 : 0,
        changes.reportPath ?? existing.reportPath,
        changes.reviewReportPath ?? existing.reviewReportPath,
        jsonStringify(changes.evidencePaths ?? existing.evidencePaths),
        changes.reviewNotes ?? existing.reviewNotes,
        nowIso(),
        changes.status === "submitted" ? nowIso() : existing.submittedAt,
        issueId
      );

    return this.getIssue(issueId)!;
  }

  markIssueApproved(issueId: number): PossibleCvssIssueRecord {
    const issue = this.advanceIssueStage(issueId, {
      stage: "submitted",
      status: "submitted"
    });
    this.cancelActiveJobsForEntity("possible_cvss_issue", issueId);
    return issue;
  }

  markIssueRejected(issueId: number, reason: string): PossibleCvssIssueRecord {
    const issue = this.advanceIssueStage(issueId, {
      stage: "rejected",
      status: "rejected",
      reviewNotes: reason
    });
    this.cancelActiveJobsForEntity("possible_cvss_issue", issueId);
    return issue;
  }

  enqueueJob(input: EnqueueJobInput): QueueJobRecord {
    const timestamp = nowIso();
    const availableAt = input.delaySeconds ? addSeconds(timestamp, input.delaySeconds) : timestamp;
    const rootValidRepositoryId = input.rootValidRepositoryId ?? this.resolveRootValidRepositoryId(input.entityType, input.entityId);
    this.db
      .prepare(
        `INSERT OR IGNORE INTO queue_jobs (
           job_type,
           entity_type,
           root_valid_repository_id,
           entity_id,
           stage,
           status,
           priority,
           payload_json,
           attempt_count,
           available_at,
           lease_expires_at,
           worker_id,
           last_error,
           created_at,
           updated_at
         ) VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, 0, ?, NULL, NULL, NULL, ?, ?)`
      )
      .run(
        input.jobType,
        input.entityType,
        rootValidRepositoryId,
        input.entityId,
        input.stage,
        input.priority ?? 0,
        jsonStringify(input.payload ?? {}),
        availableAt,
        timestamp,
        timestamp
      );

    const job = this.getActiveQueueJob(input.jobType, input.entityType, input.entityId, input.stage);
    if (!job) {
      throw new Error("Failed to enqueue queue job.");
    }
    if (job.rootValidRepositoryId === null && rootValidRepositoryId !== null) {
      this.db.prepare("UPDATE queue_jobs SET root_valid_repository_id = ?, updated_at = ? WHERE id = ?").run(rootValidRepositoryId, nowIso(), job.id);
    }

    this.recordQueueHistory(job.id, "enqueue", null, null);
    return this.getQueueJob(job.id)!;
  }

  getQueueJob(id: number): QueueJobRecord | null {
    const row = this.db.prepare("SELECT * FROM queue_jobs WHERE id = ?").get(id) as Record<string, unknown> | undefined;
    return row ? mapQueueJob(row) : null;
  }

  listQueueJobs(limit = 200, filter: QueueListFilter = {}): QueueJobRecord[] {
    this.reapExpiredJobLeases();
    const clauses: string[] = [];
    const params: unknown[] = [];
    if (filter.status) {
      clauses.push("status = ?");
      params.push(filter.status);
    }
    if (filter.entityType) {
      clauses.push("entity_type = ?");
      params.push(filter.entityType);
    }
    if (filter.rootValidRepositoryId !== undefined) {
      if (filter.rootValidRepositoryId === null) {
        clauses.push("root_valid_repository_id IS NULL");
      } else {
        clauses.push("root_valid_repository_id = ?");
        params.push(filter.rootValidRepositoryId);
      }
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(" AND ")}` : "";
    return (this.db
      .prepare(`SELECT * FROM queue_jobs ${where} ORDER BY priority DESC, updated_at DESC LIMIT ?`)
      .all(...params, limit) as Record<string, unknown>[]).map(mapQueueJob);
  }

  listQueueJobsForRootValidRepositoryId(rootValidRepositoryId: number, limit = 2000): QueueJobRecord[] {
    this.reapExpiredJobLeases();
    return (this.db
      .prepare(
        `SELECT *
         FROM queue_jobs
         WHERE root_valid_repository_id = ?
         ORDER BY
           CASE status
             WHEN 'pending' THEN 0
             WHEN 'leased' THEN 1
             WHEN 'waiting_for_agent' THEN 2
             WHEN 'dead_letter' THEN 3
             ELSE 4
           END,
           priority DESC,
           available_at ASC,
           id ASC
         LIMIT ?`
      )
      .all(rootValidRepositoryId, limit) as Record<string, unknown>[]).map(mapQueueJob);
  }

  listQueueHistory(queueJobId: number): QueueHistoryRecord[] {
    return (this.db
      .prepare("SELECT * FROM queue_history WHERE queue_job_id = ? ORDER BY id DESC")
      .all(queueJobId) as Record<string, unknown>[]).map(mapQueueHistory);
  }

  listRecentQueueEvents(limit = 20): Array<{
    id: number;
    queueJobId: number;
    action: string;
    detail: string | null;
    workerId: string | null;
    createdAt: string;
    jobType: string | null;
    entityType: string | null;
    entityId: number | null;
    stage: string | null;
    jobStatus: string | null;
  }> {
    return this.db
      .prepare(
        `SELECT
           qh.id,
           qh.queue_job_id AS queueJobId,
           qh.action,
           qh.detail,
           qh.worker_id AS workerId,
           qh.created_at AS createdAt,
           qj.job_type AS jobType,
           qj.entity_type AS entityType,
           qj.entity_id AS entityId,
           qj.stage,
           qj.status AS jobStatus
         FROM queue_history qh
         LEFT JOIN queue_jobs qj ON qj.id = qh.queue_job_id
         ORDER BY qh.id DESC
         LIMIT ?`
      )
      .all(limit) as Array<{
      id: number;
      queueJobId: number;
      action: string;
      detail: string | null;
      workerId: string | null;
      createdAt: string;
      jobType: string | null;
      entityType: string | null;
      entityId: number | null;
      stage: string | null;
      jobStatus: string | null;
    }>;
  }

  claimNextJob(workerId: string, filter: JobClaimFilter, leaseSeconds: number): QueueJobRecord | null {
    this.reapExpiredJobLeases();
    const timestamp = nowIso();
    const leaseExpiresAt = addSeconds(timestamp, leaseSeconds);
    const stages = filter.stages?.filter(Boolean) ?? [];
    const stageClause = stages.length > 0 ? `AND stage IN (${stages.map(() => "?").join(", ")})` : "";
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const row = this.db
        .prepare(
          `SELECT *
           FROM queue_jobs
           WHERE status IN ('pending', 'leased')
             AND available_at <= ?
             AND (? IS NULL OR job_type = ?)
             AND (? IS NULL OR entity_type = ?)
             AND (? IS NULL OR root_valid_repository_id = ?)
             ${stageClause}
             AND (status = 'pending' OR lease_expires_at <= ?)
           ORDER BY priority DESC, available_at ASC, id ASC
           LIMIT 1`
        )
        .get(
          timestamp,
          filter.jobType ?? null,
          filter.jobType ?? null,
          filter.entityType ?? null,
          filter.entityType ?? null,
          filter.rootValidRepositoryId ?? null,
          filter.rootValidRepositoryId ?? null,
          ...stages,
          timestamp
        ) as Record<string, unknown> | undefined;

      if (!row) {
        this.db.exec("COMMIT");
        return null;
      }

      const leaseToken = generateLeaseToken();
      this.db
        .prepare(
          `UPDATE queue_jobs
           SET status = 'leased',
               worker_id = ?,
               lease_expires_at = ?,
               lease_token = ?,
               leased_at = ?,
               attempt_count = attempt_count + 1,
               updated_at = ?
           WHERE id = ?`
        )
        .run(workerId, leaseExpiresAt, leaseToken, timestamp, timestamp, row.id);
      this.db.exec("COMMIT");
      this.recordQueueHistory(Number(row.id), "claim", null, workerId);
      return this.getQueueJob(Number(row.id));
    } catch (error) {
      this.db.exec("ROLLBACK");
      throw error;
    }
  }

  renewJobLease(jobId: number, workerId: string, leaseToken: string, leaseSeconds: number): QueueJobRecord {
    const timestamp = nowIso();
    const leaseExpiresAt = addSeconds(timestamp, leaseSeconds);
    const result = this.db
      .prepare(
        `UPDATE queue_jobs
         SET worker_id = ?, lease_expires_at = ?, updated_at = ?
         WHERE id = ? AND lease_token = ? AND status = 'leased'`
      )
      .run(workerId, leaseExpiresAt, timestamp, jobId, leaseToken);
    if (result.changes === 0) {
      throw new LeaseExpiredError(jobId);
    }
    this.recordQueueHistory(jobId, "lease_renewed", leaseExpiresAt, workerId);
    return this.getQueueJob(jobId)!;
  }

  completeJob(jobId: number, workerId: string | null, leaseToken?: string | null): void {
    const timestamp = nowIso();
    if (leaseToken) {
      const result = this.db
        .prepare(
          "UPDATE queue_jobs SET status = 'done', worker_id = ?, lease_expires_at = NULL, lease_token = NULL, last_error = NULL, completed_at = ?, updated_at = ? WHERE id = ? AND lease_token = ?"
        )
        .run(workerId, timestamp, timestamp, jobId, leaseToken);
      if (result.changes === 0) {
        throw new LeaseExpiredError(jobId);
      }
    } else {
      this.db
        .prepare(
          "UPDATE queue_jobs SET status = 'done', worker_id = ?, lease_expires_at = NULL, lease_token = NULL, last_error = NULL, completed_at = ?, updated_at = ? WHERE id = ?"
        )
        .run(workerId, timestamp, timestamp, jobId);
    }
    this.recordQueueHistory(jobId, "complete", null, workerId);
  }

  retryJob(jobId: number, errorMessage: string, delaySeconds: number, workerId: string | null, leaseToken?: string | null): void {
    const timestamp = nowIso();
    if (leaseToken) {
      const result = this.db
        .prepare(
          `UPDATE queue_jobs
           SET status = 'pending',
               available_at = ?,
               lease_expires_at = NULL,
               lease_token = NULL,
               worker_id = NULL,
               last_error = ?,
               updated_at = ?
           WHERE id = ? AND lease_token = ?`
        )
        .run(addSeconds(timestamp, delaySeconds), errorMessage, timestamp, jobId, leaseToken);
      if (result.changes === 0) {
        throw new LeaseExpiredError(jobId);
      }
    } else {
      this.db
        .prepare(
          `UPDATE queue_jobs
           SET status = 'pending',
               available_at = ?,
               lease_expires_at = NULL,
               lease_token = NULL,
               worker_id = NULL,
               last_error = ?,
               updated_at = ?
           WHERE id = ?`
        )
        .run(addSeconds(timestamp, delaySeconds), errorMessage, timestamp, jobId);
    }
    this.recordQueueHistory(jobId, "retry", errorMessage, workerId);
  }

  moveJobToDeadLetter(jobId: number, errorMessage: string, workerId: string | null, leaseToken?: string | null): void {
    const timestamp = nowIso();
    if (leaseToken) {
      const result = this.db
        .prepare(
          `UPDATE queue_jobs
           SET status = 'dead_letter',
               lease_expires_at = NULL,
               lease_token = NULL,
               worker_id = NULL,
               last_error = ?,
               completed_at = ?,
               updated_at = ?
           WHERE id = ? AND lease_token = ?`
        )
        .run(errorMessage, timestamp, timestamp, jobId, leaseToken);
      if (result.changes === 0) {
        throw new LeaseExpiredError(jobId);
      }
    } else {
      this.db
        .prepare(
          `UPDATE queue_jobs
           SET status = 'dead_letter',
               lease_expires_at = NULL,
               lease_token = NULL,
               worker_id = NULL,
               last_error = ?,
               completed_at = ?,
               updated_at = ?
           WHERE id = ?`
        )
        .run(errorMessage, timestamp, timestamp, jobId);
    }
    this.recordQueueHistory(jobId, "dead_letter", errorMessage, workerId);
  }

  replayDeadLetterJob(jobId: number): QueueJobRecord {
    const job = this.getQueueJob(jobId);
    if (!job) {
      throw new Error(`Queue job ${jobId} not found.`);
    }
    if (job.status !== "dead_letter") {
      throw new Error(`Queue job ${jobId} is not in dead_letter status (current: ${job.status}).`);
    }
    const timestamp = nowIso();
    this.db
      .prepare(
        `UPDATE queue_jobs
         SET status = 'pending',
             attempt_count = 0,
             available_at = ?,
             lease_expires_at = NULL,
             lease_token = NULL,
             leased_at = NULL,
             completed_at = NULL,
             worker_id = NULL,
             updated_at = ?
         WHERE id = ?`
      )
      .run(timestamp, timestamp, jobId);
    this.recordQueueHistory(jobId, "replay", "replayed from dead_letter", null);
    return this.getQueueJob(jobId)!;
  }

  markJobWaitingForAgent(jobId: number, workerId: string | null): void {
    this.db
      .prepare(
        "UPDATE queue_jobs SET status = 'waiting_for_agent', lease_expires_at = NULL, worker_id = NULL, updated_at = ? WHERE id = ?"
      )
      .run(nowIso(), jobId);
    this.recordQueueHistory(jobId, "waiting_for_agent", null, workerId);
  }

  resumeWaitingJob(jobId: number): void {
    this.db
      .prepare(
        "UPDATE queue_jobs SET status = 'pending', available_at = ?, lease_expires_at = NULL, worker_id = NULL, updated_at = ? WHERE id = ?"
      )
      .run(nowIso(), nowIso(), jobId);
    this.recordQueueHistory(jobId, "resume", "agent_result_ready", null);
  }

  cancelJob(jobId: number): void {
    this.db.prepare("UPDATE queue_jobs SET status = 'cancelled', updated_at = ? WHERE id = ?").run(nowIso(), jobId);
    this.recordQueueHistory(jobId, "cancel", null, null);
  }

  reprioritizeJob(jobId: number, priority: number): void {
    this.db.prepare("UPDATE queue_jobs SET priority = ?, updated_at = ? WHERE id = ?").run(priority, nowIso(), jobId);
    this.recordQueueHistory(jobId, "reprioritize", `priority=${priority}`, null);
  }

  cancelActiveJobsForEntity(entityType: QueueJobRecord["entityType"], entityId: number): void {
    const jobs = this.db
      .prepare("SELECT id FROM queue_jobs WHERE entity_type = ? AND entity_id = ? AND status IN ('pending', 'leased', 'waiting_for_agent')")
      .all(entityType, entityId) as Array<{ id: number }>;
    for (const job of jobs) {
      this.cancelJob(job.id);
    }
  }

  cancelActiveJobsForRootValidRepositoryId(rootValidRepositoryId: number): void {
    const jobs = this.db
      .prepare(
        `SELECT id
         FROM queue_jobs
         WHERE root_valid_repository_id = ?
           AND status IN ('pending', 'leased', 'waiting_for_agent')`
      )
      .all(rootValidRepositoryId) as Array<{ id: number }>;
    for (const job of jobs) {
      this.cancelJob(job.id);
    }
  }

  createAgentTask(input: {
    queueJobId: number;
    issueId: number | null;
    stage: string;
    promptText: string;
    context: Record<string, unknown>;
    schemaVersion: string;
  }): AgentTaskRecord {
    const existing = this.getOpenAgentTaskForJob(input.queueJobId);
    if (existing) {
      return existing;
    }

    const timestamp = nowIso();
    const result = this.db
      .prepare(
        `INSERT INTO agent_tasks (
           queue_job_id,
           issue_id,
           stage,
           status,
           prompt_text,
           context_json,
           schema_version,
           claimed_by,
           result_json,
           raw_artifact_path,
           created_at,
           updated_at,
           completed_at
         ) VALUES (?, ?, ?, 'pending', ?, ?, ?, NULL, NULL, NULL, ?, ?, NULL)`
      )
      .run(input.queueJobId, input.issueId ?? null, input.stage, input.promptText, jsonStringify(input.context), input.schemaVersion, timestamp, timestamp) as {
      lastInsertRowid: number;
    };

    return this.getAgentTask(Number(result.lastInsertRowid))!;
  }

  getAgentTask(id: number): AgentTaskRecord | null {
    const row = this.db.prepare("SELECT * FROM agent_tasks WHERE id = ?").get(id) as Record<string, unknown> | undefined;
    return row ? mapAgentTask(row) : null;
  }

  getOpenAgentTaskForJob(queueJobId: number): AgentTaskRecord | null {
    const row = this.db
      .prepare("SELECT * FROM agent_tasks WHERE queue_job_id = ? AND status IN ('pending', 'claimed') ORDER BY id DESC LIMIT 1")
      .get(queueJobId) as Record<string, unknown> | undefined;
    return row ? mapAgentTask(row) : null;
  }

  getCompletedAgentTaskForJob(queueJobId: number): AgentTaskRecord | null {
    const row = this.db
      .prepare("SELECT * FROM agent_tasks WHERE queue_job_id = ? AND status = 'completed' ORDER BY id DESC LIMIT 1")
      .get(queueJobId) as Record<string, unknown> | undefined;
    return row ? mapAgentTask(row) : null;
  }

  listAgentTasks(limit = 100): AgentTaskRecord[] {
    return (this.db
      .prepare("SELECT * FROM agent_tasks ORDER BY updated_at DESC LIMIT ?")
      .all(limit) as Record<string, unknown>[]).map(mapAgentTask);
  }

  pullPendingAgentTasks(limit = 20): AgentTaskRecord[] {
    return (this.db
      .prepare("SELECT * FROM agent_tasks WHERE status IN ('pending', 'claimed') ORDER BY created_at ASC LIMIT ?")
      .all(limit) as Record<string, unknown>[]).map(mapAgentTask);
  }

  claimAgentTask(id: number, claimedBy: string): AgentTaskRecord {
    this.db
      .prepare("UPDATE agent_tasks SET status = 'claimed', claimed_by = ?, updated_at = ? WHERE id = ?")
      .run(claimedBy, nowIso(), id);
    return this.getAgentTask(id)!;
  }

  completeAgentTask(id: number, resultJson: Record<string, unknown>, rawArtifactPath: string | null): AgentTaskRecord {
    const task = this.getAgentTask(id);
    if (!task) {
      throw new Error(`Agent task ${id} not found.`);
    }

    const timestamp = nowIso();
    this.db
      .prepare(
        `UPDATE agent_tasks
         SET status = 'completed',
             result_json = ?,
             raw_artifact_path = ?,
             updated_at = ?,
             completed_at = ?
         WHERE id = ?`
      )
      .run(jsonStringify(resultJson), rawArtifactPath, timestamp, timestamp, id);
    this.resumeWaitingJob(task.queueJobId);
    return this.getAgentTask(id)!;
  }

  recordWorkerHeartbeat(workerId: string, workerType: string, currentJobId: number | null, capabilities: string[]): void {
    this.reapExpiredJobLeases();
    this.pruneStaleWorkerHeartbeats();
    this.db
      .prepare(
        `INSERT INTO worker_heartbeats (worker_id, worker_type, current_job_id, capabilities_json, last_heartbeat_at)
         VALUES (?, ?, ?, ?, ?)
         ON CONFLICT(worker_id) DO UPDATE SET
           worker_type = excluded.worker_type,
           current_job_id = excluded.current_job_id,
           capabilities_json = excluded.capabilities_json,
           last_heartbeat_at = excluded.last_heartbeat_at`
      )
      .run(workerId, workerType, currentJobId, jsonStringify(capabilities), nowIso());
  }

  listWorkers(): WorkerHeartbeatRecord[] {
    this.pruneStaleWorkerHeartbeats();
    return (this.db
      .prepare("SELECT * FROM worker_heartbeats ORDER BY last_heartbeat_at DESC")
      .all() as Record<string, unknown>[]).map((row) => ({
      workerId: String(row.worker_id),
      workerType: String(row.worker_type),
      currentJobId: row.current_job_id === null ? null : Number(row.current_job_id),
      capabilities: parseJson<string[]>(String(row.capabilities_json ?? "[]"), []),
      lastHeartbeatAt: String(row.last_heartbeat_at)
    }));
  }

  listRecentQueueErrors(limit = 12): Array<{
    id: number;
    jobType: string;
    entityType: string;
    entityId: number;
    stage: string;
    status: string;
    attemptCount: number;
    workerId: string | null;
    lastError: string;
    updatedAt: string;
  }> {
    return this.db
      .prepare(
        `SELECT
           id,
           job_type AS jobType,
           entity_type AS entityType,
           entity_id AS entityId,
           stage,
           status,
           attempt_count AS attemptCount,
           worker_id AS workerId,
           last_error AS lastError,
           updated_at AS updatedAt
         FROM queue_jobs
         WHERE last_error IS NOT NULL
         ORDER BY updated_at DESC, id DESC
         LIMIT ?`
      )
      .all(limit) as Array<{
      id: number;
      jobType: string;
      entityType: string;
      entityId: number;
      stage: string;
      status: string;
      attemptCount: number;
      workerId: string | null;
      lastError: string;
      updatedAt: string;
    }>;
  }

  deleteWorkerHeartbeat(workerId: string): void {
    this.db.prepare("DELETE FROM worker_heartbeats WHERE worker_id = ?").run(workerId);
  }

  pruneStaleWorkerHeartbeats(maxAgeSeconds = STALE_WORKER_PRUNE_SECONDS): number {
    const result = this.db
      .prepare("DELETE FROM worker_heartbeats WHERE last_heartbeat_at < ?")
      .run(addSeconds(nowIso(), -maxAgeSeconds)) as { changes?: number };
    return Number(result.changes ?? 0);
  }

  reapExpiredJobLeases(): number {
    const timestamp = nowIso();
    const expiredJobs = this.db
      .prepare(
        `SELECT id, worker_id AS workerId
         FROM queue_jobs
         WHERE status = 'leased'
           AND lease_expires_at IS NOT NULL
           AND lease_expires_at <= ?`
      )
      .all(timestamp) as Array<{ id: number; workerId: string | null }>;

    if (expiredJobs.length === 0) {
      return 0;
    }

    this.db
      .prepare(
        `UPDATE queue_jobs
         SET status = 'pending',
             available_at = ?,
             lease_expires_at = NULL,
             worker_id = NULL,
             updated_at = ?
         WHERE status = 'leased'
           AND lease_expires_at IS NOT NULL
           AND lease_expires_at <= ?`
      )
      .run(timestamp, timestamp, timestamp);

    for (const job of expiredJobs) {
      this.recordQueueHistory(job.id, "lease_expired", null, job.workerId);
    }

    return expiredJobs.length;
  }

  recordLlmRun(input: {
    queueJobId: number | null;
    issueId: number | null;
    provider: string;
    model: string;
    executorType: string;
    promptText: string;
    resultJson: Record<string, unknown> | null;
    errorText: string | null;
  }): void {
    this.db
      .prepare(
        `INSERT INTO llm_runs (
           queue_job_id, issue_id, provider, model, executor_type, prompt_text, result_json, error_text, created_at
         ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        input.queueJobId,
        input.issueId,
        input.provider,
        input.model,
        input.executorType,
        input.promptText,
        input.resultJson ? jsonStringify(input.resultJson) : null,
        input.errorText,
        nowIso()
      );
  }

  listRecentLlmRuns(limit = 12): Array<{
    id: number;
    queueJobId: number | null;
    issueId: number | null;
    provider: string;
    model: string;
    executorType: string;
    resultJson: Record<string, unknown> | null;
    errorText: string | null;
    createdAt: string;
  }> {
    return (this.db
      .prepare(
        `SELECT
           id,
           queue_job_id AS queueJobId,
           issue_id AS issueId,
           provider,
           model,
           executor_type AS executorType,
           result_json AS resultJson,
           error_text AS errorText,
           created_at AS createdAt
         FROM llm_runs
         ORDER BY id DESC
         LIMIT ?`
      )
      .all(limit) as Array<Record<string, unknown>>).map((row) => ({
      id: Number(row.id),
      queueJobId: row.queueJobId === null ? null : Number(row.queueJobId),
      issueId: row.issueId === null ? null : Number(row.issueId),
      provider: String(row.provider),
      model: String(row.model),
      executorType: String(row.executorType),
      resultJson: row.resultJson === null ? null : parseJson<Record<string, unknown>>(String(row.resultJson), {}),
      errorText: row.errorText === null ? null : String(row.errorText),
      createdAt: String(row.createdAt)
    }));
  }

  getStats(): Record<string, number> {
    this.reapExpiredJobLeases();
    return this.db
      .prepare(
        `SELECT
           (SELECT COUNT(*) FROM scanned_repositories) AS scannedRepositories,
           (SELECT COUNT(*) FROM valid_repositories) AS validRepositories,
           (SELECT COUNT(*) FROM repository_checkouts) AS repositoryCheckouts,
           (SELECT COUNT(*) FROM repo_audit_runs) AS repoAuditRuns,
           (SELECT COUNT(*) FROM audit_surfaces) AS auditSurfaces,
           (SELECT COUNT(*) FROM possible_cvss_issues) AS possibleCvssIssues,
           (SELECT COUNT(*) FROM queue_jobs WHERE status = 'pending') AS pendingJobs,
           (SELECT COUNT(*) FROM queue_jobs WHERE status = 'waiting_for_agent') AS waitingForAgentJobs,
           (SELECT COUNT(*) FROM queue_jobs WHERE status = 'dead_letter') AS deadLetterJobs,
           (SELECT COUNT(*) FROM agent_tasks WHERE status IN ('pending', 'claimed')) AS openAgentTasks`
      )
      .get() as Record<string, number>;
  }

  countActiveQueueJobsForRootValidRepositoryId(rootValidRepositoryId: number): number {
    this.reapExpiredJobLeases();
    const row = this.db
      .prepare(
        `SELECT COUNT(*) AS count
         FROM queue_jobs
         WHERE root_valid_repository_id = ?
           AND status IN ('pending', 'leased', 'waiting_for_agent')`
      )
      .get(rootValidRepositoryId) as { count: number };
    return row.count;
  }

  selectNextRepoAuditRootValidRepositoryId(): number | null {
    this.reapExpiredJobLeases();

    const activeRootRow = this.db
      .prepare(
        `SELECT
           root_valid_repository_id AS rootValidRepositoryId,
           MAX(priority) AS maxPriority,
           MIN(available_at) AS firstAvailableAt,
           MIN(id) AS firstJobId
         FROM queue_jobs
         WHERE job_type IN ('repo_audit', 'finding_work')
           AND status IN ('pending', 'leased', 'waiting_for_agent')
           AND root_valid_repository_id IS NOT NULL
           AND NOT (
             job_type = 'repo_audit'
             AND entity_type = 'valid_repository'
             AND stage = 'repo_checkout'
           )
         GROUP BY root_valid_repository_id
         ORDER BY maxPriority DESC, firstAvailableAt ASC, firstJobId ASC
         LIMIT 1`
      )
      .get() as { rootValidRepositoryId: number | null } | undefined;
    if (activeRootRow?.rootValidRepositoryId !== null && activeRootRow?.rootValidRepositoryId !== undefined) {
      return Number(activeRootRow.rootValidRepositoryId);
    }

    const checkoutRow = this.db
      .prepare(
        `SELECT root_valid_repository_id AS rootValidRepositoryId
         FROM queue_jobs
         WHERE job_type = 'repo_audit'
           AND entity_type = 'valid_repository'
           AND stage = 'repo_checkout'
           AND status IN ('pending', 'leased', 'waiting_for_agent')
           AND root_valid_repository_id IS NOT NULL
         ORDER BY priority DESC, available_at ASC, id ASC
         LIMIT 1`
      )
      .get() as { rootValidRepositoryId: number | null } | undefined;
    if (checkoutRow?.rootValidRepositoryId !== null && checkoutRow?.rootValidRepositoryId !== undefined) {
      return Number(checkoutRow.rootValidRepositoryId);
    }
    return null;
  }

  getActiveQueueJob(
    jobType: string,
    entityType: QueueJobRecord["entityType"],
    entityId: number,
    stage: string
  ): QueueJobRecord | null {
    const row = this.db
      .prepare(
        `SELECT * FROM queue_jobs
         WHERE job_type = ? AND entity_type = ? AND entity_id = ? AND stage = ? AND status IN ('pending', 'leased', 'waiting_for_agent')
         LIMIT 1`
      )
      .get(jobType, entityType, entityId, stage) as Record<string, unknown> | undefined;
    return row ? mapQueueJob(row) : null;
  }

  recordQueueHistory(queueJobId: number, action: string, detail: string | null, workerId: string | null): void {
    this.db
      .prepare("INSERT INTO queue_history (queue_job_id, action, detail, worker_id, created_at) VALUES (?, ?, ?, ?, ?)")
      .run(queueJobId, action, detail, workerId, nowIso());
  }

  migrateLegacyAuditPipeline(): void {
    const activeValidRepoDiscoveryJobs = this.db
      .prepare(
        `SELECT id, entity_id AS entityId, priority
         FROM queue_jobs
         WHERE job_type = 'issue_work'
           AND entity_type = 'valid_repository'
           AND stage = 'issue_discovery'
           AND status IN ('pending', 'leased', 'waiting_for_agent')`
      )
      .all() as Array<{ id: number; entityId: number; priority: number }>;

    for (const job of activeValidRepoDiscoveryJobs) {
      const existingRepoCheckout = this.getActiveQueueJob("repo_audit", "valid_repository", job.entityId, "repo_checkout");
      if (!existingRepoCheckout) {
        this.enqueueJob({
          jobType: "repo_audit",
          entityType: "valid_repository",
          entityId: job.entityId,
          stage: "repo_checkout",
          priority: job.priority
        });
      }
      this.cancelJob(job.id);
    }

    const openIssues = this.db
      .prepare(
        `SELECT id, stage
         FROM possible_cvss_issues
         WHERE status = 'open'
           AND stage IN ('triage', 'reproduce', 'verify')`
      )
      .all() as Array<{ id: number; stage: string }>;

    for (const issue of openIssues) {
      const migratedStage = mapLegacyIssueStage(issue.stage);
      this.db.prepare("UPDATE possible_cvss_issues SET stage = ?, updated_at = ? WHERE id = ?").run(migratedStage, nowIso(), issue.id);
      const existing = this.getActiveQueueJob("finding_work", "possible_cvss_issue", issue.id, migratedStage);
      if (!existing) {
        this.enqueueJob({
          jobType: "finding_work",
          entityType: "possible_cvss_issue",
          entityId: issue.id,
          stage: migratedStage,
          priority: 50
        });
      }
    }

    const legacyIssueJobs = this.db
      .prepare(
        `SELECT id, entity_id AS entityId, stage, priority
         FROM queue_jobs
         WHERE job_type = 'issue_work'
           AND entity_type = 'possible_cvss_issue'
           AND stage IN ('triage', 'reproduce', 'verify')
           AND status IN ('pending', 'leased', 'waiting_for_agent')`
      )
      .all() as Array<{ id: number; entityId: number; stage: string; priority: number }>;

    for (const job of legacyIssueJobs) {
      const migratedStage = mapLegacyIssueStage(job.stage);
      const existing = this.getActiveQueueJob("finding_work", "possible_cvss_issue", job.entityId, migratedStage);
      if (!existing) {
        this.enqueueJob({
          jobType: "finding_work",
          entityType: "possible_cvss_issue",
          entityId: job.entityId,
          stage: migratedStage,
          priority: job.priority
        });
      }
      this.cancelJob(job.id);
    }

    const validRepositories = this.db
      .prepare("SELECT id FROM valid_repositories WHERE repository_status = 'active'")
      .all() as Array<{ id: number }>;
    for (const repository of validRepositories) {
      const hasCheckoutJob = this.getActiveQueueJob("repo_audit", "valid_repository", repository.id, "repo_checkout");
      const checkout = this.getRepositoryCheckoutByValidRepositoryId(repository.id);
      if (!hasCheckoutJob && !checkout) {
        this.enqueueJob({
          jobType: "repo_audit",
          entityType: "valid_repository",
          entityId: repository.id,
          stage: "repo_checkout",
          priority: 40
        });
      }
    }
  }

  backfillQueueRootValidRepositoryIds(): void {
    const rows = this.db
      .prepare(
        `SELECT id, entity_type AS entityType, entity_id AS entityId
         FROM queue_jobs
         WHERE root_valid_repository_id IS NULL`
      )
      .all() as Array<{ id: number; entityType: QueueJobRecord["entityType"]; entityId: number }>;
    const update = this.db.prepare("UPDATE queue_jobs SET root_valid_repository_id = ?, updated_at = ? WHERE id = ?");

    for (const row of rows) {
      const rootValidRepositoryId = this.resolveRootValidRepositoryId(row.entityType, row.entityId);
      if (rootValidRepositoryId === null) {
        continue;
      }
      update.run(rootValidRepositoryId, nowIso(), row.id);
    }
  }

  resolveRootValidRepositoryId(entityType: QueueJobRecord["entityType"], entityId: number): number | null {
    if (entityType === "valid_repository") {
      return this.getValidRepository(entityId)?.id ?? null;
    }
    if (entityType === "repository_checkout") {
      return this.getRepositoryCheckout(entityId)?.validRepositoryId ?? null;
    }
    if (entityType === "repo_audit_run") {
      return this.getRepoAuditRun(entityId)?.validRepositoryId ?? null;
    }
    if (entityType === "audit_surface") {
      const surface = this.getAuditSurface(entityId);
      if (!surface) {
        return null;
      }
      return this.getRepoAuditRun(surface.repoAuditRunId)?.validRepositoryId ?? null;
    }
    if (entityType === "possible_cvss_issue") {
      return this.getIssue(entityId)?.validRepositoryId ?? null;
    }
    return null;
  }

  ensureColumn(tableName: string, columnName: string, definition: string): void {
    const columns = this.db.prepare(`PRAGMA table_info(${tableName})`).all() as Array<{ name: string }>;
    if (columns.some((column) => column.name === columnName)) {
      return;
    }

    this.db.exec(`ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${definition}`);
  }
}

function mapScannedRepository(row: Record<string, unknown>): ScannedRepositoryRecord {
  return {
    id: Number(row.id),
    githubRepositoryId: Number(row.github_repository_id),
    fullName: String(row.full_name),
    ownerLogin: String(row.owner_login),
    ownerType: String(row.owner_type),
    repoName: String(row.repo_name),
    htmlUrl: String(row.html_url),
    stars: Number(row.stars),
    pushedAt: row.pushed_at === null ? null : String(row.pushed_at),
    updatedAt: String(row.updated_at_remote),
    securityFilePath: row.security_file_path === null ? null : String(row.security_file_path),
    securityText: row.security_text === null ? null : String(row.security_text),
    linkedPolicyUrl: row.linked_policy_url === null ? null : String(row.linked_policy_url),
    linkedPolicyText: row.linked_policy_text === null ? null : String(row.linked_policy_text),
    matchedKeywords: parseJson<string[]>(String(row.matched_keywords_json ?? "[]"), []),
    signals: parseJson<string[]>(String(row.signals_json ?? "[]"), []),
    status: String(row.status) as ScannedRepositoryStatus,
    validationReason: row.validation_reason === null ? null : String(row.validation_reason),
    lastScanWindowId: row.last_scan_window_id === null ? null : Number(row.last_scan_window_id),
    lastScannedAt: String(row.last_scanned_at),
    lastError: row.last_error === null ? null : String(row.last_error),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at)
  };
}

function mapValidRepository(row: Record<string, unknown>): ValidRepositoryRecord {
  return {
    id: Number(row.id),
    scannedRepositoryId: Number(row.scanned_repository_id),
    githubRepositoryId: Number(row.github_repository_id),
    fullName: String(row.full_name),
    programName: String(row.program_name),
    programUrl: String(row.program_url),
    contact: row.contact === null ? null : String(row.contact),
    reportingUrl: row.reporting_url === null ? null : String(row.reporting_url),
    rewards: parseJson<string[]>(String(row.rewards_json ?? "[]"), []),
    programType: String(row.program_type) as ValidRepositoryRecord["programType"],
    repositoryStatus: String(row.repository_status) as ValidRepositoryRecord["repositoryStatus"],
    scopeSummary: row.scope_summary === null ? null : String(row.scope_summary),
    evidenceExcerpt: row.evidence_excerpt === null ? null : String(row.evidence_excerpt),
    rawMetadata: parseJson<Record<string, unknown>>(String(row.raw_metadata_json ?? "{}"), {}),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at)
  };
}

function mapRepositoryCheckout(row: Record<string, unknown>): RepositoryCheckoutRecord {
  return {
    id: Number(row.id),
    validRepositoryId: Number(row.valid_repository_id),
    clonePath: String(row.clone_path),
    remoteUrl: String(row.remote_url),
    defaultBranch: row.default_branch === null ? null : String(row.default_branch),
    commitSha: row.commit_sha === null ? null : String(row.commit_sha),
    checkoutStatus: String(row.checkout_status) as RepositoryCheckoutRecord["checkoutStatus"],
    runtimeCapabilities: parseJson<Record<string, unknown>>(String(row.runtime_capabilities_json ?? "{}"), {}),
    sourceType: String(row.source_type) as RepositoryCheckoutRecord["sourceType"],
    lastFetchedAt: row.last_fetched_at === null ? null : String(row.last_fetched_at),
    lastError: row.last_error === null ? null : String(row.last_error),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at)
  };
}

function mapRepoAuditRun(row: Record<string, unknown>): RepoAuditRunRecord {
  return {
    id: Number(row.id),
    validRepositoryId: Number(row.valid_repository_id),
    repositoryCheckoutId: Number(row.repository_checkout_id),
    runStatus: String(row.run_status) as RepoAuditRunRecord["runStatus"],
    repoClassification: row.repo_classification === null ? null : String(row.repo_classification),
    threatModel: row.threat_model === null ? null : String(row.threat_model),
    technicalStatus: row.technical_status === null ? null : String(row.technical_status),
    submissionPosture: String(row.submission_posture) as RepoAuditRunRecord["submissionPosture"],
    blockedReason: row.blocked_reason === null ? null : String(row.blocked_reason),
    artifactRoot: String(row.artifact_root),
    inventorySummary: parseJson<Record<string, unknown>>(String(row.inventory_summary_json ?? "{}"), {}),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    completedAt: row.completed_at === null ? null : String(row.completed_at)
  };
}

function mapAuditSurface(row: Record<string, unknown>): AuditSurfaceRecord {
  return {
    id: Number(row.id),
    repoAuditRunId: Number(row.repo_audit_run_id),
    surfaceKey: String(row.surface_key),
    surfaceTitle: String(row.surface_title),
    scopePaths: parseJson<string[]>(String(row.scope_paths_json ?? "[]"), []),
    hypothesis: String(row.hypothesis),
    status: String(row.status) as AuditSurfaceRecord["status"],
    assignedWorker: row.assigned_worker === null ? null : String(row.assigned_worker),
    summary: row.summary === null ? null : String(row.summary),
    rawMetadata: parseJson<Record<string, unknown>>(String(row.raw_metadata_json ?? "{}"), {}),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    completedAt: row.completed_at === null ? null : String(row.completed_at)
  };
}

function mapIssue(row: Record<string, unknown>): PossibleCvssIssueRecord {
  return {
    id: Number(row.id),
    validRepositoryId: Number(row.valid_repository_id),
    scannedRepositoryId: Number(row.scanned_repository_id),
    repoAuditRunId: row.repo_audit_run_id === null ? null : Number(row.repo_audit_run_id),
    originSurfaceId: row.origin_surface_id === null ? null : Number(row.origin_surface_id),
    fingerprint: String(row.fingerprint),
    externalIssueId: row.external_issue_id === null ? null : String(row.external_issue_id),
    title: String(row.title),
    summary: String(row.summary),
    evidenceExcerpt: row.evidence_excerpt === null ? null : String(row.evidence_excerpt),
    stage: String(row.stage) as PossibleCvssIssueRecord["stage"],
    status: String(row.status) as PossibleCvssIssueRecord["status"],
    confidence: String(row.confidence) as PossibleCvssIssueRecord["confidence"],
    suspectedIssueType: row.suspected_issue_type === null ? null : String(row.suspected_issue_type),
    cvssVector: row.cvss_vector === null ? null : String(row.cvss_vector),
    cvssScore: row.cvss_score === null ? null : Number(row.cvss_score),
    technicalStatus: String(row.technical_status ?? "candidate") as PossibleCvssIssueRecord["technicalStatus"],
    submissionPosture: String(row.submission_posture ?? "unknown") as PossibleCvssIssueRecord["submissionPosture"],
    scopeConfidence: String(row.scope_confidence ?? "unknown") as PossibleCvssIssueRecord["scopeConfidence"],
    primitiveConfirmed: Number(row.primitive_confirmed ?? 0) === 1,
    exploitReproduced: Number(row.exploit_reproduced ?? 0) === 1,
    reportPath: row.report_path === null ? null : String(row.report_path),
    reviewReportPath: row.review_report_path === null ? null : String(row.review_report_path),
    evidencePaths: parseJson<string[]>(String(row.evidence_paths_json ?? "[]"), []),
    reviewNotes: row.review_notes === null ? null : String(row.review_notes),
    rawMetadata: parseJson<Record<string, unknown>>(String(row.raw_metadata_json ?? "{}"), {}),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    submittedAt: row.submitted_at === null ? null : String(row.submitted_at)
  };
}

function mapQueueJob(row: Record<string, unknown>): QueueJobRecord {
  return {
    id: Number(row.id),
    jobType: String(row.job_type),
    entityType: String(row.entity_type) as QueueJobRecord["entityType"],
    rootValidRepositoryId: row.root_valid_repository_id === null ? null : Number(row.root_valid_repository_id),
    entityId: Number(row.entity_id),
    stage: String(row.stage),
    status: String(row.status) as QueueStatus,
    priority: Number(row.priority),
    payload: parseJson<Record<string, unknown>>(String(row.payload_json ?? "{}"), {}),
    attemptCount: Number(row.attempt_count),
    availableAt: String(row.available_at),
    leaseExpiresAt: row.lease_expires_at === null ? null : String(row.lease_expires_at),
    leaseToken: row.lease_token === null || row.lease_token === undefined ? null : String(row.lease_token),
    leasedAt: row.leased_at === null || row.leased_at === undefined ? null : String(row.leased_at),
    completedAt: row.completed_at === null || row.completed_at === undefined ? null : String(row.completed_at),
    workerId: row.worker_id === null ? null : String(row.worker_id),
    lastError: row.last_error === null ? null : String(row.last_error),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at)
  };
}

function mapQueueHistory(row: Record<string, unknown>): QueueHistoryRecord {
  return {
    id: Number(row.id),
    queueJobId: Number(row.queue_job_id),
    action: String(row.action),
    detail: row.detail === null ? null : String(row.detail),
    workerId: row.worker_id === null ? null : String(row.worker_id),
    createdAt: String(row.created_at)
  };
}

function mapAgentTask(row: Record<string, unknown>): AgentTaskRecord {
  return {
    id: Number(row.id),
    queueJobId: Number(row.queue_job_id),
    issueId: row.issue_id === null || row.issue_id === undefined ? null : Number(row.issue_id),
    stage: String(row.stage),
    status: String(row.status) as AgentTaskRecord["status"],
    promptText: String(row.prompt_text),
    contextJson: parseJson<Record<string, unknown>>(String(row.context_json ?? "{}"), {}),
    schemaVersion: String(row.schema_version),
    claimedBy: row.claimed_by === null ? null : String(row.claimed_by),
    resultJson: row.result_json === null ? null : parseJson<Record<string, unknown>>(String(row.result_json), {}),
    rawArtifactPath: row.raw_artifact_path === null ? null : String(row.raw_artifact_path),
    createdAt: String(row.created_at),
    updatedAt: String(row.updated_at),
    completedAt: row.completed_at === null ? null : String(row.completed_at)
  };
}


function mapLegacyIssueStage(stage: string): PossibleCvssIssueRecord["stage"] {
  if (stage === "triage") {
    return "finding_primitive_validation";
  }
  if (stage === "reproduce") {
    return "finding_repro_execute";
  }
  if (stage === "verify") {
    return "finding_scope_review";
  }
  return stage as PossibleCvssIssueRecord["stage"];
}
