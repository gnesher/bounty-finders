export const ISSUE_STAGES = [
  "issue_discovery",
  "triage",
  "reproduce",
  "verify",
  "finding_primitive_validation",
  "finding_repro_plan",
  "finding_repro_execute",
  "finding_scope_review",
  "finding_submission_prep",
  "review_ready",
  "submit_ready",
  "submitted",
  "rejected",
  "duplicate"
] as const;

export const REPO_AUDIT_STAGES = [
  "repo_checkout",
  "repo_inventory",
  "repo_surface_plan",
  "repo_surface_investigation",
  "repo_candidate_consolidation"
] as const;

export const QUEUE_STATUSES = [
  "pending",
  "leased",
  "waiting_for_agent",
  "done",
  "failed",
  "dead_letter",
  "cancelled"
] as const;

export const AGENT_TASK_STATUSES = ["pending", "claimed", "completed", "failed"] as const;

export type IssueStage = (typeof ISSUE_STAGES)[number];
export type RepoAuditStage = (typeof REPO_AUDIT_STAGES)[number];
export type QueueStatus = (typeof QUEUE_STATUSES)[number];
export type AgentTaskStatus = (typeof AGENT_TASK_STATUSES)[number];
export type ReviewExecutorType = "stub" | "openai_compatible" | "external_agent" | "codex_cli";
export type ReviewConfidence = "low" | "medium" | "high";
export type SubmissionPosture = "unknown" | "likely_in_scope" | "manual_scope_review" | "out_of_scope";
export type ScopeConfidence = "unknown" | "low" | "medium" | "high";
export type TechnicalStatus =
  | "candidate"
  | "surface_reviewed"
  | "primitive_confirmed"
  | "review_ready"
  | "repro_planned"
  | "repro_succeeded"
  | "scope_reviewed"
  | "submission_ready"
  | "submitted"
  | "filtered_non_bounty_supply_chain"
  | "filtered_local_operator_tooling"
  | "rejected"
  | "duplicate";
export type RepositoryCheckoutStatus = "pending" | "ready" | "error";
export type RepoAuditRunStatus = "pending" | "active" | "blocked" | "completed" | "error";
export type AuditSurfaceStatus = "pending" | "in_progress" | "completed" | "failed" | "cancelled";

export type ScannedRepositoryStatus =
  | "pending_scan"
  | "filtered"
  | "security_file_missing"
  | "candidate_program"
  | "invalid_program"
  | "valid_program"
  | "error";

export interface AppConfig {
  dbPath: string;
  webPort: number;
  githubToken: string | null;
  minStars: number;
  maxRepositoryActivityAgeDays: number;
  searchWindowDays: number;
  initialScanCursor: string;
  allowUserOwnedRepositories: boolean;
  blockedRepositoryNameKeywords: string[];
  loopIdleMs: number;
  maxRequestRetries: number;
  queueLeaseSeconds: number;
  maxJobAttempts: number;
  auditMode: "default" | "full_review";
  reviewProvider: ReviewExecutorType;
  reviewModel: string;
  reviewBaseUrl: string;
  reviewApiKey: string | null;
  reviewRequestTimeoutMs: number;
  reviewMaxCompletionTokens: number;
  reviewPromptArtifactDir: string;
  reviewCallArtifactDir: string | null;
  checkoutRootDir: string;
  auditArtifactRootDir: string;
  runtimeMode: "docker_with_host_fallback" | "host_only";
  runtimeExecutionEnabled: boolean;
  runtimeCommandTimeoutMs: number;
  maxRepoSurfaceFanout: number;
  minSurfaceFindingConfidence: ReviewConfidence;
  maxSurfaceFindingsPerSurface: number;
  codexBin: string;
  codexModel: string;
  codexSandbox: "read-only" | "workspace-write" | "danger-full-access";
  codexTaskArtifactDir: string;
  codexSearchEnabled: boolean;
  inventoryMaxFiles: number;
  surfaceFileContextMaxFiles: number;
  /** When true, block submit_ready / review_ready if CVSS vector/score do not match computed base score. */
  cvssStrictSubmit: boolean;
  /** Max absolute difference between stated and computed CVSS base score (default 0.05). */
  cvssScoreTolerance: number;
  /** Attach InventorySignals to repo inventory for prompts and surface priority. */
  inventorySignalsEnabled: boolean;
  /** Optional JSON file with scope hints (see README). */
  scopeRulesPath: string | null;
  /** When true, require repro-evidence.json manifest after successful repro. */
  reproArtifactStrict: boolean;
  /** Optional path to append JSONL timing metrics (repo audit worker steps). */
  flowMetricsJsonlPath: string | null;
  /** Override REVIEW_MODEL for repo_surface_plan and surface_investigation. */
  reviewModelRepoAudit: string | null;
  /** Override REVIEW_MODEL for finding_work stages. */
  reviewModelFindingWork: string | null;
  /** When true, enqueue a second surface investigation for high-priority surfaces that yielded zero selected findings. */
  surfaceZeroFindingRetry: boolean;
  /** Minimum planned surface priority (1–100) to qualify for zero-finding retry. */
  surfaceZeroFindingRetryMinPriority: number;
  /** Run optional static analysis after inventory (see INVENTORY_SAST_COMMAND). */
  inventorySastEnabled: boolean;
  /** Shell command run with cwd = checkout (e.g. semgrep JSON output). */
  inventorySastCommand: string | null;
  inventorySastTimeoutMs: number;
}

export interface SearchWindow {
  from: string;
  to: string;
}

export interface ScanWindowRow {
  id: number;
  baseFrom: string;
  baseTo: string;
  windowFrom: string;
  windowTo: string;
  depth: number;
  page: number;
  totalCount: number | null;
  retryCount: number;
  status: "pending" | "processing" | "split" | "done";
}

export interface GitHubOwner {
  login: string;
  type: string;
}

export interface GitHubRepository {
  id: number;
  full_name: string;
  html_url: string;
  name: string;
  stargazers_count: number;
  owner: GitHubOwner;
  pushed_at: string | null;
  updated_at: string;
}

export interface GitHubContentEntry {
  name: string;
  path: string;
  type: "file" | "dir" | "symlink" | "submodule";
}

export interface SearchWindowResult {
  items: GitHubRepository[];
  totalCount: number;
  incompleteResults: boolean;
}

export interface SecurityFileResult {
  path: string;
  text: string;
}

export interface LinkedPolicyResult {
  url: string;
  finalUrl: string;
  domain: string;
  text: string;
}

export interface RepositoryFilterDecision {
  accepted: boolean;
  reason: string | null;
}

export interface PolicyAnalysis {
  accepted: boolean;
  reason: string | null;
  matchedKeywords: string[];
  signalCount: number;
  confidenceScore: number;
  programType: "bounty" | "vdp" | "hybrid";
  rewardTypes: string[];
  evidenceExcerpt: string;
  reportingUrl: string | null;
  contact: string | null;
}

export interface ScannedRepositoryRecord {
  id: number;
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
  lastScannedAt: string;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ValidRepositoryRecord {
  id: number;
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
  createdAt: string;
  updatedAt: string;
}

export interface RepositoryCheckoutRecord {
  id: number;
  validRepositoryId: number;
  clonePath: string;
  remoteUrl: string;
  defaultBranch: string | null;
  commitSha: string | null;
  checkoutStatus: RepositoryCheckoutStatus;
  runtimeCapabilities: Record<string, unknown>;
  sourceType: "managed_clone" | "existing_local_path";
  lastFetchedAt: string | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface RepoAuditRunRecord {
  id: number;
  validRepositoryId: number;
  repositoryCheckoutId: number;
  runStatus: RepoAuditRunStatus;
  repoClassification: string | null;
  threatModel: string | null;
  technicalStatus: string | null;
  submissionPosture: SubmissionPosture;
  blockedReason: string | null;
  artifactRoot: string;
  inventorySummary: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
}

export interface AuditSurfaceRecord {
  id: number;
  repoAuditRunId: number;
  surfaceKey: string;
  surfaceTitle: string;
  scopePaths: string[];
  hypothesis: string;
  status: AuditSurfaceStatus;
  assignedWorker: string | null;
  summary: string | null;
  rawMetadata: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
}

export interface PossibleCvssIssueRecord {
  id: number;
  validRepositoryId: number;
  scannedRepositoryId: number;
  repoAuditRunId: number | null;
  originSurfaceId: number | null;
  fingerprint: string;
  externalIssueId: string | null;
  title: string;
  summary: string;
  evidenceExcerpt: string | null;
  stage: IssueStage;
  status: "open" | "submitted" | "rejected" | "duplicate";
  confidence: ReviewConfidence;
  suspectedIssueType: string | null;
  cvssVector: string | null;
  cvssScore: number | null;
  technicalStatus: TechnicalStatus;
  submissionPosture: SubmissionPosture;
  scopeConfidence: ScopeConfidence;
  primitiveConfirmed: boolean;
  exploitReproduced: boolean;
  reportPath: string | null;
  reviewReportPath: string | null;
  evidencePaths: string[];
  reviewNotes: string | null;
  rawMetadata: Record<string, unknown>;
  createdAt: string;
  updatedAt: string;
  submittedAt: string | null;
}

export interface QueueJobRecord {
  id: number;
  jobType: string;
  entityType: "scanned_repository" | "valid_repository" | "repository_checkout" | "repo_audit_run" | "audit_surface" | "possible_cvss_issue";
  rootValidRepositoryId: number | null;
  entityId: number;
  stage: string;
  status: QueueStatus;
  priority: number;
  payload: Record<string, unknown>;
  attemptCount: number;
  availableAt: string;
  leaseExpiresAt: string | null;
  leaseToken: string | null;
  leasedAt: string | null;
  completedAt: string | null;
  workerId: string | null;
  lastError: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface StageRetryPolicy {
  maxAttempts: number;
  baseDelaySeconds: number;
  maxDelaySeconds: number;
}

export interface QueueHistoryRecord {
  id: number;
  queueJobId: number;
  action: string;
  detail: string | null;
  workerId: string | null;
  createdAt: string;
}

export interface WorkerHeartbeatRecord {
  workerId: string;
  workerType: string;
  currentJobId: number | null;
  capabilities: string[];
  lastHeartbeatAt: string;
}

export interface AgentTaskRecord {
  id: number;
  queueJobId: number;
  /** Null for repo-audit stages (surface plan, surface investigation) that are not tied to an issue row. */
  issueId: number | null;
  stage: string;
  status: AgentTaskStatus;
  promptText: string;
  contextJson: Record<string, unknown>;
  schemaVersion: string;
  claimedBy: string | null;
  resultJson: Record<string, unknown> | null;
  rawArtifactPath: string | null;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
}

export interface RepositoryValidationRequest {
  scannedRepository: ScannedRepositoryRecord;
  heuristic: PolicyAnalysis;
}

export interface RepositoryValidationResult {
  status: "completed";
  executorType: "api" | "stub";
  decision: "accept" | "reject";
  confidence: ReviewConfidence;
  programName: string | null;
  programUrl: string | null;
  reportingUrl: string | null;
  contact: string | null;
  rewards: string[];
  programType: "bounty" | "vdp" | "hybrid" | null;
  scopeSummary: string | null;
  evidenceExcerpt: string | null;
  notes: string;
  rawArtifactRef: string | null;
}

export interface IssueDiscoveryCandidate {
  title: string;
  summary: string;
  evidenceExcerpt: string | null;
  confidence: ReviewConfidence;
  suspectedIssueType: string | null;
  cvssVector: string | null;
  cvssScore: number | null;
  reviewNotes: string | null;
}

export interface IssueDiscoveryRequest {
  validRepository: ValidRepositoryRecord;
  scannedRepository: ScannedRepositoryRecord | null;
}

export interface IssueDiscoveryResult {
  status: "completed";
  executorType: "api" | "stub";
  decision: "candidate_issues" | "no_findings";
  summary: string;
  issues: IssueDiscoveryCandidate[];
  rawArtifactRef: string | null;
}

export interface ReviewRequest {
  stage: IssueStage;
  issue: PossibleCvssIssueRecord;
  repository: ValidRepositoryRecord;
}

export interface ReviewResult {
  status: "completed" | "waiting_for_agent";
  executorType: "api" | "agent" | "stub";
  decision: "advance" | "reject" | "duplicate";
  confidence: ReviewConfidence;
  evidence: string[];
  summary: string;
  suspectedIssueType: string | null;
  cvssVector: string | null;
  cvssScore: number | null;
  rawArtifactRef: string | null;
  agentTaskId?: number;
}

/** Heuristic hints from inventory (used for surface priority and prompts). */
export interface InventorySignals {
  manifestFileCount: number;
  lockfilePresent: boolean;
  dockerfilePresent: boolean;
  priorityHints: string[];
}

/** Optional output from INVENTORY_SAST_COMMAND (e.g. semgrep), merged into inventory for prompts. */
export interface InventorySastSummary {
  command: string;
  exitCode: number;
  timedOut?: boolean;
  stderrTail: string;
  hotspots: Array<{ path: string; ruleId?: string }>;
  summaryLines: string[];
}

export interface RepoInventorySummary {
  topLevelEntries: string[];
  manifestFiles: string[];
  languages: string[];
  frameworks: string[];
  runtimeHints: string[];
  authPaths: string[];
  routePaths: string[];
  adminPaths: string[];
  riskyPaths: string[];
  serverPaths: string[];
  cryptoPaths: string[];
  execPaths: string[];
  dbPaths: string[];
  contractPaths: string[];
  exampleFixturePaths: string[];
  fileCount: number;
  sampleFiles: string[];
  workspacePackages: string[];
  /** Present when INVENTORY_SIGNALS_ENABLED=true during inventory job. */
  signals?: InventorySignals;
  /** Present when inventory SAST hook ran successfully or with partial output. */
  sast?: InventorySastSummary;
}

export interface RepoSurfacePlan {
  surfaceKey: string;
  surfaceTitle: string;
  scopePaths: string[];
  hypothesis: string;
  priority: number;
}

export interface RepoSurfacePlanRequest {
  repository: ValidRepositoryRecord;
  checkout: RepositoryCheckoutRecord;
  inventory: RepoInventorySummary;
  artifactRoot: string;
}

/** Successful surface plan from API, stub, Codex, or completed external agent task. */
export interface RepoSurfacePlanCompletedResult {
  status: "completed";
  executorType: "api" | "stub" | "agent";
  repoClassification: string;
  threatModel: string;
  summary: string;
  surfaces: RepoSurfacePlan[];
  rawArtifactRef: string | null;
}

/** Deferred to human/editor via agent task (`REVIEW_PROVIDER=external_agent`). */
export interface RepoSurfacePlanWaitingResult {
  status: "waiting_for_agent";
  executorType: "agent";
  summary: string;
  rawArtifactRef: string | null;
  agentTaskId?: number;
}

export type RepoSurfacePlanResult = RepoSurfacePlanCompletedResult | RepoSurfacePlanWaitingResult;

export interface SurfaceInvestigationRequest {
  repository: ValidRepositoryRecord;
  checkout: RepositoryCheckoutRecord;
  repoAuditRun: RepoAuditRunRecord;
  surface: AuditSurfaceRecord;
  inventory: RepoInventorySummary;
  chunk: {
    chunkIndex: number;
    totalChunks: number;
    sourcePaths: string[];
    fallbackUsed: boolean;
  };
  fileContexts: Array<{ path: string; excerpt: string }>;
}

export interface SurfaceFindingCandidate {
  title: string;
  summary: string;
  evidenceExcerpt: string | null;
  confidence: ReviewConfidence;
  suspectedIssueType: string | null;
  cvssVector: string | null;
  cvssScore: number | null;
  reviewNotes: string | null;
  rootCauseFingerprint: string | null;
}

export interface SurfaceInvestigationCompletedResult {
  status: "completed";
  executorType: "api" | "stub" | "agent";
  summary: string;
  analysisNotes: string | null;
  findings: SurfaceFindingCandidate[];
  rawArtifactRef: string | null;
}

export interface SurfaceInvestigationWaitingResult {
  status: "waiting_for_agent";
  executorType: "agent";
  summary: string;
  rawArtifactRef: string | null;
  agentTaskId?: number;
}

export type SurfaceInvestigationResult = SurfaceInvestigationCompletedResult | SurfaceInvestigationWaitingResult;

export interface FindingValidationRequest {
  repository: ValidRepositoryRecord;
  checkout: RepositoryCheckoutRecord | null;
  repoAuditRun: RepoAuditRunRecord | null;
  issue: PossibleCvssIssueRecord;
}

export interface FindingValidationResult {
  status: "completed" | "waiting_for_agent";
  executorType: "api" | "stub" | "agent";
  decision: "advance" | "reject" | "duplicate";
  confidence: ReviewConfidence;
  summary: string;
  evidence: string[];
  suspectedIssueType: string | null;
  cvssVector: string | null;
  cvssScore: number | null;
  primitiveConfirmed: boolean;
  rawArtifactRef: string | null;
}

export interface FindingReproPlanRequest {
  repository: ValidRepositoryRecord;
  checkout: RepositoryCheckoutRecord;
  repoAuditRun: RepoAuditRunRecord;
  issue: PossibleCvssIssueRecord;
}

export interface FindingReproPlanResult {
  status: "completed" | "waiting_for_agent";
  executorType: "api" | "stub" | "agent";
  summary: string;
  reproSteps: string[];
  suggestedCommands: string[];
  rawArtifactRef: string | null;
}

export interface FindingReproExecutionRequest {
  repository: ValidRepositoryRecord;
  checkout: RepositoryCheckoutRecord;
  repoAuditRun: RepoAuditRunRecord;
  issue: PossibleCvssIssueRecord;
  reproPlan: FindingReproPlanResult | null;
  runtimeResults: Array<{
    command: string;
    exitCode: number | null;
    stdout: string;
    stderr: string;
    timedOut: boolean;
    startedAt: string;
    finishedAt: string;
  }>;
}

export interface FindingReproExecutionResult {
  status: "completed" | "waiting_for_agent";
  executorType: "api" | "stub" | "agent";
  decision: "advance" | "reject";
  confidence: ReviewConfidence;
  summary: string;
  evidence: string[];
  exploitReproduced: boolean;
  rawArtifactRef: string | null;
}

export interface FindingScopeReviewRequest {
  repository: ValidRepositoryRecord;
  issue: PossibleCvssIssueRecord;
}

export interface FindingScopeReviewResult {
  status: "completed" | "waiting_for_agent";
  executorType: "api" | "stub" | "agent";
  decision: "advance" | "reject";
  confidence: ReviewConfidence;
  summary: string;
  evidence: string[];
  submissionPosture: SubmissionPosture;
  scopeConfidence: ScopeConfidence;
  rawArtifactRef: string | null;
}

export interface FindingSubmissionPrepRequest {
  repository: ValidRepositoryRecord;
  checkout: RepositoryCheckoutRecord;
  repoAuditRun: RepoAuditRunRecord;
  issue: PossibleCvssIssueRecord;
}

export interface FindingSubmissionPrepResult {
  status: "completed" | "waiting_for_agent";
  executorType: "api" | "stub" | "agent";
  summary: string;
  reportMarkdown: string;
  rawArtifactRef: string | null;
}
