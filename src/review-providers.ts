import path from "node:path";

import type {
  AppConfig,
  FindingReproExecutionRequest,
  FindingReproExecutionResult,
  FindingReproPlanRequest,
  FindingReproPlanResult,
  FindingScopeReviewRequest,
  FindingScopeReviewResult,
  FindingSubmissionPrepRequest,
  FindingSubmissionPrepResult,
  FindingValidationRequest,
  FindingValidationResult,
  IssueDiscoveryRequest,
  IssueDiscoveryResult,
  IssueStage,
  RepoSurfacePlan,
  RepoSurfacePlanCompletedResult,
  RepoSurfacePlanRequest,
  RepoSurfacePlanResult,
  RepositoryValidationRequest,
  RepositoryValidationResult,
  ReviewRequest,
  ReviewResult,
  SurfaceFindingCandidate,
  SurfaceInvestigationCompletedResult,
  SurfaceInvestigationRequest,
  SurfaceInvestigationResult
} from "./types.ts";
import { CodexCliRunner } from "./codex-cli.ts";
import { AppStore } from "./store.ts";
import { ensureParentDir, writeJsonFile } from "./utils.ts";

export interface ReviewProvider {
  validateRepository?(
    queueJobId: number,
    request: RepositoryValidationRequest
  ): Promise<RepositoryValidationResult>;
  discoverIssues?(queueJobId: number, request: IssueDiscoveryRequest): Promise<IssueDiscoveryResult>;
  planRepoSurfaces?(queueJobId: number, request: RepoSurfacePlanRequest): Promise<RepoSurfacePlanResult>;
  investigateSurface?(queueJobId: number, request: SurfaceInvestigationRequest): Promise<SurfaceInvestigationResult>;
  validateFinding?(queueJobId: number, request: FindingValidationRequest): Promise<FindingValidationResult>;
  planFindingRepro?(queueJobId: number, request: FindingReproPlanRequest): Promise<FindingReproPlanResult>;
  executeFindingRepro?(queueJobId: number, request: FindingReproExecutionRequest): Promise<FindingReproExecutionResult>;
  reviewFindingScope?(queueJobId: number, request: FindingScopeReviewRequest): Promise<FindingScopeReviewResult>;
  prepareFindingSubmission?(queueJobId: number, request: FindingSubmissionPrepRequest): Promise<FindingSubmissionPrepResult>;
  runReview(queueJobId: number, request: ReviewRequest): Promise<ReviewResult>;
}

type PromptProfile = "normal" | "compact_retry" | "depth_retry";
type StageSchemaKey =
  | "repository_validation"
  | "issue_discovery"
  | "repo_surface_plan"
  | "surface_investigation"
  | "finding_validation"
  | "finding_repro_plan"
  | "finding_repro_execution"
  | "finding_scope_review"
  | "finding_submission_prep"
  | "review";

function resolveOpenAiModelForStage(config: AppConfig, schemaKey: StageSchemaKey): string {
  if (
    (schemaKey === "repo_surface_plan" || schemaKey === "surface_investigation") &&
    config.reviewModelRepoAudit
  ) {
    return config.reviewModelRepoAudit;
  }
  if (
    (schemaKey === "finding_validation" ||
      schemaKey === "finding_repro_plan" ||
      schemaKey === "finding_repro_execution" ||
      schemaKey === "finding_scope_review" ||
      schemaKey === "finding_submission_prep") &&
    config.reviewModelFindingWork
  ) {
    return config.reviewModelFindingWork;
  }
  return config.reviewModel;
}

export function createReviewProvider(config: AppConfig, store: AppStore): ReviewProvider {
  switch (config.reviewProvider) {
    case "external_agent":
      return new ExternalAgentProvider(config, store);
    case "codex_cli":
      return new CodexCliReviewProvider(config, store);
    case "openai_compatible":
      return new OpenAiCompatibleProvider(config, store);
    default:
      return new StubReviewProvider(config, store);
  }
}

export function coerceReviewPayload(input: unknown): ReviewResult {
  if (!input || typeof input !== "object") {
    throw new Error("Review result must be a JSON object.");
  }

  const candidate = input as Record<string, unknown>;
  const decision = requireEnumValue(candidate.decision, ["advance", "reject", "duplicate"], "Review result decision");
  const confidence = requireEnumValue(
    candidate.confidence,
    ["low", "medium", "high"],
    "Review result confidence"
  );

  const summary = candidate.summary;
  if (typeof summary !== "string" || !summary.trim()) {
    throw new Error("Review result summary must be a non-empty string.");
  }

  const evidence = Array.isArray(candidate.evidence)
    ? candidate.evidence.filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0)
    : [];

  return {
    status: "completed",
    executorType: candidate.executorType === "agent" ? "agent" : "api",
    decision,
    confidence,
    evidence,
    summary: summary.trim(),
    suspectedIssueType: typeof candidate.suspectedIssueType === "string" ? candidate.suspectedIssueType : null,
    cvssVector: typeof candidate.cvssVector === "string" ? candidate.cvssVector : null,
    cvssScore: typeof candidate.cvssScore === "number" ? candidate.cvssScore : null,
    rawArtifactRef: typeof candidate.rawArtifactRef === "string" ? candidate.rawArtifactRef : null
  };
}

export function coerceRepositoryValidationPayload(input: unknown): RepositoryValidationResult {
  if (!input || typeof input !== "object") {
    throw new Error("Repository validation result must be an object.");
  }

  const candidate = input as Record<string, unknown>;
  const decision = requireEnumValue(
    candidate.decision,
    ["accept", "reject"],
    "Repository validation decision"
  );
  const confidence = requireEnumValue(
    candidate.confidence,
    ["low", "medium", "high"],
    "Repository validation confidence"
  );
  const notes = candidate.notes;
  if (typeof notes !== "string" || !notes.trim()) {
    throw new Error("Repository validation notes must be a non-empty string.");
  }

  return {
    status: "completed",
    executorType: "api",
    decision,
    confidence,
    programName: asTrimmedNullableString(candidate.programName),
    programUrl: asTrimmedNullableString(candidate.programUrl),
    reportingUrl: asTrimmedNullableString(candidate.reportingUrl),
    contact: asTrimmedNullableString(candidate.contact),
    rewards: asStringArray(candidate.rewards),
    programType: asOptionalEnumValue(candidate.programType, ["bounty", "vdp", "hybrid"]),
    scopeSummary: asTrimmedNullableString(candidate.scopeSummary),
    evidenceExcerpt: asTrimmedNullableString(candidate.evidenceExcerpt),
    notes: notes.trim(),
    rawArtifactRef: typeof candidate.rawArtifactRef === "string" ? candidate.rawArtifactRef : null
  };
}

export function coerceIssueDiscoveryPayload(input: unknown): IssueDiscoveryResult {
  if (!input || typeof input !== "object") {
    throw new Error("Issue discovery result must be an object.");
  }

  const candidate = input as Record<string, unknown>;
  const decision = requireEnumValue(
    candidate.decision,
    ["candidate_issues", "no_findings"],
    "Issue discovery decision"
  );
  const summary = candidate.summary;
  if (typeof summary !== "string" || !summary.trim()) {
    throw new Error("Issue discovery summary must be a non-empty string.");
  }

  const issues = Array.isArray(candidate.issues) ? candidate.issues : [];
  return {
    status: "completed",
    executorType: "api",
    decision,
    summary: summary.trim(),
    issues: issues.map((entry, index) => coerceIssueDiscoveryCandidate(entry, index)),
    rawArtifactRef: typeof candidate.rawArtifactRef === "string" ? candidate.rawArtifactRef : null
  };
}

export function coerceRepoSurfacePlanPayload(input: unknown): RepoSurfacePlanCompletedResult {
  if (!input || typeof input !== "object") {
    throw new Error("Repo surface plan result must be an object.");
  }

  const candidate = input as Record<string, unknown>;
  const repoClassification = asRequiredTrimmedString(candidate.repoClassification, "repoClassification");
  const threatModel = asRequiredTrimmedString(candidate.threatModel, "threatModel");
  const summary = asRequiredTrimmedString(candidate.summary, "summary");
  const surfaces = Array.isArray(candidate.surfaces) ? candidate.surfaces : [];
  const executorType =
    candidate.executorType === "stub" || candidate.executorType === "agent" || candidate.executorType === "api"
      ? candidate.executorType
      : "api";

  return {
    status: "completed",
    executorType,
    repoClassification,
    threatModel,
    summary,
    surfaces: surfaces.map((entry, index) => coerceSurfacePlan(entry, index)),
    rawArtifactRef: asTrimmedNullableString(candidate.rawArtifactRef)
  };
}

export function coerceSurfaceInvestigationPayload(input: unknown): SurfaceInvestigationCompletedResult {
  if (!input || typeof input !== "object") {
    throw new Error("Surface investigation result must be an object.");
  }

  const candidate = input as Record<string, unknown>;
  const summary = asRequiredTrimmedString(candidate.summary, "summary");
  const analysisNotes = asTrimmedNullableString(candidate.analysisNotes);
  const findings = Array.isArray(candidate.findings) ? candidate.findings : [];
  const executorType =
    candidate.executorType === "stub" || candidate.executorType === "agent" || candidate.executorType === "api"
      ? candidate.executorType
      : "api";

  if (findings.length === 0) {
    if (analysisNotes === null || analysisNotes.length < 120) {
      throw new Error(
        `Surface investigation returned no findings but analysisNotes is too short (${analysisNotes?.length ?? 0} chars, need >=120). The model must explain what it analyzed.`
      );
    }
    if (summary.length < 20) {
      throw new Error(
        `Surface investigation returned no findings but summary is too short (${summary.length} chars, need >=20).`
      );
    }
  }

  return {
    status: "completed",
    executorType,
    summary,
    analysisNotes,
    findings: findings.map((entry, index) => coerceSurfaceFindingCandidate(entry, index)),
    rawArtifactRef: asTrimmedNullableString(candidate.rawArtifactRef)
  };
}

/**
 * Normalize JSON submitted via `agent-tasks complete` by queue stage (external_agent / editor workflows).
 */
export function coerceAgentTaskCompletionPayload(stage: string, input: unknown): Record<string, unknown> {
  switch (stage) {
    case "repo_surface_plan":
      return coerceRepoSurfacePlanPayload(input) as unknown as Record<string, unknown>;
    case "surface_investigation":
      return coerceSurfaceInvestigationPayload(input) as unknown as Record<string, unknown>;
    case "finding_primitive_validation":
      return coerceFindingValidationPayload(input) as unknown as Record<string, unknown>;
    case "finding_repro_plan":
      return coerceFindingReproPlanPayload(input) as unknown as Record<string, unknown>;
    case "finding_repro_execute":
      return coerceFindingReproExecutionPayload(input) as unknown as Record<string, unknown>;
    case "finding_scope_review":
      return coerceFindingScopeReviewPayload(input) as unknown as Record<string, unknown>;
    case "finding_submission_prep":
      return coerceFindingSubmissionPrepPayload(input) as unknown as Record<string, unknown>;
    default:
      return coerceReviewPayload(input) as unknown as Record<string, unknown>;
  }
}

export function coerceFindingValidationPayload(input: unknown): FindingValidationResult {
  if (!input || typeof input !== "object") {
    throw new Error("Finding validation result must be an object.");
  }

  const candidate = input as Record<string, unknown>;
  const decision = requireEnumValue(
    candidate.decision,
    ["advance", "reject", "duplicate"],
    "Finding validation decision"
  );
  const confidence = requireEnumValue(
    candidate.confidence,
    ["low", "medium", "high"],
    "Finding validation confidence"
  );

  return {
    status: "completed",
    executorType: "api",
    decision,
    confidence,
    summary: asRequiredTrimmedString(candidate.summary, "summary"),
    evidence: asStringArray(candidate.evidence),
    suspectedIssueType: asTrimmedNullableString(candidate.suspectedIssueType),
    cvssVector: asTrimmedNullableString(candidate.cvssVector),
    cvssScore: typeof candidate.cvssScore === "number" ? candidate.cvssScore : null,
    primitiveConfirmed: Boolean(candidate.primitiveConfirmed),
    rawArtifactRef: asTrimmedNullableString(candidate.rawArtifactRef)
  };
}

export function coerceFindingReproPlanPayload(input: unknown): FindingReproPlanResult {
  if (!input || typeof input !== "object") {
    throw new Error("Finding repro plan result must be an object.");
  }

  const candidate = input as Record<string, unknown>;
  return {
    status: "completed",
    executorType: "api",
    summary: asRequiredTrimmedString(candidate.summary, "summary"),
    reproSteps: asStringArray(candidate.reproSteps),
    suggestedCommands: asStringArray(candidate.suggestedCommands),
    rawArtifactRef: asTrimmedNullableString(candidate.rawArtifactRef)
  };
}

export function coerceFindingReproExecutionPayload(input: unknown): FindingReproExecutionResult {
  if (!input || typeof input !== "object") {
    throw new Error("Finding repro execution result must be an object.");
  }

  const candidate = input as Record<string, unknown>;
  const decision = requireEnumValue(
    candidate.decision,
    ["advance", "reject"],
    "Finding repro execution decision"
  );
  const confidence = requireEnumValue(
    candidate.confidence,
    ["low", "medium", "high"],
    "Finding repro execution confidence"
  );

  return {
    status: "completed",
    executorType: "api",
    decision,
    confidence,
    summary: asRequiredTrimmedString(candidate.summary, "summary"),
    evidence: asStringArray(candidate.evidence),
    exploitReproduced: Boolean(candidate.exploitReproduced),
    rawArtifactRef: asTrimmedNullableString(candidate.rawArtifactRef)
  };
}

export function coerceFindingScopeReviewPayload(input: unknown): FindingScopeReviewResult {
  if (!input || typeof input !== "object") {
    throw new Error("Finding scope review result must be an object.");
  }

  const candidate = input as Record<string, unknown>;
  const decision = requireEnumValue(
    candidate.decision,
    ["advance", "reject"],
    "Finding scope review decision"
  );
  const confidence = requireEnumValue(
    candidate.confidence,
    ["low", "medium", "high"],
    "Finding scope review confidence"
  );
  const submissionPosture = requireEnumValue(
    candidate.submissionPosture,
    ["unknown", "likely_in_scope", "manual_scope_review", "out_of_scope"],
    "Finding scope review submissionPosture"
  );
  const scopeConfidence = requireEnumValue(
    candidate.scopeConfidence,
    ["unknown", "low", "medium", "high"],
    "Finding scope review scopeConfidence"
  );

  return {
    status: "completed",
    executorType: "api",
    decision,
    confidence,
    summary: asRequiredTrimmedString(candidate.summary, "summary"),
    evidence: asStringArray(candidate.evidence),
    submissionPosture,
    scopeConfidence,
    rawArtifactRef: asTrimmedNullableString(candidate.rawArtifactRef)
  };
}

export function coerceFindingSubmissionPrepPayload(input: unknown): FindingSubmissionPrepResult {
  if (!input || typeof input !== "object") {
    throw new Error("Finding submission prep result must be an object.");
  }

  const candidate = input as Record<string, unknown>;
  return {
    status: "completed",
    executorType: "api",
    summary: asRequiredTrimmedString(candidate.summary, "summary"),
    reportMarkdown: asRequiredTrimmedString(candidate.reportMarkdown, "reportMarkdown"),
    rawArtifactRef: asTrimmedNullableString(candidate.rawArtifactRef)
  };
}

class StubReviewProvider implements ReviewProvider {
  config: AppConfig;
  store: AppStore;

  constructor(config: AppConfig, store: AppStore) {
    this.config = config;
    this.store = store;
  }

  async validateRepository(
    queueJobId: number,
    request: RepositoryValidationRequest
  ): Promise<RepositoryValidationResult> {
    const result = buildStubRepositoryValidationResult(request);
    this.store.recordLlmRun({
      queueJobId,
      issueId: null,
      provider: "stub",
      model: this.config.reviewModel,
      executorType: "stub",
      promptText: buildRepositoryValidationPrompt(request),
      resultJson: result,
      errorText: null
    });
    return result;
  }

  async discoverIssues(queueJobId: number, request: IssueDiscoveryRequest): Promise<IssueDiscoveryResult> {
    const result = buildStubIssueDiscoveryResult(request);
    this.store.recordLlmRun({
      queueJobId,
      issueId: null,
      provider: "stub",
      model: this.config.reviewModel,
      executorType: "stub",
      promptText: buildIssueDiscoveryPrompt(request),
      resultJson: result,
      errorText: null
    });
    return result;
  }

  async planRepoSurfaces(queueJobId: number, request: RepoSurfacePlanRequest): Promise<RepoSurfacePlanResult> {
    const result = buildStubRepoSurfacePlanResult(request);
    this.store.recordLlmRun({
      queueJobId,
      issueId: null,
      provider: "stub",
      model: this.config.reviewModel,
      executorType: "stub",
      promptText: buildRepoSurfacePlanPrompt(request),
      resultJson: result,
      errorText: null
    });
    return result;
  }

  async investigateSurface(queueJobId: number, request: SurfaceInvestigationRequest): Promise<SurfaceInvestigationResult> {
    const result = buildStubSurfaceInvestigationResult(request);
    this.store.recordLlmRun({
      queueJobId,
      issueId: null,
      provider: "stub",
      model: this.config.reviewModel,
      executorType: "stub",
      promptText: buildSurfaceInvestigationPrompt(request),
      resultJson: result,
      errorText: null
    });
    return result;
  }

  async validateFinding(queueJobId: number, request: FindingValidationRequest): Promise<FindingValidationResult> {
    const result = buildStubFindingValidationResult(request);
    this.store.recordLlmRun({
      queueJobId,
      issueId: request.issue.id,
      provider: "stub",
      model: this.config.reviewModel,
      executorType: "stub",
      promptText: buildFindingValidationPrompt(request, this.config),
      resultJson: result,
      errorText: null
    });
    return result;
  }

  async planFindingRepro(queueJobId: number, request: FindingReproPlanRequest): Promise<FindingReproPlanResult> {
    const result = buildStubFindingReproPlanResult(request);
    this.store.recordLlmRun({
      queueJobId,
      issueId: request.issue.id,
      provider: "stub",
      model: this.config.reviewModel,
      executorType: "stub",
      promptText: buildFindingReproPlanPrompt(request),
      resultJson: result,
      errorText: null
    });
    return result;
  }

  async executeFindingRepro(queueJobId: number, request: FindingReproExecutionRequest): Promise<FindingReproExecutionResult> {
    const result = buildStubFindingReproExecutionResult(request);
    this.store.recordLlmRun({
      queueJobId,
      issueId: request.issue.id,
      provider: "stub",
      model: this.config.reviewModel,
      executorType: "stub",
      promptText: buildFindingReproExecutionPrompt(request),
      resultJson: result,
      errorText: null
    });
    return result;
  }

  async reviewFindingScope(queueJobId: number, request: FindingScopeReviewRequest): Promise<FindingScopeReviewResult> {
    const result = buildStubFindingScopeReviewResult(request);
    this.store.recordLlmRun({
      queueJobId,
      issueId: request.issue.id,
      provider: "stub",
      model: this.config.reviewModel,
      executorType: "stub",
      promptText: buildFindingScopeReviewPrompt(request),
      resultJson: result,
      errorText: null
    });
    return result;
  }

  async prepareFindingSubmission(queueJobId: number, request: FindingSubmissionPrepRequest): Promise<FindingSubmissionPrepResult> {
    const result = buildStubFindingSubmissionPrepResult(request);
    this.store.recordLlmRun({
      queueJobId,
      issueId: request.issue.id,
      provider: "stub",
      model: this.config.reviewModel,
      executorType: "stub",
      promptText: buildFindingSubmissionPrepPrompt(request),
      resultJson: result,
      errorText: null
    });
    return result;
  }

  async runReview(queueJobId: number, request: ReviewRequest): Promise<ReviewResult> {
    const result = buildStubReviewResult(request.stage, request.repository.fullName);
    this.store.recordLlmRun({
      queueJobId,
      issueId: request.issue.id,
      provider: "stub",
      model: this.config.reviewModel,
      executorType: "stub",
      promptText: buildReviewPrompt(request),
      resultJson: result,
      errorText: null
    });
    return result;
  }
}

class ExternalAgentProvider implements ReviewProvider {
  config: AppConfig;
  store: AppStore;

  constructor(config: AppConfig, store: AppStore) {
    this.config = config;
    this.store = store;
  }

  private createAgentTaskBundle(
    queueJobId: number,
    issueId: number | null,
    stage: string,
    promptText: string,
    context: Record<string, unknown>
  ): { task: ReturnType<AppStore["createAgentTask"]>; bundlePath: string } {
    const task = this.store.createAgentTask({
      queueJobId,
      issueId,
      stage,
      promptText,
      context,
      schemaVersion: "v1"
    });

    const bundlePath = path.join(this.config.reviewPromptArtifactDir, `task-${task.id}.json`);
    ensureParentDir(bundlePath);
    writeJsonFile(bundlePath, { id: task.id, queueJobId, prompt: promptText, context });

    this.store.recordLlmRun({
      queueJobId,
      issueId,
      provider: "external_agent",
      model: this.config.reviewModel,
      executorType: "agent",
      promptText,
      resultJson: { status: "waiting_for_agent", agentTaskId: task.id, bundlePath },
      errorText: null
    });

    return { task, bundlePath };
  }

  async validateFinding(queueJobId: number, request: FindingValidationRequest): Promise<FindingValidationResult> {
    const promptText = buildFindingValidationPrompt(request, this.config);
    const { task, bundlePath } = this.createAgentTaskBundle(
      queueJobId, request.issue.id, "finding_primitive_validation", promptText,
      { issue: request.issue, stage: "finding_primitive_validation", requiredResultShape: FINDING_VALIDATION_SHAPE }
    );
    return {
      status: "waiting_for_agent",
      executorType: "agent",
      decision: "advance",
      confidence: "low",
      summary: `Waiting for external agent (task ${task.id}).`,
      evidence: [],
      suspectedIssueType: null,
      cvssVector: null,
      cvssScore: null,
      primitiveConfirmed: false,
      rawArtifactRef: bundlePath
    };
  }

  async planFindingRepro(queueJobId: number, request: FindingReproPlanRequest): Promise<FindingReproPlanResult> {
    const promptText = buildFindingReproPlanPrompt(request);
    const { task, bundlePath } = this.createAgentTaskBundle(
      queueJobId, request.issue.id, "finding_repro_plan", promptText,
      { issue: request.issue, stage: "finding_repro_plan", requiredResultShape: REPRO_PLAN_SHAPE }
    );
    return {
      status: "waiting_for_agent",
      executorType: "agent",
      summary: `Waiting for external agent (task ${task.id}).`,
      reproSteps: [],
      suggestedCommands: [],
      rawArtifactRef: bundlePath
    };
  }

  async executeFindingRepro(queueJobId: number, request: FindingReproExecutionRequest): Promise<FindingReproExecutionResult> {
    const promptText = buildFindingReproExecutionPrompt(request);
    const { task, bundlePath } = this.createAgentTaskBundle(
      queueJobId, request.issue.id, "finding_repro_execute", promptText,
      { issue: request.issue, stage: "finding_repro_execute", requiredResultShape: REPRO_EXECUTION_SHAPE }
    );
    return {
      status: "waiting_for_agent",
      executorType: "agent",
      decision: "advance",
      confidence: "low",
      summary: `Waiting for external agent (task ${task.id}).`,
      evidence: [],
      exploitReproduced: false,
      rawArtifactRef: bundlePath
    };
  }

  async reviewFindingScope(queueJobId: number, request: FindingScopeReviewRequest): Promise<FindingScopeReviewResult> {
    const promptText = buildFindingScopeReviewPrompt(request);
    const { task, bundlePath } = this.createAgentTaskBundle(
      queueJobId, request.issue.id, "finding_scope_review", promptText,
      { issue: request.issue, stage: "finding_scope_review", requiredResultShape: SCOPE_REVIEW_SHAPE }
    );
    return {
      status: "waiting_for_agent",
      executorType: "agent",
      decision: "advance",
      confidence: "low",
      summary: `Waiting for external agent (task ${task.id}).`,
      evidence: [],
      submissionPosture: "unknown",
      scopeConfidence: "unknown",
      rawArtifactRef: bundlePath
    };
  }

  async prepareFindingSubmission(queueJobId: number, request: FindingSubmissionPrepRequest): Promise<FindingSubmissionPrepResult> {
    const promptText = buildFindingSubmissionPrepPrompt(request);
    const { task, bundlePath } = this.createAgentTaskBundle(
      queueJobId, request.issue.id, "finding_submission_prep", promptText,
      { issue: request.issue, stage: "finding_submission_prep", requiredResultShape: { summary: "string", reportMarkdown: "string" } }
    );
    return {
      status: "waiting_for_agent",
      executorType: "agent",
      summary: `Waiting for external agent (task ${task.id}).`,
      reportMarkdown: "",
      rawArtifactRef: bundlePath
    };
  }

  async runReview(queueJobId: number, request: ReviewRequest): Promise<ReviewResult> {
    const promptText = buildReviewPrompt(request);
    const { task, bundlePath } = this.createAgentTaskBundle(
      queueJobId, request.issue.id, request.stage, promptText,
      { repository: request.repository, issue: request.issue, stage: request.stage, requiredResultShape: FINDING_VALIDATION_SHAPE }
    );
    return {
      status: "waiting_for_agent",
      executorType: "agent",
      decision: "advance",
      confidence: "low",
      evidence: [`External agent task ${task.id} created.`],
      summary: "Waiting for external agent completion.",
      suspectedIssueType: null,
      cvssVector: null,
      cvssScore: null,
      rawArtifactRef: bundlePath,
      agentTaskId: task.id
    };
  }

  async planRepoSurfaces(queueJobId: number, request: RepoSurfacePlanRequest): Promise<RepoSurfacePlanResult> {
    const promptText = buildRepoSurfacePlanPrompt(request, this.config);
    const { task, bundlePath } = this.createAgentTaskBundle(queueJobId, null, "repo_surface_plan", promptText, {
      repository: { id: request.repository.id, fullName: request.repository.fullName },
      stage: "repo_surface_plan",
      artifactRoot: request.artifactRoot,
      requiredResultShape: {
        repoClassification: "string",
        threatModel: "string",
        summary: "string",
        surfaces:
          "[{ surfaceKey, surfaceTitle, scopePaths, hypothesis, priority }]"
      }
    });
    return {
      status: "waiting_for_agent",
      executorType: "agent",
      summary: `Waiting for external agent (task ${task.id}).`,
      rawArtifactRef: bundlePath,
      agentTaskId: task.id
    };
  }

  async investigateSurface(queueJobId: number, request: SurfaceInvestigationRequest): Promise<SurfaceInvestigationResult> {
    const promptText = buildSurfaceInvestigationPrompt(request, this.config);
    const { task, bundlePath } = this.createAgentTaskBundle(queueJobId, null, "surface_investigation", promptText, {
      surfaceKey: request.surface.surfaceKey,
      surfaceTitle: request.surface.surfaceTitle,
      stage: "surface_investigation",
      chunk: request.chunk,
      requiredResultShape: {
        summary: "string",
        analysisNotes: "string | null",
        findings: "[{ title, summary, evidenceExcerpt, confidence, ... }]"
      }
    });
    return {
      status: "waiting_for_agent",
      executorType: "agent",
      summary: `Waiting for external agent (task ${task.id}).`,
      rawArtifactRef: bundlePath,
      agentTaskId: task.id
    };
  }
}

class CodexCliReviewProvider implements ReviewProvider {
  config: AppConfig;
  store: AppStore;
  runner: CodexCliRunner;

  constructor(config: AppConfig, store: AppStore) {
    this.config = config;
    this.store = store;
    this.runner = new CodexCliRunner(config, process.cwd());
  }

  async validateRepository(
    queueJobId: number,
    request: RepositoryValidationRequest
  ): Promise<RepositoryValidationResult> {
    return await this.callCodexTask(
      queueJobId,
      null,
      "repository_validation",
      buildRepositoryValidationPrompt(request),
      { request },
      coerceRepositoryValidationPayload
    );
  }

  async discoverIssues(queueJobId: number, request: IssueDiscoveryRequest): Promise<IssueDiscoveryResult> {
    return await this.callCodexTask(
      queueJobId,
      null,
      "issue_discovery",
      buildIssueDiscoveryPrompt(request),
      { request },
      coerceIssueDiscoveryPayload
    );
  }

  async planRepoSurfaces(queueJobId: number, request: RepoSurfacePlanRequest): Promise<RepoSurfacePlanResult> {
    return await this.callCodexTask(
      queueJobId,
      null,
      "repo_surface_plan",
      buildRepoSurfacePlanPrompt(request, this.config),
      { request },
      coerceRepoSurfacePlanPayload,
      { fileCount: request.inventory.fileCount }
    );
  }

  async investigateSurface(queueJobId: number, request: SurfaceInvestigationRequest): Promise<SurfaceInvestigationResult> {
    return await this.callCodexTask(
      queueJobId,
      null,
      "surface_investigation",
      buildSurfaceInvestigationPrompt(request, this.config),
      { request },
      coerceSurfaceInvestigationPayload
    );
  }

  async validateFinding(queueJobId: number, request: FindingValidationRequest): Promise<FindingValidationResult> {
    return await this.callCodexTask(
      queueJobId,
      request.issue.id,
      "finding_validation",
      buildFindingValidationPrompt(request, this.config),
      { request },
      coerceFindingValidationPayload
    );
  }

  async planFindingRepro(queueJobId: number, request: FindingReproPlanRequest): Promise<FindingReproPlanResult> {
    return await this.callCodexTask(
      queueJobId,
      request.issue.id,
      "finding_repro_plan",
      buildFindingReproPlanPrompt(request),
      { request },
      coerceFindingReproPlanPayload
    );
  }

  async executeFindingRepro(queueJobId: number, request: FindingReproExecutionRequest): Promise<FindingReproExecutionResult> {
    return await this.callCodexTask(
      queueJobId,
      request.issue.id,
      "finding_repro_execution",
      buildFindingReproExecutionPrompt(request),
      { request },
      coerceFindingReproExecutionPayload
    );
  }

  async reviewFindingScope(queueJobId: number, request: FindingScopeReviewRequest): Promise<FindingScopeReviewResult> {
    return await this.callCodexTask(
      queueJobId,
      request.issue.id,
      "finding_scope_review",
      buildFindingScopeReviewPrompt(request),
      { request },
      coerceFindingScopeReviewPayload
    );
  }

  async prepareFindingSubmission(queueJobId: number, request: FindingSubmissionPrepRequest): Promise<FindingSubmissionPrepResult> {
    return await this.callCodexTask(
      queueJobId,
      request.issue.id,
      "finding_submission_prep",
      buildFindingSubmissionPrepPrompt(request),
      { request },
      coerceFindingSubmissionPrepPayload
    );
  }

  async runReview(queueJobId: number, request: ReviewRequest): Promise<ReviewResult> {
    return await this.callCodexTask(
      queueJobId,
      request.issue.id,
      "review",
      buildReviewPrompt(request),
      { request },
      coerceReviewPayload
    );
  }

  private async callCodexTask<T extends { rawArtifactRef: string | null }>(
    queueJobId: number,
    issueId: number | null,
    schemaKey: StageSchemaKey,
    promptText: string,
    context: Record<string, unknown>,
    coerce: (input: unknown) => T,
    schemaContext?: SchemaContext
  ): Promise<T> {
    const schemaPath = buildCodexSchemaFile(this.config, queueJobId, schemaKey, schemaContext);
    try {
      const run = await this.runner.runTask({
        queueJob: { id: queueJobId },
        mode: schemaKey,
        schemaPath,
        promptText,
        context
      });
      const result = withRawArtifactRef(coerce(run.parsed), run.runDir);
      this.store.recordLlmRun({
        queueJobId,
        issueId,
        provider: "codex_cli",
        model: this.config.codexModel,
        executorType: "api",
        promptText: run.promptText,
        resultJson: result,
        errorText: null
      });
      return result;
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      this.store.recordLlmRun({
        queueJobId,
        issueId,
        provider: "codex_cli",
        model: this.config.codexModel,
        executorType: "api",
        promptText,
        resultJson: null,
        errorText: message
      });
      throw error;
    }
  }
}

const FINDING_VALIDATION_SHAPE = {
  decision: "advance | reject | duplicate",
  confidence: "low | medium | high",
  summary: "string",
  evidence: ["string"],
  suspectedIssueType: "string | null",
  cvssVector: "string | null",
  cvssScore: "number | null"
};

const REPRO_PLAN_SHAPE = {
  summary: "string",
  reproSteps: ["string"],
  suggestedCommands: ["string"]
};

const REPRO_EXECUTION_SHAPE = {
  decision: "advance | reject",
  confidence: "low | medium | high",
  summary: "string",
  evidence: ["string"],
  exploitReproduced: "boolean"
};

const SCOPE_REVIEW_SHAPE = {
  decision: "advance | reject",
  confidence: "low | medium | high",
  summary: "string",
  evidence: ["string"],
  submissionPosture: "in_scope | out_of_scope | unknown",
  scopeConfidence: "low | medium | high | unknown"
};

class OpenAiCompatibleProvider implements ReviewProvider {
  config: AppConfig;
  store: AppStore;

  constructor(config: AppConfig, store: AppStore) {
    this.config = config;
    this.store = store;
  }

  async validateRepository(
    queueJobId: number,
    request: RepositoryValidationRequest
  ): Promise<RepositoryValidationResult> {
    const resolvedModel = resolveOpenAiModelForStage(this.config, "repository_validation");
    const promptBuilder = (profile: PromptProfile) => buildRepositoryValidationPrompt(request, profile);
    const promptText = promptBuilder("normal");
    try {
      const taskResult = await this.callJsonTask(
        queueJobId,
        "You validate whether scanned GitHub repositories are real bug bounty or disclosure targets. Return JSON only.",
        promptBuilder,
        "repository_validation",
        resolvedModel
      );
      const result = withRawArtifactRef(coerceRepositoryValidationPayload(taskResult.content), taskResult.artifactPath);
      this.store.recordLlmRun({
        queueJobId,
        issueId: null,
        provider: "openai_compatible",
        model: resolvedModel,
        executorType: "api",
        promptText: taskResult.promptText,
        resultJson: result,
        errorText: null
      });
      return result;
    } catch (error) {
      this.recordProviderError(queueJobId, null, promptText, error, resolvedModel);
      throw error;
    }
  }

  async discoverIssues(queueJobId: number, request: IssueDiscoveryRequest): Promise<IssueDiscoveryResult> {
    const resolvedModel = resolveOpenAiModelForStage(this.config, "issue_discovery");
    const promptBuilder = (profile: PromptProfile) => buildIssueDiscoveryPrompt(request, profile);
    const promptText = promptBuilder("normal");
    try {
      const taskResult = await this.callJsonTask(
        queueJobId,
        "You perform issue discovery for validated bug bounty targets. Return JSON only.",
        promptBuilder,
        "issue_discovery",
        resolvedModel
      );
      const result = withRawArtifactRef(coerceIssueDiscoveryPayload(taskResult.content), taskResult.artifactPath);
      this.store.recordLlmRun({
        queueJobId,
        issueId: null,
        provider: "openai_compatible",
        model: resolvedModel,
        executorType: "api",
        promptText: taskResult.promptText,
        resultJson: result,
        errorText: null
      });
      return result;
    } catch (error) {
      this.recordProviderError(queueJobId, null, promptText, error, resolvedModel);
      throw error;
    }
  }

  async planRepoSurfaces(queueJobId: number, request: RepoSurfacePlanRequest): Promise<RepoSurfacePlanResult> {
    const resolvedModel = resolveOpenAiModelForStage(this.config, "repo_surface_plan");
    const promptBuilder = (profile: PromptProfile) => buildRepoSurfacePlanPrompt(request, this.config, profile);
    const promptText = promptBuilder("normal");
    try {
      const taskResult = await this.callJsonTask(
        queueJobId,
        "You are a senior security researcher creating a repo audit plan. Fan out work by attack surface, not by arbitrary folders. Return JSON only.",
        promptBuilder,
        "repo_surface_plan",
        resolvedModel,
        { fileCount: request.inventory.fileCount }
      );
      const result = withRawArtifactRef(coerceRepoSurfacePlanPayload(taskResult.content), taskResult.artifactPath);
      this.store.recordLlmRun({
        queueJobId,
        issueId: null,
        provider: "openai_compatible",
        model: resolvedModel,
        executorType: "api",
        promptText: taskResult.promptText,
        resultJson: result,
        errorText: null
      });
      return result;
    } catch (error) {
      this.recordProviderError(queueJobId, null, promptText, error, resolvedModel);
      throw error;
    }
  }

  async investigateSurface(queueJobId: number, request: SurfaceInvestigationRequest): Promise<SurfaceInvestigationResult> {
    const resolvedModel = resolveOpenAiModelForStage(this.config, "surface_investigation");
    const promptBuilder = (profile: PromptProfile) => buildSurfaceInvestigationPrompt(request, this.config, profile);
    const promptText = promptBuilder("normal");
    try {
      const taskResult = await this.callJsonTask(
        queueJobId,
        "You are investigating one attack surface in a repository checkout. Return only concrete candidate findings tied to the supplied scope. Return JSON only.",
        promptBuilder,
        "surface_investigation",
        resolvedModel
      );
      const result = withRawArtifactRef(coerceSurfaceInvestigationPayload(taskResult.content), taskResult.artifactPath);
      this.store.recordLlmRun({
        queueJobId,
        issueId: null,
        provider: "openai_compatible",
        model: resolvedModel,
        executorType: "api",
        promptText: taskResult.promptText,
        resultJson: result,
        errorText: null
      });
      return result;
    } catch (error) {
      this.recordProviderError(queueJobId, null, promptText, error, resolvedModel);
      throw error;
    }
  }

  async validateFinding(queueJobId: number, request: FindingValidationRequest): Promise<FindingValidationResult> {
    const resolvedModel = resolveOpenAiModelForStage(this.config, "finding_validation");
    const promptBuilder = (profile: PromptProfile) => buildFindingValidationPrompt(request, this.config, profile);
    const promptText = promptBuilder("normal");
    try {
      const taskResult = await this.callJsonTask(
        queueJobId,
        "You are validating one candidate vulnerability. Do not invent new findings. Return JSON only.",
        promptBuilder,
        "finding_validation",
        resolvedModel
      );
      const result = withRawArtifactRef(coerceFindingValidationPayload(taskResult.content), taskResult.artifactPath);
      this.store.recordLlmRun({
        queueJobId,
        issueId: request.issue.id,
        provider: "openai_compatible",
        model: resolvedModel,
        executorType: "api",
        promptText: taskResult.promptText,
        resultJson: result,
        errorText: null
      });
      return result;
    } catch (error) {
      this.recordProviderError(queueJobId, request.issue.id, promptText, error, resolvedModel);
      throw error;
    }
  }

  async planFindingRepro(queueJobId: number, request: FindingReproPlanRequest): Promise<FindingReproPlanResult> {
    const resolvedModel = resolveOpenAiModelForStage(this.config, "finding_repro_plan");
    const promptBuilder = (profile: PromptProfile) => buildFindingReproPlanPrompt(request, profile);
    const promptText = promptBuilder("normal");
    try {
      const taskResult = await this.callJsonTask(
        queueJobId,
        "You are creating a minimal reproduction plan for one confirmed vulnerability candidate. Return JSON only.",
        promptBuilder,
        "finding_repro_plan",
        resolvedModel
      );
      const result = withRawArtifactRef(coerceFindingReproPlanPayload(taskResult.content), taskResult.artifactPath);
      this.store.recordLlmRun({
        queueJobId,
        issueId: request.issue.id,
        provider: "openai_compatible",
        model: resolvedModel,
        executorType: "api",
        promptText: taskResult.promptText,
        resultJson: result,
        errorText: null
      });
      return result;
    } catch (error) {
      this.recordProviderError(queueJobId, request.issue.id, promptText, error, resolvedModel);
      throw error;
    }
  }

  async executeFindingRepro(queueJobId: number, request: FindingReproExecutionRequest): Promise<FindingReproExecutionResult> {
    const resolvedModel = resolveOpenAiModelForStage(this.config, "finding_repro_execution");
    const promptBuilder = (profile: PromptProfile) => buildFindingReproExecutionPrompt(request, profile);
    const promptText = promptBuilder("normal");
    try {
      const taskResult = await this.callJsonTask(
        queueJobId,
        "You are reviewing reproduction evidence for one vulnerability candidate. Require concrete proof before advancing. Return JSON only.",
        promptBuilder,
        "finding_repro_execution",
        resolvedModel
      );
      const result = withRawArtifactRef(coerceFindingReproExecutionPayload(taskResult.content), taskResult.artifactPath);
      this.store.recordLlmRun({
        queueJobId,
        issueId: request.issue.id,
        provider: "openai_compatible",
        model: resolvedModel,
        executorType: "api",
        promptText: taskResult.promptText,
        resultJson: result,
        errorText: null
      });
      return result;
    } catch (error) {
      this.recordProviderError(queueJobId, request.issue.id, promptText, error, resolvedModel);
      throw error;
    }
  }

  async reviewFindingScope(queueJobId: number, request: FindingScopeReviewRequest): Promise<FindingScopeReviewResult> {
    const resolvedModel = resolveOpenAiModelForStage(this.config, "finding_scope_review");
    const promptBuilder = (profile: PromptProfile) => buildFindingScopeReviewPrompt(request, profile);
    const promptText = promptBuilder("normal");
    try {
      const taskResult = await this.callJsonTask(
        queueJobId,
        "You are deciding whether a reproduced finding is likely in scope for bug bounty submission. Return JSON only.",
        promptBuilder,
        "finding_scope_review",
        resolvedModel
      );
      const result = withRawArtifactRef(coerceFindingScopeReviewPayload(taskResult.content), taskResult.artifactPath);
      this.store.recordLlmRun({
        queueJobId,
        issueId: request.issue.id,
        provider: "openai_compatible",
        model: resolvedModel,
        executorType: "api",
        promptText: taskResult.promptText,
        resultJson: result,
        errorText: null
      });
      return result;
    } catch (error) {
      this.recordProviderError(queueJobId, request.issue.id, promptText, error, resolvedModel);
      throw error;
    }
  }

  async prepareFindingSubmission(queueJobId: number, request: FindingSubmissionPrepRequest): Promise<FindingSubmissionPrepResult> {
    const resolvedModel = resolveOpenAiModelForStage(this.config, "finding_submission_prep");
    const promptBuilder = (profile: PromptProfile) => buildFindingSubmissionPrepPrompt(request, profile);
    const promptText = promptBuilder("normal");
    try {
      const taskResult = await this.callJsonTask(
        queueJobId,
        "You are preparing an operator-facing bug bounty report draft for one reproduced, in-scope finding. Return JSON only.",
        promptBuilder,
        "finding_submission_prep",
        resolvedModel
      );
      const result = withRawArtifactRef(coerceFindingSubmissionPrepPayload(taskResult.content), taskResult.artifactPath);
      this.store.recordLlmRun({
        queueJobId,
        issueId: request.issue.id,
        provider: "openai_compatible",
        model: resolvedModel,
        executorType: "api",
        promptText: taskResult.promptText,
        resultJson: result,
        errorText: null
      });
      return result;
    } catch (error) {
      this.recordProviderError(queueJobId, request.issue.id, promptText, error, resolvedModel);
      throw error;
    }
  }

  async runReview(queueJobId: number, request: ReviewRequest): Promise<ReviewResult> {
    const resolvedModel = resolveOpenAiModelForStage(this.config, "review");
    const promptBuilder = (profile: PromptProfile) => buildReviewPrompt(request, profile);
    const promptText = promptBuilder("normal");
    try {
      const taskResult = await this.callJsonTask(
        queueJobId,
        "You are reviewing a bug bounty audit item. Return JSON with decision, confidence, summary, evidence, suspectedIssueType, cvssVector, and cvssScore.",
        promptBuilder,
        "review",
        resolvedModel
      );
      const result = withRawArtifactRef(coerceReviewPayload(taskResult.content), taskResult.artifactPath);
      this.store.recordLlmRun({
        queueJobId,
        issueId: request.issue.id,
        provider: "openai_compatible",
        model: resolvedModel,
        executorType: "api",
        promptText: taskResult.promptText,
        resultJson: result,
        errorText: null
      });
      return result;
    } catch (error) {
      this.recordProviderError(queueJobId, request.issue.id, promptText, error, resolvedModel);
      throw error;
    }
  }

  private async callJsonTask(
    queueJobId: number,
    systemPrompt: string,
    buildUserPrompt: (profile: PromptProfile) => string,
    schemaKey: StageSchemaKey,
    resolvedModel: string,
    schemaContext?: SchemaContext
  ): Promise<{ content: unknown; artifactPath: string | null; promptText: string }> {
    const baseUrl = this.config.reviewBaseUrl.endsWith("/") ? this.config.reviewBaseUrl : `${this.config.reviewBaseUrl}/`;
    const headers: Record<string, string> = {
      "content-type": "application/json"
    };
    if (this.config.reviewApiKey) {
      headers.Authorization = `Bearer ${this.config.reviewApiKey}`;
    }

    const url = new URL("chat/completions", baseUrl);
    const artifactPath = this.config.reviewCallArtifactDir
      ? path.join(this.config.reviewCallArtifactDir, `job-${queueJobId}.json`)
      : null;
    const artifact = {
      queueJobId,
      model: resolvedModel,
      endpoint: url.toString(),
      attempts: [] as Array<{
        attemptMode: PromptProfile;
        usedResponseFormat: boolean;
        requestBody: Record<string, unknown>;
        responseStatus: number;
        responseHeaders: Record<string, string>;
        responseText: string;
        finishReason: string | null;
        retryReason: string | null;
        parseError: string | null;
      }>,
      parsedContent: null as unknown,
      parseError: null as string | null
    };

    const stagePolicy = STAGE_OUTPUT_POLICIES[schemaKey];
    if (!stagePolicy) {
      throw new Error(`No response schema configured for ${schemaKey}.`);
    }

    try {
      let lastPromptText = buildUserPrompt("normal");
      let depthRetryNeeded = false;
      const attemptModes: PromptProfile[] = ["normal", "compact_retry", "depth_retry"];
      for (const attemptMode of attemptModes) {
        if (attemptMode === "compact_retry" && artifact.attempts.length === 0) {
          continue;
        }
        if (attemptMode === "depth_retry" && !depthRetryNeeded) {
          continue;
        }
        lastPromptText = buildUserPrompt(attemptMode === "depth_retry" ? "normal" : attemptMode);
        const resolvedSchema = stagePolicy.buildSchema(this.config, attemptMode === "depth_retry" ? "normal" : attemptMode, schemaContext);
        const depthSuffix = attemptMode === "depth_retry"
          ? "\nYour previous response was very brief. Even when returning no findings, explain which specific code patterns, functions, and data flows you analyzed and why each did not qualify as a vulnerability."
          : "";
        const requestBody: Record<string, unknown> = {
          model: resolvedModel,
          messages: [
            {
              role: "system",
              content: applyModelSpecificSystemPrompt(
                resolvedModel,
                attemptMode === "compact_retry"
                  ? `${systemPrompt}\nThe previous attempt hit the token limit. Return a shorter answer, avoid quoting raw evidence, and keep every field concise.`
                  : `${systemPrompt}${depthSuffix}`
              )
            },
            {
              role: "user",
              content: lastPromptText
            }
          ],
          max_tokens: Math.min(
            this.config.reviewMaxCompletionTokens,
            attemptMode === "compact_retry" ? stagePolicy.compactRetryMaxTokens : stagePolicy.maxCompletionTokens
          ),
          temperature: 0.2,
          response_format: {
            type: "json_schema",
            json_schema: {
              name: resolvedSchema.name,
              strict: true,
              schema: resolvedSchema.schema
            }
          }
        };
        const controller = new AbortController();
        const timeout = setTimeout(() => controller.abort(), this.config.reviewRequestTimeoutMs);
        let response: Response;
        try {
          response = await fetch(url, {
            method: "POST",
            headers,
            body: JSON.stringify(requestBody),
            signal: controller.signal
          });
        } catch (error) {
          throw normalizeReviewProviderError(error, this.config.reviewRequestTimeoutMs);
        } finally {
          clearTimeout(timeout);
        }
        const responseText = await response.text();

        if (!response.ok) {
          artifact.attempts.push({
            attemptMode,
            usedResponseFormat: true,
            requestBody,
            responseStatus: response.status,
            responseHeaders: Object.fromEntries(response.headers.entries()),
            responseText,
            finishReason: null,
            retryReason: null,
            parseError: null
          });
          throw new Error(`Review provider failed with ${response.status}: ${responseText}`);
        }

        const payload = JSON.parse(responseText) as {
          choices?: Array<{ finish_reason?: string; message?: { content?: string; reasoning_content?: string } }>;
          usage?: { completion_tokens?: number };
        };
        const choice = payload.choices?.[0];
        const completionTokens = payload.usage?.completion_tokens ?? null;
        const content =
          firstNonEmptyString(choice?.message?.content, choice?.message?.reasoning_content) ?? "{}";
        let parsedContent: unknown = null;
        let parseError: string | null = null;
        try {
          parsedContent = parseJsonContent(content);
        } catch (error) {
          parseError = error instanceof Error ? error.message : String(error);
        }

        const retryReason = determineRetryReason(choice?.finish_reason ?? null, content, parseError);
        artifact.attempts.push({
          attemptMode,
          usedResponseFormat: true,
          requestBody,
          responseStatus: response.status,
          responseHeaders: Object.fromEntries(response.headers.entries()),
          responseText,
          finishReason: choice?.finish_reason ?? null,
          retryReason,
          parseError
        });

        if (retryReason && attemptMode === "normal") {
          continue;
        }
        if (retryReason && attemptMode === "compact_retry") {
          throw new Error("Model response was truncated due to max_tokens.");
        }
        if (parseError) {
          throw new Error(parseError);
        }

        if (
          attemptMode !== "depth_retry" &&
          stagePolicy.minCompletionTokens > 0 &&
          completionTokens !== null &&
          completionTokens < stagePolicy.minCompletionTokens &&
          looksLikeEmptyResult(parsedContent)
        ) {
          depthRetryNeeded = true;
          continue;
        }

        artifact.parsedContent = parsedContent;
        this.writeProviderArtifact(artifactPath, artifact);
        return {
          content: parsedContent,
          artifactPath,
          promptText: lastPromptText
        };
      }

      throw new Error("Model response was truncated due to max_tokens.");
    } catch (error) {
      artifact.parseError = error instanceof Error ? error.message : String(error);
      this.writeProviderArtifact(artifactPath, artifact);
      throw error;
    }
  }

  private writeProviderArtifact(artifactPath: string | null, artifact: unknown): void {
    if (!artifactPath) {
      return;
    }
    ensureParentDir(artifactPath);
    writeJsonFile(artifactPath, artifact);
  }

  private recordProviderError(
    queueJobId: number,
    issueId: number | null,
    promptText: string,
    error: unknown,
    model: string = this.config.reviewModel
  ): void {
    const message = error instanceof Error ? error.message : String(error);
    this.store.recordLlmRun({
      queueJobId,
      issueId,
      provider: "openai_compatible",
      model,
      executorType: "api",
      promptText,
      resultJson: null,
      errorText: message
    });
  }
}

function buildStubRepositoryValidationResult(request: RepositoryValidationRequest): RepositoryValidationResult {
  const accepted = request.heuristic.accepted;
  return {
    status: "completed",
    executorType: "stub",
    decision: accepted ? "accept" : "reject",
    confidence: request.heuristic.confidenceScore >= 0.8 ? "high" : request.heuristic.confidenceScore >= 0.45 ? "medium" : "low",
    programName: accepted ? request.scannedRepository.ownerLogin : null,
    programUrl: accepted ? request.scannedRepository.linkedPolicyUrl ?? request.scannedRepository.htmlUrl : null,
    reportingUrl: accepted ? request.heuristic.reportingUrl ?? request.scannedRepository.linkedPolicyUrl ?? request.scannedRepository.htmlUrl : null,
    contact: accepted ? request.heuristic.contact : null,
    rewards: accepted ? (request.heuristic.rewardTypes.length > 0 ? request.heuristic.rewardTypes : ["*recognition"]) : [],
    programType: accepted ? request.heuristic.programType : null,
    scopeSummary: accepted ? request.scannedRepository.fullName : null,
    evidenceExcerpt: request.heuristic.evidenceExcerpt || request.scannedRepository.securityText?.slice(0, 240) || null,
    notes: accepted
      ? `Stub validation accepted ${request.scannedRepository.fullName}. Replace REVIEW_PROVIDER=stub to use a real model.`
      : `Stub validation rejected ${request.scannedRepository.fullName}: ${request.heuristic.reason ?? "insufficient signal"}.`,
    rawArtifactRef: null
  };
}

function applyModelSpecificSystemPrompt(model: string, systemPrompt: string): string {
  if (/qwen/i.test(model) && !systemPrompt.startsWith("/no_think\n")) {
    return `/no_think\n${systemPrompt}`;
  }
  return systemPrompt;
}

// ---------------------------------------------------------------------------
// JSON Schema definitions for grammar-constrained structured output.
// When sent via `response_format: { type: "json_schema", json_schema: … }`,
// LM Studio uses llama.cpp grammar sampling to guarantee valid JSON.
// ---------------------------------------------------------------------------

const CONFIDENCE_ENUM = { type: "string", enum: ["low", "medium", "high"] } as const;
interface SchemaContext {
  fileCount?: number;
}
interface StageOutputPolicy {
  name: StageSchemaKey;
  maxCompletionTokens: number;
  compactRetryMaxTokens: number;
  minCompletionTokens: number;
  buildSchema(config: AppConfig, profile: PromptProfile, schemaContext?: SchemaContext): { name: string; schema: object };
}

function requiredString(maxLength: number): { type: "string"; minLength: 1; maxLength: number } {
  return { type: "string", minLength: 1, maxLength };
}

function nullableString(maxLength: number): { type: Array<"string" | "null">; maxLength: number } {
  return { type: ["string", "null"], maxLength };
}

function boundedStringArray(maxItems: number, maxLength: number): { type: "array"; maxItems: number; items: { type: "string"; maxLength: number } } {
  return {
    type: "array",
    maxItems,
    items: { type: "string", maxLength }
  };
}

function summaryMax(profile: PromptProfile): number {
  return profile === "compact_retry" ? 220 : 400;
}

function evidenceMax(profile: PromptProfile): number {
  return profile === "compact_retry" ? 120 : 160;
}

const STAGE_OUTPUT_POLICIES: Record<StageSchemaKey, StageOutputPolicy> = {
  repository_validation: {
    name: "repository_validation",
    maxCompletionTokens: 1_024,
    compactRetryMaxTokens: 512,
    minCompletionTokens: 0,
    buildSchema: (_config, profile) => ({
      name: "repository_validation",
      schema: {
        type: "object",
        properties: {
          decision: { type: "string", enum: ["accept", "reject"] },
          confidence: CONFIDENCE_ENUM,
          programName: nullableString(profile === "compact_retry" ? 80 : 120),
          programUrl: nullableString(220),
          reportingUrl: nullableString(220),
          contact: nullableString(160),
          rewards: boundedStringArray(profile === "compact_retry" ? 4 : 8, 80),
          programType: { type: ["string", "null"], enum: ["bounty", "vdp", "hybrid", null] },
          scopeSummary: nullableString(profile === "compact_retry" ? 120 : 220),
          evidenceExcerpt: nullableString(profile === "compact_retry" ? 120 : 220),
          notes: requiredString(profile === "compact_retry" ? 220 : 400)
        },
        required: [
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
        ],
        additionalProperties: false
      }
    })
  },
  issue_discovery: {
    name: "issue_discovery",
    maxCompletionTokens: 1_200,
    compactRetryMaxTokens: 700,
    minCompletionTokens: 0,
    buildSchema: (_config, profile) => ({
      name: "issue_discovery",
      schema: {
        type: "object",
        properties: {
          decision: { type: "string", enum: ["candidate_issues", "no_findings"] },
          summary: requiredString(summaryMax(profile)),
          issues: {
            type: "array",
            maxItems: profile === "compact_retry" ? 3 : 6,
            items: {
              type: "object",
              properties: {
                title: requiredString(profile === "compact_retry" ? 100 : 140),
                summary: requiredString(summaryMax(profile)),
                evidenceExcerpt: nullableString(profile === "compact_retry" ? 140 : 220),
                confidence: CONFIDENCE_ENUM,
                suspectedIssueType: nullableString(120),
                cvssVector: nullableString(120),
                cvssScore: { type: ["number", "null"] },
                reviewNotes: nullableString(profile === "compact_retry" ? 180 : 280)
              },
              required: [
                "title",
                "summary",
                "evidenceExcerpt",
                "confidence",
                "suspectedIssueType",
                "cvssVector",
                "cvssScore",
                "reviewNotes"
              ],
              additionalProperties: false
            }
          }
        },
        required: ["decision", "summary", "issues"],
        additionalProperties: false
      }
    })
  },
  repo_surface_plan: {
    name: "repo_surface_plan",
    maxCompletionTokens: 3_200,
    compactRetryMaxTokens: 1_600,
    minCompletionTokens: 0,
    buildSchema: (config, profile, schemaContext) => {
      const fileCount = schemaContext?.fileCount ?? 0;
      const isLargeRepo = fileCount > 1000;
      const fullReview = config.auditMode === "full_review";
      const baseSurfaces = config.maxRepoSurfaceFanout;
      const maxSurfaces = fullReview ? 64 : isLargeRepo ? Math.min(12, Math.ceil(baseSurfaces * (fileCount / 400))) : baseSurfaces;
      const maxScopePaths = fullReview ? 12 : isLargeRepo ? 8 : 4;
      return {
        name: "repo_surface_plan",
        schema: {
          type: "object",
          properties: {
            repoClassification: requiredString(profile === "compact_retry" ? 80 : 120),
            threatModel: requiredString(profile === "compact_retry" ? 220 : 400),
            summary: requiredString(summaryMax(profile)),
            surfaces: {
              type: "array",
              maxItems: maxSurfaces,
              items: {
                type: "object",
                properties: {
                  surfaceKey: requiredString(80),
                  surfaceTitle: requiredString(profile === "compact_retry" ? 90 : 120),
                  scopePaths: boundedStringArray(maxScopePaths, 220),
                  hypothesis: requiredString(profile === "compact_retry" ? 160 : 240),
                  priority: { type: "number" }
                },
                required: ["surfaceKey", "surfaceTitle", "scopePaths", "hypothesis", "priority"],
                additionalProperties: false
              }
            }
          },
          required: ["repoClassification", "threatModel", "summary", "surfaces"],
          additionalProperties: false
        }
      };
    }
  },
  surface_investigation: {
    name: "surface_investigation",
    maxCompletionTokens: 3_000,
    compactRetryMaxTokens: 1_400,
    minCompletionTokens: 200,
    buildSchema: (config, profile) => ({
      name: "surface_investigation",
      schema: {
        type: "object",
        properties: {
          summary: requiredString(profile === "compact_retry" ? 300 : 600),
          analysisNotes: nullableString(profile === "compact_retry" ? 800 : 2_000),
          findings: {
            type: "array",
            maxItems: config.auditMode === "full_review" ? 20 : config.maxSurfaceFindingsPerSurface,
            items: {
              type: "object",
              properties: {
                title: requiredString(profile === "compact_retry" ? 100 : 140),
                summary: requiredString(summaryMax(profile)),
                evidenceExcerpt: nullableString(profile === "compact_retry" ? 140 : 220),
                confidence: CONFIDENCE_ENUM,
                suspectedIssueType: nullableString(120),
                cvssVector: nullableString(120),
                cvssScore: { type: ["number", "null"] },
                reviewNotes: nullableString(profile === "compact_retry" ? 320 : 600),
                rootCauseFingerprint: nullableString(160)
              },
              required: [
                "title",
                "summary",
                "evidenceExcerpt",
                "confidence",
                "suspectedIssueType",
                "cvssVector",
                "cvssScore",
                "reviewNotes",
                "rootCauseFingerprint"
              ],
              additionalProperties: false
            }
          }
        },
        required: ["summary", "analysisNotes", "findings"],
        additionalProperties: false
      }
    })
  },
  finding_validation: {
    name: "finding_validation",
    maxCompletionTokens: 1_000,
    compactRetryMaxTokens: 600,
    minCompletionTokens: 0,
    buildSchema: (_config, profile) => ({
      name: "finding_validation",
      schema: {
        type: "object",
        properties: {
          decision: { type: "string", enum: ["advance", "reject", "duplicate"] },
          confidence: CONFIDENCE_ENUM,
          summary: requiredString(profile === "compact_retry" ? 220 : 320),
          evidence: boundedStringArray(profile === "compact_retry" ? 3 : 5, evidenceMax(profile)),
          suspectedIssueType: nullableString(120),
          cvssVector: nullableString(120),
          cvssScore: { type: ["number", "null"] },
          primitiveConfirmed: { type: "boolean" }
        },
        required: [
          "decision",
          "confidence",
          "summary",
          "evidence",
          "suspectedIssueType",
          "cvssVector",
          "cvssScore",
          "primitiveConfirmed"
        ],
        additionalProperties: false
      }
    })
  },
  finding_repro_plan: {
    name: "finding_repro_plan",
    maxCompletionTokens: 1_200,
    compactRetryMaxTokens: 700,
    minCompletionTokens: 0,
    buildSchema: (_config, profile) => ({
      name: "finding_repro_plan",
      schema: {
        type: "object",
        properties: {
          summary: requiredString(profile === "compact_retry" ? 220 : 320),
          reproSteps: boundedStringArray(profile === "compact_retry" ? 4 : 6, 220),
          suggestedCommands: boundedStringArray(profile === "compact_retry" ? 3 : 4, 220)
        },
        required: ["summary", "reproSteps", "suggestedCommands"],
        additionalProperties: false
      }
    })
  },
  finding_repro_execution: {
    name: "finding_repro_execution",
    maxCompletionTokens: 1_000,
    compactRetryMaxTokens: 600,
    minCompletionTokens: 0,
    buildSchema: (_config, profile) => ({
      name: "finding_repro_execution",
      schema: {
        type: "object",
        properties: {
          decision: { type: "string", enum: ["advance", "reject"] },
          confidence: CONFIDENCE_ENUM,
          summary: requiredString(profile === "compact_retry" ? 220 : 320),
          evidence: boundedStringArray(profile === "compact_retry" ? 3 : 5, evidenceMax(profile)),
          exploitReproduced: { type: "boolean" }
        },
        required: ["decision", "confidence", "summary", "evidence", "exploitReproduced"],
        additionalProperties: false
      }
    })
  },
  finding_scope_review: {
    name: "finding_scope_review",
    maxCompletionTokens: 1_000,
    compactRetryMaxTokens: 600,
    minCompletionTokens: 0,
    buildSchema: (_config, profile) => ({
      name: "finding_scope_review",
      schema: {
        type: "object",
        properties: {
          decision: { type: "string", enum: ["advance", "reject"] },
          confidence: CONFIDENCE_ENUM,
          summary: requiredString(profile === "compact_retry" ? 220 : 320),
          evidence: boundedStringArray(profile === "compact_retry" ? 3 : 5, evidenceMax(profile)),
          submissionPosture: { type: "string", enum: ["unknown", "likely_in_scope", "manual_scope_review", "out_of_scope"] },
          scopeConfidence: { type: "string", enum: ["unknown", "low", "medium", "high"] }
        },
        required: ["decision", "confidence", "summary", "evidence", "submissionPosture", "scopeConfidence"],
        additionalProperties: false
      }
    })
  },
  finding_submission_prep: {
    name: "finding_submission_prep",
    maxCompletionTokens: 2_048,
    compactRetryMaxTokens: 1_200,
    minCompletionTokens: 0,
    buildSchema: (_config, profile) => ({
      name: "finding_submission_prep",
      schema: {
        type: "object",
        properties: {
          summary: requiredString(profile === "compact_retry" ? 220 : 320),
          reportMarkdown: requiredString(profile === "compact_retry" ? 3_200 : 5_000)
        },
        required: ["summary", "reportMarkdown"],
        additionalProperties: false
      }
    })
  },
  review: {
    name: "review",
    maxCompletionTokens: 1_000,
    compactRetryMaxTokens: 600,
    minCompletionTokens: 0,
    buildSchema: (_config, profile) => ({
      name: "review",
      schema: {
        type: "object",
        properties: {
          decision: { type: "string", enum: ["advance", "reject", "duplicate"] },
          confidence: CONFIDENCE_ENUM,
          summary: requiredString(profile === "compact_retry" ? 220 : 320),
          evidence: boundedStringArray(profile === "compact_retry" ? 3 : 5, evidenceMax(profile)),
          suspectedIssueType: nullableString(120),
          cvssVector: nullableString(120),
          cvssScore: { type: ["number", "null"] }
        },
        required: ["decision", "confidence", "summary", "evidence", "suspectedIssueType", "cvssVector", "cvssScore"],
        additionalProperties: false
      }
    })
  }
};

function buildCodexSchemaFile(
  config: AppConfig,
  queueJobId: number,
  schemaKey: StageSchemaKey,
  schemaContext?: SchemaContext
): string {
  const policy = STAGE_OUTPUT_POLICIES[schemaKey];
  const built = policy.buildSchema(config, "normal", schemaContext);
  const schemaPath = path.join(config.codexTaskArtifactDir, "schemas", `${schemaKey}-job-${queueJobId}.schema.json`);
  ensureParentDir(schemaPath);
  writeJsonFile(schemaPath, {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    ...(built.schema as Record<string, unknown>)
  });
  return schemaPath;
}

function buildStubIssueDiscoveryResult(request: IssueDiscoveryRequest): IssueDiscoveryResult {
  return {
    status: "completed",
    executorType: "stub",
    decision: "candidate_issues",
    summary: `Stub discovery created an initial triage item for ${request.validRepository.fullName}.`,
    issues: [
      {
        title: `Manual security review target for ${request.validRepository.fullName}`,
        summary:
          "Validated bounty/disclosure repository queued for issue triage. Reviewers or agents should identify concrete reportable findings here.",
        evidenceExcerpt: request.validRepository.evidenceExcerpt,
        confidence: "low",
        suspectedIssueType: "manual-review-target",
        cvssVector: null,
        cvssScore: null,
        reviewNotes: "Created automatically from issue_discovery."
      }
    ],
    rawArtifactRef: null
  };
}

function buildStubRepoSurfacePlanResult(request: RepoSurfacePlanRequest): RepoSurfacePlanResult {
  const inv = request.inventory;
  const surfaces: Array<{ surfaceKey: string; surfaceTitle: string; scopePaths: string[]; hypothesis: string; priority: number }> = [];

  const serverScope = inv.serverPaths.length > 0 ? inv.serverPaths.slice(0, 4) : inv.routePaths.slice(0, 4);
  if (serverScope.length > 0) {
    surfaces.push({
      surfaceKey: "network-server-endpoints",
      surfaceTitle: "Network & server endpoints",
      scopePaths: serverScope,
      hypothesis: "Server handlers, RPC endpoints, or socket listeners may allow auth bypass, injection, or unauthorized actions.",
      priority: 95
    });
  }

  const authScope = inv.authPaths.slice(0, 4);
  if (authScope.length > 0) {
    surfaces.push({
      surfaceKey: "auth-session-flows",
      surfaceTitle: "Authentication and session flows",
      scopePaths: authScope,
      hypothesis: "Session handling, callback validation, or token storage may expose account compromise paths.",
      priority: 90
    });
  }

  const cryptoScope = inv.cryptoPaths.slice(0, 4);
  if (cryptoScope.length > 0) {
    surfaces.push({
      surfaceKey: "crypto-key-management",
      surfaceTitle: "Cryptographic operations & key management",
      scopePaths: cryptoScope,
      hypothesis: "Key handling, signing, encryption, or certificate operations may expose secrets or allow forgery.",
      priority: 85
    });
  }

  const execScope = inv.execPaths.slice(0, 4);
  if (execScope.length > 0) {
    surfaces.push({
      surfaceKey: "command-process-execution",
      surfaceTitle: "Command & process execution",
      scopePaths: execScope,
      hypothesis: "Shell commands, subprocess spawning, or process execution may allow command injection.",
      priority: 80
    });
  }

  const riskyScope = inv.riskyPaths.slice(0, 4);
  if (riskyScope.length > 0) {
    surfaces.push({
      surfaceKey: "file-template-parser-boundaries",
      surfaceTitle: "File handling, templating, and parser boundaries",
      scopePaths: riskyScope,
      hypothesis: "File operations, archive extraction, template rendering, or parser boundaries may expose injection or traversal issues.",
      priority: 70
    });
  }

  const dbScope = inv.dbPaths.slice(0, 4);
  if (dbScope.length > 0) {
    surfaces.push({
      surfaceKey: "database-storage",
      surfaceTitle: "Database & storage operations",
      scopePaths: dbScope,
      hypothesis: "Query construction, data serialization, or storage operations may expose injection or data leakage.",
      priority: 65
    });
  }

  if (surfaces.length === 0) {
    surfaces.push({
      surfaceKey: "general-review",
      surfaceTitle: "General security review",
      scopePaths: inv.sampleFiles.slice(0, 4),
      hypothesis: "Review top-level files for any externally reachable security issues.",
      priority: 50
    });
  }

  return {
    status: "completed",
    executorType: "stub",
    repoClassification: inv.frameworks.includes("smart-contracts") ? "smart-contract-system" : "application-service",
    threatModel:
      "Review server endpoints, auth, crypto, command execution, parser boundaries, and storage. Treat any weak candidate as requiring separate primitive validation.",
    summary: `Stub planning created ${surfaces.length} attack surfaces for ${request.repository.fullName}.`,
    surfaces,
    rawArtifactRef: null
  };
}

function buildStubSurfaceInvestigationResult(request: SurfaceInvestigationRequest): SurfaceInvestigationResult {
  const topFile = request.fileContexts[0]?.path ?? request.surface.scopePaths[0] ?? request.repository.fullName;
  return {
    status: "completed",
    executorType: "stub",
    summary: `Stub investigation reviewed ${request.surface.surfaceTitle} for ${request.repository.fullName}.`,
    analysisNotes: `Stub provider — no real analysis performed. Surface: ${request.surface.surfaceTitle}, scope: ${request.surface.scopePaths.join(", ")}.`,
    findings: [
      {
        title: `${request.surface.surfaceTitle}: candidate auth or privilege weakness`,
        summary: `Potential issue discovered while reviewing ${topFile}. Requires primitive validation before any repro work.`,
        evidenceExcerpt: request.fileContexts[0]?.excerpt.slice(0, 280) ?? null,
        confidence: "medium",
        suspectedIssueType: "authz-or-validation-weakness",
        cvssVector: null,
        cvssScore: null,
        reviewNotes: request.surface.hypothesis,
        rootCauseFingerprint: `${request.surface.surfaceKey}:${topFile}`.toLowerCase()
      }
    ],
    rawArtifactRef: null
  };
}

function buildStubFindingValidationResult(request: FindingValidationRequest): FindingValidationResult {
  return {
    status: "completed",
    executorType: "stub",
    decision: "advance",
    confidence: "medium",
    summary: `Stub primitive validation kept ${request.issue.title} as a concrete vulnerability candidate.`,
    evidence: [`Repository: ${request.repository.fullName}`, `Issue fingerprint: ${request.issue.fingerprint}`],
    suspectedIssueType: request.issue.suspectedIssueType,
    cvssVector: request.issue.cvssVector,
    cvssScore: request.issue.cvssScore ?? 6.5,
    primitiveConfirmed: true,
    rawArtifactRef: null
  };
}

function buildStubFindingReproPlanResult(request: FindingReproPlanRequest): FindingReproPlanResult {
  return {
    status: "completed",
    executorType: "stub",
    summary: `Stub repro plan prepared for ${request.issue.title}.`,
    reproSteps: [
      "Identify the entry point from the scoped files.",
      "Prepare the minimal request or input that reaches the vulnerable path.",
      "Capture the before/after behavior and any privilege boundary crossed."
    ],
    suggestedCommands: [],
    rawArtifactRef: null
  };
}

function buildStubFindingReproExecutionResult(_request: FindingReproExecutionRequest): FindingReproExecutionResult {
  return {
    status: "completed",
    executorType: "stub",
    decision: "advance",
    confidence: "high",
    summary: "Stub repro execution treated the candidate as reproduced. Replace REVIEW_PROVIDER=stub for real verification.",
    evidence: ["Stub mode cannot execute a real repro. This is a placeholder result."],
    exploitReproduced: true,
    rawArtifactRef: null
  };
}

function buildStubFindingScopeReviewResult(request: FindingScopeReviewRequest): FindingScopeReviewResult {
  return {
    status: "completed",
    executorType: "stub",
    decision: "advance",
    confidence: "medium",
    summary: `Stub scope review considers ${request.issue.title} likely in scope.`,
    evidence: ["Stub scope review used repository metadata only."],
    submissionPosture: "likely_in_scope",
    scopeConfidence: "medium",
    rawArtifactRef: null
  };
}

function buildStubFindingSubmissionPrepResult(request: FindingSubmissionPrepRequest): FindingSubmissionPrepResult {
  return {
    status: "completed",
    executorType: "stub",
    summary: `Stub submission draft prepared for ${request.issue.title}.`,
    reportMarkdown: [
      `# ${request.issue.title}`,
      "",
      `Repository: ${request.repository.fullName}`,
      "",
      "## Summary",
      request.issue.summary,
      "",
      "## Reproduction",
      request.issue.reviewNotes ?? "Reproduction details pending."
    ].join("\n"),
    rawArtifactRef: null
  };
}

function buildStubReviewResult(stage: IssueStage, repoName: string): ReviewResult {
  const cvssByStage: Record<string, number> = {
    triage: 5.8,
    reproduce: 6.6,
    verify: 7.4
  };

  return {
    status: "completed",
    executorType: "stub",
    decision: "advance",
    confidence: stage === "verify" ? "high" : "medium",
    evidence: [`Stub review completed for ${repoName} at stage ${stage}.`],
    summary: `Stub review advanced ${repoName} from ${stage}. Replace REVIEW_PROVIDER=stub with openai_compatible or external_agent for real analysis.`,
    suspectedIssueType: stage === "triage" ? "manual-review-target" : "validated-review-target",
    cvssVector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N",
    cvssScore: cvssByStage[stage] ?? 7.4,
    rawArtifactRef: null
  };
}

function buildPromptContextJson(stage: StageSchemaKey, value: unknown, profile: PromptProfile): string {
  return JSON.stringify(sanitizePromptValue(value, stage, profile), null, 2);
}

function coerceStringList(value: unknown): string[] {
  return Array.isArray(value) ? value.filter((entry): entry is string => typeof entry === "string") : [];
}

function sanitizePromptValue(value: unknown, stage: StageSchemaKey, profile: PromptProfile, key = ""): unknown {
  if (value === null || value === undefined) {
    return value ?? null;
  }
  if (typeof value === "string") {
    return sanitizePromptString(value, key, profile);
  }
  if (typeof value === "number" || typeof value === "boolean") {
    return value;
  }
  if (Array.isArray(value)) {
    const maxItems = profile === "compact_retry" ? 8 : 16;
    return value.slice(0, maxItems).map((entry) => sanitizePromptValue(entry, stage, profile, key));
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    return Object.fromEntries(
      Object.entries(record).map(([childKey, childValue]) => [childKey, sanitizePromptValue(childValue, stage, profile, childKey)])
    );
  }
  return null;
}

function sanitizePromptString(value: string, key: string, profile: PromptProfile): string {
  const sensitiveSummary = summarizeSensitivePromptString(value);
  if (sensitiveSummary) {
    return sensitiveSummary;
  }

  const pathLike = /(?:path|paths|url|fullName|commitSha|surfaceKey|fingerprint)/i.test(key);
  const codeLike = /(?:excerpt|content|code|source)/i.test(key);
  const limit = pathLike ? 220
    : codeLike ? (profile === "compact_retry" ? 2_400 : 4_000)
    : profile === "compact_retry" ? 360 : 800;
  return truncateText(value, limit) ?? "";
}

function summarizeSensitivePromptString(value: string): string | null {
  if (/-----BEGIN OPENSSH PRIVATE KEY-----/i.test(value)) {
    return "[REDACTED secret material: OpenSSH private key]";
  }
  if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i.test(value)) {
    return "[REDACTED secret material: PEM private key]";
  }
  if (/-----BEGIN CERTIFICATE-----/i.test(value)) {
    return "[REDACTED secret material: certificate]";
  }
  if (/(?:^|\n)[A-Za-z0-9+/=]{512,}(?:\n|$)/.test(value)) {
    return "[REDACTED blob-like content]";
  }
  if (/(?:^|\n)[a-f0-9]{512,}(?:\n|$)/i.test(value)) {
    return "[REDACTED blob-like content]";
  }
  return null;
}

function looksLikeEmptyResult(parsed: unknown): boolean {
  if (!parsed || typeof parsed !== "object") {
    return true;
  }
  const record = parsed as Record<string, unknown>;
  if (Array.isArray(record.findings) && record.findings.length === 0) {
    return true;
  }
  if (Array.isArray(record.issues) && record.issues.length === 0 && record.decision === "no_findings") {
    return true;
  }
  return false;
}

function determineRetryReason(finishReason: string | null, content: string, parseError: string | null): string | null {
  if (finishReason === "length") {
    return "finish_reason_length";
  }
  if (parseError && looksLikeTruncatedStructuredOutput(content)) {
    return "truncated_json";
  }
  return null;
}

function looksLikeTruncatedStructuredOutput(content: string): boolean {
  const trimmed = content.trim();
  if (!trimmed) {
    return false;
  }
  if (extractFirstJsonPayload(trimmed)) {
    return false;
  }

  const startIndex = trimmed.search(/[\[{]/);
  if (startIndex < 0) {
    return false;
  }

  const stack: string[] = [];
  let inString = false;
  let escaped = false;
  for (let index = startIndex; index < trimmed.length; index += 1) {
    const character = trimmed[index]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (inString) {
      if (character === "\\") {
        escaped = true;
      } else if (character === "\"") {
        inString = false;
      }
      continue;
    }
    if (character === "\"") {
      inString = true;
      continue;
    }
    if (character === "{" || character === "[") {
      stack.push(character);
    } else if (character === "}" || character === "]") {
      stack.pop();
    }
  }

  return inString || stack.length > 0;
}

function buildRepositoryValidationPrompt(request: RepositoryValidationRequest, profile: PromptProfile = "normal"): string {
  const context = {
    repository: {
      id: request.scannedRepository.id,
      githubRepositoryId: request.scannedRepository.githubRepositoryId,
      fullName: request.scannedRepository.fullName,
      htmlUrl: request.scannedRepository.htmlUrl,
      ownerLogin: request.scannedRepository.ownerLogin,
      ownerType: request.scannedRepository.ownerType,
      stars: request.scannedRepository.stars,
      securityFilePath: request.scannedRepository.securityFilePath,
      linkedPolicyUrl: request.scannedRepository.linkedPolicyUrl,
      securityText: truncateText(request.scannedRepository.securityText, profile === "compact_retry" ? 2_400 : 4_800),
      linkedPolicyText: truncateText(request.scannedRepository.linkedPolicyText, profile === "compact_retry" ? 2_400 : 4_800),
      matchedKeywords: request.scannedRepository.matchedKeywords.slice(0, profile === "compact_retry" ? 8 : 16),
      signals: request.scannedRepository.signals.slice(0, profile === "compact_retry" ? 8 : 16)
    },
    heuristic: {
      accepted: request.heuristic.accepted,
      reason: request.heuristic.reason,
      confidenceScore: request.heuristic.confidenceScore,
      rewardTypes: request.heuristic.rewardTypes.slice(0, 6),
      programType: request.heuristic.programType,
      contact: request.heuristic.contact,
      reportingUrl: request.heuristic.reportingUrl,
      evidenceExcerpt: request.heuristic.evidenceExcerpt
    }
  };

  return [
    "Validate whether this scanned GitHub repository exposes a real bug bounty or vulnerability disclosure program.",
    "Reject weak signals, generic security text, irrelevant docs, and noise.",
    "Return JSON only.",
    "",
    "Expected JSON fields:",
    "- decision: accept | reject",
    "- confidence: low | medium | high",
    "- programName: string | null",
    "- programUrl: string | null",
    "- reportingUrl: string | null",
    "- contact: string | null",
    "- rewards: string[]",
    "- programType: bounty | vdp | hybrid | null",
    "- scopeSummary: string | null",
    "- evidenceExcerpt: string | null",
    "- notes: string",
    "",
    "Context JSON:",
    buildPromptContextJson("repository_validation", context, profile)
  ].join("\n");
}

function buildIssueDiscoveryPrompt(request: IssueDiscoveryRequest, profile: PromptProfile = "normal"): string {
  const context = {
    validRepository: {
      id: request.validRepository.id,
      fullName: request.validRepository.fullName,
      programName: request.validRepository.programName,
      programUrl: request.validRepository.programUrl,
      rewards: request.validRepository.rewards.slice(0, 6),
      programType: request.validRepository.programType,
      scopeSummary: request.validRepository.scopeSummary,
      evidenceExcerpt: request.validRepository.evidenceExcerpt
    },
    scannedRepository: request.scannedRepository
      ? {
          id: request.scannedRepository.id,
          fullName: request.scannedRepository.fullName,
          htmlUrl: request.scannedRepository.htmlUrl,
          securityFilePath: request.scannedRepository.securityFilePath,
          linkedPolicyUrl: request.scannedRepository.linkedPolicyUrl,
          securityText: truncateText(request.scannedRepository.securityText, profile === "compact_retry" ? 2_400 : 4_800),
          linkedPolicyText: truncateText(request.scannedRepository.linkedPolicyText, profile === "compact_retry" ? 2_400 : 4_800),
          matchedKeywords: request.scannedRepository.matchedKeywords.slice(0, profile === "compact_retry" ? 8 : 16)
        }
      : null
  };

  return [
    "Perform initial issue discovery for a validated bug bounty target.",
    "If the context is too weak to justify concrete findings, return no_findings.",
    "If you return candidate issues, keep them concrete and triageable.",
    "Return JSON only.",
    "",
    "Expected JSON fields:",
    "- decision: candidate_issues | no_findings",
    "- summary: string",
    "- issues: array of objects with title, summary, evidenceExcerpt, confidence, suspectedIssueType, cvssVector, cvssScore, reviewNotes",
    "",
    "Context JSON:",
    buildPromptContextJson("issue_discovery", context, profile)
  ].join("\n");
}

export const ATTACK_SURFACE_TAXONOMY = [
  { key: "network-server-endpoints", label: "Network & server endpoints", desc: "HTTP/RPC/WebSocket/gRPC/ZMQ handlers, socket listeners, API gateways, proxy logic" },
  { key: "auth-session-access", label: "Authentication, sessions & access control", desc: "Login, OAuth, session management, JWT, RBAC, API keys, MFA, certificate auth" },
  { key: "crypto-key-management", label: "Cryptographic operations & key management", desc: "Signing, encryption, key storage/rotation, TLS config, cert handling, enclave boundaries, wallet/vault logic" },
  { key: "input-parsing-deserialization", label: "Input validation, parsing & deserialization", desc: "JSON/XML/protobuf parsing, form handling, deserialization, type coercion, schema validation" },
  { key: "command-process-execution", label: "Command & process execution", desc: "system(), exec(), popen(), subprocess, shell commands, child process spawning, cron/scheduler" },
  { key: "file-resource-handling", label: "File & resource handling", desc: "Upload, download, path operations, archive extraction, temp files, symlink following" },
  { key: "database-storage", label: "Database & storage operations", desc: "SQL/NoSQL injection, ORM bypass, key-value stores, query construction, data serialization" },
  { key: "config-secrets-env", label: "Configuration, secrets & environment", desc: "Env vars, config files, hardcoded credentials, API keys, secret management" },
  { key: "smart-contract-logic", label: "Smart contract logic", desc: "Access control, reentrancy, flash loans, oracle manipulation, upgrade patterns, fund handling" }
];

function inventorySastForPrompt(inventory: Record<string, unknown>): { summaryLines: string[]; hotspots: Array<{ path: string; ruleId?: string }> } | null {
  const raw = inventory.sast;
  if (!raw || typeof raw !== "object") {
    return null;
  }
  const sast = raw as Record<string, unknown>;
  const summaryLines = Array.isArray(sast.summaryLines)
    ? sast.summaryLines.filter((line): line is string => typeof line === "string")
    : [];
  const hotspots = Array.isArray(sast.hotspots)
    ? sast.hotspots
        .filter((entry): entry is Record<string, unknown> => Boolean(entry) && typeof entry === "object")
        .map((entry) => ({
          path: typeof entry.path === "string" ? entry.path : "",
          ruleId: typeof entry.ruleId === "string" ? entry.ruleId : undefined
        }))
        .filter((entry) => entry.path.length > 0)
        .slice(0, 48)
    : [];
  if (summaryLines.length === 0 && hotspots.length === 0) {
    return null;
  }
  return { summaryLines, hotspots };
}

function buildRepoSurfacePlanPrompt(
  request: RepoSurfacePlanRequest,
  config?: AppConfig,
  profile: PromptProfile = "normal"
): string {
  const fileCount = request.inventory.fileCount;
  const isLargeRepo = fileCount > 1000;
  const fullReview = config?.auditMode === "full_review";
  const baseSurfaces = config?.maxRepoSurfaceFanout ?? 6;
  const maxSurfaces = fullReview
    ? 64
    : isLargeRepo
      ? Math.min(12, Math.ceil(baseSurfaces * (fileCount / 400)))
      : baseSurfaces;
  const maxScopePaths = fullReview ? 12 : isLargeRepo ? 8 : 4;
  const compact = profile === "compact_retry";
  const inventory = request.inventory as Record<string, unknown>;
  const sastPrompt = inventorySastForPrompt(inventory);
  const workspacePackages = coerceStringList(inventory.workspacePackages);
  const pathSliceNormal = isLargeRepo ? 24 : 12;
  const pathSliceCompact = isLargeRepo ? 16 : 8;
  const context = {
    repository: {
      id: request.repository.id,
      fullName: request.repository.fullName,
      programType: request.repository.programType,
      rewards: request.repository.rewards.slice(0, 6),
      scopeSummary: request.repository.scopeSummary
    },
    checkout: {
      commitSha: request.checkout.commitSha,
      defaultBranch: request.checkout.defaultBranch,
      runtimeCapabilities: request.checkout.runtimeCapabilities
    },
    inventory: {
      topLevelEntries: coerceStringList(inventory.topLevelEntries).slice(0, compact ? 8 : 16),
      manifestFiles: coerceStringList(inventory.manifestFiles).slice(0, compact ? 8 : 16),
      languages: coerceStringList(inventory.languages),
      frameworks: coerceStringList(inventory.frameworks),
      runtimeHints: coerceStringList(inventory.runtimeHints),
      authPaths: coerceStringList(inventory.authPaths).slice(0, compact ? pathSliceCompact : pathSliceNormal),
      routePaths: coerceStringList(inventory.routePaths).slice(0, compact ? pathSliceCompact : pathSliceNormal),
      serverPaths: coerceStringList(inventory.serverPaths).slice(0, compact ? pathSliceCompact : pathSliceNormal),
      cryptoPaths: coerceStringList(inventory.cryptoPaths).slice(0, compact ? pathSliceCompact : pathSliceNormal),
      execPaths: coerceStringList(inventory.execPaths).slice(0, compact ? (isLargeRepo ? 10 : 6) : (isLargeRepo ? 16 : 10)),
      dbPaths: coerceStringList(inventory.dbPaths).slice(0, compact ? (isLargeRepo ? 10 : 6) : (isLargeRepo ? 16 : 10)),
      adminPaths: coerceStringList(inventory.adminPaths).slice(0, compact ? pathSliceCompact : pathSliceNormal),
      riskyPaths: coerceStringList(inventory.riskyPaths).slice(0, compact ? pathSliceCompact : pathSliceNormal),
      contractPaths: coerceStringList(inventory.contractPaths).slice(0, compact ? pathSliceCompact : pathSliceNormal),
      exampleFixturePaths: coerceStringList(inventory.exampleFixturePaths).slice(0, compact ? 6 : 10),
      sampleFiles: coerceStringList(inventory.sampleFiles).slice(0, compact ? 12 : 20),
      fileCount,
      ...(workspacePackages.length > 1 ? { workspacePackages: workspacePackages.slice(0, 30) } : {}),
      ...(inventory.signals && typeof inventory.signals === "object"
        ? {
            signals: {
              manifestFileCount: (inventory.signals as { manifestFileCount?: number }).manifestFileCount,
              lockfilePresent: (inventory.signals as { lockfilePresent?: boolean }).lockfilePresent,
              dockerfilePresent: (inventory.signals as { dockerfilePresent?: boolean }).dockerfilePresent,
              priorityHints: coerceStringList((inventory.signals as { priorityHints?: unknown }).priorityHints).slice(0, 12)
            }
          }
        : {}),
      ...(sastPrompt ? { sast: sastPrompt } : {})
    },
    attackSurfaceTaxonomy: ATTACK_SURFACE_TAXONOMY.map((t) => `${t.key}: ${t.desc}`)
  };

  const monorepoInstructions = workspacePackages.length > 1
    ? [
        "",
        `MONOREPO: This repository has ${workspacePackages.length} workspace packages listed in inventory.workspacePackages.`,
        "For monorepos, ensure every major package with server/runtime code is covered by at least one surface.",
        "Use the workspacePackages list to identify packages that contain security-relevant code (servers, APIs, crypto, auth, execution engines).",
        "Do NOT concentrate all surfaces on a single package — spread scopePaths across different packages.",
        ""
      ]
    : [];

  return [
    fullReview
      ? "Create a repository security audit plan for a deep technical CVSS-oriented review."
      : "Create a repository security audit plan for a validated bug bounty target.",
    "Fan out the work by attack surface. Each surface must own a disjoint slice of the repository and a concrete hypothesis.",
    `Return at most ${maxSurfaces} surfaces. Each surface may include at most ${maxScopePaths} scopePaths.`,
    "Keep repoClassification, threatModel, summary, and each hypothesis concise.",
    "Each surface must use a unique surfaceKey. Do not reuse the same surfaceKey for two different surfaces.",
    "priority is a numeric score where higher values mean higher priority.",
    "",
    "IMPORTANT — use the attackSurfaceTaxonomy in the context as a checklist when selecting surfaces.",
    "Walk through EVERY taxonomy category and check whether the repository has relevant code for it.",
    "Use ALL inventory path categories (authPaths, routePaths, serverPaths, cryptoPaths, execPaths, dbPaths, riskyPaths, adminPaths, contractPaths) as signals.",
    "For C/C++ codebases: look for server/RPC/socket handlers, system()/exec() calls, certificate handling, and enclave boundaries. Do NOT rely on web framework naming conventions.",
    "For smart-contract codebases: prioritize access control, fund flows, oracle interactions, and upgrade patterns. Ensure EVERY contract file listed in contractPaths gets assigned to a surface — do not limit the smart-contract surface to a single file when multiple contract files exist.",
    "Assign the highest priority to surfaces that expose external attacker-reachable code (server endpoints, RPC handlers, public APIs) and surfaces handling secrets or crypto.",
    "Do not create surfaces whose scopePaths target only static data files (.json, .proto, .csv, .toml, .yaml, .md). Every surface must include at least one executable code file in its scopePaths.",
    ...monorepoInstructions,
    ...(inventory.signals && typeof inventory.signals === "object"
      ? [
          "",
          "When inventory.signals.priorityHints is non-empty, prioritize surfaces whose surfaceKey aligns with those themes (e.g. auth-heavy → auth-session-access).",
          ""
        ]
      : []),
    "Ignore local audit/runtime artifacts and caches such as security-audit-output/, virtualenvs, package caches, and test caches.",
    "Treat example, test, fixture, and KAT paths as non-production context by default. Only prioritize them when the evidence indicates shipped behavior, active credentials, production use, or externally reachable impact.",
    "Do not create surfaces for supply-chain hygiene topics such as unpinned dependencies, missing SBOMs, outdated CI actions, or generic integrity hardening gaps. Only keep install/update/package surfaces when there is a concrete attacker-controlled boundary or exploitable verification failure.",
    "Do not create surfaces for developer-only CLI tools, build helpers, migration scripts, or code generators unless they are exposed to untrusted network input or another attacker-controlled boundary.",
    ...(sastPrompt
      ? [
          "",
          "STATIC ANALYSIS HOTSPOTS: When inventory.sast is present, prioritize surfaces whose scopePaths overlap sast.hotspots paths and treat summaryLines as tooling-confirmed interest signals (not automatic vulnerabilities).",
          ""
        ]
      : []),
    "Return JSON only.",
    "",
    "Expected JSON fields:",
    "- repoClassification: string",
    "- threatModel: string",
    "- summary: string",
    "- surfaces: array of objects with surfaceKey, surfaceTitle, scopePaths, hypothesis, priority",
    "",
    "Context JSON:",
    buildPromptContextJson("repo_surface_plan", context, profile)
  ].join("\n");
}

function buildSurfaceInvestigationPrompt(
  request: SurfaceInvestigationRequest,
  config?: AppConfig,
  profile: PromptProfile = "normal"
): string {
  const compact = profile === "compact_retry";
  const fullReview = config?.auditMode === "full_review";
  const maxFindings = fullReview ? 20 : config?.maxSurfaceFindingsPerSurface ?? 3;
  const inventory = request.inventory as Record<string, unknown>;
  const sastPrompt = inventorySastForPrompt(inventory);
  const fileCount = typeof inventory.fileCount === "number" ? inventory.fileCount : 0;
  const isLargeRepo = fileCount > 1000;
  const maxFileContexts = isLargeRepo
    ? (compact ? 6 : 10)
    : (compact ? 4 : 6);
  const invPathSlice = isLargeRepo
    ? (compact ? 12 : 16)
    : (compact ? 8 : 10);
  const context = {
    repository: {
      id: request.repository.id,
      fullName: request.repository.fullName,
      programType: request.repository.programType
    },
    checkout: {
      commitSha: request.checkout.commitSha
    },
    repoAuditRun: {
      id: request.repoAuditRun.id,
      repoClassification: request.repoAuditRun.repoClassification,
      threatModel: request.repoAuditRun.threatModel
    },
    surface: {
      id: request.surface.id,
      surfaceKey: request.surface.surfaceKey,
      surfaceTitle: request.surface.surfaceTitle,
      scopePaths: request.surface.scopePaths.slice(0, isLargeRepo ? 12 : 8),
      hypothesis: request.surface.hypothesis
    },
    chunk: request.chunk,
    inventory: {
      languages: coerceStringList(inventory.languages),
      frameworks: coerceStringList(inventory.frameworks),
      runtimeHints: coerceStringList(inventory.runtimeHints),
      exampleFixturePaths: coerceStringList(inventory.exampleFixturePaths).slice(0, compact ? 8 : 12),
      authPaths: coerceStringList(inventory.authPaths).slice(0, invPathSlice),
      routePaths: coerceStringList(inventory.routePaths).slice(0, invPathSlice),
      serverPaths: coerceStringList(inventory.serverPaths).slice(0, invPathSlice),
      cryptoPaths: coerceStringList(inventory.cryptoPaths).slice(0, invPathSlice),
      execPaths: coerceStringList(inventory.execPaths).slice(0, compact ? (isLargeRepo ? 10 : 6) : (isLargeRepo ? 12 : 8)),
      dbPaths: coerceStringList(inventory.dbPaths).slice(0, compact ? (isLargeRepo ? 10 : 6) : (isLargeRepo ? 12 : 8)),
      adminPaths: coerceStringList(inventory.adminPaths).slice(0, invPathSlice),
      riskyPaths: coerceStringList(inventory.riskyPaths).slice(0, invPathSlice),
      ...(sastPrompt ? { sast: sastPrompt } : {})
    },
    fileContexts: request.fileContexts.slice(0, maxFileContexts)
  };

  return [
    fullReview
      ? "Investigate one repository attack surface for concrete technical CVSS-style vulnerability candidates."
      : "Investigate one repository attack surface for concrete CVSS-style vulnerability candidates.",
    "Stay within the supplied surface scope. Do not repeat generic checklists.",
    ...(sastPrompt
      ? [
          "When inventory.sast is present, prioritize reviewing code paths that appear in sast.hotspots (path overlap with scopePaths or fileContexts) before spending depth on unrelated files.",
          ""
        ]
      : []),
    `Return at most ${maxFindings} findings.`,
    "Only return findings where all of the following are true:",
    "1. You can identify a specific code path, function, file, or line-localized sink tied to the finding.",
    "2. The exploit model is externally attacker-reachable, not just a local developer or operator using tooling on their own machine.",
    fullReview
      ? "3. The issue is technically plausible and concrete, not just a generic hardening recommendation or unsupported suspicion."
      : "3. The issue would be typical bug-bounty material rather than dependency hygiene, build-process hardening, or non-sensitive metadata exposure.",
    "If no findings meet this bar, return an empty findings array. When returning no findings, you MUST populate analysisNotes describing which specific functions, code paths, and data flows you examined and why each did not qualify.",
    "Never quote full keys, certificates, tokens, or long raw file contents. Cite the file path and summarize the evidence in one short excerpt.",
    "Ignore local audit/runtime artifacts and caches even if they appear in repository metadata.",
    "Do not flag placeholder or example credentials from example, test, fixture, or KAT paths unless the evidence shows they are active, production-relevant, or create externally reachable impact.",
    "Do not report supply-chain hygiene findings such as unpinned dependencies, missing SBOMs, outdated CI actions, git URL dependencies, or generic CI hardening gaps unless you can show a concrete exploitable attacker-controlled package, install, update, or verification path.",
    "Do not treat developer-only CLI tools, build helpers, migration scripts, or code generators as attack surfaces when the exploit model only requires the local operator to run the tool with malicious arguments.",
    ...(coerceStringList(inventory.frameworks).includes("smart-contracts")
      ? ["This repository contains smart contracts. Pay special attention to: access control on state-changing functions, reentrancy via external calls, self-calls that interact with modifiers (e.g. nonReentrant), token approval/transfer logic, missing input validation, functions with no access control that perform privileged operations, and inverted or dead-code logic checks."]
      : []),
    "Return JSON only.",
    "",
    "Expected JSON fields:",
    "- summary: string",
    "- analysisNotes: string (required — describe which code paths, functions, and data flows you examined and why each does not qualify as a finding, or null only when findings are present)",
    "- findings: array of objects with title, summary, evidenceExcerpt, confidence, suspectedIssueType, cvssVector, cvssScore, reviewNotes, rootCauseFingerprint",
    "",
    "Context JSON:",
    buildPromptContextJson("surface_investigation", context, profile)
  ].join("\n");
}

function buildFindingValidationPrompt(
  request: FindingValidationRequest,
  config?: AppConfig,
  profile: PromptProfile = "normal"
): string {
  const fullReview = config?.auditMode === "full_review";
  const context = {
    repository: {
      id: request.repository.id,
      fullName: request.repository.fullName,
      programType: request.repository.programType
    },
    checkout: request.checkout
      ? {
          commitSha: request.checkout.commitSha
        }
      : null,
    repoAuditRun: request.repoAuditRun
      ? {
          id: request.repoAuditRun.id,
          repoClassification: request.repoAuditRun.repoClassification,
          threatModel: request.repoAuditRun.threatModel
        }
      : null,
    issue: {
      id: request.issue.id,
      title: request.issue.title,
      summary: request.issue.summary,
      evidenceExcerpt: request.issue.evidenceExcerpt,
      confidence: request.issue.confidence,
      suspectedIssueType: request.issue.suspectedIssueType,
      cvssVector: request.issue.cvssVector,
      cvssScore: request.issue.cvssScore,
      reviewNotes: request.issue.reviewNotes,
      rawMetadata: request.issue.rawMetadata
    }
  };

  return [
    fullReview
      ? "Validate one candidate vulnerability for a technical full-repository review. This is the primitive-validation stage."
      : "Validate one candidate vulnerability. This is the primitive-validation stage.",
    fullReview
      ? "You may reject or duplicate the finding, or keep it as a confirmed primitive for later human review. Do not invent new findings."
      : "You may reject or duplicate the finding, or keep it as a confirmed primitive. Do not invent new findings.",
    "Reject candidates that rely only on local audit artifacts or non-production example, test, fixture, or KAT material.",
    "Only confirm secret exposure from those paths when the evidence shows active credentials, production use, or externally reachable impact.",
    "Reject findings about developer-only CLI tools, build helpers, migration scripts, or code generators when the attacker must be the local operator running the tool with malicious arguments.",
    "Reject supply-chain hygiene findings such as unpinned dependencies, missing SBOMs, outdated CI actions, or generic integrity hardening gaps unless the evidence shows a concrete exploitable package, install, update, or verification path.",
    "Return JSON only.",
    "",
    "Expected JSON fields:",
    "- decision: advance | reject | duplicate",
    "- confidence: low | medium | high",
    "- summary: string",
    "- evidence: string[]",
    "- suspectedIssueType: string | null",
    "- cvssVector: string | null",
    "- cvssScore: number | null",
    "- primitiveConfirmed: boolean",
    "",
    "Context JSON:",
    buildPromptContextJson("finding_validation", context, profile)
  ].join("\n");
}

function buildFindingReproPlanPrompt(request: FindingReproPlanRequest, profile: PromptProfile = "normal"): string {
  const compact = profile === "compact_retry";
  const context = {
    repository: {
      id: request.repository.id,
      fullName: request.repository.fullName
    },
    checkout: {
      commitSha: request.checkout.commitSha,
      runtimeCapabilities: request.checkout.runtimeCapabilities
    },
    repoAuditRun: {
      id: request.repoAuditRun.id,
      repoClassification: request.repoAuditRun.repoClassification,
      threatModel: request.repoAuditRun.threatModel
    },
    issue: {
      id: request.issue.id,
      title: request.issue.title,
      summary: request.issue.summary,
      evidenceExcerpt: request.issue.evidenceExcerpt,
      reviewNotes: request.issue.reviewNotes,
      rawMetadata: request.issue.rawMetadata
    },
    contextHints: {
      sourcePaths: extractIssueSourcePaths(request.issue.rawMetadata).slice(0, compact ? 6 : 10)
    }
  };

  return [
    "Create a minimal, concrete reproduction plan for one confirmed vulnerability candidate.",
    "Prefer the shortest proof that demonstrates the impact. Keep suggested commands conservative and specific to the repository context.",
    "Return JSON only.",
    "",
    "Expected JSON fields:",
    "- summary: string",
    "- reproSteps: string[]",
    "- suggestedCommands: string[]",
    "",
    "Context JSON:",
    buildPromptContextJson("finding_repro_plan", context, profile)
  ].join("\n");
}

function buildFindingReproExecutionPrompt(request: FindingReproExecutionRequest, profile: PromptProfile = "normal"): string {
  const compact = profile === "compact_retry";
  const context = {
    repository: {
      id: request.repository.id,
      fullName: request.repository.fullName
    },
    checkout: {
      commitSha: request.checkout.commitSha
    },
    repoAuditRun: {
      id: request.repoAuditRun.id,
      repoClassification: request.repoAuditRun.repoClassification,
      threatModel: request.repoAuditRun.threatModel
    },
    issue: {
      id: request.issue.id,
      title: request.issue.title,
      summary: request.issue.summary,
      evidenceExcerpt: request.issue.evidenceExcerpt,
      reviewNotes: request.issue.reviewNotes,
      rawMetadata: request.issue.rawMetadata
    },
    reproPlan: request.reproPlan
      ? {
          summary: request.reproPlan.summary,
          reproSteps: request.reproPlan.reproSteps.slice(0, compact ? 4 : 6),
          suggestedCommands: request.reproPlan.suggestedCommands.slice(0, compact ? 3 : 4)
        }
      : null,
    runtimeResults: request.runtimeResults.slice(0, compact ? 3 : 5)
  };

  return [
    "Review reproduction evidence for one candidate vulnerability.",
    "Require concrete evidence before advancing. If the plan or evidence is too weak, reject.",
    "When no runtime command output is available, only mark exploitReproduced true when the static evidence is strong enough to justify a high-confidence advance decision.",
    "Return JSON only.",
    "",
    "Expected JSON fields:",
    "- decision: advance | reject",
    "- confidence: low | medium | high",
    "- summary: string",
    "- evidence: string[]",
    "- exploitReproduced: boolean",
    "",
    "Context JSON:",
    buildPromptContextJson("finding_repro_execution", context, profile)
  ].join("\n");
}

function buildFindingScopeReviewPrompt(request: FindingScopeReviewRequest, profile: PromptProfile = "normal"): string {
  const context = {
    repository: {
      id: request.repository.id,
      fullName: request.repository.fullName,
      programName: request.repository.programName,
      programUrl: request.repository.programUrl,
      reportingUrl: request.repository.reportingUrl,
      scopeSummary: request.repository.scopeSummary
    },
    issue: {
      id: request.issue.id,
      title: request.issue.title,
      summary: request.issue.summary,
      evidenceExcerpt: request.issue.evidenceExcerpt,
      confidence: request.issue.confidence,
      suspectedIssueType: request.issue.suspectedIssueType,
      cvssVector: request.issue.cvssVector,
      cvssScore: request.issue.cvssScore,
      reviewNotes: request.issue.reviewNotes,
      rawMetadata: request.issue.rawMetadata
    }
  };

  return [
    "Decide whether this reproduced vulnerability is likely in scope for submission.",
    "Separate technical truth from program scope. If the finding is real but scope is uncertain, use manual_scope_review instead of likely_in_scope.",
    "Return JSON only.",
    "",
    "Expected JSON fields:",
    "- decision: advance | reject",
    "- confidence: low | medium | high",
    "- summary: string",
    "- evidence: string[]",
    "- submissionPosture: unknown | likely_in_scope | manual_scope_review | out_of_scope",
    "- scopeConfidence: unknown | low | medium | high",
    "",
    "Context JSON:",
    buildPromptContextJson("finding_scope_review", context, profile)
  ].join("\n");
}

function buildFindingSubmissionPrepPrompt(request: FindingSubmissionPrepRequest, profile: PromptProfile = "normal"): string {
  const sourcePaths = extractIssueSourcePaths(request.issue.rawMetadata);
  const reproPlan = extractIssueReproPlanContext(request.issue.rawMetadata);
  const compact = profile === "compact_retry";
  const context = {
    repository: {
      id: request.repository.id,
      fullName: request.repository.fullName,
      programName: request.repository.programName,
      reportingUrl: request.repository.reportingUrl
    },
    checkout: {
      commitSha: request.checkout.commitSha
    },
    repoAuditRun: {
      id: request.repoAuditRun.id,
      repoClassification: request.repoAuditRun.repoClassification,
      threatModel: request.repoAuditRun.threatModel
    },
    issue: {
      id: request.issue.id,
      title: request.issue.title,
      summary: request.issue.summary,
      evidenceExcerpt: request.issue.evidenceExcerpt,
      confidence: request.issue.confidence,
      suspectedIssueType: request.issue.suspectedIssueType,
      cvssVector: request.issue.cvssVector,
      cvssScore: request.issue.cvssScore,
      reviewNotes: request.issue.reviewNotes
    },
    issueContext: {
      sourcePaths: sourcePaths.slice(0, compact ? 6 : 12),
      reproPlan: reproPlan
        ? {
            summary: reproPlan.summary,
            reproSteps: Array.isArray(reproPlan.reproSteps) ? reproPlan.reproSteps.slice(0, compact ? 4 : 6) : [],
            suggestedCommands: Array.isArray(reproPlan.suggestedCommands)
              ? reproPlan.suggestedCommands.slice(0, compact ? 3 : 4)
              : []
          }
        : null
    }
  };

  return [
    "Prepare a concise internal bug bounty report draft for one reproduced, likely in-scope finding.",
    "The report should be factual, avoid hype, and preserve actionable reproduction guidance and impact.",
    "Cite only files, packages, and reproduction details that are present in the supplied evidence and repository context. If a specific file or package is uncertain, omit it instead of guessing.",
    "Do not quote full secrets, certificates, tokens, or long raw evidence blobs. Summarize them and cite the relevant path instead.",
    "Return JSON only.",
    "",
    "Expected JSON fields:",
    "- summary: string",
    "- reportMarkdown: string",
    "",
    "Context JSON:",
    buildPromptContextJson("finding_submission_prep", context, profile)
  ].join("\n");
}

function extractIssueSourcePaths(rawMetadata: Record<string, unknown>): string[] {
  return Array.isArray(rawMetadata.sourcePaths)
    ? rawMetadata.sourcePaths.filter((entry): entry is string => typeof entry === "string" && entry.trim().length > 0)
    : [];
}

function extractIssueReproPlanContext(rawMetadata: Record<string, unknown>): Record<string, unknown> | null {
  if (!rawMetadata.reproPlan || typeof rawMetadata.reproPlan !== "object") {
    return null;
  }

  const candidate = rawMetadata.reproPlan as Record<string, unknown>;
  return {
    summary: typeof candidate.summary === "string" ? candidate.summary : null,
    reproSteps: Array.isArray(candidate.reproSteps)
      ? candidate.reproSteps.filter((entry): entry is string => typeof entry === "string")
      : [],
    suggestedCommands: Array.isArray(candidate.suggestedCommands)
      ? candidate.suggestedCommands.filter((entry): entry is string => typeof entry === "string")
      : []
  };
}

function buildReviewPrompt(request: ReviewRequest, profile: PromptProfile = "normal"): string {
  const evidenceExcerpt = sanitizePromptString(request.issue.evidenceExcerpt ?? request.repository.evidenceExcerpt ?? "n/a", "evidenceExcerpt", profile);
  return [
    `Repository: ${request.repository.fullName}`,
    `Program URL: ${request.repository.programUrl}`,
    `Stage: ${request.stage}`,
    `Issue Title: ${request.issue.title}`,
    `Issue Summary: ${sanitizePromptString(request.issue.summary, "summary", profile)}`,
    `Evidence Excerpt: ${evidenceExcerpt}`,
    "",
    "Return JSON with:",
    "- decision: advance | reject | duplicate",
    "- confidence: low | medium | high",
    "- summary: short operator-facing summary",
    "- evidence: array of short strings",
    "- suspectedIssueType: string or null",
    "- cvssVector: string or null",
    "- cvssScore: number or null"
  ].join("\n");
}

function coerceIssueDiscoveryCandidate(
  input: unknown,
  index: number
): IssueDiscoveryResult["issues"][number] {
  if (!input || typeof input !== "object") {
    throw new Error(`Issue discovery candidate ${index} must be an object.`);
  }

  const candidate = input as Record<string, unknown>;
  const title = candidate.title;
  const summary = candidate.summary;
  const confidence = requireEnumValue(
    candidate.confidence,
    ["low", "medium", "high"],
    `Issue discovery candidate ${index} confidence`
  );

  if (typeof title !== "string" || !title.trim()) {
    throw new Error(`Issue discovery candidate ${index} title must be a non-empty string.`);
  }
  if (typeof summary !== "string" || !summary.trim()) {
    throw new Error(`Issue discovery candidate ${index} summary must be a non-empty string.`);
  }

  return {
    title: title.trim(),
    summary: summary.trim(),
    evidenceExcerpt: asTrimmedNullableString(candidate.evidenceExcerpt),
    confidence,
    suspectedIssueType: asTrimmedNullableString(candidate.suspectedIssueType),
    cvssVector: asTrimmedNullableString(candidate.cvssVector),
    cvssScore: typeof candidate.cvssScore === "number" ? candidate.cvssScore : null,
    reviewNotes: asTrimmedNullableString(candidate.reviewNotes)
  };
}

function coerceSurfacePlan(input: unknown, index: number): RepoSurfacePlan {
  if (!input || typeof input !== "object") {
    throw new Error(`Surface plan ${index} must be an object.`);
  }

  const candidate = input as Record<string, unknown>;
  return {
    surfaceKey: asRequiredTrimmedString(candidate.surfaceKey, `surfaces[${index}].surfaceKey`),
    surfaceTitle: asRequiredTrimmedString(candidate.surfaceTitle, `surfaces[${index}].surfaceTitle`),
    scopePaths: asStringArray(candidate.scopePaths),
    hypothesis: asRequiredTrimmedString(candidate.hypothesis, `surfaces[${index}].hypothesis`),
    priority: typeof candidate.priority === "number" ? candidate.priority : 50
  };
}

function coerceSurfaceFindingCandidate(input: unknown, index: number): SurfaceFindingCandidate {
  if (!input || typeof input !== "object") {
    throw new Error(`Surface finding ${index} must be an object.`);
  }

  const candidate = input as Record<string, unknown>;
  const confidence = requireEnumValue(
    candidate.confidence,
    ["low", "medium", "high"],
    `Surface finding ${index} confidence`
  );

  return {
    title: asRequiredTrimmedString(candidate.title, `findings[${index}].title`),
    summary: asRequiredTrimmedString(candidate.summary, `findings[${index}].summary`),
    evidenceExcerpt: asTrimmedNullableString(candidate.evidenceExcerpt),
    confidence,
    suspectedIssueType: asTrimmedNullableString(candidate.suspectedIssueType),
    cvssVector: asTrimmedNullableString(candidate.cvssVector),
    cvssScore: typeof candidate.cvssScore === "number" ? candidate.cvssScore : null,
    reviewNotes: asTrimmedNullableString(candidate.reviewNotes),
    rootCauseFingerprint: asTrimmedNullableString(candidate.rootCauseFingerprint)
  };
}

function asRequiredTrimmedString(value: unknown, label: string): string {
  if (typeof value !== "string" || !value.trim()) {
    throw new Error(`${label} must be a non-empty string.`);
  }
  return value.trim();
}

function asTrimmedNullableString(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }
  const trimmed = value.trim();
  return trimmed ? trimmed : null;
}

function asOptionalEnumValue<T extends string>(value: unknown, allowed: readonly T[]): T | null {
  const normalized = normalizeEnumValue(value);
  if (!normalized) {
    return null;
  }
  return (allowed as readonly string[]).includes(normalized) ? (normalized as T) : null;
}

function requireEnumValue<T extends string>(value: unknown, allowed: readonly T[], label: string): T {
  const normalized = asOptionalEnumValue(value, allowed);
  if (normalized) {
    return normalized;
  }
  throw new Error(`${label} must be ${joinEnumOptions(allowed)}.`);
}

function asStringArray(value: unknown): string[] {
  if (!Array.isArray(value)) {
    return [];
  }
  return value
    .filter((entry): entry is string => typeof entry === "string")
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function normalizeEnumValue(value: unknown): string | null {
  if (typeof value !== "string") {
    return null;
  }

  const trimmed = value.trim();
  if (!trimmed) {
    return null;
  }

  return trimmed
    .toLowerCase()
    .replace(/['"]/g, "")
    .replace(/[^a-z0-9]+/g, "_")
    .replace(/^_+|_+$/g, "");
}

function joinEnumOptions(options: readonly string[]): string {
  if (options.length === 0) {
    return "a valid value";
  }
  if (options.length === 1) {
    return options[0]!;
  }
  if (options.length === 2) {
    return `${options[0]} or ${options[1]}`;
  }
  return `${options.slice(0, -1).join(", ")}, or ${options[options.length - 1]}`;
}

function normalizeReviewProviderError(error: unknown, timeoutMs: number): Error {
  if (
    (error instanceof Error && error.name === "AbortError") ||
    (typeof DOMException !== "undefined" && error instanceof DOMException && error.name === "AbortError")
  ) {
    return new Error(`Review provider request timed out after ${timeoutMs}ms.`);
  }
  return error instanceof Error ? error : new Error(String(error));
}

function truncateText(value: string | null, limit: number): string | null {
  if (!value) {
    return null;
  }

  return value.length > limit ? `${value.slice(0, limit - 1)}…` : value;
}

function withRawArtifactRef<T extends { rawArtifactRef: string | null }>(result: T, artifactPath: string | null): T {
  if (result.rawArtifactRef || !artifactPath) {
    return result;
  }
  return {
    ...result,
    rawArtifactRef: artifactPath
  };
}

function parseJsonContent(content: string): unknown {
  const trimmed = content.trim();
  const normalized = trimmed.startsWith("```")
    ? trimmed.replace(/^```(?:json)?/i, "").replace(/```$/, "").trim()
    : trimmed;

  try {
    return JSON.parse(normalized);
  } catch {
    const extracted = extractFirstJsonPayload(normalized);
    if (!extracted) {
      throw new Error("Model response did not contain valid JSON.");
    }
    return JSON.parse(extracted);
  }
}

function extractFirstJsonPayload(content: string): string | null {
  const startIndex = content.search(/[\[{]/);
  if (startIndex < 0) {
    return null;
  }

  const stack: string[] = [];
  let inString = false;
  let escaped = false;
  for (let index = startIndex; index < content.length; index += 1) {
    const character = content[index]!;

    if (escaped) {
      escaped = false;
      continue;
    }
    if (inString) {
      if (character === "\\") {
        escaped = true;
      } else if (character === "\"") {
        inString = false;
      }
      continue;
    }
    if (character === "\"") {
      inString = true;
      continue;
    }
    if (character === "{" || character === "[") {
      stack.push(character);
      continue;
    }
    if (character === "}" || character === "]") {
      const opener = stack.pop();
      if ((character === "}" && opener !== "{") || (character === "]" && opener !== "[")) {
        return null;
      }
      if (stack.length === 0) {
        return content.slice(startIndex, index + 1);
      }
    }
  }

  return null;
}

function firstNonEmptyString(...values: Array<string | undefined>): string | null {
  for (const value of values) {
    if (typeof value === "string" && value.trim()) {
      return value;
    }
  }
  return null;
}
