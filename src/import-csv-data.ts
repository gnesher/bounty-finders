import type { CsvRow } from "./csv.ts";
import { readCsvFile } from "./csv.ts";
import { AppStore } from "./store.ts";
import type { IssueStage, PossibleCvssIssueRecord, ScannedRepositoryRecord, ValidRepositoryRecord } from "./types.ts";
import { nowIso, sha1 } from "./utils.ts";

export interface CsvImportSummary {
  projectRowsSeen: number;
  projectRowsImported: number;
  auditRowsSeen: number;
  issueRowsImported: number;
  scannedRepositoriesCreated: number;
  validRepositoriesCreated: number;
  queueJobsCreated: number;
}

export function importCsvData(options: {
  dbPath: string;
  projectCsvPaths: string[];
  auditCsvPath: string;
}): CsvImportSummary {
  const store = new AppStore(options.dbPath);
  try {
    const projectRows = dedupeProjectRows(options.projectCsvPaths.flatMap((filePath) => readCsvFile(filePath)));
    const auditRows = readCsvFile(options.auditCsvPath);

    let projectRowsImported = 0;
    let issueRowsImported = 0;
    let scannedRepositoriesCreated = 0;
    let validRepositoriesCreated = 0;
    let queueJobsCreated = 0;

    for (const row of projectRows) {
      const countsBefore = snapshotCounts(store, row.full_name);
      const validRepository = ensureValidRepositoryFromProjectRow(store, row);
      projectRowsImported += 1;
      scannedRepositoriesCreated += delta(countsBefore.scanned, validRepository.scannedRepositoryId, store.getScannedRepository(validRepository.scannedRepositoryId));
      validRepositoriesCreated += countsBefore.validExists ? 0 : 1;

      if (store.countIssuesForValidRepository(validRepository.id) === 0) {
        const existingJob = store.getActiveQueueJob("repo_audit", "valid_repository", validRepository.id, "repo_checkout");
        if (!existingJob) {
          store.enqueueJob({
            jobType: "repo_audit",
            entityType: "valid_repository",
            entityId: validRepository.id,
            stage: "repo_checkout",
            priority: deriveQueuePriority(row)
          });
          queueJobsCreated += 1;
        }
      }
    }

    for (const row of auditRows) {
      if (!row.finding_id) {
        continue;
      }

      const countsBefore = snapshotCounts(store, row.full_name);
      const validRepository = ensureValidRepositoryFromAuditRow(store, row);
      scannedRepositoriesCreated += delta(countsBefore.scanned, validRepository.scannedRepositoryId, store.getScannedRepository(validRepository.scannedRepositoryId));
      validRepositoriesCreated += countsBefore.validExists ? 0 : 1;

      const fingerprint = sha1(`audit-tracker:${row.full_name}:${row.finding_id}`);
      const existingIssue = store.getIssueByFingerprint(fingerprint);
      const mapped = mapAuditIssueState(row);
      const issue = store.createOrUpdateIssue({
        validRepositoryId: validRepository.id,
        scannedRepositoryId: validRepository.scannedRepositoryId,
        fingerprint,
        externalIssueId: row.finding_id,
        title: row.finding_title || row.finding_id,
        summary: buildAuditIssueSummary(row),
        evidenceExcerpt: row.review_notes || row.notes || row.evidence_path || row.report_path || null,
        stage: mapped.stage,
        status: mapped.status,
        confidence: mapped.confidence,
        suspectedIssueType: inferIssueType(row),
        cvssVector: normalizeEmpty(row.cvss_vector),
        cvssScore: parseNumber(row.cvss_score),
        technicalStatus: mapImportedTechnicalStatus(row, mapped.stage, mapped.status),
        submissionPosture: mapImportedSubmissionPosture(row),
        scopeConfidence: mapImportedScopeConfidence(row),
        primitiveConfirmed: row.primitive_confirmed.toLowerCase() === "true",
        exploitReproduced: row.exploit_reproduced.toLowerCase() === "true",
        reportPath: normalizeEmpty(row.report_path) || normalizeEmpty(row.submission_report_path),
        evidencePaths: splitEvidencePaths(row.evidence_path),
        reviewNotes: buildAuditReviewNotes(row),
        rawMetadata: {
          source: "audit-findings-tracker.csv",
          importedFrom: options.auditCsvPath,
          row
        }
      });

      if (!existingIssue) {
        issueRowsImported += 1;
      }

      store.cancelActiveJobsForEntity("valid_repository", validRepository.id);

      if (issue.status === "open" && issue.stage !== "submit_ready") {
        const existingJob = store.getActiveQueueJob("finding_work", "possible_cvss_issue", issue.id, issue.stage);
        if (!existingJob) {
          store.enqueueJob({
            jobType: "finding_work",
            entityType: "possible_cvss_issue",
            entityId: issue.id,
            stage: issue.stage,
            priority: Math.max(deriveQueuePriority(row), mapConfidencePriority(issue.confidence))
          });
          queueJobsCreated += 1;
        }
      }
    }

    return {
      projectRowsSeen: projectRows.length,
      projectRowsImported,
      auditRowsSeen: auditRows.length,
      issueRowsImported,
      scannedRepositoriesCreated,
      validRepositoriesCreated,
      queueJobsCreated
    };
  } finally {
    store.close();
  }
}

function snapshotCounts(store: AppStore, fullName: string): { scanned: ScannedRepositoryRecord | null; validExists: boolean } {
  const scanned = store.getScannedRepositoryByFullName(fullName);
  const validExists = scanned ? Boolean(store.getValidRepositoryByScannedRepositoryId(scanned.id)) : false;
  return { scanned, validExists };
}

function delta(
  before: ScannedRepositoryRecord | null,
  scannedRepositoryId: number,
  after: ScannedRepositoryRecord | null
): number {
  return before ? 0 : after && after.id === scannedRepositoryId ? 1 : 0;
}

function dedupeProjectRows(rows: CsvRow[]): CsvRow[] {
  const map = new Map<string, CsvRow>();
  for (const row of rows) {
    if (!row.full_name) {
      continue;
    }
    map.set(row.full_name.toLowerCase(), row);
  }
  return Array.from(map.values());
}

function ensureValidRepositoryFromProjectRow(store: AppStore, row: CsvRow): ValidRepositoryRecord {
  const scanned = ensureScannedRepository(store, row.full_name, {
    repoUrl: row.repo_url,
    securityUrl: row.security_url,
    linkedPolicyUrl: row.program_url || row.policy_reference_url || row.reporting_url || row.catalog_entry_url,
    status: "valid_program",
    validationReason: "imported_source_review_project",
    metadataSignals: deriveProjectSignals(row)
  });
  const existingValid = store.getValidRepositoryByScannedRepositoryId(scanned.id);

  return store.saveValidRepository({
    scannedRepositoryId: scanned.id,
    githubRepositoryId: scanned.githubRepositoryId,
    fullName: scanned.fullName,
    programName: row.bug_bounty_program || row.owner || scanned.ownerLogin,
    programUrl: row.program_url || row.policy_reference_url || row.repo_url,
    contact: null,
    reportingUrl: row.reporting_url || row.program_url || row.policy_reference_url || row.repo_url,
    rewards: parseRewards(row.rewards),
    programType: normalizeProgramType(row.program_type),
    repositoryStatus: normalizeRepositoryStatus(row.status),
    scopeSummary: [row.match_type, row.evidence_summary].filter(Boolean).join(" | ") || null,
    evidenceExcerpt: row.evidence_summary || row.evidence_urls || null,
    rawMetadata: {
      ...(existingValid?.rawMetadata ?? {}),
      sourceReviewProject: {
        importedAt: nowIso(),
        row
      }
    }
  });
}

function ensureValidRepositoryFromAuditRow(store: AppStore, row: CsvRow): ValidRepositoryRecord {
  const scanned = ensureScannedRepository(store, row.full_name, {
    repoUrl: row.repo_url,
    securityUrl: row.security_url,
    linkedPolicyUrl: row.program_url || row.policy_reference_url || row.testing_policy_url || row.legal_terms_url || row.repo_url,
    status: "valid_program",
    validationReason: "imported_audit_tracker",
    metadataSignals: ["audit_tracker", row.audit_status, row.result_class].filter(Boolean)
  });
  const existingValid = store.getValidRepositoryByScannedRepositoryId(scanned.id);

  return store.saveValidRepository({
    scannedRepositoryId: scanned.id,
    githubRepositoryId: scanned.githubRepositoryId,
    fullName: scanned.fullName,
    programName: row.bug_bounty_program || row.owner || scanned.ownerLogin,
    programUrl: row.program_url || row.policy_reference_url || row.repo_url,
    contact: null,
    reportingUrl: row.testing_policy_url || row.program_url || row.repo_url,
    rewards: parseRewards(row.rewards),
    programType: normalizeProgramType("bounty"),
    repositoryStatus: "active",
    scopeSummary: row.source_review_limitations || null,
    evidenceExcerpt: row.program_description || row.review_notes || row.notes || null,
    rawMetadata: {
      ...(existingValid?.rawMetadata ?? {}),
      auditTrackerRepository: {
        importedAt: nowIso(),
        row: {
          full_name: row.full_name,
          program_url: row.program_url,
          platform: row.platform,
          bug_bounty_program: row.bug_bounty_program,
          local_clone_path: row.local_clone_path,
          commit_or_ref: row.commit_or_ref,
          program_description: row.program_description,
          source_review_limitations: row.source_review_limitations
        }
      }
    }
  });
}

function ensureScannedRepository(
  store: AppStore,
  fullName: string,
  input: {
    repoUrl: string;
    securityUrl: string;
    linkedPolicyUrl: string;
    status: ScannedRepositoryRecord["status"];
    validationReason: string;
    metadataSignals: string[];
  }
): ScannedRepositoryRecord {
  const existing = store.getScannedRepositoryByFullName(fullName);
  if (existing) {
    if (existing.status !== "valid_program") {
      store.updateScannedRepositoryStatus(existing.id, input.status, input.validationReason, null);
    }
    return existing;
  }

  const [ownerLogin, repoName] = splitRepositoryName(fullName);
  const syntheticId = syntheticRepositoryId(fullName);

  return store.saveScannedRepository({
    githubRepositoryId: syntheticId,
    fullName,
    ownerLogin,
    ownerType: "Imported",
    repoName,
    htmlUrl: input.repoUrl || `https://github.com/${fullName}`,
    stars: 0,
    pushedAt: null,
    updatedAt: nowIso(),
    securityFilePath: normalizeEmpty(input.securityUrl),
    securityText: null,
    linkedPolicyUrl: normalizeEmpty(input.linkedPolicyUrl),
    linkedPolicyText: null,
    matchedKeywords: input.metadataSignals,
    signals: input.metadataSignals,
    status: input.status,
    validationReason: input.validationReason,
    lastScanWindowId: null
  });
}

function syntheticRepositoryId(fullName: string): number {
  const digest = sha1(fullName.toLowerCase());
  const numeric = Number.parseInt(digest.slice(0, 12), 16);
  return -Math.max(1, numeric);
}

function splitRepositoryName(fullName: string): [string, string] {
  const index = fullName.indexOf("/");
  if (index < 0) {
    return [fullName, fullName];
  }
  return [fullName.slice(0, index), fullName.slice(index + 1)];
}

function deriveProjectSignals(row: CsvRow): string[] {
  return [row.platform, row.match_type, row.program_type, row.rewards].filter(Boolean);
}

function parseRewards(value: string): string[] {
  const normalized = value.toLowerCase();
  const rewards: string[] = [];
  if (normalized.includes("bounty")) {
    rewards.push("*bounty");
  }
  if (normalized.includes("recognition")) {
    rewards.push("*recognition");
  }
  if (normalized.includes("swag")) {
    rewards.push("*swag");
  }
  return rewards;
}

function normalizeProgramType(value: string): "bounty" | "vdp" | "hybrid" {
  const normalized = value.toLowerCase();
  if (normalized === "hybrid") {
    return "hybrid";
  }
  if (normalized === "vdp" || normalized === "vulnerability_disclosure") {
    return "vdp";
  }
  return "bounty";
}

function normalizeRepositoryStatus(value: string): "active" | "paused" {
  return value.toLowerCase() === "paused" ? "paused" : "active";
}

function normalizeEmpty(value: string | null | undefined): string | null {
  if (!value) {
    return null;
  }
  return value.trim() || null;
}

function parseNumber(value: string | null | undefined): number | null {
  if (!value) {
    return null;
  }
  const parsed = Number.parseFloat(value);
  return Number.isFinite(parsed) ? parsed : null;
}

function deriveQueuePriority(row: CsvRow): number {
  const cvss = parseNumber(row.cvss_score) ?? parseNumber(row.highest_cvss);
  if (cvss !== null) {
    return Math.round(cvss * 10);
  }
  if ((row.review_status || "").toLowerCase() === "confirmed") {
    return 60;
  }
  return 30;
}

function mapConfidencePriority(confidence: PossibleCvssIssueRecord["confidence"]): number {
  if (confidence === "high") {
    return 90;
  }
  if (confidence === "medium") {
    return 60;
  }
  return 30;
}

function mapAuditIssueState(row: CsvRow): {
  stage: IssueStage;
  status: PossibleCvssIssueRecord["status"];
  confidence: PossibleCvssIssueRecord["confidence"];
} {
  const status = row.status.toLowerCase();
  const resolution = row.resolution.toLowerCase();
  const reportStatus = row.report_status.toLowerCase();
  const validationStatus = row.validation_status.toLowerCase();
  const reviewStatus = row.review_status.toLowerCase();
  const auditStatus = row.audit_status.toLowerCase();
  const submissionReady = row.submission_ready.toLowerCase() === "true";

  if (status === "submitted" || reportStatus === "submitted") {
    return { stage: "submitted", status: "submitted", confidence: "high" };
  }

  if (
    status === "rejected" ||
    status === "dropped" ||
    resolution.startsWith("rejected") ||
    resolution.startsWith("dropped") ||
    reviewStatus === "rejected" ||
    validationStatus === "rejected"
  ) {
    return { stage: "rejected", status: "rejected", confidence: reviewStatus === "confirmed" ? "medium" : "low" };
  }

  if (auditStatus === "primitives_reported" || row.result_class.toLowerCase() === "confirmed_primitives") {
    return {
      stage:
        validationStatus === "validated" || reviewStatus === "confirmed"
          ? "finding_repro_execute"
          : "finding_primitive_validation",
      status: "open",
      confidence: validationStatus === "validated" ? "medium" : "low"
    };
  }

  if (submissionReady || reportStatus === "prepared" || reportStatus === "pending" || validationStatus === "validated") {
    return { stage: "submit_ready", status: "open", confidence: "high" };
  }

  if (row.exploit_reproduced.toLowerCase() === "true") {
    return { stage: "finding_scope_review", status: "open", confidence: "high" };
  }

  if (reviewStatus === "confirmed") {
    return { stage: "finding_repro_execute", status: "open", confidence: "medium" };
  }

  return { stage: "finding_primitive_validation", status: "open", confidence: "low" };
}

function mapImportedTechnicalStatus(
  row: CsvRow,
  stage: IssueStage,
  status: PossibleCvssIssueRecord["status"]
): PossibleCvssIssueRecord["technicalStatus"] {
  if (status === "submitted") {
    return "submitted";
  }
  if (status === "rejected") {
    return "rejected";
  }
  if (status === "duplicate") {
    return "duplicate";
  }
  if (stage === "submit_ready") {
    return "submission_ready";
  }
  if (row.exploit_reproduced.toLowerCase() === "true") {
    return "repro_succeeded";
  }
  if (row.primitive_confirmed.toLowerCase() === "true") {
    return "primitive_confirmed";
  }
  return "candidate";
}

function mapImportedSubmissionPosture(row: CsvRow): PossibleCvssIssueRecord["submissionPosture"] {
  const normalized = row.submission_posture.toLowerCase();
  if (normalized.includes("likely")) {
    return "likely_in_scope";
  }
  if (normalized.includes("manual")) {
    return "manual_scope_review";
  }
  if (normalized.includes("out")) {
    return "out_of_scope";
  }
  return "unknown";
}

function mapImportedScopeConfidence(row: CsvRow): PossibleCvssIssueRecord["scopeConfidence"] {
  const normalized = row.scope_confidence.toLowerCase();
  if (normalized === "high" || normalized === "medium" || normalized === "low") {
    return normalized;
  }
  return "unknown";
}

function splitEvidencePaths(value: string | null | undefined): string[] {
  if (!value) {
    return [];
  }

  return value
    .split("|")
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function buildAuditIssueSummary(row: CsvRow): string {
  return [
    row.finding_title || row.finding_id,
    row.result_class ? `class=${row.result_class}` : null,
    row.audit_status ? `audit=${row.audit_status}` : null,
    row.review_status ? `review=${row.review_status}` : null,
    row.report_status ? `report=${row.report_status}` : null
  ]
    .filter(Boolean)
    .join(" | ");
}

function inferIssueType(row: CsvRow): string | null {
  return normalizeEmpty(row.repo_classification) ?? normalizeEmpty(row.result_class);
}

function buildAuditReviewNotes(row: CsvRow): string {
  const lines = [
    row.review_notes ? `Review notes: ${row.review_notes}` : null,
    row.submission_notes ? `Submission notes: ${row.submission_notes}` : null,
    row.blocked_reason ? `Blocked reason: ${row.blocked_reason}` : null,
    row.error_summary ? `Error summary: ${row.error_summary}` : null,
    row.notes ? `Notes: ${row.notes}` : null,
    row.report_path ? `Report path: ${row.report_path}` : null,
    row.evidence_path ? `Evidence path: ${row.evidence_path}` : null
  ].filter(Boolean);

  return lines.join("\n");
}
