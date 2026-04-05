import { DatabaseSync } from "node:sqlite";

import { AppStore } from "./store.ts";
import { nowIso } from "./utils.ts";

export interface BountyFinderImportSummary {
  importedScannedRepositories: number;
  importedValidRepositories: number;
  enqueuedIssueDiscoveryJobs: number;
  scanCursor: string;
}

interface LegacyProcessedRepositoryRow {
  repository_id: number;
  full_name: string;
  last_scanned_at: string;
  last_seen_pushed_at: string;
  security_path: string | null;
  matched: number;
  repository_url: string | null;
  organization: string | null;
  stars: number | null;
  keywords_matched: string | null;
  matched_signals: string | null;
  security_file_path: string | null;
  review_decision: string | null;
  review_confidence: string | null;
  evidence_excerpt: string | null;
}

interface LegacyFindingRow {
  repository_id: number;
  repository_url: string;
  organization: string;
  stars: number;
  keywords_matched: string;
  security_file_path: string | null;
  scan_date: string;
  finding_type: string | null;
  signal_count: number;
  confidence_score: number;
  policy_hash: string | null;
  template_group: string | null;
  is_org_template: number;
  review_decision: string;
  rule_id: string;
  review_confidence: string;
  matched_signals: string;
  evidence_excerpt: string;
}

export function importBountyFinderSqlite(options: {
  sourceDbPath: string;
  targetDbPath: string;
  batchSize?: number;
}): BountyFinderImportSummary {
  const batchSize = options.batchSize ?? 5_000;
  const source = new DatabaseSync(options.sourceDbPath, { open: true, readOnly: true });
  const target = new DatabaseSync(options.targetDbPath);
  source.exec("PRAGMA busy_timeout = 5000");
  target.exec("PRAGMA busy_timeout = 5000");
  target.exec("PRAGMA foreign_keys = ON");

  try {
    const scanState = source
      .prepare("SELECT next_base_from AS nextBaseFrom FROM scan_state WHERE id = 1")
      .get() as { nextBaseFrom: string } | undefined;
    const scanCursor = scanState?.nextBaseFrom ?? nowIso();

    const insertScanned = target.prepare(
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
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, NULL, ?, ?, ?, ?, NULL, ?, NULL, ?, ?)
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
         linked_policy_url = excluded.linked_policy_url,
         matched_keywords_json = excluded.matched_keywords_json,
         signals_json = excluded.signals_json,
         status = excluded.status,
         validation_reason = excluded.validation_reason,
         last_scanned_at = excluded.last_scanned_at,
         updated_at = excluded.updated_at`
    );

    const countProcessed = source.prepare("SELECT COUNT(*) AS count FROM processed_repositories").get() as { count: number };
    let importedScannedRepositories = 0;
    let lastRepositoryId = 0;

    while (true) {
      const rows = source
        .prepare(
          `SELECT
             pr.repository_id,
             pr.full_name,
             pr.last_scanned_at,
             pr.last_seen_pushed_at,
             pr.security_path,
             pr.matched,
             f.repository_url,
             f.organization,
             f.stars,
             f.keywords_matched,
             f.matched_signals,
             f.security_file_path,
             f.review_decision,
             f.review_confidence,
             f.evidence_excerpt
           FROM processed_repositories pr
           LEFT JOIN findings f ON f.repository_id = pr.repository_id
           WHERE pr.repository_id > ?
           ORDER BY pr.repository_id ASC
           LIMIT ?`
        )
        .all(lastRepositoryId, batchSize) as LegacyProcessedRepositoryRow[];

      if (rows.length === 0) {
        break;
      }

      target.exec("BEGIN IMMEDIATE");
      try {
        for (const row of rows) {
          const [ownerLogin, repoName] = splitRepositoryName(row.full_name);
          const htmlUrl = row.repository_url ?? `https://github.com/${row.full_name}`;
          const securityPath = row.security_file_path ?? row.security_path;
          const linkedPolicyUrl = extractFirstUrl(row.evidence_excerpt);
          const matchedKeywords = splitCsv(row.keywords_matched);
          const matchedSignals = splitCsv(row.matched_signals ?? row.keywords_matched);
          const importedAt = row.last_scanned_at ?? nowIso();

          insertScanned.run(
            row.repository_id,
            row.full_name,
            ownerLogin,
            "Unknown",
            repoName,
            htmlUrl,
            row.stars ?? 0,
            row.last_seen_pushed_at,
            row.last_seen_pushed_at,
            securityPath,
            linkedPolicyUrl,
            JSON.stringify(matchedKeywords),
            JSON.stringify(matchedSignals),
            deriveLegacyScannedStatus(row),
            deriveLegacyValidationReason(row),
            importedAt,
            importedAt,
            importedAt
          );
        }
        target.exec("COMMIT");
      } catch (error) {
        target.exec("ROLLBACK");
        throw error;
      }

      importedScannedRepositories += rows.length;
      lastRepositoryId = rows.at(-1)!.repository_id;
    }

    const selectScannedId = target.prepare(
      "SELECT id, full_name AS fullName FROM scanned_repositories WHERE github_repository_id = ?"
    );
    const insertValid = target.prepare(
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
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)
       ON CONFLICT(scanned_repository_id) DO UPDATE SET
         full_name = excluded.full_name,
         program_name = excluded.program_name,
         program_url = excluded.program_url,
         contact = excluded.contact,
         reporting_url = excluded.reporting_url,
         rewards_json = excluded.rewards_json,
         program_type = excluded.program_type,
         scope_summary = excluded.scope_summary,
         evidence_excerpt = excluded.evidence_excerpt,
         raw_metadata_json = excluded.raw_metadata_json,
         updated_at = excluded.updated_at`
    );
    const updateScannedStatus = target.prepare(
      "UPDATE scanned_repositories SET status = 'valid_program', validation_reason = 'imported_valid_program', updated_at = ? WHERE id = ?"
    );

    const legacyFindings = source
      .prepare(
        `SELECT
           repository_id,
           repository_url,
           organization,
           stars,
           keywords_matched,
           security_file_path,
           scan_date,
           finding_type,
           signal_count,
           confidence_score,
           policy_hash,
           template_group,
           is_org_template,
           review_decision,
           rule_id,
           review_confidence,
           matched_signals,
           evidence_excerpt
         FROM findings
         WHERE review_decision IN ('confirmed_paid', 'manual_review')
         ORDER BY repository_id ASC`
      )
      .all() as LegacyFindingRow[];

    let importedValidRepositories = 0;
    let enqueuedIssueDiscoveryJobs = 0;

    target.exec("BEGIN IMMEDIATE");
    try {
      for (const finding of legacyFindings) {
        const scanned = selectScannedId.get(finding.repository_id) as { id: number; fullName: string } | undefined;
        if (!scanned) {
          continue;
        }

        const reportingUrl = extractFirstUrl(finding.evidence_excerpt) ?? finding.repository_url;
        const contact = extractLegacyContact(finding.evidence_excerpt);
        const rewards = deriveLegacyRewards(finding.finding_type, finding.review_decision);
        const programType = finding.finding_type === "bug_bounty" ? "bounty" : "vdp";
        const createdAt = finding.scan_date ?? nowIso();
        const rawMetadata = {
          source: "bounty-finder",
          legacyReviewDecision: finding.review_decision,
          legacyReviewConfidence: finding.review_confidence,
          legacyRuleId: finding.rule_id,
          legacySignalCount: finding.signal_count,
          legacyConfidenceScore: finding.confidence_score,
          legacyPolicyHash: finding.policy_hash,
          legacyTemplateGroup: finding.template_group,
          legacyIsOrgTemplate: Boolean(finding.is_org_template),
          legacyKeywordsMatched: splitCsv(finding.keywords_matched),
          legacyMatchedSignals: splitCsv(finding.matched_signals)
        };

        insertValid.run(
          scanned.id,
          finding.repository_id,
          scanned.fullName,
          finding.organization,
          finding.repository_url,
          contact,
          reportingUrl,
          JSON.stringify(rewards),
          programType,
          finding.security_file_path,
          finding.evidence_excerpt || null,
          JSON.stringify(rawMetadata),
          createdAt,
          createdAt
        );
        updateScannedStatus.run(createdAt, scanned.id);
        importedValidRepositories += 1;
      }
      target.exec("COMMIT");
    } catch (error) {
      target.exec("ROLLBACK");
      throw error;
    }

    const appStore = new AppStore(options.targetDbPath);
    try {
      appStore.setScanCursor(scanCursor);
      for (const finding of legacyFindings) {
        const scanned = appStore.getScannedRepositoryByGitHubRepositoryId(finding.repository_id);
        if (!scanned) {
          continue;
        }
        const valid = appStore.getValidRepositoryByScannedRepositoryId(scanned.id);
        if (!valid) {
          continue;
        }

        appStore.enqueueJob({
          jobType: "repo_audit",
          entityType: "valid_repository",
          entityId: valid.id,
          stage: "repo_checkout",
          priority: Math.max(0, finding.confidence_score)
        });
      }

      enqueuedIssueDiscoveryJobs = appStore
        .listQueueJobs(10_000, { entityType: "valid_repository" })
        .filter((job) => job.jobType === "repo_audit" && job.stage === "repo_checkout" && job.status === "pending").length;
    } finally {
      appStore.close();
    }

    return {
      importedScannedRepositories: Math.min(importedScannedRepositories, countProcessed.count),
      importedValidRepositories,
      enqueuedIssueDiscoveryJobs,
      scanCursor
    };
  } finally {
    source.close();
    target.close();
  }
}

function splitRepositoryName(fullName: string): [string, string] {
  const slashIndex = fullName.indexOf("/");
  if (slashIndex < 0) {
    return [fullName, fullName];
  }

  return [fullName.slice(0, slashIndex), fullName.slice(slashIndex + 1)];
}

function splitCsv(value: string | null | undefined): string[] {
  if (!value) {
    return [];
  }

  return value
    .split(",")
    .map((entry) => entry.trim())
    .filter(Boolean);
}

function extractFirstUrl(value: string | null | undefined): string | null {
  if (!value) {
    return null;
  }

  const match = value.match(/https?:\/\/[^\s)]+/);
  return match ? match[0] : null;
}

function extractLegacyContact(value: string | null | undefined): string | null {
  if (!value) {
    return null;
  }

  const mailtoMatch = value.match(/mailto:[^\s)]+/i);
  if (mailtoMatch) {
    return mailtoMatch[0];
  }

  const emailMatch = value.match(/\bsecurity@[\w.-]+\.[a-z]{2,}\b/i);
  return emailMatch ? `mailto:${emailMatch[0]}` : null;
}

function deriveLegacyRewards(findingType: string | null, reviewDecision: string): string[] {
  if (findingType === "bug_bounty" || reviewDecision === "confirmed_paid") {
    return ["*bounty"];
  }

  return [];
}

function deriveLegacyScannedStatus(row: LegacyProcessedRepositoryRow):
  | "security_file_missing"
  | "invalid_program"
  | "candidate_program"
  | "valid_program" {
  if (row.review_decision === "confirmed_paid" || row.review_decision === "manual_review") {
    return "valid_program";
  }

  if (row.matched === 1 || row.security_path || row.security_file_path) {
    return "invalid_program";
  }

  return "security_file_missing";
}

function deriveLegacyValidationReason(row: LegacyProcessedRepositoryRow): string {
  if (row.review_decision === "confirmed_paid" || row.review_decision === "manual_review") {
    return "imported_valid_program";
  }

  if (row.review_decision === "excluded_noise") {
    return "legacy_excluded_noise";
  }

  if (row.matched === 1) {
    return "legacy_candidate_without_valid_program";
  }

  if (row.security_path || row.security_file_path) {
    return "legacy_non_matching_policy";
  }

  return "legacy_missing_security_file";
}
