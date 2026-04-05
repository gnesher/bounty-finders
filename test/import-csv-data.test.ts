import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import assert from "node:assert/strict";

import { importCsvData } from "../src/import-csv-data.ts";
import { AppStore } from "../src/store.ts";

function createTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "new-bug-bounty-csv-import-"));
}

test("importCsvData imports valid repositories and audit issues from CSVs", () => {
  const tempDir = createTempDir();
  const dbPath = path.join(tempDir, "state.db");
  const projectAPath = path.join(tempDir, "projects-a.csv");
  const projectBPath = path.join(tempDir, "projects-b.csv");
  const auditPath = path.join(tempDir, "audit.csv");

  const projectHeader =
    "owner,repo,full_name,repo_url,security_url,policy_reference_url,bug_bounty_program,platform,program_url,match_type,evidence_summary,data_sources,program_export_match,catalog_entry_url,source_review_allowed,repository_scope_count,program_type,status,rewards,min_payout,max_payout,currency,payout_table_critical,payout_table_high,payout_table_medium,payout_table_low,safe_harbor,allows_disclosure,reporting_url,testing_policy_url,legal_terms_url,program_description,source_review_limitations,evidence_urls\n";
  fs.writeFileSync(
    projectAPath,
    projectHeader +
      'acme,api,acme/api,https://github.com/acme/api,https://github.com/acme/api/security,https://platform.example/acme,Acme Bounty,Platform,https://platform.example/acme,platform-explicit-repo-scope,"Repository appears in explicit scope, with commas.",program_export,True,https://platform.example/acme,True,1,bounty,active,bounty,100,1000,USD,,,,,,true,https://platform.example/acme/report,,,Acme description,"Line one\nLine two",https://platform.example/acme; https://github.com/acme/api\n',
    "utf8"
  );
  fs.writeFileSync(
    projectBPath,
    projectHeader +
      "globex,core,globex/core,https://github.com/globex/core,https://github.com/globex/core/security,https://platform.example/globex,Globex Program,Platform,https://platform.example/globex,platform-explicit-repo-scope,Explicit repo scope,program_export,True,https://platform.example/globex,True,1,bounty,active,bounty,50,5000,USD,,,,,,true,https://platform.example/globex/report,,,Globex description,Constraints,https://platform.example/globex\n",
    "utf8"
  );

  const auditHeader =
    "queue_index,owner,repo,full_name,repo_url,program_url,platform,bug_bounty_program,security_url,testing_policy_url,legal_terms_url,policy_reference_url,source_review_limitations,rewards,min_payout,max_payout,currency,program_description,local_clone_path,commit_or_ref,audit_started_at,audit_finished_at,audit_status,status,resolution,result_class,repo_classification,threat_model,technical_status,submission_posture,scope_confidence,primitive_confirmed,exploit_reproduced,finding_count,highest_cvss,finding_id,finding_title,cvss_score,cvss_vector,severity,report_path,evidence_path,validation_status,review_status,review_notes,report_status,submission_ready,submission_report_path,submission_notes,blocked_reason,error_summary,notes\n";
  const auditRow = [
    "1",
    "acme",
    "api",
    "acme/api",
    "https://github.com/acme/api",
    "https://platform.example/acme",
    "Platform",
    "Acme Bounty",
    "https://github.com/acme/api/security",
    "https://platform.example/acme/rules",
    "",
    "https://platform.example/acme",
    "none",
    "bounty",
    "100",
    "1000",
    "USD",
    "Acme description",
    "/tmp/acme",
    "deadbeef",
    "2026-03-25T10:00:00.000Z",
    "2026-03-25T11:00:00.000Z",
    "findings_reported",
    "",
    "",
    "validated_findings",
    "application",
    "attack surface",
    "confirmed_vulnerability",
    "likely",
    "high",
    "true",
    "true",
    "1",
    "8.2",
    "ACME-001",
    "Imported issue with comma, preserved",
    "8.2",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
    "high",
    "/tmp/report.md",
    "/tmp/evidence-1.md | /tmp/evidence-2.md",
    "validated",
    "confirmed",
    "Reviewed, reproduced",
    "prepared",
    "true",
    "/tmp/submission.md",
    "Ready to submit",
    "",
    "",
    "Detailed notes"
  ];
  fs.writeFileSync(
    auditPath,
    auditHeader + auditRow.map((value) => (value.includes(",") ? `"${value}"` : value)).join(",") + "\n",
    "utf8"
  );

  const store = new AppStore(dbPath);
  store.migrate("2018-01-01T00:00:00.000Z");
  store.close();

  const summary = importCsvData({
    dbPath,
    projectCsvPaths: [projectAPath, projectBPath],
    auditCsvPath: auditPath
  });

  assert.equal(summary.projectRowsSeen, 2);
  assert.equal(summary.projectRowsImported, 2);
  assert.equal(summary.issueRowsImported, 1);

  const verifyStore = new AppStore(dbPath);
  const validRepos = verifyStore.listValidRepositories(10);
  const issues = verifyStore.listIssues(10);
  const queueJobs = verifyStore.listQueueJobs(20);

  assert.equal(validRepos.length, 2);
  assert.equal(issues.length, 1);
  assert.equal(issues[0]?.externalIssueId, "ACME-001");
  assert.equal(issues[0]?.stage, "submit_ready");
  assert.equal(issues[0]?.status, "open");
  assert.equal(issues[0]?.rawMetadata.source, "audit-findings-tracker.csv");
  assert.ok(queueJobs.some((job) => job.entityType === "valid_repository" && job.entityId === validRepos.find((repo) => repo.fullName === "globex/core")?.id));
  assert.ok(
    !queueJobs.some(
      (job) =>
        job.entityType === "valid_repository" &&
        job.entityId === validRepos.find((repo) => repo.fullName === "acme/api")?.id &&
        ["pending", "leased", "waiting_for_agent"].includes(job.status)
    )
  );

  verifyStore.close();
});
