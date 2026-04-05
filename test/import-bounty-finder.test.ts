import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";

import { AppStore } from "../src/store.ts";
import { importBountyFinderSqlite } from "../src/import-bounty-finder.ts";

function createTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "new-bug-bounty-import-"));
}

function seedLegacyDatabase(dbPath: string): void {
  const db = new DatabaseSync(dbPath);
  db.exec(`
    CREATE TABLE scan_state (
      id INTEGER PRIMARY KEY,
      next_base_from TEXT NOT NULL,
      current_base_from TEXT,
      current_base_to TEXT,
      updated_at TEXT NOT NULL
    );
    CREATE TABLE processed_repositories (
      repository_id INTEGER PRIMARY KEY,
      full_name TEXT NOT NULL,
      last_scanned_at TEXT NOT NULL,
      last_seen_pushed_at TEXT NOT NULL,
      security_path TEXT,
      matched INTEGER NOT NULL
    );
    CREATE TABLE findings (
      repository_id INTEGER PRIMARY KEY,
      repository_url TEXT NOT NULL,
      organization TEXT NOT NULL,
      stars INTEGER NOT NULL,
      keywords_matched TEXT NOT NULL,
      security_file_path TEXT,
      scan_date TEXT NOT NULL,
      exported_to_csv INTEGER NOT NULL DEFAULT 0,
      finding_type TEXT,
      signal_count INTEGER NOT NULL DEFAULT 0,
      confidence_score INTEGER NOT NULL DEFAULT 0,
      policy_hash TEXT,
      template_group TEXT,
      is_org_template INTEGER NOT NULL DEFAULT 0,
      review_decision TEXT NOT NULL DEFAULT 'manual_review',
      rule_id TEXT NOT NULL DEFAULT 'legacy_unreviewed',
      review_confidence TEXT NOT NULL DEFAULT 'low',
      matched_signals TEXT NOT NULL DEFAULT '',
      evidence_excerpt TEXT NOT NULL DEFAULT ''
    );
  `);

  db.prepare("INSERT INTO scan_state (id, next_base_from, current_base_from, current_base_to, updated_at) VALUES (1, ?, ?, ?, ?)")
    .run("2026-03-28T14:45:27.968Z", "2026-03-20T00:01:40.000Z", "2026-03-28T14:45:26.968Z", "2026-03-28T14:45:27.968Z");

  db.prepare(
    "INSERT INTO processed_repositories (repository_id, full_name, last_scanned_at, last_seen_pushed_at, security_path, matched) VALUES (?, ?, ?, ?, ?, ?)"
  ).run(1, "acme/api", "2026-03-28T15:00:00.000Z", "2026-03-28T14:59:00.000Z", "SECURITY.md", 1);
  db.prepare(
    "INSERT INTO processed_repositories (repository_id, full_name, last_scanned_at, last_seen_pushed_at, security_path, matched) VALUES (?, ?, ?, ?, ?, ?)"
  ).run(2, "noise/repo", "2026-03-28T15:00:00.000Z", "2026-03-28T14:59:00.000Z", null, 0);

  db.prepare(
    `INSERT INTO findings (
       repository_id, repository_url, organization, stars, keywords_matched, security_file_path, scan_date,
       finding_type, signal_count, confidence_score, policy_hash, template_group, is_org_template,
       review_decision, rule_id, review_confidence, matched_signals, evidence_excerpt
     ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    1,
    "https://github.com/acme/api",
    "acme",
    123,
    "bug_bounty,hackerone",
    "SECURITY.md",
    "2026-03-28T15:00:00.000Z",
    "bug_bounty",
    4,
    85,
    null,
    null,
    0,
    "confirmed_paid",
    "legacy",
    "high",
    "bug_bounty,hackerone",
    "https://hackerone.com/acme"
  );

  db.close();
}

test("importBountyFinderSqlite migrates repositories, valid repos, queue jobs, and scan cursor", () => {
  const tempDir = createTempDir();
  const legacyPath = path.join(tempDir, "legacy.db");
  const targetPath = path.join(tempDir, "target.db");

  seedLegacyDatabase(legacyPath);

  const targetStore = new AppStore(targetPath);
  targetStore.migrate("2018-01-01T00:00:00.000Z");
  targetStore.close();

  const summary = importBountyFinderSqlite({
    sourceDbPath: legacyPath,
    targetDbPath: targetPath,
    batchSize: 100
  });

  assert.equal(summary.importedScannedRepositories, 2);
  assert.equal(summary.importedValidRepositories, 1);
  assert.equal(summary.scanCursor, "2026-03-28T14:45:27.968Z");

  const store = new AppStore(targetPath);
  const scanned = store.listScannedRepositories();
  const valid = store.listValidRepositories();
  const queue = store.listQueueJobs();

  assert.equal(scanned.length, 2);
  assert.equal(valid.length, 1);
  assert.equal(valid[0]?.fullName, "acme/api");
  assert.equal(queue.length, 1);
  assert.equal(queue[0]?.stage, "repo_checkout");
  store.close();
});
