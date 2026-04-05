import fs from "node:fs";

import type { PossibleCvssIssueRecord, ValidRepositoryRecord } from "./types.ts";

/** Written under findings/issue-<id>/repro-evidence.json after a successful repro gate. */
export interface ReproEvidenceManifestV1 {
  version: 1;
  recordedAt: string;
  issueId: number;
  mode: "runtime" | "llm_only_high_confidence";
  runtimeLogPaths: string[];
  commandsExecuted: string[];
  reproNotFeasibleReason: string | null;
}

export interface ScopeRulesFileV1 {
  version: 1;
  /** If any substring matches validRepository.reportingUrl or programUrl (case-insensitive), treat as in-program scope signal. */
  reportingUrlIncludes?: string[];
  /** Substrings that force manual scope review when present in issue title (case-insensitive). */
  titleForceManual?: string[];
}

export function loadScopeRules(absolutePath: string | null): ScopeRulesFileV1 | null {
  if (!absolutePath || !fs.existsSync(absolutePath)) {
    return null;
  }
  try {
    const raw = fs.readFileSync(absolutePath, "utf8");
    const parsed = JSON.parse(raw) as ScopeRulesFileV1;
    if (parsed?.version !== 1) {
      return null;
    }
    return parsed;
  } catch {
    return null;
  }
}

function urlMatchesRules(url: string | null, rules: ScopeRulesFileV1): boolean {
  if (!url) return false;
  const lower = url.toLowerCase();
  const includes = rules.reportingUrlIncludes ?? [];
  return includes.some((s) => s && lower.includes(s.toLowerCase()));
}

export function scopeRulesSuggestInScope(repository: ValidRepositoryRecord, rules: ScopeRulesFileV1 | null): boolean {
  if (!rules?.reportingUrlIncludes?.length) {
    return false;
  }
  return (
    urlMatchesRules(repository.reportingUrl, rules) ||
    urlMatchesRules(repository.programUrl, rules) ||
    urlMatchesRules(repository.scopeSummary, rules)
  );
}

export function scopeRulesForceManual(issue: PossibleCvssIssueRecord, rules: ScopeRulesFileV1 | null): boolean {
  if (!rules?.titleForceManual?.length) {
    return false;
  }
  const hay = `${issue.title} ${issue.summary}`.toLowerCase();
  return rules.titleForceManual.some((s) => s && hay.includes(s.toLowerCase()));
}
