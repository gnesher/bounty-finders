import type {
  AppConfig,
  GitHubRepository,
  LinkedPolicyResult,
  PolicyAnalysis,
  RepositoryFilterDecision,
  ScannedRepositoryRecord
} from "./types.ts";
import { clamp } from "./utils.ts";

const SIGNAL_PATTERNS = [
  { keyword: "report_vulnerability", pattern: /\breport(?:ing)? (?:a |any )?(?:security )?vulnerabilit(?:y|ies)\b/i },
  { keyword: "report_security_issue", pattern: /\breport(?:ing)? (?:a |any )?security issues?\b/i },
  { keyword: "vulnerability_disclosure", pattern: /\bvulnerability disclosure\b/i },
  { keyword: "responsible_disclosure", pattern: /\bresponsible disclosure\b/i },
  { keyword: "coordinated_disclosure", pattern: /\bcoordinated disclosure\b/i },
  { keyword: "security_advisory", pattern: /\bsecurity advisories?\b/i },
  { keyword: "bug_bounty", pattern: /\bbug bounty\b/i },
  { keyword: "hackerone", pattern: /\bhackerone\b/i },
  { keyword: "bugcrowd", pattern: /\bbugcrowd\b/i },
  { keyword: "intigriti", pattern: /\bintigriti\b/i },
  { keyword: "immunefi", pattern: /\bimmunefi\b/i },
  { keyword: "yeswehack", pattern: /\byeswehack\b/i },
  { keyword: "security_contact", pattern: /\bsecurity@[\w.-]+\.[a-z]{2,}\b/i },
  { keyword: "hall_of_fame", pattern: /\bhall of fame\b/i },
  { keyword: "reward", pattern: /\breward(?:s|ed)?\b/i },
  { keyword: "safe_harbor", pattern: /\bsafe harbor\b/i }
] as const;

const SECURITY_DISCOVERY_DIRECTORY_NAMES = [".github", "docs", "doc", "security"] as const;
const SECURITY_FILE_NAME_SUFFIXES = ["security.md", "security.txt", "security", "security-policy.md"] as const;

const KEYWORD_WEIGHTS: Record<string, number> = {
  report_vulnerability: 20,
  report_security_issue: 20,
  vulnerability_disclosure: 35,
  responsible_disclosure: 35,
  coordinated_disclosure: 35,
  security_advisory: 25,
  bug_bounty: 45,
  hackerone: 45,
  bugcrowd: 45,
  intigriti: 45,
  immunefi: 45,
  yeswehack: 45,
  security_contact: 15,
  hall_of_fame: 10,
  reward: 10,
  safe_harbor: 15
};

const BOUNTY_KEYWORDS = new Set(["bug_bounty", "hackerone", "bugcrowd", "intigriti", "immunefi", "yeswehack"]);
const DISCLOSURE_KEYWORDS = new Set([
  "report_vulnerability",
  "report_security_issue",
  "vulnerability_disclosure",
  "responsible_disclosure",
  "coordinated_disclosure",
  "security_advisory"
]);

export function getSecurityDiscoveryDirectories(): readonly string[] {
  return SECURITY_DISCOVERY_DIRECTORY_NAMES;
}

export function isSecurityFileName(name: string): boolean {
  const normalized = name.toLowerCase();
  return SECURITY_FILE_NAME_SUFFIXES.some((suffix) => normalized.endsWith(suffix));
}

export function evaluateRepositoryForSecurityScan(
  repository: GitHubRepository,
  config: AppConfig,
  now: Date = new Date()
): RepositoryFilterDecision {
  if (!config.allowUserOwnedRepositories && repository.owner.type !== "Organization") {
    return {
      accepted: false,
      reason: "owner_type"
    };
  }

  const blockedKeyword = config.blockedRepositoryNameKeywords.find((keyword) =>
    repository.name.toLowerCase().includes(keyword)
  );

  if (blockedKeyword) {
    return {
      accepted: false,
      reason: `blocked_name:${blockedKeyword}`
    };
  }

  const activityDecision = evaluateRepositoryActivity(repository.pushed_at, config.maxRepositoryActivityAgeDays, now);
  if (!activityDecision.accepted) {
    return activityDecision;
  }

  return {
    accepted: true,
    reason: null
  };
}

export function evaluateScannedRepositoryActivity(
  record: Pick<ScannedRepositoryRecord, "pushedAt">,
  config: Pick<AppConfig, "maxRepositoryActivityAgeDays">,
  now: Date = new Date()
): RepositoryFilterDecision {
  return evaluateRepositoryActivity(record.pushedAt, config.maxRepositoryActivityAgeDays, now);
}

export function extractOutboundUrls(text: string): string[] {
  const matches = text.match(/https?:\/\/[^\s)>"]+/g) ?? [];
  return Array.from(new Set(matches.map((entry) => entry.replace(/[),.;]+$/, ""))));
}

export function isKnownBountyPlatformDomain(domain: string): boolean {
  return [
    "hackerone.com",
    "bugcrowd.com",
    "intigriti.com",
    "immunefi.com",
    "yeswehack.com",
    "federacy.com"
  ].some((suffix) => domain === suffix || domain.endsWith(`.${suffix}`));
}

export function analyzeProgramText(text: string, sourcePath: string): PolicyAnalysis {
  const normalized = normalizeText(text);
  const matchedKeywords = SIGNAL_PATTERNS.filter(({ pattern }) => pattern.test(normalized)).map(({ keyword }) => keyword);
  const signalCount = matchedKeywords.length;
  const confidenceScore = clamp(
    matchedKeywords.reduce((sum, keyword) => sum + (KEYWORD_WEIGHTS[keyword] ?? 0), 0) -
      (sourcePath.toLowerCase().includes("docs/") ? 10 : 0),
    0,
    100
  );

  const hasBountySignals = matchedKeywords.some((keyword) => BOUNTY_KEYWORDS.has(keyword));
  const hasDisclosureSignals = matchedKeywords.some((keyword) => DISCLOSURE_KEYWORDS.has(keyword));
  const accepted = hasBountySignals || (hasDisclosureSignals && signalCount >= 2);
  const reason = accepted ? null : signalCount === 0 ? "content_not_policy" : "insufficient_policy_signals";
  const rewardTypes = hasBountySignals ? ["*bounty"] : [];
  const reportingUrl = chooseReportingUrl(extractOutboundUrls(text));
  const contact = extractSecurityContact(text);
  const evidenceExcerpt = buildEvidenceExcerpt(text, matchedKeywords);

  return {
    accepted,
    reason,
    matchedKeywords,
    signalCount,
    confidenceScore,
    programType: hasBountySignals && hasDisclosureSignals ? "hybrid" : hasBountySignals ? "bounty" : "vdp",
    rewardTypes,
    evidenceExcerpt,
    reportingUrl,
    contact
  };
}

export function analyzeScannedRepository(record: ScannedRepositoryRecord): PolicyAnalysis {
  const combinedText = [record.securityText, record.linkedPolicyText].filter(Boolean).join("\n\n");
  return analyzeProgramText(combinedText, record.securityFilePath ?? "");
}

export function chooseBestPolicyLink(securityText: string): string | null {
  const urls = extractOutboundUrls(securityText);
  return chooseReportingUrl(urls);
}

export function selectLinkedPolicyResult(results: LinkedPolicyResult[]): LinkedPolicyResult | null {
  return results.find((result) => isKnownBountyPlatformDomain(result.domain)) ?? results[0] ?? null;
}

export function buildScopeSummary(record: ScannedRepositoryRecord): string {
  const parts = [
    record.fullName,
    record.securityFilePath ? `policy: ${record.securityFilePath}` : null,
    record.linkedPolicyUrl ? `linked policy: ${record.linkedPolicyUrl}` : null
  ].filter(Boolean);
  return parts.join(" | ");
}

function normalizeText(text: string): string {
  return text.replace(/\r/g, "\n").replace(/\s+/g, " ").trim();
}

function evaluateRepositoryActivity(
  pushedAt: string | null,
  maxRepositoryActivityAgeDays: number,
  now: Date
): RepositoryFilterDecision {
  if (!pushedAt) {
    return {
      accepted: false,
      reason: "stale_repository:missing_pushed_at"
    };
  }

  const pushedAtMs = Date.parse(pushedAt);
  if (!Number.isFinite(pushedAtMs)) {
    return {
      accepted: false,
      reason: "stale_repository:invalid_pushed_at"
    };
  }

  const maxAgeMs = Math.max(1, maxRepositoryActivityAgeDays) * 24 * 60 * 60 * 1000;
  if (now.getTime() - pushedAtMs > maxAgeMs) {
    return {
      accepted: false,
      reason: `stale_repository:last_push_older_than_${Math.max(1, maxRepositoryActivityAgeDays)}_days`
    };
  }

  return {
    accepted: true,
    reason: null
  };
}

function chooseReportingUrl(urls: string[]): string | null {
  for (const url of urls) {
    try {
      const parsed = new URL(url);
      const path = parsed.pathname.toLowerCase();
      if (
        isKnownBountyPlatformDomain(parsed.hostname.toLowerCase()) ||
        /security|bounty|vulnerability|disclosure|report/.test(path)
      ) {
        return parsed.toString();
      }
    } catch {
      continue;
    }
  }

  return urls[0] ?? null;
}

function extractSecurityContact(text: string): string | null {
  const emailMatch = text.match(/\bsecurity@[\w.-]+\.[a-z]{2,}\b/i);
  if (emailMatch) {
    return `mailto:${emailMatch[0]}`;
  }

  const mailtoMatch = text.match(/mailto:[^\s)>"]+/i);
  return mailtoMatch ? mailtoMatch[0] : null;
}

function buildEvidenceExcerpt(text: string, matchedKeywords: string[]): string {
  const firstKeyword = matchedKeywords[0];
  if (!firstKeyword) {
    return text.slice(0, 240);
  }

  const pattern = SIGNAL_PATTERNS.find((entry) => entry.keyword === firstKeyword)?.pattern;
  if (!pattern) {
    return text.slice(0, 240);
  }

  const match = pattern.exec(text);
  if (!match || typeof match.index !== "number") {
    return text.slice(0, 240);
  }

  const start = Math.max(0, match.index - 80);
  const end = Math.min(text.length, match.index + 160);
  return text.slice(start, end).replace(/\s+/g, " ").trim();
}
