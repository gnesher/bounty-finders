import fs from "node:fs";
import path from "node:path";

import type { RepoSurfacePlan } from "./types.ts";

export interface AttackSurfaceTaxonomyEntry {
  key: string;
  label: string;
  desc: string;
}

/** Heuristic: map planned surfaces to taxonomy keys using keywords from each taxonomy entry. */
function taxonomyKeywords(entry: AttackSurfaceTaxonomyEntry): string[] {
  const fromKey = entry.key.split("-").filter((w) => w.length > 2);
  const fromDesc = entry.desc
    .toLowerCase()
    .replace(/[^a-z0-9\s/]/g, " ")
    .split(/\s+/)
    .filter((w) => w.length > 3)
    .slice(0, 12);
  return Array.from(new Set([...fromKey, ...fromDesc]));
}

function surfaceMatchesTaxonomy(surface: RepoSurfacePlan, entry: AttackSurfaceTaxonomyEntry): boolean {
  const blob = `${surface.surfaceKey} ${surface.surfaceTitle} ${surface.hypothesis}`.toLowerCase();
  const keywords = taxonomyKeywords(entry);
  let hits = 0;
  for (const kw of keywords) {
    if (kw.length > 2 && blob.includes(kw)) {
      hits += 1;
    }
  }
  return hits >= 2 || blob.includes(entry.key.replace(/-/g, " "));
}

export function computeTaxonomyCoverage(
  plannedSurfaces: RepoSurfacePlan[],
  taxonomy: AttackSurfaceTaxonomyEntry[]
): { covered: string[]; gaps: string[] } {
  const covered: string[] = [];
  const gaps: string[] = [];
  for (const entry of taxonomy) {
    const matched = plannedSurfaces.some((s) => surfaceMatchesTaxonomy(s, entry));
    if (matched) {
      covered.push(entry.key);
    } else {
      gaps.push(entry.key);
    }
  }
  return { covered, gaps };
}

export function buildTaxonomyCoverageMarkdown(
  plannedSurfaces: RepoSurfacePlan[],
  taxonomy: AttackSurfaceTaxonomyEntry[]
): string {
  const { covered, gaps } = computeTaxonomyCoverage(plannedSurfaces, taxonomy);
  const lines = [
    "## Attack surface taxonomy coverage",
    "",
    "This checklist compares planned surfaces against the internal attack-surface taxonomy.",
    "",
    "### Covered taxonomy keys",
    covered.length > 0 ? covered.map((k) => `- ${k}`).join("\n") : "- (none inferred — see gaps)",
    "",
    "### Gaps (no planned surface matched these themes)",
    gaps.length > 0 ? gaps.map((k) => `- ${k}`).join("\n") : "- (none — all taxonomy keys matched heuristically)",
    "",
    "_Matching is keyword-based on surface key, title, and hypothesis; treat gaps as hints for manual follow-up._",
    ""
  ];
  return lines.join("\n");
}

export interface SurfaceArtifactRow {
  surfaceKey: string;
  plannedPriority: number | null;
  selectedCount: number;
  dropped: Array<{ title: string; confidence?: string; reason: string }>;
  artifactFile: string | null;
}

export interface SurfaceGapReport {
  artifactRoot: string;
  plannedKeys: string[];
  rows: SurfaceArtifactRow[];
  zeroFindingHighPriority: SurfaceArtifactRow[];
}

function readJsonFile<T>(filePath: string): T | null {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8")) as T;
  } catch {
    return null;
  }
}

function listSurfaceJsonFiles(surfacesDir: string): string[] {
  if (!fs.existsSync(surfacesDir)) {
    return [];
  }
  return fs
    .readdirSync(surfacesDir)
    .filter((name) => name.endsWith(".json") && !name.includes("-chunks"))
    .map((name) => path.join(surfacesDir, name));
}

function parseSurfaceArtifact(filePath: string): {
  selectedCount: number;
  dropped: Array<{ title: string; confidence?: string; reason: string }>;
} | null {
  const raw = readJsonFile<Record<string, unknown>>(filePath);
  if (!raw) {
    return null;
  }
  const selected = raw.selectedFindings;
  const selectedCount = Array.isArray(selected) ? selected.length : 0;
  const droppedRaw = raw.droppedFindings;
  const dropped: Array<{ title: string; confidence?: string; reason: string }> = [];
  if (Array.isArray(droppedRaw)) {
    for (const entry of droppedRaw) {
      if (entry && typeof entry === "object") {
        const o = entry as Record<string, unknown>;
        dropped.push({
          title: typeof o.title === "string" ? o.title : "(untitled)",
          confidence: typeof o.confidence === "string" ? o.confidence : undefined,
          reason: typeof o.reason === "string" ? o.reason : "unknown"
        });
      }
    }
  }
  return { selectedCount, dropped };
}

/**
 * Reads `surface-plan.json` and `surfaces/*.json` under a repo-audit artifact directory
 * (e.g. repo-audits/org__repo or run artifact root).
 */
export function analyzeSurfaceArtifacts(artifactRoot: string): SurfaceGapReport {
  const planPath = path.join(artifactRoot, "surface-plan.json");
  const plan = readJsonFile<{ surfaces?: RepoSurfacePlan[] }>(planPath);
  const plannedSurfaces = Array.isArray(plan?.surfaces) ? plan.surfaces! : [];
  const plannedByKey = new Map(plannedSurfaces.map((s) => [s.surfaceKey, s]));
  const plannedKeys = plannedSurfaces.map((s) => s.surfaceKey);

  const surfacesDir = path.join(artifactRoot, "surfaces");
  const artifactFiles = listSurfaceJsonFiles(surfacesDir);
  const rows: SurfaceArtifactRow[] = [];

  for (const filePath of artifactFiles) {
    const base = path.basename(filePath, ".json");
    const planned = plannedByKey.get(base);
    const parsed = parseSurfaceArtifact(filePath);
    const selectedCount = parsed?.selectedCount ?? 0;
    const dropped = parsed?.dropped ?? [];
    rows.push({
      surfaceKey: base,
      plannedPriority: planned?.priority ?? null,
      selectedCount,
      dropped,
      artifactFile: filePath
    });
  }

  for (const planned of plannedSurfaces) {
    if (!rows.some((r) => r.surfaceKey === planned.surfaceKey)) {
      rows.push({
        surfaceKey: planned.surfaceKey,
        plannedPriority: planned.priority,
        selectedCount: 0,
        dropped: [],
        artifactFile: null
      });
    }
  }

  rows.sort((a, b) => (b.plannedPriority ?? 0) - (a.plannedPriority ?? 0));

  const zeroFindingHighPriority = rows.filter(
    (r) => r.selectedCount === 0 && (r.plannedPriority ?? 0) >= 55
  );

  return {
    artifactRoot,
    plannedKeys,
    rows,
    zeroFindingHighPriority
  };
}

export function buildSurfaceCoverageGapsMarkdown(report: SurfaceGapReport): string {
  const lines: string[] = [
    "# Surface coverage gap report",
    "",
    `Artifact root: \`${report.artifactRoot}\``,
    "",
    "## Zero selected findings (prioritized)",
    "",
    "Surfaces with **no promoted findings** after pruning; high **planned priority** surfaces are listed first.",
    ""
  ];

  const zero = report.rows.filter((r) => r.selectedCount === 0);
  if (zero.length === 0) {
    lines.push("None — every surface has at least one selected finding.", "");
  } else {
    for (const r of zero.sort((a, b) => (b.plannedPriority ?? 0) - (a.plannedPriority ?? 0))) {
      lines.push(`### ${r.surfaceKey}`);
      lines.push(`- Planned priority: ${r.plannedPriority ?? "unknown"}`);
      lines.push(`- Artifact: ${r.artifactFile ?? "(missing — investigation may not have run)"}`);
      if (r.dropped.length > 0) {
        lines.push("- Dropped candidates:");
        for (const d of r.dropped.slice(0, 20)) {
          lines.push(`  - **${d.reason}** (${d.confidence ?? "?"}) — ${d.title}`);
        }
        if (r.dropped.length > 20) {
          lines.push(`  - … and ${r.dropped.length - 20} more`);
        }
      }
      lines.push("");
    }
  }

  lines.push("## All surfaces summary", "");
  lines.push("| Surface key | Priority | Selected | Dropped count |");
  lines.push("|-------------|----------|----------|---------------|");
  for (const r of report.rows) {
    lines.push(
      `| ${r.surfaceKey} | ${r.plannedPriority ?? ""} | ${r.selectedCount} | ${r.dropped.length} |`
    );
  }
  lines.push("");
  return lines.join("\n");
}

export function writeSurfaceCoverageGapArtifacts(artifactRoot: string): { gapsPath: string; report: SurfaceGapReport } {
  const report = analyzeSurfaceArtifacts(artifactRoot);
  const gapsPath = path.join(artifactRoot, "surface-coverage-gaps.md");
  fs.writeFileSync(gapsPath, buildSurfaceCoverageGapsMarkdown(report), "utf8");
  const jsonPath = path.join(artifactRoot, "surface-coverage-gaps.json");
  fs.writeFileSync(
    jsonPath,
    `${JSON.stringify(
      {
        artifactRoot: report.artifactRoot,
        plannedKeys: report.plannedKeys,
        rows: report.rows.map((r) => ({
          surfaceKey: r.surfaceKey,
          plannedPriority: r.plannedPriority,
          selectedCount: r.selectedCount,
          droppedCount: r.dropped.length,
          droppedReasons: [...new Set(r.dropped.map((d) => d.reason))]
        })),
        zeroFindingHighPriorityKeys: report.zeroFindingHighPriority.map((r) => r.surfaceKey)
      },
      null,
      2
    )}\n`,
    "utf8"
  );
  return { gapsPath, report };
}
