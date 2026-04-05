import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

import type { InventorySastSummary } from "./types.ts";

const MAX_STDOUT_BYTES = 2_000_000;
const MAX_STDERR_TAIL = 8000;
const MAX_HOTSPOTS = 120;

function tailString(value: string, max: number): string {
  if (value.length <= max) {
    return value;
  }
  return `…${value.slice(-max)}`;
}

function parseSemgrepHotspots(stdout: string): Array<{ path: string; ruleId?: string }> {
  try {
    const parsed = JSON.parse(stdout) as { results?: Array<{ path?: string; check_id?: string }> };
    const results = Array.isArray(parsed.results) ? parsed.results : [];
    const hotspots: Array<{ path: string; ruleId?: string }> = [];
    for (const row of results) {
      if (typeof row.path === "string" && row.path.trim()) {
        hotspots.push({
          path: row.path,
          ruleId: typeof row.check_id === "string" ? row.check_id : undefined
        });
      }
      if (hotspots.length >= MAX_HOTSPOTS) {
        break;
      }
    }
    return hotspots;
  } catch {
    return [];
  }
}

/**
 * Runs an optional shell command after inventory (e.g. semgrep --json) with cwd at the repo checkout.
 * Writes compact JSON next to inventory.json and returns a summary for prompt injection.
 */
export function runInventorySastCommand(options: {
  command: string;
  checkoutPath: string;
  artifactRoot: string;
  timeoutMs: number;
}): InventorySastSummary {
  const { command, checkoutPath, artifactRoot, timeoutMs } = options;
  const outPath = path.join(artifactRoot, "inventory-sast.json");

  if (!fs.existsSync(checkoutPath)) {
    const summary: InventorySastSummary = {
      command,
      exitCode: -1,
      stderrTail: `checkout path missing: ${checkoutPath}`,
      hotspots: [],
      summaryLines: ["SAST skipped: checkout path does not exist."]
    };
    fs.writeFileSync(outPath, `${JSON.stringify({ ok: false, ...summary }, null, 2)}\n`, "utf8");
    return summary;
  }

  const result = spawnSync(command, {
    cwd: checkoutPath,
    shell: true,
    encoding: "utf8",
    maxBuffer: MAX_STDOUT_BYTES,
    timeout: timeoutMs
  });

  const stdout = typeof result.stdout === "string" ? result.stdout : "";
  const stderr = typeof result.stderr === "string" ? result.stderr : "";
  const timedOut = result.error?.name === "AbortError" || (result as { signal?: string }).signal === "SIGTERM";

  const hotspots = parseSemgrepHotspots(stdout);
  const summaryLines: string[] = [
    `command: ${command}`,
    `exitCode: ${result.status ?? -1}${timedOut ? " (timeout)" : ""}`,
    `hotspotPaths: ${hotspots.length}`
  ];
  if (hotspots.length > 0) {
    const sample = hotspots.slice(0, 12).map((h) => h.ruleId ? `${h.path} (${h.ruleId})` : h.path);
    summaryLines.push(`sample: ${sample.join("; ")}`);
  }

  const payload = {
    ok: result.status === 0 || hotspots.length > 0,
    command,
    exitCode: result.status ?? -1,
    timedOut,
    stderrTail: tailString(stderr, MAX_STDERR_TAIL),
    stdoutTruncated: stdout.length >= MAX_STDOUT_BYTES - 1,
    hotspots,
    summaryLines
  };

  fs.writeFileSync(outPath, `${JSON.stringify(payload, null, 2)}\n`, "utf8");

  return {
    command,
    exitCode: result.status ?? -1,
    timedOut,
    stderrTail: tailString(stderr, MAX_STDERR_TAIL),
    hotspots,
    summaryLines
  };
}
