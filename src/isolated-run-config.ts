import path from "node:path";

import type { AppConfig } from "./types.ts";

export function buildIsolatedRunConfig(baseConfig: AppConfig, runDir: string): AppConfig {
  const runtimeRoot = path.resolve(runDir);
  return {
    ...baseConfig,
    dbPath: path.join(runtimeRoot, "state.db"),
    reviewPromptArtifactDir: path.join(runtimeRoot, "agent-tasks"),
    reviewCallArtifactDir: path.join(runtimeRoot, "provider-calls"),
    checkoutRootDir: path.join(runtimeRoot, "checkouts"),
    auditArtifactRootDir: path.join(runtimeRoot, "repo-audits"),
    codexTaskArtifactDir: path.join(runtimeRoot, "codex-worker")
  };
}

export function sanitizeRepoName(fullName: string): string {
  return fullName.replaceAll("/", "__").replaceAll(/[^a-zA-Z0-9._-]+/g, "-");
}

export function timestampForPath(iso: string): string {
  return iso.replaceAll(":", "-").replaceAll(".", "-");
}
