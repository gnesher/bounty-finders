import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";

import type { AppConfig, QueueJobRecord } from "./types.ts";
import { ensureDir, nowIso, writeJsonFile } from "./utils.ts";

export const CODEX_CONTEXT_PLACEHOLDER = "__CODEX_CONTEXT_JSON_PATH__";

export interface CodexTaskRun {
  promptText: string;
  parsed: unknown;
  runDir: string;
  promptPath: string;
  contextPath: string;
  outputPath: string;
  stdoutPath: string | null;
  stderrPath: string | null;
  statusPath: string | null;
  liveStatePath: string | null;
}

export interface CodexRunnerTask {
  queueJob: Pick<QueueJobRecord, "id">;
  mode: string;
  schemaPath: string;
  promptText: string;
  context: Record<string, unknown>;
}

export interface CodexRunner {
  runTask(task: CodexRunnerTask): Promise<CodexTaskRun>;
}

export class CodexCliRunner implements CodexRunner {
  config: AppConfig;
  workspaceRoot: string;

  constructor(config: AppConfig, workspaceRoot: string) {
    this.config = config;
    this.workspaceRoot = workspaceRoot;
  }

  async runTask(task: CodexRunnerTask): Promise<CodexTaskRun> {
    const runDir = path.join(
      this.config.codexTaskArtifactDir,
      `${sanitizeMode(task.mode)}-job-${task.queueJob.id}-${Date.now().toString(36)}`
    );
    ensureDir(runDir);
    ensureDir(path.join(this.config.codexTaskArtifactDir, "live"));

    const contextPath = path.join(runDir, "context.json");
    const outputPath = path.join(runDir, "response.json");
    const promptPath = path.join(runDir, "prompt.txt");
    const stdoutPath = path.join(runDir, "stdout.log");
    const stderrPath = path.join(runDir, "stderr.log");
    const statusPath = path.join(runDir, "run-status.json");
    const liveStatePath = path.join(
      this.config.codexTaskArtifactDir,
      "live",
      `${sanitizeMode(task.mode)}-job-${task.queueJob.id}.json`
    );

    writeJsonFile(contextPath, task.context);
    const promptText = task.promptText.replaceAll(CODEX_CONTEXT_PLACEHOLDER, contextPath);
    fs.writeFileSync(promptPath, `${promptText}\n`, "utf8");
    fs.writeFileSync(stdoutPath, "", "utf8");
    fs.writeFileSync(stderrPath, "", "utf8");

    const args = [
      "exec",
      "--skip-git-repo-check",
      "--color",
      "never",
      "--ephemeral",
      "-C",
      this.workspaceRoot,
      "--output-schema",
      task.schemaPath,
      "-o",
      outputPath
    ];

    if (this.config.codexModel) {
      args.push("--model", this.config.codexModel);
    }

    if (this.config.codexSandbox === "workspace-write") {
      args.push("--full-auto");
    } else if (this.config.codexSandbox === "danger-full-access") {
      args.push("--dangerously-bypass-approvals-and-sandbox");
    } else {
      args.push("--sandbox", "read-only");
    }

    for (const directory of collectAdditionalDirs(task.context, this.workspaceRoot)) {
      args.push("--add-dir", directory);
    }

    const statusRecord: CodexRunStatus = {
      queueJobId: task.queueJob.id,
      mode: task.mode,
      status: "starting",
      command: this.config.codexBin,
      args,
      runDir,
      promptPath,
      contextPath,
      schemaPath: task.schemaPath,
      outputPath,
      stdoutPath,
      stderrPath,
      startedAt: nowIso(),
      updatedAt: nowIso(),
      pid: null,
      exitCode: null,
      stdoutBytes: 0,
      stderrBytes: 0,
      completedAt: null,
      error: null
    };
    writeCodexStatus(statusPath, liveStatePath, statusRecord);

    let execution: { exitCode: number; stdout: string; stderr: string };
    try {
      execution = await spawnAndCollect(this.config.codexBin, args, promptText, this.workspaceRoot, {
        stdoutPath,
        stderrPath,
        onSpawn: (pid) => {
          statusRecord.pid = pid;
          statusRecord.status = "running";
          statusRecord.updatedAt = nowIso();
          writeCodexStatus(statusPath, liveStatePath, statusRecord);
        },
        onStdout: (chunk) => {
          statusRecord.stdoutBytes += Buffer.byteLength(chunk, "utf8");
          statusRecord.updatedAt = nowIso();
          writeCodexStatus(statusPath, liveStatePath, statusRecord);
        },
        onStderr: (chunk) => {
          statusRecord.stderrBytes += Buffer.byteLength(chunk, "utf8");
          statusRecord.updatedAt = nowIso();
          writeCodexStatus(statusPath, liveStatePath, statusRecord);
        }
      });
    } catch (error) {
      statusRecord.status = "failed";
      statusRecord.error = error instanceof Error ? error.message : String(error);
      statusRecord.updatedAt = nowIso();
      statusRecord.completedAt = nowIso();
      writeCodexStatus(statusPath, liveStatePath, statusRecord);
      throw error;
    }
    statusRecord.exitCode = execution.exitCode;
    statusRecord.updatedAt = nowIso();
    statusRecord.completedAt = nowIso();

    if (execution.exitCode !== 0) {
      statusRecord.status = "failed";
      statusRecord.error = truncateText(execution.stderr || execution.stdout, 1200);
      writeCodexStatus(statusPath, liveStatePath, statusRecord);
      throw new Error(
        `Codex exited with code ${execution.exitCode} for job ${task.queueJob.id}: ${truncateText(execution.stderr || execution.stdout, 1200)}`
      );
    }

    if (!fs.existsSync(outputPath)) {
      statusRecord.status = "failed";
      statusRecord.error = `Codex did not produce ${outputPath} for job ${task.queueJob.id}.`;
      writeCodexStatus(statusPath, liveStatePath, statusRecord);
      throw new Error(`Codex did not produce ${outputPath} for job ${task.queueJob.id}.`);
    }

    const outputText = fs.readFileSync(outputPath, "utf8").trim();
    const parsed = JSON.parse(normalizeJsonPayload(outputText));
    statusRecord.status = "completed";
    writeCodexStatus(statusPath, liveStatePath, statusRecord);
    return {
      promptText,
      parsed,
      runDir,
      promptPath,
      contextPath,
      outputPath,
      stdoutPath,
      stderrPath,
      statusPath,
      liveStatePath
    };
  }
}

type CodexRunStatus = {
  queueJobId: number;
  mode: string;
  status: "starting" | "running" | "completed" | "failed";
  command: string;
  args: string[];
  runDir: string;
  promptPath: string;
  contextPath: string;
  schemaPath: string;
  outputPath: string;
  stdoutPath: string;
  stderrPath: string;
  startedAt: string;
  updatedAt: string;
  pid: number | null;
  exitCode: number | null;
  stdoutBytes: number;
  stderrBytes: number;
  completedAt: string | null;
  error: string | null;
};

function writeCodexStatus(statusPath: string, liveStatePath: string, status: CodexRunStatus): void {
  writeJsonFile(statusPath, status);
  writeJsonFile(liveStatePath, status);
}

function sanitizeMode(mode: string): string {
  return mode.replaceAll(/[^a-zA-Z0-9._-]+/g, "-");
}

function collectAdditionalDirs(context: unknown, workspaceRoot: string): string[] {
  const directories = new Set<string>();
  collectAbsoluteDirectories(context, directories);
  return Array.from(directories).filter((directory) => !isWithinRoot(directory, workspaceRoot)).sort();
}

function collectAbsoluteDirectories(value: unknown, directories: Set<string>): void {
  if (typeof value === "string") {
    if (!path.isAbsolute(value)) {
      return;
    }

    const candidatePath = fs.existsSync(value)
      ? fs.statSync(value).isDirectory()
        ? value
        : path.dirname(value)
      : path.dirname(value);

    if (fs.existsSync(candidatePath)) {
      directories.add(candidatePath);
    }
    return;
  }

  if (Array.isArray(value)) {
    for (const entry of value) {
      collectAbsoluteDirectories(entry, directories);
    }
    return;
  }

  if (value && typeof value === "object") {
    for (const entry of Object.values(value as Record<string, unknown>)) {
      collectAbsoluteDirectories(entry, directories);
    }
  }
}

function isWithinRoot(candidatePath: string, rootPath: string): boolean {
  const relative = path.relative(rootPath, candidatePath);
  return relative === "" || (!relative.startsWith("..") && !path.isAbsolute(relative));
}

function normalizeJsonPayload(value: string): string {
  const trimmed = value.trim();
  if (!trimmed.startsWith("```")) {
    return trimmed;
  }
  return trimmed.replace(/^```(?:json)?/i, "").replace(/```$/, "").trim();
}

function truncateText(value: string | null | undefined, maxLength: number): string | null {
  if (!value) {
    return null;
  }
  if (value.length <= maxLength) {
    return value;
  }
  return `${value.slice(0, Math.max(0, maxLength - 3))}...`;
}

async function spawnAndCollect(
  command: string,
  args: string[],
  promptText: string,
  cwd: string,
  options: {
    stdoutPath: string;
    stderrPath: string;
    onSpawn?: (pid: number | null) => void;
    onStdout?: (chunk: string) => void;
    onStderr?: (chunk: string) => void;
  }
): Promise<{ exitCode: number; stdout: string; stderr: string }> {
  return await new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      cwd,
      env: process.env,
      stdio: ["pipe", "pipe", "pipe"]
    });
    const stdoutStream = fs.createWriteStream(options.stdoutPath, { flags: "a" });
    const stderrStream = fs.createWriteStream(options.stderrPath, { flags: "a" });

    let stdout = "";
    let stderr = "";

    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
      stdoutStream.write(chunk);
      options.onStdout?.(chunk);
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
      stderrStream.write(chunk);
      options.onStderr?.(chunk);
    });
    child.on("spawn", () => {
      options.onSpawn?.(child.pid ?? null);
    });
    child.on("error", (error) => {
      stdoutStream.end();
      stderrStream.end();
      reject(error);
    });
    child.on("close", (code) => {
      stdoutStream.end();
      stderrStream.end();
      resolve({
        exitCode: code ?? 1,
        stdout,
        stderr
      });
    });

    child.stdin.end(promptText);
  });
}
