import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";

import { ensureParentDir, nowIso, toInteger } from "./utils.ts";

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  const name = readRequiredFlag(args, "--name");
  const minutes = Math.max(1, toInteger(readOptionalFlag(args, "--minutes") ?? undefined, 30));
  const jobType = readRequiredFlag(args, "--job-type");
  const entityType = readOptionalFlag(args, "--entity-type");
  const stage = readOptionalFlag(args, "--stage");
  const concurrency = Math.max(1, toInteger(readOptionalFlag(args, "--concurrency") ?? undefined, 1));
  const logPath = path.resolve(readOptionalFlag(args, "--log-path") ?? `./state/runtime/worker-logs/${name}.log`);
  const durationMs = minutes * 60 * 1000;

  ensureParentDir(logPath);
  const logStream = fs.createWriteStream(logPath, { flags: "a" });
  const childArgs = ["--experimental-strip-types", "src/cli.ts", "worker", "codex", `--job-type=${jobType}`, `--concurrency=${concurrency}`];
  if (entityType) {
    childArgs.push(`--entity-type=${entityType}`);
  }
  if (stage) {
    childArgs.push(`--stage=${stage}`);
  }

  logStream.write(`[${nowIso()}] managed worker '${name}' starting: ${process.execPath} ${childArgs.join(" ")}\n`);
  const child = spawn(process.execPath, childArgs, {
    cwd: process.cwd(),
    env: process.env,
    stdio: ["ignore", "pipe", "pipe"]
  });

  child.stdout.setEncoding("utf8");
  child.stderr.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    logStream.write(chunk);
  });
  child.stderr.on("data", (chunk) => {
    logStream.write(chunk);
  });

  let stopReason = "duration_elapsed";
  const gracefulStopTimer = setTimeout(() => {
    logStream.write(`[${nowIso()}] duration reached, sending SIGTERM to pid=${child.pid ?? "unknown"}\n`);
    child.kill("SIGTERM");
    setTimeout(() => {
      if (!child.killed) {
        stopReason = "duration_elapsed_force_kill";
        logStream.write(`[${nowIso()}] child still alive, sending SIGKILL\n`);
        child.kill("SIGKILL");
      }
    }, 10_000).unref();
  }, durationMs);

  const exitCode = await new Promise<number>((resolve, reject) => {
    child.on("error", reject);
    child.on("exit", (code, signal) => {
      clearTimeout(gracefulStopTimer);
      logStream.write(
        `[${nowIso()}] managed worker '${name}' exited code=${code ?? ""} signal=${signal ?? ""} stopReason=${stopReason}\n`
      );
      logStream.end();
      resolve(code ?? (signal ? 1 : 0));
    });
  });

  process.exitCode = exitCode;
}

function readRequiredFlag(args: string[], name: string): string {
  const value = readOptionalFlag(args, name);
  if (!value) {
    throw new Error(`Missing required flag ${name}`);
  }
  return value;
}

function readOptionalFlag(args: string[], name: string): string | null {
  const match = args.find((entry) => entry.startsWith(`${name}=`));
  return match ? match.slice(name.length + 1) : null;
}

main().catch((error) => {
  console.error(error instanceof Error ? error.stack ?? error.message : String(error));
  process.exitCode = 1;
});
