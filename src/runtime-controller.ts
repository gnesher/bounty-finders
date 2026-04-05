import fs from "node:fs";
import path from "node:path";
import { spawn, type ChildProcess } from "node:child_process";

import type { AppConfig, WorkerHeartbeatRecord } from "./types.ts";
import { AppStore } from "./store.ts";
import { ensureParentDir, nowIso } from "./utils.ts";

const SCANNER_HEARTBEAT_MAX_AGE_MS = 5 * 60 * 1000;

export interface ScannerRuntimeState {
  status: "running" | "external" | "stopped";
  activeWorkerIds: string[];
  activePids: number[];
  managedByDashboard: boolean;
  managedPid: number | null;
  startedAt: string | null;
  lastHeartbeatAt: string | null;
  logPath: string;
  hasGithubToken: boolean;
}

interface ManagedScannerProcessInfo {
  pid: number;
  startedAt: string;
}

export class RuntimeController {
  config: AppConfig;
  store: AppStore;
  workspaceRoot: string;
  scannerLogPath: string;
  scannerPidFilePath: string;

  constructor(config: AppConfig, store: AppStore, workspaceRoot = process.cwd()) {
    this.config = config;
    this.store = store;
    this.workspaceRoot = workspaceRoot;
    this.scannerLogPath = path.resolve(this.workspaceRoot, "state/runtime/scanner.log");
    this.scannerPidFilePath = path.resolve(this.workspaceRoot, "state/runtime/scanner.pid.json");
  }

  getScannerState(): ScannerRuntimeState {
    const workers = getActiveScannerWorkers(this.store.listWorkers());
    const activeWorkerIds = workers.map((worker) => worker.workerId);
    const activePids = Array.from(
      new Set(
        workers
          .map((worker) => parsePidFromWorkerId(worker.workerId))
          .filter((value): value is number => Number.isInteger(value))
      )
    );

    const managed = this.readManagedScannerProcessInfo();
    const managedPid = managed?.pid ?? null;
    const managedByDashboard = managedPid !== null;
    const lastHeartbeatAt = workers.length > 0 ? workers[0]!.lastHeartbeatAt : null;

    return {
      status: managedByDashboard ? "running" : activeWorkerIds.length > 0 ? "external" : "stopped",
      activeWorkerIds,
      activePids,
      managedByDashboard,
      managedPid,
      startedAt: managed?.startedAt ?? null,
      lastHeartbeatAt,
      logPath: this.scannerLogPath,
      hasGithubToken: Boolean(this.config.githubToken)
    };
  }

  startScanner(): ScannerRuntimeState {
    const current = this.getScannerState();
    if (current.status === "running" || current.status === "external") {
      return current;
    }

    if (!this.config.githubToken) {
      throw new Error("GITHUB_TOKEN is required to start the scanner from the dashboard.");
    }

    ensureParentDir(this.scannerLogPath);
    ensureParentDir(this.scannerPidFilePath);
    fs.appendFileSync(this.scannerLogPath, `[${nowIso()}] starting scanner via dashboard\n`, "utf8");

    const logFd = fs.openSync(this.scannerLogPath, "a");
    let child: ChildProcess;
    try {
      child = this.spawnScannerProcess(logFd);
    } finally {
      fs.closeSync(logFd);
    }
    child.unref();
    if (!child.pid || child.pid <= 0) {
      throw new Error("Failed to start scanner process: missing child pid.");
    }

    const startedAt = nowIso();
    this.writeManagedScannerProcessInfo({
      pid: child.pid,
      startedAt
    });

    return this.getScannerState();
  }

  stopScanner(): ScannerRuntimeState {
    const current = this.getScannerState();
    const pids = new Set<number>();

    if (current.managedPid) {
      pids.add(current.managedPid);
    }
    for (const pid of current.activePids) {
      pids.add(pid);
    }

    for (const pid of pids) {
      try {
        process.kill(pid, "SIGTERM");
      } catch (error) {
        const errorCode =
          typeof error === "object" && error !== null && "code" in error
            ? String((error as { code?: string }).code ?? "")
            : "";
        if (errorCode !== "ESRCH") {
          throw error;
        }
      }
    }

    for (const workerId of current.activeWorkerIds) {
      this.store.deleteWorkerHeartbeat(workerId);
    }

    this.deleteManagedScannerProcessInfo();

    return this.getScannerState();
  }

  shutdown(): void {
    // The scanner is intentionally detached so it can survive independently of the web process.
  }

  protected spawnScannerProcess(logFd: number): ChildProcess {
    return spawn(process.execPath, ["--experimental-strip-types", "src/cli.ts", "scan"], {
      cwd: this.workspaceRoot,
      env: process.env,
      detached: true,
      stdio: ["ignore", logFd, logFd]
    });
  }

  private readManagedScannerProcessInfo(): ManagedScannerProcessInfo | null {
    if (!fs.existsSync(this.scannerPidFilePath)) {
      return null;
    }

    try {
      const parsed = JSON.parse(fs.readFileSync(this.scannerPidFilePath, "utf8")) as Partial<ManagedScannerProcessInfo>;
      const pid = Number(parsed.pid);
      const startedAt = typeof parsed.startedAt === "string" ? parsed.startedAt : null;
      if (!Number.isInteger(pid) || pid <= 0 || !startedAt || !isProcessAlive(pid)) {
        this.deleteManagedScannerProcessInfo();
        return null;
      }
      return { pid, startedAt };
    } catch {
      this.deleteManagedScannerProcessInfo();
      return null;
    }
  }

  private writeManagedScannerProcessInfo(info: ManagedScannerProcessInfo): void {
    fs.writeFileSync(this.scannerPidFilePath, `${JSON.stringify(info, null, 2)}\n`, "utf8");
  }

  private deleteManagedScannerProcessInfo(): void {
    if (!fs.existsSync(this.scannerPidFilePath)) {
      return;
    }
    try {
      fs.unlinkSync(this.scannerPidFilePath);
    } catch {
      // Ignore races with another controller cleaning up the same stale pid file.
    }
  }
}

function getActiveScannerWorkers(workers: WorkerHeartbeatRecord[]): WorkerHeartbeatRecord[] {
  return workers
    .filter((worker) => worker.workerType === "scan")
    .filter((worker) => isRecentHeartbeat(worker.lastHeartbeatAt))
    .sort((left, right) => Date.parse(right.lastHeartbeatAt) - Date.parse(left.lastHeartbeatAt));
}

function isRecentHeartbeat(value: string): boolean {
  return Date.now() - Date.parse(value) <= SCANNER_HEARTBEAT_MAX_AGE_MS;
}

function parsePidFromWorkerId(workerId: string): number | null {
  const match = /(?:^|-)pid-(\d+)(?:-|$)/.exec(workerId);
  return match ? Number.parseInt(match[1]!, 10) : null;
}

function isProcessAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    const errorCode =
      typeof error === "object" && error !== null && "code" in error ? String((error as { code?: string }).code ?? "") : "";
    return errorCode !== "ESRCH";
  }
}
