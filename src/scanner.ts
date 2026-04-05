import type { AppConfig } from "./types.ts";
import { GitHubClient } from "./github.ts";
import { analyzeProgramText, evaluateRepositoryForSecurityScan } from "./policy.ts";
import { AppStore } from "./store.ts";
import { sleep, splitSearchWindow } from "./utils.ts";
import { keepWorkerHeartbeatAlive } from "./worker-heartbeat.ts";

export class ScannerService {
  config: AppConfig;
  store: AppStore;
  githubClient: GitHubClient;

  constructor(config: AppConfig, store: AppStore) {
    this.config = config;
    this.store = store;
    if (!config.githubToken) {
      throw new Error("GITHUB_TOKEN is required to run the scanner.");
    }

    this.githubClient = new GitHubClient(config);
  }

  async run(options: { once?: boolean; workerId?: string } = {}): Promise<void> {
    let continueRunning = true;
    const workerId = options.workerId ?? `scan-pid-${process.pid}`;
    const capabilities = ["github_scan"];

    try {
      while (continueRunning) {
        this.store.recordWorkerHeartbeat(workerId, "scan", null, capabilities);
        const hasWork = this.store.ensureScanWork(new Date(), this.config.searchWindowDays);
        if (!hasWork) {
          if (options.once) {
            return;
          }

          await sleep(this.config.loopIdleMs);
          continue;
        }

        const windowRow = this.store.claimNextScanWindow();
        if (!windowRow) {
          if (options.once) {
            return;
          }
          await sleep(500);
          continue;
        }

        const stopHeartbeat = keepWorkerHeartbeatAlive(this.store, workerId, "scan", windowRow.id, capabilities);
        try {
          await this.processWindow(windowRow.id, {
            from: windowRow.windowFrom,
            to: windowRow.windowTo,
            page: windowRow.page,
            baseFrom: windowRow.baseFrom,
            baseTo: windowRow.baseTo,
            depth: windowRow.depth
          });
        } catch (error) {
          this.store.retryScanWindow(windowRow.id, null);
          throw error;
        } finally {
          stopHeartbeat();
        }

        if (options.once) {
          continueRunning = false;
        }
      }
    } finally {
      this.store.deleteWorkerHeartbeat(workerId);
    }
  }

  async processWindow(
    windowId: number,
    window: { from: string; to: string; page: number; baseFrom: string; baseTo: string; depth: number }
  ): Promise<void> {
    const result = await this.githubClient.searchRepositories({ from: window.from, to: window.to }, window.page);

    if (result.totalCount > 1000) {
      const split = splitSearchWindow({ from: window.from, to: window.to });
      if (!split) {
        throw new Error(`Search window ${window.from}..${window.to} exceeded GitHub cap and could not be split further.`);
      }

      this.store.splitScanWindow(
        windowId,
        result.totalCount,
        {
          baseFrom: window.baseFrom,
          baseTo: window.baseTo,
          windowFrom: split[0].from,
          windowTo: split[0].to
        },
        {
          baseFrom: window.baseFrom,
          baseTo: window.baseTo,
          windowFrom: split[1].from,
          windowTo: split[1].to
        },
        window.depth + 1
      );
      return;
    }

    if (result.incompleteResults) {
      this.store.retryScanWindow(windowId, result.totalCount);
      return;
    }

    for (const repository of result.items) {
      const baseRecord = {
        githubRepositoryId: repository.id,
        fullName: repository.full_name,
        ownerLogin: repository.owner.login,
        ownerType: repository.owner.type,
        repoName: repository.name,
        htmlUrl: repository.html_url,
        stars: repository.stargazers_count,
        pushedAt: repository.pushed_at,
        updatedAt: repository.updated_at,
        lastScanWindowId: windowId
      } as const;
      const repoFilter = evaluateRepositoryForSecurityScan(repository, this.config);
      if (!repoFilter.accepted) {
        this.store.saveScannedRepository({
          ...baseRecord,
          securityFilePath: null,
          securityText: null,
          linkedPolicyUrl: null,
          linkedPolicyText: null,
          matchedKeywords: [],
          signals: [],
          status: "filtered",
          validationReason: repoFilter.reason,
          lastError: null
        });
        continue;
      }

      let securityFile;
      try {
        securityFile = await this.githubClient.fetchSecurityFile(repository.full_name);
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        console.warn(`[scanner] repository fetch failed for ${repository.full_name}; skipping repository: ${message}`);
        this.store.saveScannedRepository({
          ...baseRecord,
          securityFilePath: null,
          securityText: null,
          linkedPolicyUrl: null,
          linkedPolicyText: null,
          matchedKeywords: [],
          signals: [],
          status: "error",
          validationReason: "scanner_repository_fetch_failed",
          lastError: message
        });
        continue;
      }

      if (!securityFile) {
        this.store.saveScannedRepository({
          ...baseRecord,
          securityFilePath: null,
          securityText: null,
          linkedPolicyUrl: null,
          linkedPolicyText: null,
          matchedKeywords: [],
          signals: [],
          status: "security_file_missing",
          validationReason: "missing_security_file",
          lastError: null
        });
        continue;
      }

      let linkedPolicyUrl: string | null = null;
      let linkedPolicyText: string | null = null;
      let combinedAnalysis = analyzeProgramText(securityFile.text, securityFile.path);

      if (securityFile.text.includes("http")) {
        try {
          const linked = await this.githubClient.fetchBestLinkedPolicy(securityFile.text);
          if (linked) {
            linkedPolicyUrl = linked.finalUrl;
            linkedPolicyText = linked.text;
            combinedAnalysis = analyzeProgramText(`${securityFile.text}\n\n${linked.text}`, securityFile.path);
          }
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          console.warn(
            `[scanner] linked policy fetch failed for ${repository.full_name}; falling back to SECURITY.md only: ${message}`
          );
        }
      }

      const scanned = this.store.saveScannedRepository({
        ...baseRecord,
        securityFilePath: securityFile.path,
        securityText: securityFile.text,
        linkedPolicyUrl,
        linkedPolicyText,
        matchedKeywords: combinedAnalysis.matchedKeywords,
        signals: combinedAnalysis.matchedKeywords,
        status: combinedAnalysis.accepted ? "candidate_program" : "invalid_program",
        validationReason: combinedAnalysis.reason,
        lastError: null
      });

      if (combinedAnalysis.accepted) {
        this.store.enqueueJob({
          jobType: "repository_validation",
          entityType: "scanned_repository",
          entityId: scanned.id,
          stage: "repo_validation",
          priority: combinedAnalysis.confidenceScore
        });
      }
    }

    const pageCount = Math.min(result.totalCount, 1000);
    const nextPage = window.page + 1;
    if (result.items.length === 100 && nextPage <= Math.ceil(pageCount / 100)) {
      this.store.advanceScanWindowPage(windowId, nextPage, result.totalCount);
      return;
    }

    this.store.completeScanWindow(windowId, result.totalCount);
  }
}
