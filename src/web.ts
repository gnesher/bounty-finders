import http from "node:http";
import { URL } from "node:url";

import type { AppConfig } from "./types.ts";
import { RuntimeController } from "./runtime-controller.ts";
import { AppStore } from "./store.ts";
import { htmlEscape, nowIso } from "./utils.ts";

const DISPLAY_STAGE_ORDER = [
  "repo_validation",
  "repo_checkout",
  "repo_inventory",
  "repo_surface_plan",
  "repo_surface_investigation",
  "repo_candidate_consolidation",
  "finding_primitive_validation",
  "finding_repro_plan",
  "finding_repro_execute",
  "finding_scope_review",
  "finding_submission_prep",
  "submit_ready",
  "submitted",
  "rejected",
  "duplicate"
] as const;

const DISPLAY_STAGE_RANK = new Map(DISPLAY_STAGE_ORDER.map((stage, index) => [stage, index]));

export function startWebServer(config: AppConfig, store: AppStore): http.Server {
  const runtime = new RuntimeController(config, store);
  const server = http.createServer(async (request, response) => {
    try {
      await routeRequest(config, store, runtime, request, response);
    } catch (error) {
      response.statusCode = 500;
      response.setHeader("content-type", "text/plain; charset=utf-8");
      response.end(error instanceof Error ? error.stack ?? error.message : String(error));
    }
  });

  server.on("close", () => {
    runtime.shutdown();
  });
  server.listen(config.webPort);
  return server;
}

async function routeRequest(
  config: AppConfig,
  store: AppStore,
  runtime: RuntimeController,
  request: http.IncomingMessage,
  response: http.ServerResponse
): Promise<void> {
  const url = new URL(request.url ?? "/", `http://127.0.0.1:${config.webPort}`);
  const pathname = url.pathname;

  if (pathname === "/api/overview") {
    return sendJson(response, store.getOverview());
  }
  if (pathname === "/api/scanned-repositories") {
    return sendJson(response, store.listScannedRepositories());
  }
  if (pathname === "/api/valid-repositories") {
    return sendJson(response, store.listValidRepositories());
  }
  if (pathname === "/api/repository-checkouts") {
    return sendJson(response, store.listRepositoryCheckouts());
  }
  if (pathname === "/api/repo-audit-runs") {
    return sendJson(response, store.listRepoAuditRuns());
  }
  if (pathname === "/api/audit-surfaces") {
    return sendJson(response, store.listAuditSurfaces());
  }
  if (pathname === "/api/issues") {
    return sendJson(response, store.listOpenIssues());
  }
  if (pathname === "/api/queue-jobs") {
    return sendJson(response, store.listQueueJobs());
  }
  if (pathname === "/api/agent-tasks") {
    return sendJson(response, store.listAgentTasks());
  }
  if (pathname === "/api/workers") {
    return sendJson(response, store.listWorkers());
  }
  if (pathname === "/api/runtime") {
    return sendJson(response, {
      scanner: runtime.getScannerState()
    });
  }
  if (pathname === "/api/dashboard") {
    return sendJson(response, buildDashboardSnapshot(store, runtime));
  }
  if (pathname === "/overview-content") {
    return sendHtml(response, renderOverviewContent(buildDashboardSnapshot(store, runtime)));
  }

  if (request.method === "POST" && /^\/queue-jobs\/\d+\/retry$/.test(pathname)) {
    const id = Number(pathname.split("/")[2]);
    store.retryJob(id, "manual retry", 0, null);
    return redirect(response, "/queue");
  }
  if (request.method === "POST" && /^\/queue-jobs\/\d+\/cancel$/.test(pathname)) {
    const id = Number(pathname.split("/")[2]);
    store.cancelJob(id);
    return redirect(response, "/queue");
  }
  if (request.method === "POST" && /^\/queue-jobs\/\d+\/reprioritize$/.test(pathname)) {
    const id = Number(pathname.split("/")[2]);
    const body = await readFormBody(request);
    store.reprioritizeJob(id, Number.parseInt(body.get("priority") ?? "0", 10));
    return redirect(response, "/queue");
  }
  if (request.method === "POST" && /^\/queue-jobs\/\d+\/replay$/.test(pathname)) {
    const id = Number(pathname.split("/")[2]);
    store.replayDeadLetterJob(id);
    return redirect(response, "/queue");
  }
  if (request.method === "POST" && /^\/issues\/\d+\/approve$/.test(pathname)) {
    const id = Number(pathname.split("/")[2]);
    store.markIssueApproved(id);
    return redirect(response, "/issues");
  }
  if (request.method === "POST" && /^\/issues\/\d+\/reject$/.test(pathname)) {
    const id = Number(pathname.split("/")[2]);
    const body = await readFormBody(request);
    store.markIssueRejected(id, body.get("reason") ?? "Rejected from dashboard");
    return redirect(response, "/issues");
  }
  if (request.method === "POST" && /^\/agent-tasks\/\d+\/claim$/.test(pathname)) {
    const id = Number(pathname.split("/")[2]);
    const body = await readFormBody(request);
    store.claimAgentTask(id, body.get("claimedBy") ?? "web");
    return redirect(response, "/agent-tasks");
  }
  if (request.method === "POST" && pathname === "/runtime/scanner/start") {
    runtime.startScanner();
    return redirect(response, "/");
  }
  if (request.method === "POST" && pathname === "/runtime/scanner/stop") {
    runtime.stopScanner();
    return redirect(response, "/");
  }

  if (pathname === "/") {
    const snapshot = buildDashboardSnapshot(store, runtime);
    return sendHtml(
      response,
      renderPage("Overview", pathname, renderOverviewPage(snapshot))
    );
  }

  if (pathname === "/scanned-repositories") {
    return sendHtml(response, renderPage("Scanned Repositories", pathname, renderScannedRepositories(store.listScannedRepositories())));
  }
  if (pathname === "/valid-repositories") {
    return sendHtml(response, renderPage("Valid Repositories", pathname, renderValidRepositories(store.listValidRepositories())));
  }
  if (pathname === "/repo-audits") {
    return sendHtml(
      response,
      renderPage(
        "Repository Audits",
        pathname,
        renderRepoAudits(store.listRepositoryCheckouts(), store.listRepoAuditRuns(), store.listAuditSurfaces())
      )
    );
  }
  if (pathname === "/issues") {
    return sendHtml(response, renderPage("Possible CVSS Issues", pathname, renderIssues(store.listOpenIssues())));
  }
  if (pathname === "/queue") {
    return sendHtml(response, renderPage("Queue", pathname, renderQueue(store.listQueueJobs())));
  }
  if (pathname === "/agent-tasks") {
    return sendHtml(response, renderPage("Agent Tasks", pathname, renderAgentTasks(store.listAgentTasks())));
  }

  response.statusCode = 404;
  response.end("Not found");
}

function renderPage(title: string, pathname: string, body: string): string {
  return `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>${htmlEscape(title)}</title>
    <style>
      :root {
        color-scheme: light;
        --bg: #f4f1e8;
        --panel: #fffaf1;
        --ink: #1a1712;
        --muted: #695b4d;
        --line: #dfd2be;
        --accent: #005f73;
        --accent-2: #bb3e03;
        --ok: #2a9d8f;
        --warn: #e76f51;
      }
      body { margin: 0; font-family: "Iowan Old Style", "Palatino Linotype", serif; background: radial-gradient(circle at top, #fff6e5, var(--bg)); color: var(--ink); }
      a { color: var(--accent); text-decoration: none; }
      .shell { max-width: 1280px; margin: 0 auto; padding: 24px; }
      nav { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 20px; }
      nav a { padding: 8px 12px; border: 1px solid var(--line); background: rgba(255,255,255,0.7); }
      nav a.active { background: var(--accent); color: white; border-color: var(--accent); }
      .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin-bottom: 24px; }
      .grid.tight { grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); }
      .card { background: var(--panel); border: 1px solid var(--line); padding: 16px; box-shadow: 0 6px 20px rgba(26,23,18,0.05); }
      .card h2, .card h3 { margin-top: 0; }
      .metric { display: flex; flex-direction: column; gap: 4px; }
      .metric strong { font-size: 28px; line-height: 1; }
      .toolbar { display: flex; gap: 12px; align-items: center; justify-content: space-between; flex-wrap: wrap; margin-bottom: 16px; }
      .toolbar .controls { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
      .stack { display: grid; gap: 16px; }
      .split { display: grid; gap: 16px; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); }
      .mono { font-family: "SF Mono", "Menlo", monospace; font-size: 12px; word-break: break-word; }
      .error { color: var(--accent-2); }
      .success { color: var(--ok); }
      .small { font-size: 12px; }
      .pulse { animation: pulse 0.6s ease-out; }
      @keyframes pulse { from { background: #fff2d8; } to { background: transparent; } }
      table { width: 100%; border-collapse: collapse; font-size: 14px; background: var(--panel); }
      th, td { border-bottom: 1px solid var(--line); padding: 10px; vertical-align: top; text-align: left; }
      th { font-size: 12px; letter-spacing: 0.06em; text-transform: uppercase; color: var(--muted); }
      .tag { display: inline-block; padding: 2px 8px; border-radius: 999px; border: 1px solid var(--line); margin-right: 6px; margin-bottom: 4px; font-size: 12px; }
      .muted { color: var(--muted); }
      form.inline { display: inline-flex; gap: 6px; align-items: center; }
      input, button { font: inherit; padding: 6px 8px; border: 1px solid var(--line); background: white; }
      button { cursor: pointer; background: var(--accent); color: white; border-color: var(--accent); }
      button.warn { background: var(--accent-2); border-color: var(--accent-2); }
      button.secondary { background: white; color: var(--ink); border-color: var(--line); }
      code { font-family: "SF Mono", "Menlo", monospace; font-size: 12px; }
      pre { white-space: pre-wrap; word-break: break-word; margin: 0; }
      time { white-space: nowrap; }
    </style>
  </head>
  <body>
    <div class="shell">
      <nav>
        ${renderNavLink("/", "Overview", pathname)}
        ${renderNavLink("/scanned-repositories", "Scanned Repositories", pathname)}
        ${renderNavLink("/valid-repositories", "Valid Repositories", pathname)}
        ${renderNavLink("/repo-audits", "Repository Audits", pathname)}
        ${renderNavLink("/issues", "Possible CVSS Issues", pathname)}
        ${renderNavLink("/queue", "Queue", pathname)}
        ${renderNavLink("/agent-tasks", "Agent Tasks", pathname)}
      </nav>
      ${body}
    </div>
    ${renderDateLocalizationScript()}
  </body>
</html>`;
}

function renderNavLink(href: string, label: string, currentPath: string): string {
  return `<a href="${href}" class="${currentPath === href ? "active" : ""}">${htmlEscape(label)}</a>`;
}

export function buildDashboardSnapshot(store: AppStore, runtime: RuntimeController) {
  const workers = store.listWorkers();
  const readyToSubmitIssues = store.listReadyToSubmitIssues(12).map((issue) => ({
    issue,
    validRepository: store.getValidRepository(issue.validRepositoryId)
  }));

  return {
    generatedAt: nowIso(),
    stats: store.getStats(),
    overview: store.getOverview(),
    scanner: runtime.getScannerState(),
    workers,
    scanWindows: store.getScanWindowSummary(),
    queueBreakdown: store.getQueueBreakdown(),
    scannedRepositoryStatuses: store.getScannedRepositoryStatusCounts(),
    repoAuditRunSummary: store.getRepoAuditRunSummary(),
    auditSurfaceSummary: store.getAuditSurfaceSummary(),
    issueStageSummary: store.getIssueStageSummary(),
    readyToSubmitIssues,
    recentQueueEvents: store.listRecentQueueEvents(18),
    recentFailures: store.listRecentQueueErrors(12),
    recentLlmRuns: store.listRecentLlmRuns(12)
  };
}

export function renderOverviewPage(snapshot: ReturnType<typeof buildDashboardSnapshot>): string {
  return `<div class="toolbar">
      <div>
        <strong>Live Overview</strong>
        <div class="muted small">Auto-refreshing every 5 seconds. Use pause if you want a stable view while reading.</div>
      </div>
      <div class="controls">
        <span id="live-refresh-status" class="tag">live</span>
        <span id="live-refresh-time" class="muted small">Last update ${renderIsoDateTime(snapshot.generatedAt)}</span>
        <button id="toggle-live-refresh" class="secondary" type="button">Pause</button>
      </div>
    </div>
    <div id="live-overview-root">${renderOverviewContent(snapshot)}</div>
    ${renderOverviewRefreshScript()}`;
}

export function renderOverviewContent(snapshot: ReturnType<typeof buildDashboardSnapshot>): string {
  return [
    renderOverviewCards(snapshot),
    renderReadyToSubmit(snapshot.readyToSubmitIssues),
    `<div class="split">
      ${renderScannerControls(snapshot.scanner, snapshot.scanWindows)}
      ${renderQueueLaneSummary(snapshot.queueBreakdown)}
    </div>`,
    `<div class="split">
      ${renderWorkers(snapshot.workers)}
      ${renderScanSummary(snapshot)}
    </div>`,
    `<div class="split">
      ${renderRecentQueueEvents(snapshot.recentQueueEvents)}
      ${renderRecentFailures(snapshot.recentFailures)}
    </div>`,
    renderRecentLlmRuns(snapshot.recentLlmRuns)
  ].join("");
}

function renderOverviewCards(snapshot: ReturnType<typeof buildDashboardSnapshot>): string {
  const readyToSubmitCount = sumCounts(
    snapshot.issueStageSummary,
    (row) => row.stage === "submit_ready" && row.status === "open"
  );

  return `<div class="grid tight">
    <div class="card metric"><div class="muted">Scanned repositories</div><strong>${snapshot.overview.scannedRepositories}</strong><div class="muted small">${renderCountDeltaLabel(snapshot.scanWindows.counts, "processing", "scan windows processing")}</div></div>
    <div class="card metric"><div class="muted">Valid repositories</div><strong>${snapshot.overview.validRepositories}</strong><div class="muted small">${snapshot.scannedRepositoryStatuses.find((row) => row.status === "candidate_program")?.count ?? 0} candidate repos</div></div>
    <div class="card metric"><div class="muted">Repo checkouts</div><strong>${snapshot.overview.repositoryCheckouts}</strong><div class="muted small">${snapshot.overview.repoAuditRuns} audit runs</div></div>
    <div class="card metric"><div class="muted">Active surfaces</div><strong>${sumCounts(snapshot.auditSurfaceSummary, (row) => row.status === "pending" || row.status === "in_progress")}</strong><div class="muted small">${snapshot.overview.auditSurfaces} total surfaces</div></div>
    <div class="card metric"><div class="muted">Possible CVSS issues</div><strong>${snapshot.overview.possibleCvssIssues}</strong><div class="muted small">${sumCounts(snapshot.issueStageSummary, (row) => row.status === "open")} open issues</div></div>
    <div class="card metric"><div class="muted">Ready to Submit</div><strong>${readyToSubmitCount}</strong><div class="muted small">${snapshot.readyToSubmitIssues.length} shown below</div></div>
    <div class="card metric"><div class="muted">Active workers</div><strong>${countLiveWorkers(snapshot.workers)}</strong><div class="muted small">${snapshot.overview.activeWorkers} in DB active window</div></div>
    <div class="card metric"><div class="muted">Pending jobs</div><strong>${snapshot.stats.pendingJobs}</strong><div class="muted small">${sumCounts(snapshot.queueBreakdown, (row) => row.status === "leased")} leased right now</div></div>
    <div class="card metric"><div class="muted">Dead letter jobs</div><strong>${snapshot.stats.deadLetterJobs ?? 0}</strong><div class="muted small">${snapshot.stats.openAgentTasks} open agent tasks, ${snapshot.stats.waitingForAgentJobs} waiting jobs</div></div>
  </div>`;
}

function renderReadyToSubmit(
  entries: Array<{
    issue: ReturnType<AppStore["listReadyToSubmitIssues"]>[number];
    validRepository: ReturnType<AppStore["getValidRepository"]>;
  }>
): string {
  return `<div class="card">
    <h2>Ready to Submit</h2>
    ${
      entries.length === 0
        ? `<div class="muted">No submit-ready issues yet.</div>`
        : `<table>
      <thead><tr><th>Issue</th><th>Repository</th><th>Posture</th><th>Updated</th></tr></thead>
      <tbody>
        ${entries
          .map(
            ({ issue, validRepository }) => `<tr>
              <td>
                <strong>${htmlEscape(issue.title)}</strong>
                <div class="muted">issue ${issue.id}</div>
              </td>
              <td>${htmlEscape(validRepository?.fullName ?? `valid_repository:${issue.validRepositoryId}`)}</td>
              <td><span class="tag">${htmlEscape(issue.submissionPosture)}</span><div class="muted">${htmlEscape(issue.technicalStatus)}</div></td>
              <td>${renderIsoDateTime(issue.updatedAt)}</td>
            </tr>`
          )
          .join("")}
      </tbody>
    </table>`
    }
    <div class="muted small" style="margin-top: 10px;">See <a href="/issues">Possible CVSS Issues</a> for the full list.</div>
  </div>`;
}

function renderWorkers(workers: ReturnType<AppStore["listWorkers"]>): string {
  const liveWorkers = workers.filter((worker) => describeHeartbeatFreshness(worker.lastHeartbeatAt).label !== "stale");
  const summaryByType = Array.from(
    liveWorkers.reduce((acc, worker) => {
      acc.set(worker.workerType, (acc.get(worker.workerType) ?? 0) + 1);
      return acc;
    }, new Map<string, number>())
  )
    .sort((left, right) => left[0].localeCompare(right[0]))
    .map(([workerType, count]) => `<span class="tag">${htmlEscape(workerType)}: ${count}</span>`)
    .join("");

  const rows = workers
    .slice(0, 16)
    .map((worker) => {
      const freshness = describeHeartbeatFreshness(worker.lastHeartbeatAt);
      return `<tr>
              <td>${htmlEscape(worker.workerId)}</td>
              <td>${htmlEscape(worker.workerType)}</td>
              <td><span class="tag">${htmlEscape(freshness.label)}</span></td>
              <td>${worker.currentJobId ?? ""}</td>
              <td>${worker.capabilities.map((entry) => `<span class="tag">${htmlEscape(entry)}</span>`).join("")}</td>
              <td>${renderIsoDateTime(worker.lastHeartbeatAt)}<div class="muted">${htmlEscape(freshness.age)}</div></td>
            </tr>`;
    })
    .join("");

  return `<div class="card">
    <h2>Workers</h2>
    <div class="muted small" style="margin-bottom: 10px;">${summaryByType || "No live workers."}</div>
    <table>
      <thead><tr><th>Worker</th><th>Type</th><th>Heartbeat</th><th>Current Job</th><th>Capabilities</th><th>Last Heartbeat</th></tr></thead>
      <tbody>${rows}</tbody>
    </table>
  </div>`;
}

function renderScannerControls(
  scanner: ReturnType<RuntimeController["getScannerState"]>,
  scanWindows: ReturnType<AppStore["getScanWindowSummary"]>
): string {
  const statusLabel =
    scanner.status === "running" ? "running (dashboard managed)" : scanner.status === "external" ? "running (external)" : "stopped";

  return `<div class="card">
    <h2>Scanner</h2>
    <div class="grid tight">
      <div><div class="muted">Status</div><div><span class="tag">${htmlEscape(statusLabel)}</span></div></div>
      <div><div class="muted">Active PID(s)</div><div>${scanner.activePids.length > 0 ? scanner.activePids.join(", ") : "none"}</div></div>
      <div><div class="muted">Last Heartbeat</div><div>${scanner.lastHeartbeatAt ? renderIsoDateTime(scanner.lastHeartbeatAt) : "n/a"}</div></div>
      <div><div class="muted">GitHub Token</div><div>${scanner.hasGithubToken ? "loaded" : "missing"}</div></div>
      <div><div class="muted">Next Cursor</div><div class="mono">${scanWindows.nextBaseFrom ? renderIsoDateTime(scanWindows.nextBaseFrom) : "n/a"}</div></div>
      <div><div class="muted">Pending/Processing</div><div>${sumCounts(scanWindows.counts, (row) => row.status === "pending")} / ${sumCounts(scanWindows.counts, (row) => row.status === "processing")}</div></div>
    </div>
    <div class="muted small">Worker IDs: ${scanner.activeWorkerIds.length > 0 ? scanner.activeWorkerIds.map(htmlEscape).join(", ") : "none"}</div>
    <div class="muted small">Log file: <code>${htmlEscape(scanner.logPath)}</code></div>
    <div style="margin-top: 12px; display: flex; gap: 8px; flex-wrap: wrap;">
      <form class="inline" method="post" action="/runtime/scanner/start"><button ${scanner.status === "stopped" ? "" : "disabled"}>Start Scanner</button></form>
      <form class="inline" method="post" action="/runtime/scanner/stop"><button class="warn" ${scanner.status === "stopped" ? "disabled" : ""}>Stop Scanner</button></form>
    </div>
  </div>`;
}

function renderQueueLaneSummary(queueBreakdown: ReturnType<AppStore["getQueueBreakdown"]>): string {
  const lanes = Array.from(
    queueBreakdown.reduce((acc, row) => {
      const key = `${row.entityType}:${row.stage}`;
      const bucket = acc.get(key) ?? {
        entityType: row.entityType,
        stage: row.stage,
        counts: new Map<string, number>()
      };
      bucket.counts.set(row.status, row.count);
      acc.set(key, bucket);
      return acc;
    }, new Map<string, { entityType: string; stage: string; counts: Map<string, number> }>())
  ).sort((left, right) => compareStageDisplayOrder(left[1].stage, right[1].stage) || left[0].localeCompare(right[0]));

  return `<div class="card">
    <h2>Queue Lanes</h2>
    <table>
      <thead><tr><th>Lane</th><th>Pending</th><th>Leased</th><th>Waiting</th><th>Done</th><th>Failed</th><th>Dead</th><th>Rejected</th></tr></thead>
      <tbody>
        ${lanes
          .map(([, lane]) => `<tr>
            <td>${htmlEscape(lane.entityType)}<div class="muted">${htmlEscape(lane.stage)}</div></td>
            <td>${lane.counts.get("pending") ?? 0}</td>
            <td>${lane.counts.get("leased") ?? 0}</td>
            <td>${lane.counts.get("waiting_for_agent") ?? 0}</td>
            <td>${lane.counts.get("done") ?? 0}</td>
            <td>${lane.counts.get("failed") ?? 0}</td>
            <td>${lane.counts.get("dead_letter") ?? 0}</td>
            <td>${lane.counts.get("cancelled") ?? 0}</td>
          </tr>`)
          .join("")}
      </tbody>
    </table>
  </div>`;
}

function renderScanSummary(snapshot: ReturnType<typeof buildDashboardSnapshot>): string {
  return `<div class="stack">
    <div class="card">
      <h2>Repository Statuses</h2>
      <div>${snapshot.scannedRepositoryStatuses.map((row) => `<span class="tag">${htmlEscape(row.status)}: ${row.count}</span>`).join("")}</div>
    </div>
    <div class="card">
      <h2>Repo Audit Runs</h2>
      <div>${snapshot.repoAuditRunSummary.map((row) => `<span class="tag">${htmlEscape(row.runStatus)}: ${row.count}</span>`).join("")}</div>
    </div>
    <div class="card">
      <h2>Surface Statuses</h2>
      <div>${snapshot.auditSurfaceSummary.map((row) => `<span class="tag">${htmlEscape(row.status)}: ${row.count}</span>`).join("")}</div>
    </div>
    <div class="card">
      <h2>Issue Stages</h2>
      <div>${snapshot.issueStageSummary.map((row) => `<span class="tag">${htmlEscape(row.stage)}/${htmlEscape(row.status)}: ${row.count}</span>`).join("")}</div>
    </div>
    <div class="card">
      <h2>Scan Windows</h2>
      <div class="muted small" style="margin-bottom: 10px;">State updated ${snapshot.scanWindows.stateUpdatedAt ? renderIsoDateTime(snapshot.scanWindows.stateUpdatedAt) : "n/a"}</div>
      <div style="margin-bottom: 10px;">${snapshot.scanWindows.counts.map((row) => `<span class="tag">${htmlEscape(row.status)}: ${row.count}</span>`).join("")}</div>
      <table>
        <thead><tr><th>ID</th><th>Status</th><th>Window</th><th>Page</th><th>Depth</th><th>Total</th><th>Updated</th></tr></thead>
        <tbody>
          ${snapshot.scanWindows.activeWindows
            .map((window) => `<tr>
              <td>${window.id}</td>
              <td><span class="tag">${htmlEscape(window.status)}</span></td>
              <td class="mono">${renderIsoDateTime(window.windowFrom)}<div class="muted">to ${renderIsoDateTime(window.windowTo)}</div></td>
              <td>${window.page}</td>
              <td>${window.depth}</td>
              <td>${window.totalCount ?? ""}</td>
              <td>${renderIsoDateTime(window.updatedAt)}</td>
            </tr>`)
            .join("")}
        </tbody>
      </table>
    </div>
  </div>`;
}

function renderRecentQueueEvents(events: ReturnType<AppStore["listRecentQueueEvents"]>): string {
  return `<div class="card">
    <h2>Recent Queue Activity</h2>
    <table>
      <thead><tr><th>When</th><th>Action</th><th>Lane</th><th>Job</th><th>Worker</th><th>Detail</th></tr></thead>
      <tbody>
        ${events
          .map((event) => `<tr>
            <td>${renderIsoDateTime(event.createdAt)}</td>
            <td><span class="tag">${htmlEscape(formatQueueActionLabel(event.action))}</span></td>
            <td>${htmlEscape(event.entityType ?? "n/a")}<div class="muted">${htmlEscape(event.stage ?? "n/a")}</div></td>
            <td>${event.queueJobId}<div class="muted">${htmlEscape(event.jobType ?? "n/a")} / ${htmlEscape(formatQueueStatusLabel(event.jobStatus ?? "n/a"))}</div></td>
            <td>${htmlEscape(event.workerId ?? "")}</td>
            <td class="small">${htmlEscape(truncateForDisplay(event.detail ?? "", 200))}</td>
          </tr>`)
          .join("")}
      </tbody>
    </table>
  </div>`;
}

function renderRecentFailures(failures: ReturnType<AppStore["listRecentQueueErrors"]>): string {
  return `<div class="card">
    <h2>Recent Failures</h2>
    <table>
      <thead><tr><th>Updated</th><th>Lane</th><th>Status</th><th>Attempts</th><th>Error</th></tr></thead>
      <tbody>
        ${failures
          .map((failure) => `<tr>
            <td>${renderIsoDateTime(failure.updatedAt)}</td>
            <td>${htmlEscape(failure.entityType)}:${failure.entityId}<div class="muted">${htmlEscape(failure.stage)} / ${htmlEscape(failure.jobType)}</div></td>
            <td><span class="tag">${htmlEscape(formatQueueStatusLabel(failure.status))}</span><div class="muted">${htmlEscape(failure.workerId ?? "")}</div></td>
            <td>${failure.attemptCount}</td>
            <td class="small error mono">${htmlEscape(truncateForDisplay(failure.lastError, 400))}</td>
          </tr>`)
          .join("")}
      </tbody>
    </table>
  </div>`;
}

function renderRecentLlmRuns(runs: ReturnType<AppStore["listRecentLlmRuns"]>): string {
  return `<div class="card">
    <h2>Recent LLM Runs</h2>
    <table>
      <thead><tr><th>When</th><th>Provider</th><th>Model</th><th>Queue Job</th><th>Outcome</th><th>Details</th></tr></thead>
      <tbody>
        ${runs
          .map((run) => `<tr>
            <td>${renderIsoDateTime(run.createdAt)}</td>
            <td>${htmlEscape(run.provider)}<div class="muted">${htmlEscape(run.executorType)}</div></td>
            <td>${htmlEscape(run.model)}</td>
            <td>${run.queueJobId ?? ""}<div class="muted">issue ${run.issueId ?? "n/a"}</div></td>
            <td>${run.errorText ? `<span class="tag">error</span>` : `<span class="tag">ok</span>`}</td>
            <td class="small ${run.errorText ? "error mono" : ""}">${htmlEscape(
              truncateForDisplay(
                run.errorText ?? JSON.stringify(run.resultJson ?? {}).replaceAll(/"/g, ""),
                300
              )
            )}</td>
          </tr>`)
          .join("")}
      </tbody>
    </table>
  </div>`;
}

function renderScannedRepositories(repositories: ReturnType<AppStore["listScannedRepositories"]>): string {
  return `<table>
    <thead><tr><th>Repository</th><th>Status</th><th>Signals</th><th>Security File</th><th>Policy</th><th>Updated</th></tr></thead>
    <tbody>
      ${repositories
        .map(
          (repository) => `<tr>
            <td><a href="${htmlEscape(repository.htmlUrl)}">${htmlEscape(repository.fullName)}</a><div class="muted">${repository.stars} stars</div></td>
            <td><span class="tag">${htmlEscape(repository.status)}</span><div class="muted">${htmlEscape(repository.validationReason ?? "")}</div></td>
            <td>${repository.matchedKeywords.map((keyword) => `<span class="tag">${htmlEscape(keyword)}</span>`).join("")}</td>
            <td>${htmlEscape(repository.securityFilePath ?? "")}</td>
            <td>${repository.linkedPolicyUrl ? `<a href="${htmlEscape(repository.linkedPolicyUrl)}">linked policy</a>` : ""}</td>
            <td>${renderIsoDateTime(repository.updatedAt)}</td>
          </tr>`
        )
        .join("")}
    </tbody>
  </table>`;
}

function renderValidRepositories(repositories: ReturnType<AppStore["listValidRepositories"]>): string {
  return `<table>
    <thead><tr><th>Repository</th><th>Status</th><th>Program</th><th>Type</th><th>Rewards</th><th>Scope Summary</th></tr></thead>
    <tbody>
      ${repositories
        .map(
          (repository) => `<tr>
            <td>${htmlEscape(repository.fullName)}</td>
            <td><span class="tag">${htmlEscape(repository.repositoryStatus)}</span></td>
            <td><a href="${htmlEscape(repository.programUrl)}">${htmlEscape(truncateForDisplay(repository.programUrl, 60))}</a>${repository.reportingUrl && repository.reportingUrl !== repository.programUrl ? `<div class="muted small"><a href="${htmlEscape(repository.reportingUrl)}">report</a></div>` : ""}</td>
            <td>${htmlEscape(repository.programType)}</td>
            <td>${repository.rewards.map((reward) => `<span class="tag">${htmlEscape(reward)}</span>`).join("")}</td>
            <td class="small">${htmlEscape(truncateForDisplay(repository.scopeSummary ?? "", 120))}</td>
          </tr>`
        )
        .join("")}
    </tbody>
  </table>`;
}

function renderRepoAudits(
  checkouts: ReturnType<AppStore["listRepositoryCheckouts"]>,
  runs: ReturnType<AppStore["listRepoAuditRuns"]>,
  surfaces: ReturnType<AppStore["listAuditSurfaces"]>
): string {
  const checkoutByValidRepositoryId = new Map(checkouts.map((checkout) => [checkout.validRepositoryId, checkout]));
  const surfacesByRunId = surfaces.reduce((acc, surface) => {
    const bucket = acc.get(surface.repoAuditRunId) ?? [];
    bucket.push(surface);
    acc.set(surface.repoAuditRunId, bucket);
    return acc;
  }, new Map<number, ReturnType<AppStore["listAuditSurfaces"]>>());

  return `<table>
    <thead><tr><th>Run</th><th>Checkout</th><th>Classification</th><th>Posture</th><th>Surfaces</th><th>Updated</th></tr></thead>
    <tbody>
      ${runs
        .map((run) => {
          const checkout = checkoutByValidRepositoryId.get(run.validRepositoryId);
          const runSurfaces = surfacesByRunId.get(run.id) ?? [];
          return `<tr>
            <td>
              <strong>run ${run.id}</strong>
              <div class="muted">valid repo ${run.validRepositoryId}</div>
              <div><span class="tag">${htmlEscape(run.runStatus)}</span></div>
              ${run.blockedReason ? `<div class="small error">${htmlEscape(truncateForDisplay(run.blockedReason, 120))}</div>` : ""}
            </td>
            <td>
              ${checkout ? `<code>${htmlEscape(checkout.clonePath)}</code>` : "missing"}
              <div class="muted">${checkout ? htmlEscape(checkout.checkoutStatus) : ""}</div>
            </td>
            <td>${htmlEscape(run.repoClassification ?? "")}<div class="muted">${htmlEscape(run.technicalStatus ?? "")}</div>${run.threatModel ? `<div class="muted small">${htmlEscape(truncateForDisplay(run.threatModel, 120))}</div>` : ""}</td>
            <td><span class="tag">${htmlEscape(run.submissionPosture)}</span></td>
            <td>
              ${runSurfaces.map((surface) => `<span class="tag">${htmlEscape(surface.surfaceKey)}:${htmlEscape(surface.status)}</span>`).join("")}
            </td>
            <td>${renderIsoDateTime(run.updatedAt)}${run.completedAt ? `<div class="muted small">done ${renderIsoDateTime(run.completedAt)}</div>` : ""}</td>
          </tr>`;
        })
        .join("")}
    </tbody>
  </table>`;
}

function renderIssues(issues: ReturnType<AppStore["listIssues"]>): string {
  return `<table>
    <thead><tr><th>Issue</th><th>Stage</th><th>Progress</th><th>Confidence</th><th>CVSS</th><th>Actions</th></tr></thead>
    <tbody>
      ${issues
        .map(
          (issue) => `<tr>
            <td>
              <strong>${htmlEscape(issue.title)}</strong>
              <div class="muted small">${htmlEscape(truncateForDisplay(issue.summary, 120))}</div>
              ${issue.externalIssueId ? `<div class="muted small">External: <code>${htmlEscape(issue.externalIssueId)}</code></div>` : ""}
            </td>
            <td><span class="tag">${htmlEscape(issue.stage)}</span></td>
            <td>
              <span class="tag">${htmlEscape(issue.technicalStatus)}</span>
              <div class="muted small">${htmlEscape(issue.submissionPosture)}${issue.scopeConfidence !== "unknown" ? ` / scope: ${htmlEscape(issue.scopeConfidence)}` : ""}</div>
              <div class="small">${issue.primitiveConfirmed ? `<span class="tag success">primitive</span>` : ""}${issue.exploitReproduced ? `<span class="tag success">reproduced</span>` : ""}</div>
            </td>
            <td>${htmlEscape(issue.confidence)}</td>
            <td>${issue.cvssScore ?? ""} ${issue.cvssVector ? `<div class="muted"><code>${htmlEscape(issue.cvssVector)}</code></div>` : ""}</td>
            <td>
              <form class="inline" method="post" action="/issues/${issue.id}/approve"><button>Approve</button></form>
              <form class="inline" method="post" action="/issues/${issue.id}/reject">
                <input type="text" name="reason" value="Rejected from dashboard" />
                <button class="warn">Reject</button>
              </form>
            </td>
          </tr>`
        )
        .join("")}
    </tbody>
  </table>`;
}

export function renderQueue(jobs: ReturnType<AppStore["listQueueJobs"]>): string {
  const sortedJobs = [...jobs].sort((left, right) => {
    const stageOrder = compareStageDisplayOrder(left.stage, right.stage);
    if (stageOrder !== 0) {
      return stageOrder;
    }
    if (left.rootValidRepositoryId !== right.rootValidRepositoryId) {
      return (right.rootValidRepositoryId ?? -1) - (left.rootValidRepositoryId ?? -1);
    }
    if (left.updatedAt !== right.updatedAt) {
      return right.updatedAt.localeCompare(left.updatedAt);
    }
    return right.id - left.id;
  });

  return `<table>
    <thead><tr><th>ID</th><th>Job</th><th>Entity</th><th>Stage</th><th>Status</th><th>Priority</th><th>Attempts</th><th>Actions</th></tr></thead>
    <tbody>
      ${sortedJobs
        .map(
          (job) => `<tr>
            <td>${job.id}</td>
            <td>${htmlEscape(job.jobType)}</td>
            <td>${htmlEscape(job.entityType)}:${job.entityId}${job.rootValidRepositoryId !== null ? `<div class="muted">repo ${job.rootValidRepositoryId}</div>` : ""}</td>
            <td>${htmlEscape(job.stage)}</td>
            <td><span class="tag">${htmlEscape(formatQueueStatusLabel(job.status))}</span>${job.workerId && job.status === "leased" ? `<div class="muted small">${htmlEscape(job.workerId)}</div>` : ""}${job.lastError ? `<div class="muted small error">${htmlEscape(truncateForDisplay(job.lastError, 120))}</div>` : ""}</td>
            <td>${job.priority}</td>
            <td>${job.attemptCount}</td>
            <td>${renderQueueJobActions(job)}</td>
          </tr>`
        )
        .join("")}
    </tbody>
  </table>`;
}

function renderQueueJobActions(job: ReturnType<AppStore["listQueueJobs"]>[number]): string {
  if (job.status === "dead_letter") {
    return `<form class="inline" method="post" action="/queue-jobs/${job.id}/replay"><button>Replay</button></form>`;
  }
  if (job.status === "done" || job.status === "cancelled") {
    return `<span class="muted small">${htmlEscape(formatQueueStatusLabel(job.status))}</span>`;
  }
  const actions = [
    `<form class="inline" method="post" action="/queue-jobs/${job.id}/retry"><button>Retry</button></form>`,
    `<form class="inline" method="post" action="/queue-jobs/${job.id}/cancel"><button class="warn">Reject</button></form>`
  ];
  if (job.status === "pending" || job.status === "waiting_for_agent") {
    actions.push(
      `<form class="inline" method="post" action="/queue-jobs/${job.id}/reprioritize"><input type="number" name="priority" value="${job.priority}" /><button class="secondary">Set</button></form>`
    );
  }
  return actions.join("");
}

function renderAgentTasks(tasks: ReturnType<AppStore["listAgentTasks"]>): string {
  return `<table>
    <thead><tr><th>ID</th><th>Stage</th><th>Status</th><th>Issue</th><th>Claim</th><th>Timestamps</th><th>Prompt</th></tr></thead>
    <tbody>
      ${tasks
        .map(
          (task) => `<tr>
            <td>${task.id}<div class="muted small">job ${task.queueJobId}</div></td>
            <td>${htmlEscape(task.stage)}</td>
            <td><span class="tag">${htmlEscape(task.status)}</span></td>
            <td>${task.issueId ?? "—"}</td>
            <td>
              ${task.claimedBy ? `<div class="muted">${htmlEscape(task.claimedBy)}</div>` : ""}
              ${task.status === "pending" || task.status === "claimed" ? `<form class="inline" method="post" action="/agent-tasks/${task.id}/claim"><input type="text" name="claimedBy" value="web" /><button>Claim</button></form>` : ""}
            </td>
            <td class="small">
              <div class="muted">created ${renderIsoDateTime(task.createdAt)}</div>
              ${task.completedAt ? `<div class="muted">done ${renderIsoDateTime(task.completedAt)}</div>` : ""}
            </td>
            <td class="small mono">${htmlEscape(truncateForDisplay(task.promptText, 300))}</td>
          </tr>`
        )
        .join("")}
    </tbody>
  </table>`;
}

function compareStageDisplayOrder(left: string, right: string): number {
  const leftRank = DISPLAY_STAGE_RANK.get(left) ?? -1;
  const rightRank = DISPLAY_STAGE_RANK.get(right) ?? -1;
  return rightRank - leftRank;
}

function formatQueueStatusLabel(status: string): string {
  if (status === "cancelled") {
    return "rejected";
  }
  return status;
}

function formatQueueActionLabel(action: string): string {
  if (action === "cancel") {
    return "reject";
  }
  return action;
}

function renderOverviewRefreshScript(): string {
  return `<script>
    (() => {
      const root = document.getElementById("live-overview-root");
      const toggleButton = document.getElementById("toggle-live-refresh");
      const statusNode = document.getElementById("live-refresh-status");
      const timeNode = document.getElementById("live-refresh-time");
      if (!root || !toggleButton || !statusNode || !timeNode) {
        return;
      }

      let paused = false;
      let inflight = false;
      const localize = (rootNode) => {
        if (typeof window.__localizeDateTimes === "function") {
          window.__localizeDateTimes(rootNode);
        }
      };

      const updateStatus = (label, lastUpdateIso) => {
        statusNode.textContent = label;
        if (lastUpdateIso) {
          timeNode.innerHTML = "Last update <time data-iso=\\"" + lastUpdateIso + "\\" datetime=\\"" + lastUpdateIso + "\\">" + lastUpdateIso + "</time>";
          localize(timeNode);
        }
      };

      const refresh = async () => {
        if (paused || inflight) {
          return;
        }
        inflight = true;
        try {
          const response = await fetch("/overview-content", { headers: { "x-live-refresh": "1" } });
          if (!response.ok) {
            throw new Error("refresh_failed_" + response.status);
          }
          const html = await response.text();
          root.innerHTML = html;
          localize(root);
          root.classList.remove("pulse");
          void root.offsetWidth;
          root.classList.add("pulse");
          updateStatus("live", new Date().toISOString());
        } catch (error) {
          const lastUpdateIso = timeNode.querySelector("time[data-iso]")?.getAttribute("data-iso") ?? "";
          updateStatus("refresh error", lastUpdateIso);
        } finally {
          inflight = false;
        }
      };

      toggleButton.addEventListener("click", () => {
        paused = !paused;
        toggleButton.textContent = paused ? "Resume" : "Pause";
        const lastUpdateIso = timeNode.querySelector("time[data-iso]")?.getAttribute("data-iso") ?? "";
        updateStatus(paused ? "paused" : "live", lastUpdateIso);
      });

      localize(document);
      setInterval(refresh, 5000);
    })();
  </script>`;
}

function renderDateLocalizationScript(): string {
  return `<script>
    (() => {
      const formatter = new Intl.DateTimeFormat(undefined, {
        dateStyle: "medium",
        timeStyle: "medium"
      });

      window.__localizeDateTimes = (root = document) => {
        root.querySelectorAll("time[data-iso]").forEach((node) => {
          const iso = node.getAttribute("data-iso");
          if (!iso) {
            return;
          }
          const value = new Date(iso);
          if (Number.isNaN(value.getTime())) {
            return;
          }
          node.textContent = formatter.format(value);
          node.setAttribute("title", iso);
        });
      };

      window.__localizeDateTimes(document);
    })();
  </script>`;
}

function sendHtml(response: http.ServerResponse, html: string): void {
  response.statusCode = 200;
  response.setHeader("content-type", "text/html; charset=utf-8");
  response.end(html);
}

function sendJson(response: http.ServerResponse, value: unknown): void {
  response.statusCode = 200;
  response.setHeader("content-type", "application/json; charset=utf-8");
  response.end(JSON.stringify(value, null, 2));
}

function redirect(response: http.ServerResponse, location: string): void {
  response.statusCode = 303;
  response.setHeader("location", location);
  response.end();
}

async function readFormBody(request: http.IncomingMessage): Promise<URLSearchParams> {
  const chunks: Buffer[] = [];
  for await (const chunk of request) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return new URLSearchParams(Buffer.concat(chunks).toString("utf8"));
}

function describeHeartbeatFreshness(lastHeartbeatAt: string): { label: string; age: string } {
  const elapsedMs = Math.max(0, Date.now() - Date.parse(lastHeartbeatAt));
  if (elapsedMs <= 30_000) {
    return { label: "fresh", age: formatElapsed(elapsedMs) };
  }
  if (elapsedMs <= 5 * 60_000) {
    return { label: "recent", age: formatElapsed(elapsedMs) };
  }
  return { label: "stale", age: formatElapsed(elapsedMs) };
}

function formatElapsed(elapsedMs: number): string {
  const seconds = Math.max(1, Math.floor(elapsedMs / 1000));
  if (seconds < 60) {
    return `${seconds}s ago`;
  }

  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) {
    return `${minutes}m ago`;
  }

  const hours = Math.floor(minutes / 60);
  return `${hours}h ago`;
}

function truncateForDisplay(value: string, maxLength: number): string {
  if (value.length <= maxLength) {
    return value;
  }
  return `${value.slice(0, Math.max(0, maxLength - 3))}...`;
}

function sumCounts<T extends { count: number }>(rows: T[], predicate: (row: T) => boolean): number {
  return rows.reduce((sum, row) => sum + (predicate(row) ? row.count : 0), 0);
}

function countLiveWorkers(workers: ReturnType<AppStore["listWorkers"]>): number {
  return workers.filter((worker) => describeHeartbeatFreshness(worker.lastHeartbeatAt).label !== "stale").length;
}

function renderCountDeltaLabel(
  rows: Array<{ status: string; count: number }>,
  status: string,
  fallbackLabel: string
): string {
  const match = rows.find((row) => row.status === status);
  return match ? `${match.count} ${status}` : fallbackLabel;
}

function renderIsoDateTime(value: string): string {
  return `<time data-iso="${htmlEscape(value)}" datetime="${htmlEscape(value)}">${htmlEscape(value)}</time>`;
}
