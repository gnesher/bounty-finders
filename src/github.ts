import type {
  AppConfig,
  GitHubContentEntry,
  GitHubRepository,
  LinkedPolicyResult,
  SearchWindow,
  SearchWindowResult,
  SecurityFileResult
} from "./types.ts";
import { isSecurityFileName, selectLinkedPolicyResult, getSecurityDiscoveryDirectories } from "./policy.ts";
import { sleep } from "./utils.ts";

const SEARCH_PAGE_SIZE = 100;

interface GitHubSearchApiResult {
  total_count: number;
  incomplete_results: boolean;
  items: GitHubRepository[];
}

interface GitHubContentResponse {
  name?: string;
  path?: string;
  type?: "file" | "dir" | "symlink" | "submodule";
  content?: string;
  encoding?: string;
}

export class GitHubClient {
  config: AppConfig;
  headers: HeadersInit;

  constructor(config: AppConfig) {
    this.config = config;
    this.headers = {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${config.githubToken}`,
      "User-Agent": "new-bug-bounty/0.1",
      "X-GitHub-Api-Version": "2022-11-28"
    };
  }

  async searchRepositories(window: SearchWindow, page: number): Promise<SearchWindowResult> {
    const url = new URL("https://api.github.com/search/repositories");
    url.searchParams.set(
      "q",
      ["is:public", "archived:false", "mirror:false", `stars:>=${this.config.minStars}`, `pushed:${window.from}..${window.to}`].join(
        " "
      )
    );
    url.searchParams.set("sort", "updated");
    url.searchParams.set("order", "asc");
    url.searchParams.set("per_page", String(SEARCH_PAGE_SIZE));
    url.searchParams.set("page", String(page));

    const payload = await this.requestJson<GitHubSearchApiResult>(url.toString());
    return {
      items: payload.items,
      totalCount: payload.total_count,
      incompleteResults: payload.incomplete_results
    };
  }

  async fetchSecurityFile(fullName: string): Promise<SecurityFileResult | null> {
    const rootEntries = await this.listDirectoryContents(fullName);
    if (!rootEntries) {
      return null;
    }

    const direct = await this.findSecurityFile(fullName, rootEntries);
    if (direct) {
      return direct;
    }

    for (const directoryName of getSecurityDiscoveryDirectories()) {
      const entry = rootEntries.find((candidate) => candidate.type === "dir" && candidate.name.toLowerCase() === directoryName);
      if (!entry) {
        continue;
      }

      const nestedEntries = await this.listDirectoryContents(fullName, entry.path);
      const nested = nestedEntries ? await this.findSecurityFile(fullName, nestedEntries) : null;
      if (nested) {
        return nested;
      }
    }

    return null;
  }

  async fetchLinkedPolicy(url: string): Promise<LinkedPolicyResult | null> {
    const response = await this.requestText(url, false);
    if (!response) {
      return null;
    }

    const finalUrl = response.url || url;
    const hostname = safeHostname(finalUrl);
    if (!hostname) {
      return null;
    }

    return {
      url,
      finalUrl,
      domain: hostname,
      text: extractDocumentText(await response.text(), response.headers.get("content-type"))
    };
  }

  async fetchBestLinkedPolicy(securityText: string): Promise<LinkedPolicyResult | null> {
    const urls = securityText.match(/https?:\/\/[^\s)>"]+/g) ?? [];
    const candidates = Array.from(new Set(urls)).slice(0, 3);
    const results: LinkedPolicyResult[] = [];
    for (const candidate of candidates) {
      const result = await this.fetchLinkedPolicy(candidate);
      if (result) {
        results.push(result);
      }
    }
    return selectLinkedPolicyResult(results);
  }

  async listDirectoryContents(fullName: string, candidatePath = ""): Promise<GitHubContentEntry[] | null> {
    const response = await this.requestJson<GitHubContentEntry[] | GitHubContentEntry | null>(
      buildContentsUrl(fullName, candidatePath),
      true
    );

    return Array.isArray(response) ? response : null;
  }

  async findSecurityFile(fullName: string, entries: GitHubContentEntry[]): Promise<SecurityFileResult | null> {
    const candidate = entries.filter((entry) => entry.type === "file" && isSecurityFileName(entry.name)).sort(sortSecurityEntries)[0];
    if (!candidate) {
      return null;
    }

    const response = await this.requestJson<GitHubContentResponse | null>(buildContentsUrl(fullName, candidate.path), true);
    if (!response || response.type !== "file" || response.encoding !== "base64" || typeof response.content !== "string") {
      return null;
    }

    return {
      path: candidate.path,
      text: Buffer.from(response.content.replaceAll("\n", ""), "base64").toString("utf8")
    };
  }

  async requestJson<T>(url: string, allowNotFound = false): Promise<T> {
    const response = await this.request(url, allowNotFound);
    return (await response.json()) as T;
  }

  async requestText(url: string, authenticated = true): Promise<Response | null> {
    return this.request(url, true, authenticated);
  }

  async request(url: string, allowNotFound = false, authenticated = true): Promise<Response> {
    let attempt = 0;

    while (true) {
      const response = await fetch(url, {
        method: "GET",
        headers: authenticated ? this.headers : { "User-Agent": "new-bug-bounty/0.1" },
        redirect: "follow"
      }).catch(async (error) => {
        if (attempt >= this.config.maxRequestRetries) {
          throw error;
        }

        attempt += 1;
        await sleep(500 * attempt);
        return null;
      });

      if (!response) {
        continue;
      }

      if (response.ok) {
        maybeWaitForPrimaryRateLimit(response);
        return response;
      }

      if (allowNotFound && response.status === 404) {
        return new Response("null", { status: 200, headers: { "content-type": "application/json" } });
      }

      if ((response.status === 403 || response.status === 429) && attempt < this.config.maxRequestRetries) {
        attempt += 1;
        await maybeSleepForRateLimit(response);
        continue;
      }

      if (response.status >= 500 && response.status <= 599 && attempt < this.config.maxRequestRetries) {
        attempt += 1;
        await sleep(500 * attempt);
        continue;
      }

      throw new Error(`GitHub request failed: ${response.status} ${response.statusText} for ${url}`);
    }
  }
}

function buildContentsUrl(fullName: string, candidatePath: string): string {
  const url = new URL(`https://api.github.com/repos/${fullName}/contents/${candidatePath}`);
  return url.toString();
}

function sortSecurityEntries(left: GitHubContentEntry, right: GitHubContentEntry): number {
  return left.path.localeCompare(right.path);
}

function safeHostname(url: string): string | null {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return null;
  }
}

function extractDocumentText(bodyText: string, contentType: string | null): string {
  if (contentType?.includes("html")) {
    return bodyText
      .replace(/<script[\s\S]*?<\/script>/gi, " ")
      .replace(/<style[\s\S]*?<\/style>/gi, " ")
      .replace(/<[^>]+>/g, " ")
      .replace(/&nbsp;/gi, " ")
      .replace(/&amp;/gi, "&")
      .replace(/&lt;/gi, "<")
      .replace(/&gt;/gi, ">")
      .replace(/&#39;/gi, "'")
      .replace(/&quot;/gi, "\"")
      .replace(/\s+/g, " ")
      .trim();
  }

  return bodyText.replace(/\s+/g, " ").trim();
}

function maybeWaitForPrimaryRateLimit(response: Response): void {
  const remaining = Number.parseInt(response.headers.get("x-ratelimit-remaining") ?? "", 10);
  if (Number.isFinite(remaining) && remaining <= 1) {
    const resetEpoch = Number.parseInt(response.headers.get("x-ratelimit-reset") ?? "", 10);
    if (Number.isFinite(resetEpoch)) {
      const delayMs = Math.max(0, resetEpoch * 1000 - Date.now() + 500);
      if (delayMs > 0) {
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, delayMs);
      }
    }
  }
}

async function maybeSleepForRateLimit(response: Response): Promise<void> {
  const resetEpoch = Number.parseInt(response.headers.get("x-ratelimit-reset") ?? "", 10);
  if (Number.isFinite(resetEpoch)) {
    const delayMs = Math.max(500, resetEpoch * 1000 - Date.now() + 500);
    await sleep(delayMs);
    return;
  }

  await sleep(1_500);
}
