import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn } from "node:child_process";

import type {
  AppConfig,
  FindingReproPlanResult,
  InventorySignals,
  RepoInventorySummary,
  RepositoryCheckoutRecord,
  ValidRepositoryRecord
} from "./types.ts";
import { ensureDir, ensureParentDir, nowIso } from "./utils.ts";

const IGNORED_DIRECTORIES = new Set([
  ".git",
  ".hg",
  ".svn",
  ".audit-venv",
  ".mypy_cache",
  "node_modules",
  ".pytest_cache",
  ".ruff_cache",
  ".tox",
  ".venv",
  "__pycache__",
  "dist",
  "build",
  "coverage",
  ".next",
  ".nuxt",
  "security-audit-output",
  "vendor",
  "target",
  "venv"
]);

const EXAMPLE_FIXTURE_SEGMENT_PATTERN = /(^|\/)(__tests__|examples?|tests?|fixtures?|kats?|testdata)(\/|$)/i;
const EXAMPLE_FIXTURE_FUZZY_SEGMENT_PATTERN = /(^|\/)[^/]*(example|fixture|kat)[^/]*(\/|$)/i;
const TEST_SEGMENT_PATTERN = /(^|\/)(test(?:[-_.].+)?|.+[-_.]test(?:[-_.].+)?)(\/|$)/i;

const MANIFEST_FILE_NAMES = new Set([
  "package.json",
  "package-lock.json",
  "pnpm-lock.yaml",
  "yarn.lock",
  "requirements.txt",
  "pyproject.toml",
  "Pipfile",
  "go.mod",
  "go.sum",
  "Cargo.toml",
  "Cargo.lock",
  "Gemfile",
  "Gemfile.lock",
  "pom.xml",
  "build.gradle",
  "Dockerfile",
  "docker-compose.yml",
  "docker-compose.yaml",
  "compose.yml",
  "compose.yaml"
]);

const ALWAYS_BINARY_EXTENSIONS = new Set([
  ".7z",
  ".a",
  ".avi",
  ".bin",
  ".bmp",
  ".class",
  ".dll",
  ".dylib",
  ".ear",
  ".eot",
  ".exe",
  ".gif",
  ".gz",
  ".ico",
  ".jar",
  ".jpeg",
  ".jpg",
  ".mov",
  ".mp3",
  ".mp4",
  ".o",
  ".otf",
  ".pdf",
  ".png",
  ".pyc",
  ".so",
  ".tar",
  ".tgz",
  ".ttf",
  ".wav",
  ".webm",
  ".webp",
  ".woff",
  ".woff2",
  ".zip"
]);

const SECRET_CONTEXT_EXTENSIONS = new Set([
  ".asc",
  ".cer",
  ".crt",
  ".csr",
  ".der",
  ".jks",
  ".key",
  ".keystore",
  ".p12",
  ".pem",
  ".pfx"
]);

const PREFERRED_FALLBACK_SEGMENTS = new Set([
  "api",
  "app",
  "cmd",
  "client",
  "config",
  "configs",
  "contracts",
  "crates",
  "go",
  "internal",
  "lib",
  "package",
  "packages",
  "pkg",
  "proto",
  "rust",
  "scripts",
  "server",
  "src"
]);

const EXCLUDED_FALLBACK_SEGMENTS = new Set([
  "assets",
  "doc",
  "docs",
  "images",
  "img",
  "screenshots"
]);

const TEXT_CONTEXT_EXTENSIONS = new Set([
  ".c",
  ".cc",
  ".conf",
  ".cpp",
  ".cs",
  ".css",
  ".csv",
  ".env",
  ".gql",
  ".graphql",
  ".go",
  ".h",
  ".hpp",
  ".html",
  ".ini",
  ".java",
  ".js",
  ".json",
  ".jsx",
  ".kt",
  ".kts",
  ".md",
  ".mjs",
  ".php",
  ".properties",
  ".proto",
  ".py",
  ".rb",
  ".rs",
  ".sh",
  ".sol",
  ".sql",
  ".svg",
  ".tf",
  ".toml",
  ".ts",
  ".tsx",
  ".txt",
  ".xml",
  ".yaml",
  ".yml",
  ".zsh"
]);

export interface RuntimeCommandResult {
  command: string;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  startedAt: string;
  finishedAt: string;
}

export interface SurfaceContextChunk {
  chunkIndex: number;
  totalChunks: number;
  sourcePaths: string[];
  fileContexts: Array<{ path: string; excerpt: string }>;
  fallbackUsed: boolean;
}

export interface SubmissionReportValidationIssue {
  code:
    | "missing_report_path"
    | "source_path_mismatch"
    | "unknown_package_name"
    | "package_context_mismatch"
    | "severity_mismatch"
    | "missing_command_path";
  message: string;
}

export interface SubmissionReportValidationResult {
  hasWarnings: boolean;
  issues: SubmissionReportValidationIssue[];
  referencedPaths: string[];
  matchedSourcePaths: string[];
  referencedPackages: string[];
  expectedPackageNames: string[];
  severityLabel: string | null;
  checkedCommands: string[];
}

export class RuntimeExecutor {
  config: AppConfig;

  constructor(config: AppConfig) {
    this.config = config;
  }

  async ensureCheckout(validRepository: ValidRepositoryRecord): Promise<{
    clonePath: string;
    remoteUrl: string;
    defaultBranch: string | null;
    commitSha: string | null;
    checkoutStatus: RepositoryCheckoutRecord["checkoutStatus"];
    runtimeCapabilities: Record<string, unknown>;
    sourceType: RepositoryCheckoutRecord["sourceType"];
    lastFetchedAt: string | null;
    lastError: string | null;
  }> {
    const preferredLocalPath = derivePreferredLocalClonePath(validRepository);
    if (preferredLocalPath && fs.existsSync(preferredLocalPath) && fs.statSync(preferredLocalPath).isDirectory()) {
      const gitMetadata = await readGitMetadata(preferredLocalPath);
      return {
        clonePath: preferredLocalPath,
        remoteUrl: gitMetadata.remoteUrl ?? deriveRemoteUrl(validRepository),
        defaultBranch: gitMetadata.defaultBranch,
        commitSha: gitMetadata.commitSha,
        checkoutStatus: "ready",
        runtimeCapabilities: detectRuntimeCapabilities(preferredLocalPath),
        sourceType: "existing_local_path",
        lastFetchedAt: nowIso(),
        lastError: null
      };
    }

    const remoteUrl = deriveRemoteUrl(validRepository);
    const clonePath = path.join(this.config.checkoutRootDir, sanitizeRepositoryName(validRepository.fullName));
    ensureDir(this.config.checkoutRootDir);

    try {
      if (fs.existsSync(path.join(clonePath, ".git"))) {
        await runExec(["git", "-C", clonePath, "fetch", "--depth", "1", "origin"], this.config.runtimeCommandTimeoutMs);
      } else if (!fs.existsSync(clonePath)) {
        ensureParentDir(clonePath);
        await runExec(["git", "clone", "--depth", "1", remoteUrl, clonePath], this.config.runtimeCommandTimeoutMs);
      }

      const gitMetadata = await readGitMetadata(clonePath);
      return {
        clonePath,
        remoteUrl,
        defaultBranch: gitMetadata.defaultBranch,
        commitSha: gitMetadata.commitSha,
        checkoutStatus: "ready",
        runtimeCapabilities: detectRuntimeCapabilities(clonePath),
        sourceType: "managed_clone",
        lastFetchedAt: nowIso(),
        lastError: null
      };
    } catch (error) {
      return {
        clonePath,
        remoteUrl,
        defaultBranch: null,
        commitSha: null,
        checkoutStatus: "error",
        runtimeCapabilities: {},
        sourceType: "managed_clone",
        lastFetchedAt: null,
        lastError: error instanceof Error ? error.message : String(error)
      };
    }
  }

  async runReproCommands(checkoutPath: string, commands: string[], artifactDir: string): Promise<RuntimeCommandResult[]> {
    ensureDir(artifactDir);
    const results: RuntimeCommandResult[] = [];
    for (let index = 0; index < commands.length; index += 1) {
      const command = commands[index]!;
      const result = await runShellCommand(command, checkoutPath, this.config.runtimeCommandTimeoutMs);
      results.push(result);
      const artifactPath = path.join(artifactDir, `runtime-command-${index + 1}.log`);
      fs.writeFileSync(
        artifactPath,
        [`$ ${command}`, "", result.stdout, result.stderr ? `\n[stderr]\n${result.stderr}` : ""].join("\n"),
        "utf8"
      );
      if (result.exitCode !== 0) {
        break;
      }
    }
    return results;
  }
}

export function derivePreferredLocalClonePath(validRepository: ValidRepositoryRecord): string | null {
  const metadata = validRepository.rawMetadata;
  const candidates = [
    readNestedString(metadata, ["auditTrackerRepository", "row", "local_clone_path"]),
    readNestedString(metadata, ["sourceReviewProject", "row", "local_clone_path"]),
    readNestedString(metadata, ["auditTrackerRepository", "localClonePath"]),
    readNestedString(metadata, ["local_clone_path"]),
    readNestedString(metadata, ["localClonePath"])
  ];

  for (const candidate of candidates) {
    if (candidate && path.isAbsolute(candidate)) {
      return candidate;
    }
  }
  return null;
}

export function deriveRemoteUrl(validRepository: ValidRepositoryRecord): string {
  const sourceRepositoryUrl = readNestedString(validRepository.rawMetadata, ["sourceRepositoryUrl"]);
  const scannedUrl = sourceRepositoryUrl ?? `https://github.com/${validRepository.fullName}`;
  return scannedUrl.endsWith(".git") ? scannedUrl : `${scannedUrl}.git`;
}

export function buildArtifactRoot(config: AppConfig, validRepository: ValidRepositoryRecord): string {
  return path.join(config.auditArtifactRootDir, sanitizeRepositoryName(validRepository.fullName));
}

function buildPrioritySampleFiles(allFiles: string[], buckets: string[][], maxSample: number): string[] {
  const prioritySet = new Set<string>();
  for (const bucket of buckets) {
    for (const filePath of bucket) {
      prioritySet.add(filePath);
    }
  }
  const priority = allFiles.filter((f) => prioritySet.has(f));
  const rest = allFiles.filter((f) => !prioritySet.has(f));
  const result: string[] = [];
  for (const f of priority) {
    if (result.length >= maxSample) break;
    result.push(f);
  }
  for (const f of rest) {
    if (result.length >= maxSample) break;
    result.push(f);
  }
  return result;
}

export function collectRepoInventory(checkoutPath: string, maxFiles = 2000): RepoInventorySummary {
  const topLevelEntries = listDirectoryEntries(checkoutPath);
  const workspacePackages = detectWorkspaceRoots(checkoutPath);
  const files = walkMonorepoFiles(checkoutPath, maxFiles);
  const manifestFiles = files.filter((filePath) => MANIFEST_FILE_NAMES.has(path.basename(filePath)));
  const languages = detectLanguages(files);
  const frameworks = detectFrameworks(checkoutPath, files);
  const runtimeHints = detectRuntimeHints(checkoutPath, files);

  const bucketSize = 48;

  const authPaths = sortImplementationFirst(files.filter((filePath) =>
    /(auth|oauth|saml|session|cookie|login|jwt|permission|rbac|acl|apikey|password|credential|2fa|mfa|token[^i])/i.test(filePath)
  )).slice(0, bucketSize);

  const routePaths = sortImplementationFirst(files.filter((filePath) =>
    /(route|router|controller|api|handler|endpoint|middleware|interceptor|filter|guard|view|resolver)/i.test(filePath)
  )).slice(0, bucketSize);

  const adminPaths = sortImplementationFirst(files.filter((filePath) =>
    /(admin|debug|internal|test|staging|sandbox|manage|backoffice|console|dashboard)/i.test(filePath)
  )).slice(0, bucketSize);

  const riskyPaths = sortImplementationFirst(files.filter((filePath) =>
    /(upload|archive|zip|tar|extract|decompress|template|eval|exec|secret|credential|deserializ|unserializ|pickle|marshal|yaml\.load|render)/i.test(filePath)
  )).slice(0, bucketSize);

  const serverPaths = sortImplementationFirst(files.filter((filePath) =>
    /(server|socket|listener|daemon|rpc|grpc|zmq|zeromq|websocket|http[^s]|tcp|udp|proxy|gateway|broker|acceptor|dispatch|servlet)/i.test(filePath)
  )).slice(0, bucketSize);

  const cryptoPaths = sortImplementationFirst(files.filter((filePath) =>
    /(crypt|cipher|encrypt|decrypt|sign|verif|hash|hmac|key[^w]|cert|tls|ssl|pem|x509|pkcs|aes|rsa|ecdsa|bls|dkg|wallet|vault|seal|enclave|sgx|kms|keystore)/i.test(filePath)
  )).slice(0, bucketSize);

  const execPaths = sortImplementationFirst(files.filter((filePath) =>
    /(exec|system|spawn|popen|subprocess|process|command|shell|worker|task|job|cron|schedule|pipeline|runner|invoke)/i.test(filePath)
  )).slice(0, bucketSize);

  const dbPaths = sortImplementationFirst(files.filter((filePath) =>
    /(database|\.db|sql|query|model|schema|migration|store|storage|redis|mongo|level|cache|persist|repositor|dao|orm|sequelize|prisma|knex|typeorm)/i.test(filePath)
  )).slice(0, bucketSize);

  const contractPaths = sortImplementationFirst(files.filter((filePath) =>
    /\.(sol|vy|move|ink|cairo)$/i.test(filePath)
  )).slice(0, bucketSize);

  const exampleFixturePaths = files.filter((filePath) => isExampleFixturePath(filePath)).slice(0, bucketSize);

  const contentCategories = scanFilesForHighSignalContent(checkoutPath, files, bucketSize);
  mergeIntoBucket(authPaths, contentCategories.authHits, bucketSize);
  mergeIntoBucket(cryptoPaths, contentCategories.cryptoHits, bucketSize);
  mergeIntoBucket(execPaths, contentCategories.execHits, bucketSize);
  mergeIntoBucket(serverPaths, contentCategories.serverHits, bucketSize);
  sortImplementationFirst(authPaths);
  sortImplementationFirst(cryptoPaths);
  sortImplementationFirst(execPaths);
  sortImplementationFirst(serverPaths);

  return {
    topLevelEntries,
    manifestFiles: manifestFiles.slice(0, 32),
    languages,
    frameworks,
    runtimeHints,
    authPaths,
    routePaths,
    adminPaths,
    riskyPaths,
    serverPaths,
    cryptoPaths,
    execPaths,
    dbPaths,
    contractPaths,
    exampleFixturePaths,
    fileCount: files.length,
    sampleFiles: buildPrioritySampleFiles(files, [
      authPaths, routePaths, serverPaths, cryptoPaths, execPaths,
      dbPaths, riskyPaths, adminPaths, contractPaths
    ], 48),
    workspacePackages
  };
}

/** Derive compact signals for prompts and surface priority boosting (no extra filesystem walks). */
export function collectInventorySignals(summary: RepoInventorySummary): InventorySignals {
  const manifestBasenames = summary.manifestFiles.map((f) => path.basename(f).toLowerCase());
  const lockfilePresent = manifestBasenames.some(
    (b) =>
      ["package-lock.json", "pnpm-lock.yaml", "yarn.lock", "go.sum", "cargo.lock", "gemfile.lock", "poetry.lock"].includes(b) ||
      b.endsWith(".lock")
  );
  const dockerfilePresent = manifestBasenames.some((b) => b === "dockerfile" || b.startsWith("dockerfile"));

  const hints: string[] = [];
  if (summary.authPaths.length >= 8) hints.push("auth-heavy");
  if (summary.cryptoPaths.length >= 6) hints.push("crypto-heavy");
  if (summary.serverPaths.length >= 8) hints.push("server-heavy");
  if (summary.execPaths.length >= 6) hints.push("exec-heavy");
  if (summary.routePaths.length >= 8) hints.push("route-heavy");

  return {
    manifestFileCount: summary.manifestFiles.length,
    lockfilePresent,
    dockerfilePresent,
    priorityHints: hints
  };
}

function scanFilesForHighSignalContent(
  checkoutPath: string,
  files: string[],
  maxPerCategory: number
): { authHits: string[]; cryptoHits: string[]; execHits: string[]; serverHits: string[] } {
  const authHits: string[] = [];
  const cryptoHits: string[] = [];
  const execHits: string[] = [];
  const serverHits: string[] = [];
  const maxScan = Math.min(files.length, 500);

  const authContentPattern = /skipAuth|@Public|@AllowAnonymous|@NoAuth|permitAll|anonymous.*access|bypass.*auth/i;
  const cryptoContentPattern = /createCipheriv|createDecipheriv|crypto\.(create|get)|jwt\.sign|jwt\.verify|createHmac|pbkdf2|scrypt/i;
  const execContentPattern = /\beval\s*\(|\bexec\s*\(|\bspawn\s*\(|\bchild_process\b|\.execFile\s*\(|new\s+Function\s*\(/i;
  const serverContentPattern = /ssrf|allowlist|blocklist|denylist|\.listen\s*\(|createServer\s*\(/i;

  for (let i = 0; i < maxScan; i++) {
    const filePath = files[i]!;
    if (!isCodeFile(filePath)) continue;

    const absolutePath = path.resolve(checkoutPath, filePath);
    const head = readFileHead(absolutePath, 4096);
    if (!head) continue;

    if (authHits.length < maxPerCategory && authContentPattern.test(head)) authHits.push(filePath);
    if (cryptoHits.length < maxPerCategory && cryptoContentPattern.test(head)) cryptoHits.push(filePath);
    if (execHits.length < maxPerCategory && execContentPattern.test(head)) execHits.push(filePath);
    if (serverHits.length < maxPerCategory && serverContentPattern.test(head)) serverHits.push(filePath);
  }

  return { authHits, cryptoHits, execHits, serverHits };
}

function readFileHead(filePath: string, maxBytes: number): string | null {
  try {
    const fd = fs.openSync(filePath, "r");
    try {
      const buffer = Buffer.alloc(maxBytes);
      const bytesRead = fs.readSync(fd, buffer, 0, maxBytes, 0);
      return buffer.subarray(0, bytesRead).toString("utf8");
    } finally {
      fs.closeSync(fd);
    }
  } catch {
    return null;
  }
}

function mergeIntoBucket(bucket: string[], additions: string[], maxSize: number): void {
  const existing = new Set(bucket);
  for (const entry of additions) {
    if (bucket.length >= maxSize) break;
    if (!existing.has(entry)) {
      existing.add(entry);
      bucket.push(entry);
    }
  }
}

function normalizeWalkLimit(maxFiles: number): number {
  if (!Number.isFinite(maxFiles) || maxFiles < 1) {
    return Number.MAX_SAFE_INTEGER;
  }
  return Math.max(1, Math.floor(maxFiles));
}

export function selectSurfaceFileContexts(
  checkoutPath: string,
  scopePaths: string[],
  surfaceKey: string,
  maxFiles = 10,
  maxWalkFiles = 2000,
  maxExcerptChars = 2400
): Array<{ path: string; excerpt: string }> {
  const allFiles = walkMonorepoFiles(checkoutPath, maxWalkFiles);
  const normalizedScopes = scopePaths
    .map((entry) => normalizeScopePattern(entry))
    .filter((entry) => entry.length > 0 && !isIgnoredRepoPath(entry));

  const selected = new Set<string>();
  let foundScopedCandidates = false;
  const deferredDataFiles: string[] = [];
  for (const scopePath of normalizedScopes) {
    const candidates = resolveScopeCandidates(checkoutPath, allFiles, scopePath);
    if (candidates.length > 0) {
      foundScopedCandidates = true;
    }

    for (const candidate of candidates) {
      if (!isLikelyTextContextPath(candidate)) {
        continue;
      }
      if (isCodeFile(candidate)) {
        selected.add(candidate);
      } else {
        deferredDataFiles.push(candidate);
      }
      if (selected.size >= maxFiles) {
        break;
      }
    }
    if (selected.size >= maxFiles) {
      break;
    }
  }
  for (const dataFile of deferredDataFiles) {
    if (selected.size >= maxFiles) break;
    selected.add(dataFile);
  }

  const halfCapacity = Math.ceil(maxFiles / 2);
  if (selected.size < halfCapacity && selected.size > 0) {
    const parentDirs = new Set<string>();
    for (const filePath of selected) {
      parentDirs.add(path.dirname(filePath));
    }
    for (const dir of parentDirs) {
      if (selected.size >= maxFiles) break;
      for (const candidate of allFiles) {
        if (selected.size >= maxFiles) break;
        if (selected.has(candidate)) continue;
        if (path.dirname(candidate) === dir && isCodeFile(candidate) && !candidate.endsWith(".d.ts")) {
          selected.add(candidate);
        }
      }
    }
  }

  if (selected.size < halfCapacity) {
    const keywords = surfaceKey
      .split(/[^a-z0-9]+/i)
      .map((entry) => entry.trim().toLowerCase())
      .filter((entry) => entry.length >= 3);
    for (const candidate of allFiles) {
      if (!isPreferredSurfaceFallbackPath(candidate)) {
        continue;
      }
      if (selected.has(candidate)) continue;
      const lower = candidate.toLowerCase();
      if (keywords.some((keyword) => lower.includes(keyword))) {
        selected.add(candidate);
      }
      if (selected.size >= maxFiles) {
        break;
      }
    }
  }

  const contexts: Array<{ path: string; excerpt: string }> = [];
  for (const relativePath of Array.from(selected).slice(0, maxFiles)) {
    const absolutePath = path.resolve(checkoutPath, relativePath);
    const excerpt = readFileExcerpt(absolutePath, maxExcerptChars);
    if (!excerpt) {
      continue;
    }
    contexts.push({
      path: relativePath,
      excerpt
    });
  }

  return contexts;
}

export function buildSurfaceContextChunks(
  checkoutPath: string,
  scopePaths: string[],
  surfaceKey: string,
  options: {
    maxFilesPerChunk?: number;
    maxWalkFiles?: number;
    maxExcerptCharsPerFile?: number;
    maxCombinedExcerptChars?: number;
  } = {}
): SurfaceContextChunk[] {
  const maxFilesPerChunk = Math.max(1, options.maxFilesPerChunk ?? 12);
  const maxCombinedExcerptChars = Math.max(1, options.maxCombinedExcerptChars ?? 24_000);
  const maxExcerptCharsPerFile = Math.min(
    Math.max(256, options.maxExcerptCharsPerFile ?? 2_400),
    maxCombinedExcerptChars
  );
  const allFiles = walkMonorepoFiles(checkoutPath, options.maxWalkFiles ?? Number.POSITIVE_INFINITY);
  const selected = selectSurfaceSourcePaths(checkoutPath, allFiles, scopePaths, surfaceKey, maxFilesPerChunk);
  const contexts = selected.sourcePaths
    .map((relativePath) => ({
      path: relativePath,
      excerpt: readFileExcerpt(path.resolve(checkoutPath, relativePath), maxExcerptCharsPerFile)
    }))
    .filter((entry) => entry.excerpt.length > 0);

  const chunks: SurfaceContextChunk[] = [];
  let currentChunk: Array<{ path: string; excerpt: string }> = [];
  let currentChars = 0;

  for (const entry of contexts) {
    const wouldOverflow =
      currentChunk.length >= maxFilesPerChunk ||
      (currentChunk.length > 0 && currentChars + entry.excerpt.length > maxCombinedExcerptChars);
    if (wouldOverflow) {
      chunks.push({
        chunkIndex: chunks.length + 1,
        totalChunks: 0,
        sourcePaths: currentChunk.map((item) => item.path),
        fileContexts: currentChunk,
        fallbackUsed: selected.fallbackUsed
      });
      currentChunk = [];
      currentChars = 0;
    }

    currentChunk.push(entry);
    currentChars += entry.excerpt.length;
  }

  if (currentChunk.length > 0) {
    chunks.push({
      chunkIndex: chunks.length + 1,
      totalChunks: 0,
      sourcePaths: currentChunk.map((item) => item.path),
      fileContexts: currentChunk,
      fallbackUsed: selected.fallbackUsed
    });
  }

  for (const chunk of chunks) {
    chunk.totalChunks = chunks.length;
  }

  return chunks;
}

function selectSurfaceSourcePaths(
  checkoutPath: string,
  allFiles: string[],
  scopePaths: string[],
  surfaceKey: string,
  fallbackLimit: number
): { sourcePaths: string[]; fallbackUsed: boolean } {
  const normalizedScopes = scopePaths
    .map((entry) => normalizeScopePattern(entry))
    .filter((entry) => entry.length > 0 && !isIgnoredRepoPath(entry));
  const codeFiles: string[] = [];
  const dataFiles: string[] = [];
  const seen = new Set<string>();

  for (const scopePath of normalizedScopes) {
    const candidates = resolveScopeCandidates(checkoutPath, allFiles, scopePath)
      .filter((candidate) => !isIgnoredRepoPath(candidate))
      .sort((left, right) => left.localeCompare(right));

    for (const candidate of candidates) {
      if (!isLikelyTextContextPath(candidate) || seen.has(candidate)) {
        continue;
      }
      seen.add(candidate);
      if (isCodeFile(candidate) && !candidate.endsWith(".d.ts")) {
        codeFiles.push(candidate);
      } else {
        dataFiles.push(candidate);
      }
    }
  }

  const sourcePaths = [...codeFiles, ...dataFiles];
  if (sourcePaths.length > 0) {
    return {
      sourcePaths,
      fallbackUsed: false
    };
  }

  const fallbackFiles = collectSurfaceFallbackPaths(allFiles, surfaceKey, fallbackLimit);
  return {
    sourcePaths: fallbackFiles,
    fallbackUsed: fallbackFiles.length > 0
  };
}

function collectSurfaceFallbackPaths(allFiles: string[], surfaceKey: string, limit: number): string[] {
  const selected = new Set<string>();
  const keywords = surfaceKey
    .split(/[^a-z0-9]+/i)
    .map((entry) => entry.trim().toLowerCase())
    .filter((entry) => entry.length >= 3);

  for (const candidate of allFiles) {
    if (!isPreferredSurfaceFallbackPath(candidate) || selected.has(candidate)) {
      continue;
    }
    const lower = candidate.toLowerCase();
    if (keywords.some((keyword) => lower.includes(keyword))) {
      selected.add(candidate);
    }
    if (selected.size >= limit) {
      break;
    }
  }

  return Array.from(selected);
}

function detectRuntimeCapabilities(checkoutPath: string): Record<string, unknown> {
  const topLevelEntries = listDirectoryEntries(checkoutPath);
  const packageJsonPath = path.join(checkoutPath, "package.json");
  const dockerFiles = ["Dockerfile", "docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"].filter((fileName) =>
    fs.existsSync(path.join(checkoutPath, fileName))
  );
  const packageScripts =
    fs.existsSync(packageJsonPath) && fs.statSync(packageJsonPath).isFile()
      ? parsePackageJsonScripts(packageJsonPath)
      : {};

  return {
    topLevelEntries,
    hasDockerFiles: dockerFiles.length > 0,
    dockerFiles,
    hasPackageJson: fs.existsSync(packageJsonPath),
    packageScripts,
    hasGoMod: fs.existsSync(path.join(checkoutPath, "go.mod")),
    hasCargoToml: fs.existsSync(path.join(checkoutPath, "Cargo.toml")),
    hasPyproject: fs.existsSync(path.join(checkoutPath, "pyproject.toml")) || fs.existsSync(path.join(checkoutPath, "requirements.txt")),
    hasGemfile: fs.existsSync(path.join(checkoutPath, "Gemfile")),
    hostPlatform: os.platform()
  };
}

async function readGitMetadata(checkoutPath: string): Promise<{
  remoteUrl: string | null;
  defaultBranch: string | null;
  commitSha: string | null;
}> {
  if (!fs.existsSync(path.join(checkoutPath, ".git"))) {
    return {
      remoteUrl: null,
      defaultBranch: null,
      commitSha: null
    };
  }

  const [remoteUrl, defaultBranch, commitSha] = await Promise.all([
    safeGitValue(checkoutPath, ["config", "--get", "remote.origin.url"]),
    safeGitValue(checkoutPath, ["symbolic-ref", "--short", "refs/remotes/origin/HEAD"]),
    safeGitValue(checkoutPath, ["rev-parse", "HEAD"])
  ]);

  return {
    remoteUrl,
    defaultBranch: defaultBranch?.replace(/^origin\//, "") ?? null,
    commitSha
  };
}

async function safeGitValue(checkoutPath: string, args: string[]): Promise<string | null> {
  try {
    const result = await runExec(["git", "-C", checkoutPath, ...args], 30_000);
    if (result.exitCode !== 0) {
      return null;
    }
    const value = result.stdout.trim();
    return value || null;
  } catch {
    return null;
  }
}

async function runExec(command: string[], timeoutMs: number): Promise<RuntimeCommandResult> {
  const [bin, ...args] = command;
  const startedAt = nowIso();
  return await new Promise((resolve, reject) => {
    const child = spawn(bin!, args, {
      stdio: ["ignore", "pipe", "pipe"]
    });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let timedOut = false;
    const timeout = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
    }, timeoutMs);

    child.stdout.on("data", (chunk) => stdout.push(Buffer.from(chunk)));
    child.stderr.on("data", (chunk) => stderr.push(Buffer.from(chunk)));
    child.on("error", (error) => {
      clearTimeout(timeout);
      reject(error);
    });
    child.on("close", (exitCode) => {
      clearTimeout(timeout);
      resolve({
        command: command.join(" "),
        exitCode,
        stdout: Buffer.concat(stdout).toString("utf8"),
        stderr: Buffer.concat(stderr).toString("utf8"),
        timedOut,
        startedAt,
        finishedAt: nowIso()
      });
    });
  });
}

async function runShellCommand(command: string, cwd: string, timeoutMs: number): Promise<RuntimeCommandResult> {
  const startedAt = nowIso();
  return await new Promise((resolve, reject) => {
    const child = spawn("/bin/zsh", ["-lc", command], {
      cwd,
      env: {
        ...process.env,
        HOME: fs.mkdtempSync(path.join(os.tmpdir(), "new-bug-bounty-home-"))
      },
      stdio: ["ignore", "pipe", "pipe"]
    });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    let timedOut = false;
    const timeout = setTimeout(() => {
      timedOut = true;
      child.kill("SIGTERM");
    }, timeoutMs);

    child.stdout.on("data", (chunk) => stdout.push(Buffer.from(chunk)));
    child.stderr.on("data", (chunk) => stderr.push(Buffer.from(chunk)));
    child.on("error", (error) => {
      clearTimeout(timeout);
      reject(error);
    });
    child.on("close", (exitCode) => {
      clearTimeout(timeout);
      resolve({
        command,
        exitCode,
        stdout: Buffer.concat(stdout).toString("utf8"),
        stderr: Buffer.concat(stderr).toString("utf8"),
        timedOut,
        startedAt,
        finishedAt: nowIso()
      });
    });
  });
}

function listDirectoryEntries(rootPath: string): string[] {
  if (!fs.existsSync(rootPath)) {
    return [];
  }
  return fs
    .readdirSync(rootPath, { withFileTypes: true })
    .filter((entry) => !entry.isDirectory() || !isIgnoredDirectoryName(entry.name))
    .map((entry) => entry.name)
    .sort((left, right) => left.localeCompare(right))
    .slice(0, 64);
}

function walkRepositoryFiles(rootPath: string, maxFiles: number): string[] {
  const limit = normalizeWalkLimit(maxFiles);
  const files: string[] = [];
  const queue = [rootPath];

  while (queue.length > 0 && files.length < limit) {
    const current = queue.shift()!;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }

    for (const entry of entries) {
      const absolutePath = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!isIgnoredDirectoryName(entry.name)) {
          queue.push(absolutePath);
        }
        continue;
      }
      if (entry.isFile()) {
        const relativePath = normalizeRepoRelativePath(path.relative(rootPath, absolutePath));
        if (!relativePath || isIgnoredRepoPath(relativePath)) {
          continue;
        }
        files.push(relativePath);
        if (files.length >= limit) {
          break;
        }
      }
    }
  }

  return files.sort((left, right) => left.localeCompare(right));
}

function detectWorkspaceRoots(checkoutPath: string): string[] {
  const roots: string[] = [];

  const pnpmWorkspacePath = path.join(checkoutPath, "pnpm-workspace.yaml");
  if (fs.existsSync(pnpmWorkspacePath)) {
    const content = safeReadUtf8(pnpmWorkspacePath);
    if (content) {
      for (const match of content.matchAll(/^\s*-\s*['"]?([^'"#\n]+?)['"]?\s*$/gm)) {
        const pattern = match[1]!.trim().replace(/\/+$/, "");
        if (!pattern || pattern.startsWith("!")) continue;
        expandWorkspaceGlob(checkoutPath, pattern, roots);
      }
    }
  }

  if (roots.length === 0) {
    const rootPackageJsonPath = path.join(checkoutPath, "package.json");
    if (fs.existsSync(rootPackageJsonPath)) {
      const packageJson = parseJsonFile(rootPackageJsonPath);
      const workspaces = Array.isArray(packageJson.workspaces)
        ? packageJson.workspaces
        : Array.isArray((packageJson.workspaces as Record<string, unknown>)?.packages)
          ? (packageJson.workspaces as Record<string, unknown>).packages
          : null;
      if (Array.isArray(workspaces)) {
        for (const entry of workspaces) {
          if (typeof entry !== "string") continue;
          const pattern = entry.trim().replace(/\/+$/, "");
          if (!pattern || pattern.startsWith("!")) continue;
          expandWorkspaceGlob(checkoutPath, pattern, roots);
        }
      }
    }
  }

  if (roots.length === 0) {
    const lernaPath = path.join(checkoutPath, "lerna.json");
    if (fs.existsSync(lernaPath)) {
      const lernaJson = parseJsonFile(lernaPath);
      const packages = Array.isArray(lernaJson.packages) ? lernaJson.packages : null;
      if (packages) {
        for (const entry of packages) {
          if (typeof entry !== "string") continue;
          const pattern = entry.trim().replace(/\/+$/, "");
          if (!pattern || pattern.startsWith("!")) continue;
          expandWorkspaceGlob(checkoutPath, pattern, roots);
        }
      }
    }
  }

  if (roots.length === 0) {
    const cargoTomlPath = path.join(checkoutPath, "Cargo.toml");
    if (fs.existsSync(cargoTomlPath)) {
      const content = safeReadUtf8(cargoTomlPath);
      if (content) {
        const membersMatch = content.match(/\[workspace\][\s\S]*?members\s*=\s*\[([\s\S]*?)\]/);
        if (membersMatch?.[1]) {
          for (const match of membersMatch[1].matchAll(/['"]([^'"]+)['"]/g)) {
            const pattern = match[1]!.trim().replace(/\/+$/, "");
            if (!pattern) continue;
            expandWorkspaceGlob(checkoutPath, pattern, roots);
          }
        }
      }
    }
  }

  if (roots.length === 0) {
    const goWorkPath = path.join(checkoutPath, "go.work");
    if (fs.existsSync(goWorkPath)) {
      const content = safeReadUtf8(goWorkPath);
      if (content) {
        for (const match of content.matchAll(/^\s*use\s+(\S+)/gm)) {
          const dir = match[1]!.replace(/\/+$/, "");
          if (dir && fs.existsSync(path.join(checkoutPath, dir)) && fs.statSync(path.join(checkoutPath, dir)).isDirectory()) {
            roots.push(dir);
          }
        }
      }
    }
  }

  return [...new Set(roots)].sort((a, b) => a.localeCompare(b));
}

function expandWorkspaceGlob(checkoutPath: string, pattern: string, roots: string[]): void {
  if (pattern.includes("*") || pattern.includes("?")) {
    const parentDir = pattern.split("*")[0]!.replace(/\/+$/, "") || ".";
    const parentAbsolute = path.join(checkoutPath, parentDir);
    if (fs.existsSync(parentAbsolute) && fs.statSync(parentAbsolute).isDirectory()) {
      try {
        for (const entry of fs.readdirSync(parentAbsolute, { withFileTypes: true })) {
          if (entry.isDirectory() && !isIgnoredDirectoryName(entry.name)) {
            roots.push(normalizeRepoRelativePath(path.join(parentDir, entry.name)));
          }
        }
      } catch { /* skip unreadable */ }
    }
    return;
  }

  const absolute = path.join(checkoutPath, pattern);
  if (fs.existsSync(absolute) && fs.statSync(absolute).isDirectory()) {
    roots.push(normalizeRepoRelativePath(pattern));
  }
}

function walkMonorepoFiles(checkoutPath: string, maxFiles: number): string[] {
  const limit = normalizeWalkLimit(maxFiles);
  if (limit === Number.MAX_SAFE_INTEGER) {
    return walkRepositoryFiles(checkoutPath, limit);
  }

  const workspaceRoots = detectWorkspaceRoots(checkoutPath);
  if (workspaceRoots.length <= 1) {
    return walkRepositoryFiles(checkoutPath, limit);
  }

  const minPerPackage = 30;
  const rootBudget = Math.min(100, Math.floor(limit * 0.05));
  const packageBudget = limit - rootBudget;
  const perPackage = Math.max(minPerPackage, Math.floor(packageBudget / workspaceRoots.length));

  const seen = new Set<string>();
  const files: string[] = [];

  for (const root of workspaceRoots) {
    const packagePath = path.join(checkoutPath, root);
    if (!fs.existsSync(packagePath) || !fs.statSync(packagePath).isDirectory()) continue;
    const packageFiles = walkRepositoryFiles(packagePath, perPackage);
    for (const f of packageFiles) {
      const relativeToRoot = normalizeRepoRelativePath(path.join(root, f));
      if (!seen.has(relativeToRoot)) {
        seen.add(relativeToRoot);
        files.push(relativeToRoot);
      }
    }
  }

  const rootFiles = walkRepositoryFiles(checkoutPath, rootBudget + files.length);
  for (const f of rootFiles) {
    if (!seen.has(f) && files.length < limit) {
      seen.add(f);
      files.push(f);
    }
  }

  return files.slice(0, limit).sort((a, b) => a.localeCompare(b));
}

function normalizeRepoRelativePath(entryPath: string): string {
  return entryPath.replaceAll("\\", "/").replace(/^\.\//, "").replace(/^\/+/, "");
}

function normalizeScopePattern(entryPath: string): string {
  return normalizeRepoRelativePath(entryPath)
    .replace(/#L\d+(?::\d+)?$/i, "")
    .replace(/:(\d+)(?::\d+)?$/i, "")
    .trim();
}

function splitRepoPathSegments(entryPath: string): string[] {
  const normalized = normalizeRepoRelativePath(entryPath);
  return normalized ? normalized.split("/").filter(Boolean) : [];
}

function isIgnoredDirectoryName(entryName: string): boolean {
  return IGNORED_DIRECTORIES.has(entryName);
}

function isIgnoredRepoPath(entryPath: string): boolean {
  return splitRepoPathSegments(entryPath).some((segment) => isIgnoredDirectoryName(segment));
}

function isExampleFixturePath(entryPath: string): boolean {
  const normalized = normalizeRepoRelativePath(entryPath).toLowerCase();
  return (
    EXAMPLE_FIXTURE_SEGMENT_PATTERN.test(normalized) ||
    EXAMPLE_FIXTURE_FUZZY_SEGMENT_PATTERN.test(normalized) ||
    TEST_SEGMENT_PATTERN.test(normalized)
  );
}

function resolveScopeCandidates(checkoutPath: string, allFiles: string[], scopePath: string): string[] {
  const absolutePath = path.resolve(checkoutPath, scopePath);
  const relativePath = normalizeRepoRelativePath(path.relative(checkoutPath, absolutePath));
  if (relativePath && isIgnoredRepoPath(relativePath)) {
    return [];
  }

  if (fs.existsSync(absolutePath)) {
    const stats = fs.statSync(absolutePath);
    if (stats.isFile()) {
      return [scopePath];
    }
    if (stats.isDirectory()) {
      return allFiles.filter((candidate) => candidate.startsWith(`${scopePath}/`));
    }
  }

  if (hasGlobPattern(scopePath)) {
    const matcher = compileScopePattern(scopePath);
    return allFiles.filter((candidate) => matcher.test(candidate));
  }

  return allFiles.filter((candidate) => candidate === scopePath || candidate.startsWith(`${scopePath}/`));
}

function hasGlobPattern(entryPath: string): boolean {
  return /[*?[\]]/.test(entryPath);
}

function compileScopePattern(scopePath: string): RegExp {
  const escaped = scopePath.replace(/[.+^${}()|\\]/g, "\\$&");
  return new RegExp(`^${escaped.replace(/\*/g, ".*").replace(/\?/g, "[^/]")}$`);
}

export function isCodeFile(filePath: string): boolean {
  return /\.(sol|vy|move|ink|cairo|rs|go|c|cpp|cc|cxx|h|hpp|py|ts|tsx|js|jsx|java|rb|swift|kt|cs|php|pl|sh|bash|lua|zig|nim|ex|exs|erl|hrl|hs)$/i.test(filePath);
}

function sortImplementationFirst(paths: string[]): string[] {
  return paths.sort((a, b) => {
    const aImpl = isCodeFile(a) && !a.endsWith(".d.ts");
    const bImpl = isCodeFile(b) && !b.endsWith(".d.ts");
    if (aImpl && !bImpl) return -1;
    if (!aImpl && bImpl) return 1;
    return a.localeCompare(b);
  });
}

function isLikelyTextContextPath(entryPath: string): boolean {
  const normalized = normalizeRepoRelativePath(entryPath).toLowerCase();
  if (!normalized) {
    return false;
  }

  const extension = path.extname(normalized);
  if (ALWAYS_BINARY_EXTENSIONS.has(extension)) {
    return false;
  }

  if (extension) {
    return TEXT_CONTEXT_EXTENSIONS.has(extension) || !ALWAYS_BINARY_EXTENSIONS.has(extension);
  }

  const baseName = path.basename(normalized);
  return MANIFEST_FILE_NAMES.has(baseName) || /^[a-z0-9_.-]+$/i.test(baseName);
}

function isPreferredSurfaceFallbackPath(entryPath: string): boolean {
  const normalized = normalizeRepoRelativePath(entryPath).toLowerCase();
  if (!isLikelyTextContextPath(normalized)) {
    return false;
  }

  const segments = splitRepoPathSegments(normalized);
  if (segments.some((segment) => EXCLUDED_FALLBACK_SEGMENTS.has(segment))) {
    return false;
  }

  if (MANIFEST_FILE_NAMES.has(path.basename(normalized))) {
    return true;
  }

  return segments.some((segment) => PREFERRED_FALLBACK_SEGMENTS.has(segment));
}

function readFileExcerpt(filePath: string, maxChars: number): string {
  try {
    const contentsBuffer = fs.readFileSync(filePath);
    const redactedSummary = summarizeSensitiveExcerpt(filePath, contentsBuffer);
    if (redactedSummary) {
      return redactedSummary;
    }
    if (looksBinary(contentsBuffer)) {
      return "";
    }
    const contents = contentsBuffer.toString("utf8");
    return contents.length > maxChars ? `${contents.slice(0, maxChars - 1)}…` : contents;
  } catch {
    return "";
  }
}

function looksBinary(contents: Buffer): boolean {
  const sample = contents.subarray(0, Math.min(contents.length, 4096));
  if (sample.length === 0) {
    return false;
  }
  if (sample.includes(0)) {
    return true;
  }

  let suspiciousByteCount = 0;
  for (const byte of sample) {
    const isPrintableAscii = byte >= 32 && byte <= 126;
    const isAllowedControl = byte === 9 || byte === 10 || byte === 13;
    const isLikelyUtf8Continuation = byte >= 128;
    if (!isPrintableAscii && !isAllowedControl && !isLikelyUtf8Continuation) {
      suspiciousByteCount += 1;
    }
  }

  return suspiciousByteCount > Math.max(8, Math.floor(sample.length * 0.1));
}

function summarizeSensitiveExcerpt(filePath: string, contents: Buffer): string | null {
  const extension = path.extname(filePath).toLowerCase();
  const text = contents.subarray(0, Math.min(contents.length, 16_384)).toString("utf8");

  if (/-----BEGIN OPENSSH PRIVATE KEY-----/i.test(text)) {
    return "[REDACTED secret material: OpenSSH private key]";
  }
  if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/i.test(text)) {
    return "[REDACTED secret material: PEM private key]";
  }
  if (/-----BEGIN CERTIFICATE-----/i.test(text)) {
    return "[REDACTED secret material: certificate]";
  }
  if (/-----BEGIN [A-Z0-9 ]+-----/i.test(text) && SECRET_CONTEXT_EXTENSIONS.has(extension)) {
    return "[REDACTED secret material: encoded key or certificate]";
  }
  if (SECRET_CONTEXT_EXTENSIONS.has(extension)) {
    return "[REDACTED secret material]";
  }
  if (looksLikeEncodedBlob(text)) {
    return "[REDACTED blob-like content]";
  }
  return null;
}

function looksLikeEncodedBlob(value: string): boolean {
  if (!value.trim()) {
    return false;
  }
  if (/(?:^|\n)[A-Za-z0-9+/=]{512,}(?:\n|$)/.test(value)) {
    return true;
  }
  if (/(?:^|\n)[a-f0-9]{512,}(?:\n|$)/i.test(value)) {
    return true;
  }
  return false;
}

function detectLanguages(files: string[]): string[] {
  const detected = new Set<string>();
  for (const filePath of files) {
    const lower = filePath.toLowerCase();
    if (lower.endsWith(".ts") || lower.endsWith(".tsx") || lower.endsWith("package.json")) {
      detected.add("typescript");
    }
    if (lower.endsWith(".js") || lower.endsWith(".jsx")) {
      detected.add("javascript");
    }
    if (lower.endsWith(".py") || lower.endsWith("requirements.txt") || lower.endsWith("pyproject.toml")) {
      detected.add("python");
    }
    if (lower.endsWith(".go") || lower.endsWith("go.mod")) {
      detected.add("go");
    }
    if (lower.endsWith(".rs") || lower.endsWith("cargo.toml")) {
      detected.add("rust");
    }
    if (lower.endsWith(".rb") || lower.endsWith("gemfile")) {
      detected.add("ruby");
    }
    if (lower.endsWith(".java") || lower.endsWith("pom.xml") || lower.endsWith("build.gradle")) {
      detected.add("java");
    }
    if (lower.endsWith(".sol")) {
      detected.add("solidity");
    }
    if (lower.endsWith(".cpp") || lower.endsWith(".cc") || lower.endsWith(".cxx") || lower.endsWith(".hpp")) {
      detected.add("cpp");
    }
    if (lower.endsWith(".c") || lower.endsWith(".h")) {
      detected.add("c");
    }
    if (lower.endsWith("cmakelists.txt") || lower.endsWith("makefile") || lower.endsWith("makefile.am")) {
      detected.add("c"); // build systems strongly suggest C/C++
    }
    if (lower.endsWith(".cs") || lower.endsWith(".csproj")) {
      detected.add("csharp");
    }
    if (lower.endsWith(".php") || lower.endsWith("composer.json")) {
      detected.add("php");
    }
    if (lower.endsWith(".kt") || lower.endsWith(".kts")) {
      detected.add("kotlin");
    }
    if (lower.endsWith(".swift")) {
      detected.add("swift");
    }
    if (lower.endsWith(".scala") || lower.endsWith(".sbt")) {
      detected.add("scala");
    }
    if (lower.endsWith(".ex") || lower.endsWith(".exs") || lower.endsWith("mix.exs")) {
      detected.add("elixir");
    }
    if (lower.endsWith(".vy")) {
      detected.add("vyper");
    }
    if (lower.endsWith(".cairo")) {
      detected.add("cairo");
    }
    if (lower.endsWith(".move")) {
      detected.add("move");
    }
  }
  return Array.from(detected).sort((left, right) => left.localeCompare(right));
}

function detectFrameworks(checkoutPath: string, files: string[]): string[] {
  const frameworks = new Set<string>();
  const packageJsonPath = path.join(checkoutPath, "package.json");
  if (fs.existsSync(packageJsonPath)) {
    const packageJson = parseJsonFile(packageJsonPath);
    const dependencies = {
      ...(packageJson.dependencies ?? {}),
      ...(packageJson.devDependencies ?? {})
    } as Record<string, unknown>;
    if ("next" in dependencies) {
      frameworks.add("nextjs");
    }
    if ("nuxt" in dependencies || "nuxt3" in dependencies) {
      frameworks.add("nuxt");
    }
    if ("express" in dependencies) {
      frameworks.add("express");
    }
    if ("koa" in dependencies) {
      frameworks.add("koa");
    }
    if ("react" in dependencies) {
      frameworks.add("react");
    }
  }

  if (files.some((filePath) => filePath.endsWith("manage.py"))) {
    frameworks.add("django");
  }
  if (files.some((filePath) => /flask/i.test(filePath))) {
    frameworks.add("flask");
  }
  if (files.some((filePath) => /spring/i.test(filePath))) {
    frameworks.add("spring");
  }
  if (files.some((filePath) => filePath.endsWith(".sol"))) {
    frameworks.add("smart-contracts");
  }

  return Array.from(frameworks).sort((left, right) => left.localeCompare(right));
}

function detectRuntimeHints(checkoutPath: string, files: string[]): string[] {
  const hints = new Set<string>();
  const packageScripts = parsePackageJsonScripts(path.join(checkoutPath, "package.json"));
  if (Object.keys(packageScripts).length > 0) {
    hints.add("package-scripts");
  }
  if (files.some((filePath) => filePath.toLowerCase().includes("docker"))) {
    hints.add("docker");
  }
  if (files.some((filePath) => /test|spec/i.test(filePath))) {
    hints.add("tests");
  }
  if (files.some((filePath) => /migrations?|schema/i.test(filePath))) {
    hints.add("database");
  }
  return Array.from(hints).sort((left, right) => left.localeCompare(right));
}

function parsePackageJsonScripts(filePath: string): Record<string, string> {
  if (!fs.existsSync(filePath)) {
    return {};
  }
  const packageJson = parseJsonFile(filePath);
  if (!packageJson.scripts || typeof packageJson.scripts !== "object") {
    return {};
  }

  const scripts: Record<string, string> = {};
  for (const [key, value] of Object.entries(packageJson.scripts as Record<string, unknown>)) {
    if (typeof value === "string" && value.trim()) {
      scripts[key] = value;
    }
  }
  return scripts;
}

function parseJsonFile(filePath: string): Record<string, unknown> {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8")) as Record<string, unknown>;
  } catch {
    return {};
  }
}

function sanitizeRepositoryName(fullName: string): string {
  return fullName.replaceAll("/", "__").replaceAll(/[^a-zA-Z0-9._-]+/g, "-");
}

function readNestedString(value: Record<string, unknown>, pathParts: string[]): string | null {
  let current: unknown = value;
  for (const part of pathParts) {
    if (!current || typeof current !== "object" || !(part in current)) {
      return null;
    }
    current = (current as Record<string, unknown>)[part];
  }

  return typeof current === "string" && current.trim() ? current.trim() : null;
}

export function validateSubmissionReport(input: {
  checkoutPath: string;
  reportMarkdown: string;
  cvssScore: number | null;
  sourcePaths?: string[];
  reproPlan?: FindingReproPlanResult | null;
}): SubmissionReportValidationResult {
  const referencedPaths = extractReportPathReferences(input.reportMarkdown);
  const normalizedSourcePaths = Array.from(
    new Set((input.sourcePaths ?? []).map((entry) => normalizePathReference(entry)).filter(Boolean))
  );
  const issues: SubmissionReportValidationIssue[] = [];
  const matchedSourcePaths = referencedPaths.filter((entry) => normalizedSourcePaths.includes(entry));
  const packageDescriptors = collectPackageDescriptors(input.checkoutPath);
  const referencedPackages = extractReportPackageNames(input.reportMarkdown);
  const expectedPackageNames = deriveExpectedPackageNames(packageDescriptors, normalizedSourcePaths);
  const severityLabel = extractSeverityLabel(input.reportMarkdown);
  const reportCommands = extractReportCommands(input.reportMarkdown);
  const checkedCommands = Array.from(
    new Set([...(input.reproPlan?.suggestedCommands ?? []), ...reportCommands].map((entry) => entry.trim()).filter(Boolean))
  );

  for (const referencedPath of referencedPaths) {
    if (!doesRepoPathExist(input.checkoutPath, referencedPath)) {
      issues.push({
        code: "missing_report_path",
        message: `Report references missing repository path: ${referencedPath}`
      });
    }
  }

  if (referencedPaths.length > 0 && normalizedSourcePaths.length > 0 && matchedSourcePaths.length === 0) {
    issues.push({
      code: "source_path_mismatch",
      message: `Report paths do not mention known source paths: ${normalizedSourcePaths.join(", ")}`
    });
  }

  const knownPackageNames = new Set(packageDescriptors.map((entry) => entry.name));
  for (const packageName of referencedPackages) {
    if (!knownPackageNames.has(packageName)) {
      issues.push({
        code: "unknown_package_name",
        message: `Report references unknown package/module name: ${packageName}`
      });
    }
  }

  if (
    referencedPackages.length > 0 &&
    expectedPackageNames.length > 0 &&
    !referencedPackages.some((entry) => expectedPackageNames.includes(entry))
  ) {
    issues.push({
      code: "package_context_mismatch",
      message: `Report package/module names do not match the source context: expected one of ${expectedPackageNames.join(", ")}`
    });
  }

  if (severityLabel && typeof input.cvssScore === "number" && !isSeverityLabelCompatible(severityLabel, input.cvssScore)) {
    issues.push({
      code: "severity_mismatch",
      message: `Report severity ${severityLabel} does not match CVSS ${input.cvssScore.toFixed(1)}`
    });
  }

  const seenCommandPathWarnings = new Set<string>();
  for (const command of checkedCommands) {
    for (const referencedPath of extractCommandPathReferences(command)) {
      const warningKey = `${command}::${referencedPath}`;
      if (seenCommandPathWarnings.has(warningKey)) {
        continue;
      }
      seenCommandPathWarnings.add(warningKey);

      if (!doesRepoPathExist(input.checkoutPath, referencedPath)) {
        issues.push({
          code: "missing_command_path",
          message: `Command references missing repository path: ${referencedPath} in \`${command}\``
        });
      }
    }
  }

  return {
    hasWarnings: issues.length > 0,
    issues,
    referencedPaths,
    matchedSourcePaths,
    referencedPackages,
    expectedPackageNames,
    severityLabel,
    checkedCommands
  };
}

interface PackageDescriptor {
  name: string;
  manifestPath: string;
  directory: string;
}

function collectPackageDescriptors(checkoutPath: string): PackageDescriptor[] {
  const descriptors = new Map<string, PackageDescriptor>();
  const manifestFiles = walkRepositoryFiles(checkoutPath, 2000).filter((entry) =>
    ["package.json", "Cargo.toml", "pyproject.toml", "go.mod"].includes(path.basename(entry))
  );

  for (const manifestPath of manifestFiles) {
    const absolutePath = path.join(checkoutPath, manifestPath);
    const packageName = readPackageNameFromManifest(absolutePath, manifestPath);
    if (!packageName) {
      continue;
    }

    const key = `${manifestPath}::${packageName}`;
    descriptors.set(key, {
      name: packageName,
      manifestPath,
      directory: path.dirname(manifestPath) === "." ? "" : normalizeRepoRelativePath(path.dirname(manifestPath))
    });
  }

  return Array.from(descriptors.values()).sort((left, right) => left.manifestPath.localeCompare(right.manifestPath));
}

function readPackageNameFromManifest(absolutePath: string, manifestPath: string): string | null {
  const baseName = path.basename(manifestPath);
  if (baseName === "package.json") {
    const value = parseJsonFile(absolutePath).name;
    return typeof value === "string" && value.trim() ? value.trim() : null;
  }

  const contents = safeReadUtf8(absolutePath);
  if (!contents) {
    return null;
  }

  if (baseName === "Cargo.toml" || baseName === "pyproject.toml") {
    const match = contents.match(/^\s*name\s*=\s*["']([^"']+)["']/m);
    return match?.[1]?.trim() || null;
  }

  if (baseName === "go.mod") {
    const match = contents.match(/^\s*module\s+(\S+)/m);
    return match?.[1]?.trim() || null;
  }

  return null;
}

function extractReportPathReferences(markdown: string): string[] {
  const references = new Set<string>();
  const pattern =
    /(?:^|[\s`(])((?:[A-Za-z0-9._-]+\/)+[A-Za-z0-9._-]+(?:\.[A-Za-z0-9._-]+)?(?:#L\d+(?::\d+)?|:\d+(?::\d+)?)?|package\.json|Cargo\.toml|pyproject\.toml|go\.mod|requirements\.txt|Dockerfile|docker-compose\.ya?ml|compose\.ya?ml)(?=$|[\s`),.:])/gm;

  for (const match of markdown.matchAll(pattern)) {
    const candidate = normalizePathReference(match[1] ?? "");
    if (!candidate || !isLikelyRepoRelativePath(candidate)) {
      continue;
    }
    references.add(candidate);
  }

  return Array.from(references).sort((left, right) => left.localeCompare(right));
}

function extractReportPackageNames(markdown: string): string[] {
  const packageNames = new Set<string>();
  const patterns = [
    /(?:^|\n)(?:[-*]\s*)?(?:Package|Module|Workspace|Crate|Library|Project)\s*:\s*`?([@A-Za-z0-9._/-]+)`?/gim,
    /\b(?:package|module|workspace|crate|library|project)\s+`([@A-Za-z0-9._/-]+)`/gi
  ];

  for (const pattern of patterns) {
    for (const match of markdown.matchAll(pattern)) {
      const packageName = normalizePackageName(match[1] ?? "");
      if (packageName) {
        packageNames.add(packageName);
      }
    }
  }

  return Array.from(packageNames).sort((left, right) => left.localeCompare(right));
}

function deriveExpectedPackageNames(descriptors: PackageDescriptor[], sourcePaths: string[]): string[] {
  const expected = new Set<string>();

  for (const sourcePath of sourcePaths) {
    const matchingDescriptors = descriptors
      .filter((entry) => !entry.directory || sourcePath === entry.directory || sourcePath.startsWith(`${entry.directory}/`))
      .sort((left, right) => right.directory.length - left.directory.length);

    if (matchingDescriptors[0]) {
      expected.add(matchingDescriptors[0].name);
    }
  }

  return Array.from(expected).sort((left, right) => left.localeCompare(right));
}

function extractSeverityLabel(markdown: string): string | null {
  const labeledMatch = markdown.match(/(?:^|\n)(?:[-*]\s*)?Severity\s*:\s*(Low|Medium|High|Critical)\b/i);
  if (labeledMatch?.[1]) {
    return labeledMatch[1].toLowerCase();
  }

  const headingMatch = markdown.match(/(?:^|\n)#+\s*(Low|Medium|High|Critical)\b/i);
  if (headingMatch?.[1]) {
    return headingMatch[1].toLowerCase();
  }

  return null;
}

function isSeverityLabelCompatible(label: string, cvssScore: number): boolean {
  if (label === "low") {
    return cvssScore >= 0 && cvssScore <= 3.9;
  }
  if (label === "medium") {
    return cvssScore >= 4.0 && cvssScore <= 6.9;
  }
  if (label === "high") {
    return cvssScore >= 7.0 && cvssScore <= 8.9;
  }
  if (label === "critical") {
    return cvssScore >= 9.0 && cvssScore <= 10.0;
  }
  return true;
}

function extractReportCommands(markdown: string): string[] {
  return markdown
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => /^(?:\$ ?)?(?:cd|cat|node|python|python3|ruby|bash|sh)\b/.test(line))
    .map((line) => line.replace(/^\$\s*/, ""))
    .filter(Boolean);
}

function extractCommandPathReferences(command: string): string[] {
  const references = new Set<string>();
  const patterns = [
    /\bcd\s+(['"]?)([^"'`\s|;&]+)\1/g,
    /\bcat\s+(['"]?)([^"'`\s|;&]+)\1/g,
    /\b(?:node|python|python3|ruby|bash|sh)\s+(['"]?)([^"'`\s|;&-][^"'`\s|;&]*)\1/g,
    /--(?:manifest-path|file|path)\s*[= ]\s*(['"]?)([^"'`\s|;&]+)\1/g
  ];

  for (const pattern of patterns) {
    for (const match of command.matchAll(pattern)) {
      const candidate = normalizePathReference(match[2] ?? "");
      if (!candidate || !isLikelyRepoRelativePath(candidate)) {
        continue;
      }
      references.add(candidate);
    }
  }

  return Array.from(references).sort((left, right) => left.localeCompare(right));
}

function doesRepoPathExist(checkoutPath: string, entryPath: string): boolean {
  const normalized = normalizePathReference(entryPath);
  if (!normalized) {
    return false;
  }

  const absolutePath = path.resolve(checkoutPath, normalized);
  const checkoutRoot = path.resolve(checkoutPath);
  if (absolutePath !== checkoutRoot && !absolutePath.startsWith(`${checkoutRoot}${path.sep}`)) {
    return false;
  }
  return fs.existsSync(absolutePath);
}

function normalizePathReference(entry: string): string {
  return normalizeRepoRelativePath(entry)
    .replace(/[`"'(),]+$/g, "")
    .replace(/^[`"'(]+/g, "")
    .replace(/#L\d+(?::\d+)?$/i, "")
    .replace(/:(\d+)(?::\d+)?$/i, "")
    .trim();
}

function isLikelyRepoRelativePath(entry: string): boolean {
  if (!entry || entry.startsWith("../") || entry.startsWith("/") || entry.includes("://") || /^cvss:/i.test(entry)) {
    return false;
  }

  if (MANIFEST_FILE_NAMES.has(path.basename(entry))) {
    return true;
  }

  return entry.includes("/") || /\.[A-Za-z0-9]{1,8}$/i.test(entry);
}

function normalizePackageName(entry: string): string | null {
  const normalized = entry.trim().replace(/[`"',.:]+$/g, "");
  if (!normalized || /\s/.test(normalized) || /\.[A-Za-z0-9]{1,8}$/i.test(normalized)) {
    return null;
  }
  return normalized;
}

function safeReadUtf8(filePath: string): string | null {
  try {
    return fs.readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}
