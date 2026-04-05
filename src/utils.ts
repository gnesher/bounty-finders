import fs from "node:fs";
import path from "node:path";
import { createHash, randomUUID } from "node:crypto";

export function nowIso(): string {
  return new Date().toISOString();
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function ensureDir(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true });
}

export function ensureParentDir(filePath: string): void {
  ensureDir(path.dirname(path.resolve(filePath)));
}

export function jsonStringify(value: unknown): string {
  return JSON.stringify(value ?? null);
}

export function parseJson<T>(value: string | null | undefined, fallback: T): T {
  if (!value) {
    return fallback;
  }

  try {
    return JSON.parse(value) as T;
  } catch {
    return fallback;
  }
}

export function sha1(value: string): string {
  return createHash("sha1").update(value).digest("hex");
}

export function generateLeaseToken(): string {
  return randomUUID();
}

export function clamp(value: number, min: number, max: number): number {
  return Math.max(min, Math.min(max, value));
}

export function addDays(iso: string, days: number): string {
  const date = new Date(iso);
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString();
}

export function addSeconds(iso: string, seconds: number): string {
  const date = new Date(iso);
  date.setUTCSeconds(date.getUTCSeconds() + seconds);
  return date.toISOString();
}

export function minIsoDate(left: string, right: string): string {
  return Date.parse(left) <= Date.parse(right) ? left : right;
}

export function splitSearchWindow(window: { from: string; to: string }): [typeof window, typeof window] | null {
  const fromMs = Date.parse(window.from);
  const toMs = Date.parse(window.to);
  if (!Number.isFinite(fromMs) || !Number.isFinite(toMs) || toMs - fromMs <= 60_000) {
    return null;
  }

  const midpoint = new Date(Math.floor((fromMs + toMs) / 2)).toISOString();
  return [
    { from: window.from, to: midpoint },
    { from: addSeconds(midpoint, 1), to: window.to }
  ];
}

export function readJsonFile<T>(filePath: string): T {
  return JSON.parse(fs.readFileSync(filePath, "utf8")) as T;
}

export function writeJsonFile(filePath: string, value: unknown): void {
  ensureParentDir(filePath);
  fs.writeFileSync(filePath, `${JSON.stringify(value, null, 2)}\n`, "utf8");
}

export function htmlEscape(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

export function toInteger(value: string | undefined, fallback: number): number {
  if (!value) {
    return fallback;
  }

  const parsed = Number.parseInt(value, 10);
  return Number.isInteger(parsed) ? parsed : fallback;
}
