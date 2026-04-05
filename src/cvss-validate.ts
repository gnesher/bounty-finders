import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const CVSS3 = require("cvss3") as {
  BaseMetrics: new (vector: string) => {
    getScore(): number;
    getVector(): string;
  };
};

export interface CvssValidationResult {
  ok: boolean;
  /** Model- or import-stated score (from issue row). */
  provisionalScore: number | null;
  /** NIST-aligned base score computed from the vector string. */
  validatedBaseScore: number | null;
  /** Normalized vector passed to the calculator (CVSS:3.0/... for the cvss3 package). */
  normalizedVector: string | null;
  /** True when both scores exist and |a-b| <= tolerance. */
  scoreMatches: boolean;
  parseError: string | null;
  /** Human-readable note for review_notes or logs. */
  summaryNote: string | null;
}

const CVSS31_PREFIX = /^CVSS:3\.1\//i;
const CVSS30_PREFIX = /^CVSS:3\.0\//i;

/** The bundled cvss3 package only accepts CVSS:3.0/ prefix; base metrics are compatible with 3.1. */
export function normalizeCvssVectorForParser(vector: string): string {
  const trimmed = vector.trim();
  if (CVSS31_PREFIX.test(trimmed)) {
    return trimmed.replace(CVSS31_PREFIX, "CVSS:3.0/");
  }
  return trimmed;
}

export function validateCvss31Pair(
  vector: string | null | undefined,
  statedScore: number | null | undefined,
  tolerance: number
): CvssValidationResult {
  const provisionalScore = typeof statedScore === "number" && Number.isFinite(statedScore) ? statedScore : null;

  if (!vector || typeof vector !== "string" || !vector.trim()) {
    return {
      ok: false,
      provisionalScore,
      validatedBaseScore: null,
      normalizedVector: null,
      scoreMatches: false,
      parseError: "missing_cvss_vector",
      summaryNote: provisionalScore !== null ? "CVSS vector missing but score was set; severity is not validated." : "No CVSS vector to validate."
    };
  }

  const normalizedVector = normalizeCvssVectorForParser(vector.trim());
  if (!CVSS30_PREFIX.test(normalizedVector)) {
    return {
      ok: false,
      provisionalScore,
      validatedBaseScore: null,
      normalizedVector: null,
      scoreMatches: false,
      parseError: "unsupported_cvss_prefix",
      summaryNote: `CVSS vector must start with CVSS:3.0/ or CVSS:3.1/; got: ${vector.slice(0, 48)}…`
    };
  }

  let validatedBaseScore: number | null = null;
  try {
    const base = new CVSS3.BaseMetrics(normalizedVector);
    validatedBaseScore = base.getScore();
    const outVector = base.getVector();
    if (!Number.isFinite(validatedBaseScore)) {
      throw new Error("Non-finite base score");
    }
    return finishValidation(provisionalScore, validatedBaseScore, outVector, tolerance);
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    return {
      ok: false,
      provisionalScore,
      validatedBaseScore: null,
      normalizedVector: null,
      scoreMatches: false,
      parseError: `parse_error:${msg}`,
      summaryNote: `CVSS vector could not be parsed: ${msg}`
    };
  }
}

function finishValidation(
  provisionalScore: number | null,
  validatedBaseScore: number,
  normalizedVector: string,
  tolerance: number
): CvssValidationResult {
  if (provisionalScore === null) {
    return {
      ok: true,
      provisionalScore: null,
      validatedBaseScore,
      normalizedVector,
      scoreMatches: true,
      parseError: null,
      summaryNote: `Validated CVSS base score from vector: ${validatedBaseScore.toFixed(1)} (no provisional score to compare).`
    };
  }

  const diff = Math.abs(provisionalScore - validatedBaseScore);
  const scoreMatches = diff <= tolerance + 1e-9;
  const summaryNote = scoreMatches
    ? `CVSS validated: vector yields base ${validatedBaseScore.toFixed(1)} (stated ${provisionalScore.toFixed(1)}, within ±${tolerance}).`
    : `CVSS mismatch: vector yields base ${validatedBaseScore.toFixed(1)} but stated score is ${provisionalScore.toFixed(1)} (tolerance ±${tolerance}).`;

  return {
    ok: scoreMatches,
    provisionalScore,
    validatedBaseScore,
    normalizedVector,
    scoreMatches,
    parseError: scoreMatches ? null : "score_mismatch",
    summaryNote
  };
}
