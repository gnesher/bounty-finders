import test from "node:test";
import assert from "node:assert/strict";

import { analyzeProgramText } from "../src/policy.ts";

test("analyzeProgramText accepts explicit bounty policies", () => {
  const analysis = analyzeProgramText(
    [
      "# Security Policy",
      "Please report vulnerabilities through our HackerOne bug bounty program.",
      "Eligible reports may receive a reward.",
      "Contact security@example.com for coordinated disclosure."
    ].join("\n"),
    ".github/SECURITY.md"
  );

  assert.equal(analysis.accepted, true);
  assert.equal(analysis.programType, "hybrid");
  assert.deepEqual(analysis.rewardTypes, ["*bounty"]);
  assert.match(analysis.contact ?? "", /^mailto:/);
  assert.ok(analysis.confidenceScore >= 60);
});

test("analyzeProgramText rejects generic security documentation", () => {
  const analysis = analyzeProgramText(
    [
      "# Security",
      "This project uses signed releases and dependency pinning.",
      "The document describes hardening guidelines only."
    ].join("\n"),
    "docs/security.md"
  );

  assert.equal(analysis.accepted, false);
  assert.equal(analysis.reason, "content_not_policy");
});
