import test from "node:test";
import assert from "node:assert/strict";

import { normalizeCvssVectorForParser, validateCvss31Pair } from "../src/cvss-validate.ts";

test("normalizeCvssVectorForParser maps 3.1 prefix to 3.0 for the calculator", () => {
  assert.equal(
    normalizeCvssVectorForParser("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
    "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
  );
});

test("validateCvss31Pair accepts matching score", () => {
  const v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N";
  const r = validateCvss31Pair(v, 6.1, 0.05);
  assert.equal(r.ok, true);
  assert.equal(r.validatedBaseScore, 6.1);
  assert.equal(r.scoreMatches, true);
});

test("validateCvss31Pair flags score mismatch when not within tolerance", () => {
  const v = "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N";
  const r = validateCvss31Pair(v, 9.9, 0.05);
  assert.equal(r.ok, false);
  assert.equal(r.scoreMatches, false);
});
