// Fixture conformance: reproduce every positive vector byte-for-byte
// and report the specified error for every negative vector.

import test from "node:test";
import assert from "node:assert/strict";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import {
  checkVector,
  loadNegativeVectors,
  loadVectors,
  openNegativeVector,
} from "../src/vectors.ts";

const FIXTURES = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "../../fixtures",
);

const positive = loadVectors(path.join(FIXTURES, "vectors.json"));
const negative = loadNegativeVectors(path.join(FIXTURES, "negative-vectors.json"));

for (const vector of positive) {
  test(`positive vector ${vector.name}`, () => {
    const { ok, mismatches } = checkVector(vector);
    assert.ok(ok, mismatches.join("; "));
  });
}

for (const vector of negative) {
  test(`negative vector ${vector.name}`, () => {
    const got = openNegativeVector(vector);
    assert.equal(got, vector.expected_error);
  });
}

test("vector counts", () => {
  assert.ok(positive.length >= 4, `expected >= 4 positive vectors, got ${positive.length}`);
  assert.ok(negative.length >= 8, `expected >= 8 negative vectors, got ${negative.length}`);
});
