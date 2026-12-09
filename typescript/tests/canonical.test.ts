// drquinn-c14n-v1 tests, including the v1 conformance cases:
// astral-vs-BMP-high key ordering and unicode-key ordering.

import test from "node:test";
import assert from "node:assert/strict";
import { CanonicalizationError, canonicalBytes, canonicalize } from "../src/canonical.ts";

test("scalars", () => {
  assert.equal(canonicalize(null), "null");
  assert.equal(canonicalize(true), "true");
  assert.equal(canonicalize(false), "false");
  assert.equal(canonicalize(0), "0");
  assert.equal(canonicalize(-42), "-42");
  assert.equal(canonicalize(9007199254740991), "9007199254740991");
  assert.equal(canonicalize("hi"), '"hi"');
  assert.equal(canonicalize(""), '""');
});

test("floats are rejected", () => {
  // Note: 1.0 is indistinguishable from 1 in JavaScript (unlike Python,
  // where 1.0 is a float and is rejected); only genuinely non-integer
  // values can be rejected here.
  assert.throws(() => canonicalize(1.5), CanonicalizationError);
  assert.throws(() => canonicalize(0.1), CanonicalizationError);
});

test("integers out of range are rejected", () => {
  assert.throws(() => canonicalize(9007199254740992), CanonicalizationError);
  assert.throws(() => canonicalize(-9007199254740992), CanonicalizationError);
});

test("unsupported types are rejected", () => {
  assert.throws(() => canonicalize(undefined), CanonicalizationError);
  assert.throws(() => canonicalize(Symbol("x")), CanonicalizationError);
  assert.throws(() => canonicalize(() => 1), CanonicalizationError);
});

test("arrays preserve order", () => {
  assert.equal(canonicalize([3, 1, 2]), "[3,1,2]");
  assert.equal(canonicalize([{ b: 1, a: 2 }]), '[{"a":2,"b":1}]');
});

test("object keys sorted by code point, not UTF-16 code unit", () => {
  // Astral U+1F600 (code point 128512) sorts AFTER BMP U+E000 (57344)
  // by code point, but BEFORE it by UTF-16 code unit (surrogate D83D).
  // Default .sort() would put the astral key first; the code-point
  // comparator must put the BMP key first.
  assert.equal(canonicalize({ "\u{1F600}": 1, "\ue000": 2 }), '{"\ue000":2,"\u{1F600}":1}');
  assert.equal(canonicalize({ b: 1, a: 2 }), '{"a":2,"b":1}');
  assert.equal(canonicalize({ é: 1, z: 2, ä: 3 }), '{"z":2,"ä":3,"é":1}');
});

test("string escaping", () => {
  assert.equal(canonicalize('a"b\\c\nd'), '"a\\"b\\\\c\\nd"');
  assert.equal(canonicalize("tab\there"), '"tab\\there"');
  assert.equal(canonicalize("\x01\x1f"), '"\\u0001\\u001f"');
  // Non-ASCII emitted raw.
  assert.equal(canonicalize("héllo 🎉"), '"héllo 🎉"');
});

test("nested and absent", () => {
  assert.equal(
    canonicalize({ a: { b: [1, { d: 4, c: 3 }] } }),
    '{"a":{"b":[1,{"c":3,"d":4}]}}',
  );
  assert.deepEqual(
    Array.from(canonicalBytes({ a: 1 })),
    Array.from(new TextEncoder().encode('{"a":1}')),
  );
});

test("canonical bytes are UTF-8", () => {
  assert.equal(
    new TextDecoder().decode(canonicalBytes({ é: "🎉" })),
    '{"é":"🎉"}',
  );
});
