// drquinn-c14n-v1 canonicalization (ported from the v1 TypeScript
// implementation in governance-envelope.ts, exact semantics preserved).
//
// - UTF-8 JSON, no insignificant whitespace.
// - Object keys sorted ascending by Unicode CODE POINT (not UTF-16 code
//   unit -- Array.prototype.sort() with no comparator disagrees with
//   Python for astral characters, so compareCodePoints is mandatory).
// - Array order preserved.
// - Strings escaped per RFC 8259; non-ASCII emitted raw.
// - Integers only; a non-integer number is rejected, never rounded.
// - Integers must be within +/-(2^53 - 1).
// - Object keys must be strings.
// - Absent members are absent, never null.

export const MAX_SAFE_INTEGER = 9007199254740991;

export class CanonicalizationError extends Error {}

/**
 * Compare two strings by Unicode code point.
 *
 * Array.prototype.sort compares UTF-16 code units, which places astral
 * characters before U+E000..U+FFFF. Python compares code points. The two
 * orderings disagree, so the canonicalization must not rely on the default.
 */
export function compareCodePoints(a: string, b: string): number {
  const left = Array.from(a);
  const right = Array.from(b);
  const shared = Math.min(left.length, right.length);
  for (let i = 0; i < shared; i++) {
    const x = left[i].codePointAt(0) as number;
    const y = right[i].codePointAt(0) as number;
    if (x !== y) return x < y ? -1 : 1;
  }
  return left.length - right.length;
}

export function canonicalize(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new CanonicalizationError(
        "non-integer numbers are not permitted under drquinn-c14n-v1",
      );
    }
    return String(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalize(item)).join(",") + "]";
  }
  if (typeof value === "object") {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareCodePoints);
    const entries = keys.map(
      (key) => JSON.stringify(key) + ":" + canonicalize(record[key]),
    );
    return "{" + entries.join(",") + "}";
  }
  throw new CanonicalizationError(
    "unsupported type in canonical payload: " + typeof value,
  );
}

export function canonicalBytes(value: unknown): Uint8Array {
  return new TextEncoder().encode(canonicalize(value));
}
