// Seal / open / verify / verify_chain tests (SPEC sections 6-7).

import test from "node:test";
import assert from "node:assert/strict";
import { CanonicalizationError } from "../src/canonical.ts";
import {
  GENESIS_DIGEST,
  EnvelopeError,
  digestOf,
  openEnvelope,
  seal,
  sealPlaintextBytes,
  verifyChain,
  verifyEnvelope,
} from "../src/envelope.ts";
import { generateIdentity } from "../src/keys.ts";

const alice = () => generateIdentity();
const bob = () => generateIdentity();
const carol = () => generateIdentity();

function expectCode(fn: () => unknown, code: string): void {
  try {
    fn();
  } catch (err) {
    assert.ok(err instanceof EnvelopeError, `expected EnvelopeError, got ${err}`);
    assert.equal((err as EnvelopeError).code, code);
    return;
  }
  assert.fail(`expected EnvelopeError(${code})`);
}

test("round-trip", () => {
  const a = alice();
  const b = bob();
  const payload = { hello: "world", n: 1 };
  const env = seal(payload, a, b.public(), { eventType: "test.roundtrip" });
  assert.equal(env.envelope_version, "2.0");
  assert.equal(env.seal_id, "sev2:envelope:" + env.digest);
  assert.equal(env.digest, digestOf(env));
  assert.deepEqual(openEnvelope(env, b, a.public()), payload);
});

test("empty payload", () => {
  const a = alice();
  const b = bob();
  assert.deepEqual(openEnvelope(seal({}, a, b.public()), b, a.public()), {});
});

test("nested unicode payload", () => {
  const a = alice();
  const b = bob();
  const payload = { "\ue000": "bmp", "\u{1F600}": "astral", nested: { a: [1, 2, 3] } };
  assert.deepEqual(openEnvelope(seal(payload, a, b.public()), b, a.public()), payload);
});

test("uncanonicalizable payload is rejected", () => {
  const a = alice();
  const b = bob();
  assert.throws(() => seal({ x: 1.5 }, a, b.public()), CanonicalizationError);
  assert.throws(() => seal({ x: 2 ** 53 }, a, b.public()), CanonicalizationError);
});

test("wrong recipient key", () => {
  const a = alice();
  const b = bob();
  const c = carol();
  const env = seal({ a: 1 }, a, b.public());
  expectCode(() => openEnvelope(env, c, a.public()), "unwrap_failed");
});

test("wrong sender key", () => {
  const a = alice();
  const b = bob();
  const c = carol();
  const env = seal({ a: 1 }, a, b.public());
  expectCode(() => openEnvelope(env, b, c.public()), "signature_invalid");
});

test("tampered ciphertext reports digest_mismatch", () => {
  const a = alice();
  const b = bob();
  const env = seal({ a: 1 }, a, b.public());
  env.ciphertext = (env.ciphertext[0] !== "A" ? "A" : "B") + env.ciphertext.slice(1);
  expectCode(() => openEnvelope(env, b, a.public()), "digest_mismatch");
});

test("tampered header reports digest_mismatch", () => {
  const a = alice();
  const b = bob();
  const env = seal({ a: 1 }, a, b.public());
  env.event_type = "tampered.event";
  expectCode(() => openEnvelope(env, b, a.public()), "digest_mismatch");
});

test("tampered signature", () => {
  const a = alice();
  const b = bob();
  const env = seal({ a: 1 }, a, b.public());
  env.signature = (env.signature[0] !== "0" ? "0" : "1") + env.signature.slice(1);
  expectCode(() => openEnvelope(env, b, a.public()), "signature_invalid");
});

test("missing signature", () => {
  const a = alice();
  const b = bob();
  const env = seal({ a: 1 }, a, b.public());
  delete env.signature;
  expectCode(() => openEnvelope(env, b, a.public()), "signature_missing");
  // Opt-out is explicit only.
  assert.deepEqual(
    openEnvelope(env, b, a.public(), { requireSignature: false }),
    { a: 1 },
  );
});

test("bad version", () => {
  const a = alice();
  const b = bob();
  const env = seal({ a: 1 }, a, b.public());
  env.envelope_version = "1.0";
  expectCode(() => openEnvelope(env, b, a.public()), "unsupported_version");
});

test("unknown KEM", () => {
  const a = alice();
  const b = bob();
  const env = seal({ a: 1 }, a, b.public());
  env.encryption.kem = "X25519-HKDF-SHA256-v1";
  expectCode(() => openEnvelope(env, b, a.public()), "malformed_envelope");
});

test("unknown AEAD and signature algorithm", () => {
  const a = alice();
  const b = bob();
  const env = seal({ a: 1 }, a, b.public());
  env.encryption.aead = "CHACHA20-POLY1305";
  expectCode(() => openEnvelope(env, b, a.public()), "malformed_envelope");
  const env2 = seal({ a: 1 }, a, b.public());
  env2.encryption.signature_algorithm = "ecdsa-p256-sha256";
  expectCode(() => openEnvelope(env2, b, a.public()), "malformed_envelope");
});

test("unknown fields are rejected", () => {
  const a = alice();
  const b = bob();
  const env = seal({ a: 1 }, a, b.public());
  env.surprise = 1;
  expectCode(() => openEnvelope(env, b, a.public()), "malformed_envelope");
  const env2 = seal({ a: 1 }, a, b.public());
  env2.encryption.surprise = 1;
  expectCode(() => openEnvelope(env2, b, a.public()), "malformed_envelope");
});

test("payload and mac fields are rejected", () => {
  const a = alice();
  const b = bob();
  const env = seal({ a: 1 }, a, b.public());
  env.payload = { a: 1 };
  expectCode(() => openEnvelope(env, b, a.public()), "malformed_envelope");
  const env2 = seal({ a: 1 }, a, b.public());
  env2.mac = "00".repeat(32);
  expectCode(() => openEnvelope(env2, b, a.public()), "malformed_envelope");
});

test("expired envelope", () => {
  const a = alice();
  const b = bob();
  const past = new Date(Date.now() - 3600_000).toISOString();
  const env = seal({ a: 1 }, a, b.public(), { expiresAt: past });
  expectCode(() => openEnvelope(env, b, a.public()), "expired_envelope");
});

test("expiry leeway", () => {
  const a = alice();
  const b = bob();
  // Expired 200 s ago: inside the 300 s leeway, still accepted.
  const justPast = new Date(Date.now() - 200_000).toISOString();
  const env = seal({ a: 1 }, a, b.public(), { expiresAt: justPast });
  assert.deepEqual(openEnvelope(env, b, a.public()), { a: 1 });
  // Expired 400 s ago: outside the leeway, rejected.
  const past = new Date(Date.now() - 400_000).toISOString();
  const env2 = seal({ a: 1 }, a, b.public(), { expiresAt: past });
  expectCode(() => openEnvelope(env2, b, a.public()), "expired_envelope");
});

test("not-yet-expired is accepted", () => {
  const a = alice();
  const b = bob();
  const future = new Date(Date.now() + 3600_000).toISOString();
  const env = seal({ a: 1 }, a, b.public(), { expiresAt: future });
  assert.deepEqual(openEnvelope(env, b, a.public()), { a: 1 });
});

test("chain break", () => {
  const a = alice();
  const b = bob();
  const env = seal({ a: 1 }, a, b.public());
  expectCode(
    () => openEnvelope(env, b, a.public(), { expectedPrevDigest: "f".repeat(64) }),
    "chain_break",
  );
});

test("non-canonical plaintext", () => {
  const a = alice();
  const b = bob();
  const env = sealPlaintextBytes(Buffer.from('{"b":1,"a":2}', "utf-8"), a, b.public());
  expectCode(() => openEnvelope(env, b, a.public()), "plaintext_not_canonical");
});

test("non-JSON plaintext", () => {
  const a = alice();
  const b = bob();
  const env = sealPlaintextBytes(Buffer.from("not json at all", "utf-8"), a, b.public());
  expectCode(() => openEnvelope(env, b, a.public()), "plaintext_not_canonical");
});

test("oversized payload is rejected", () => {
  const a = alice();
  const b = bob();
  expectCode(() => seal({ pad: "x".repeat(1024 * 1024) }, a, b.public()), "malformed_envelope");
});

test("oversized envelope is rejected", () => {
  const a = alice();
  const b = bob();
  const env = seal({ a: 1 }, a, b.public());
  env.ciphertext = "A".repeat(2 * 1024 * 1024);
  expectCode(() => openEnvelope(env, b, a.public()), "malformed_envelope");
});

test("verifyEnvelope ok", () => {
  const a = alice();
  const b = bob();
  const env = seal({ a: 1 }, a, b.public());
  const result = verifyEnvelope(env, a.public());
  assert.equal(result.ok, true);
  assert.deepEqual(result.problems, []);
  assert.equal(result.digest, env.digest);
});

test("verifyEnvelope reports problems", () => {
  const a = alice();
  const b = bob();
  const c = carol();
  const env = seal({ a: 1 }, a, b.public());
  env.ciphertext = (env.ciphertext[0] !== "A" ? "A" : "B") + env.ciphertext.slice(1);
  const result = verifyEnvelope(env, a.public());
  assert.equal(result.ok, false);
  assert.ok(result.problems.some((p) => p.startsWith("digest_mismatch")));
  const env2 = seal({ a: 1 }, a, b.public());
  const result2 = verifyEnvelope(env2, c.public());
  assert.equal(result2.ok, false);
  assert.ok(result2.problems.some((p) => p.startsWith("signature_invalid")));
});

test("verifyChain", () => {
  const a = alice();
  const b = bob();
  const env1 = seal({ step: 1 }, a, b.public());
  const env2 = seal({ step: 2 }, a, b.public(), { prevDigest: env1.digest });
  const env3 = seal({ step: 3 }, a, b.public(), { prevDigest: env2.digest });
  const chain = verifyChain([env1, env2, env3], a.public());
  assert.equal(chain.valid, true);
  assert.equal(chain.events, 3);
  assert.equal(chain.broken_at, null);
  const env2Bad = { ...env2 };
  env2Bad.ciphertext = (env2.ciphertext[0] !== "A" ? "A" : "B") + env2.ciphertext.slice(1);
  const broken = verifyChain([env1, env2Bad, env3], a.public());
  assert.equal(broken.valid, false);
  assert.equal(broken.broken_at, 1);
});

test("verifyChain genesis link", () => {
  const a = alice();
  const b = bob();
  const env1 = seal({ step: 1 }, a, b.public(), { prevDigest: "f".repeat(64) });
  const chain = verifyChain([env1], a.public());
  assert.equal(chain.valid, false);
  assert.equal(chain.broken_at, 0);
});

test("no plaintext on failure", () => {
  const a = alice();
  const b = bob();
  const env = seal({ secret: "do-not-leak" }, a, b.public());
  env.ciphertext = (env.ciphertext[0] !== "A" ? "A" : "B") + env.ciphertext.slice(1);
  try {
    openEnvelope(env, b, a.public());
  } catch (err) {
    assert.ok(err instanceof EnvelopeError);
    assert.equal((err as EnvelopeError).code, "digest_mismatch");
    assert.ok(!(err as Error).message.includes("do-not-leak"));
    return;
  }
  assert.fail("open should have failed");
});
