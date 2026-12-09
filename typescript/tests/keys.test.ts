// Key generation, key ids, and key loading (SPEC section 8).

import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  Identity,
  PublicIdentity,
  generateIdentity,
  keyId,
  loadIdentity,
  saveIdentity,
} from "../src/keys.ts";

test("key id format", () => {
  const identity = generateIdentity();
  assert.ok(identity.ed25519KeyId.startsWith("ed25519-"));
  assert.equal(identity.ed25519KeyId.length, "ed25519-".length + 16);
  assert.ok(identity.p256KeyId.startsWith("p256-"));
  assert.equal(identity.p256KeyId.length, "p256-".length + 16);
});

test("key id is the SHA-256 prefix", () => {
  const identity = generateIdentity();
  assert.equal(
    identity.ed25519KeyId,
    "ed25519-" + createHash("sha256").update(identity.ed25519Public).digest("hex").slice(0, 16),
  );
  assert.equal(
    identity.p256KeyId,
    "p256-" + createHash("sha256").update(identity.p256Public).digest("hex").slice(0, 16),
  );
});

test("generated keys are valid points", () => {
  const identity = generateIdentity();
  assert.equal(identity.ed25519Public.length, 32);
  assert.equal(identity.p256Public.length, 65);
  assert.equal(identity.p256Public[0], 0x04);
});

test("key id with unknown alg is rejected", () => {
  assert.throws(() => keyId("rsa", Buffer.alloc(32)));
});

test("identity round-trips through its dict form", () => {
  const identity = generateIdentity();
  const restored = Identity.fromDict(identity.toDict());
  assert.ok(restored.ed25519Public.equals(identity.ed25519Public));
  assert.ok(restored.p256Public.equals(identity.p256Public));
  assert.equal(restored.ed25519KeyId, identity.ed25519KeyId);
});

test("identity dict with a wrong key id is rejected", () => {
  const identity = generateIdentity();
  const data = identity.toDict();
  data.ed25519_key_id = "ed25519-0000000000000000";
  assert.throws(() => Identity.fromDict(data));
});

test("public identity with a wrong key id is rejected", () => {
  const identity = generateIdentity();
  const data = identity.public().toDict();
  data.p256_key_id = "p256-0000000000000000";
  assert.throws(() => PublicIdentity.fromDict(data));
});

test("public identity with a bad point is rejected", () => {
  assert.throws(() => new PublicIdentity(Buffer.alloc(32), Buffer.concat([Buffer.from([4]), Buffer.alloc(64)])));
});

test("invalid scalars are rejected", () => {
  assert.throws(() => new Identity(Buffer.alloc(32), Buffer.alloc(32))); // scalar 0
  assert.throws(() => new Identity(Buffer.alloc(32), Buffer.alloc(32, 0xff))); // >= order
});

test("loadIdentity explicit", () => {
  const identity = generateIdentity();
  const { identity: loaded, keySource } = loadIdentity(identity);
  assert.equal(keySource, "explicit");
  assert.ok(loaded.ed25519Public.equals(identity.ed25519Public));
});

test("loadIdentity env", () => {
  const identity = generateIdentity();
  process.env.SEV2_ED25519_SEED_HEX = identity.ed25519Seed.toString("hex");
  process.env.SEV2_P256_SCALAR_HEX = identity.p256Scalar.toString("hex");
  try {
    const { identity: loaded, keySource } = loadIdentity();
    assert.equal(keySource, "env");
    assert.ok(loaded.ed25519Public.equals(identity.ed25519Public));
  } finally {
    delete process.env.SEV2_ED25519_SEED_HEX;
    delete process.env.SEV2_P256_SCALAR_HEX;
  }
});

test("loadIdentity file", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "sev2-keys-"));
  const identity = generateIdentity();
  saveIdentity(identity, path.join(dir, "identity.json"));
  const { identity: loaded, keySource } = loadIdentity(undefined, dir);
  assert.equal(keySource, "file");
  assert.ok(loaded.ed25519Public.equals(identity.ed25519Public));
  assert.equal(fs.statSync(path.join(dir, "identity.json")).mode & 0o777, 0o600);
});

test("loadIdentity ephemeral reports its source", () => {
  delete process.env.SEV2_ED25519_SEED_HEX;
  delete process.env.SEV2_P256_SCALAR_HEX;
  const { identity, keySource } = loadIdentity();
  assert.equal(keySource, "ephemeral");
  assert.ok(identity instanceof Identity);
});
