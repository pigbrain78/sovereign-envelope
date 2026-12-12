// EXPERIMENTAL hybrid stanza tests (HPKE-inspired prototype;
// not RFC 9180 HPKE, not X-Wing).

import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { EnvelopeError, openEnvelope, seal } from "../src/envelope.ts";
import {
  HYBRID_COMPLIANCE_LABEL,
  HYBRID_KEM_ID,
  HybridPublicKey,
  HybridRecipientKey,
  generateHybridRecipientKey,
  openHybrid,
  sealHybrid,
} from "../src/hybrid.ts";
import { generateIdentity } from "../src/keys.ts";

const PURPOSE = "test.hybrid";
const APPROVAL = { approver: "test", decision: "approve", ticket: 7 };
const EXPIRES = "2099-01-01T00:00:00.000Z";

function sealed(payload: Record<string, unknown> = { hello: "hybrid", n: 1 }) {
  const recipient = generateHybridRecipientKey();
  const stanza = sealHybrid(payload, recipient.public(), {
    purpose: PURPOSE,
    approvalContext: APPROVAL,
    expiresAt: EXPIRES,
  });
  return { recipient, stanza, payload };
}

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

test("hybrid round-trip with experimental labelling", () => {
  const { recipient, stanza, payload } = sealed();
  assert.equal(stanza.kem, HYBRID_KEM_ID);
  assert.equal(stanza.experimental, true);
  assert.equal(stanza.compliance, HYBRID_COMPLIANCE_LABEL);
  assert.match(stanza.compliance, /not RFC 9180 HPKE, not X-Wing/);
  assert.deepEqual(
    openHybrid(stanza, recipient, {
      expectedPurpose: PURPOSE,
      expectedApprovalContext: APPROVAL,
    }),
    payload,
  );
});

test("hybrid vectors reproduce byte-for-byte and open", () => {
  const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
  const fixture = JSON.parse(readFileSync(join(root, "fixtures", "hybrid-vectors.json"), "utf-8"));
  const recipient = HybridRecipientKey.fromJSON({
    x25519_private_hex: fixture.recipient.x25519_private_hex,
    mlkem768_seed_hex: fixture.recipient.mlkem768_seed_hex,
  });
  assert.deepEqual(recipient.public().toJSON(), fixture.recipient.public);
  for (const v of fixture.vectors) {
    const reproduced = sealHybrid(v.inputs.payload, recipient.public(), {
      purpose: v.inputs.purpose,
      approvalContext: v.inputs.approval_context,
      expiresAt: v.inputs.expires_at,
      createdAt: v.inputs.created_at,
      vector: {
        ephemeralX25519PrivateHex: v.inputs.ephemeral_x25519_private_hex,
        mlkemEncapsSeedHex: v.inputs.mlkem_encaps_seed_hex,
        saltB64u: v.inputs.salt_b64u,
        nonceB64u: v.inputs.nonce_b64u,
        wrapNonceB64u: v.inputs.wrap_nonce_b64u,
        dekHex: v.inputs.dek_hex,
      },
    });
    assert.deepEqual(reproduced, v.expected_stanza, v.name);
    assert.deepEqual(
      openHybrid(v.expected_stanza, recipient, {
        now: new Date(fixture.open_now),
        expectedPurpose: v.inputs.purpose,
        expectedApprovalContext: v.inputs.approval_context,
      }),
      v.inputs.payload,
      v.name,
    );
  }
});

test("wrong recipient fails closed", () => {
  const { stanza } = sealed();
  expectCode(() => openHybrid(stanza, generateHybridRecipientKey()), "unwrap_failed");
});

test("wrong recipient with forged recipient_key_id still fails cryptographically", () => {
  const { stanza } = sealed();
  const wrong = generateHybridRecipientKey();
  const forged = { ...stanza, recipient_key_id: wrong.recipientKeyId };
  expectCode(() => openHybrid(forged, wrong), "unwrap_failed");
});

test("altered purpose fails closed (field tamper and expected mismatch)", () => {
  const { recipient, stanza } = sealed();
  expectCode(
    () => openHybrid({ ...stanza, purpose: "test.other" }, recipient),
    "unwrap_failed",
  );
  expectCode(
    () => openHybrid(stanza, recipient, { expectedPurpose: "test.other" }),
    "context_mismatch",
  );
});

test("altered approval context fails closed (field tamper and expected mismatch)", () => {
  const { recipient, stanza } = sealed();
  const tampered = {
    ...stanza,
    approval_context: { ...APPROVAL, decision: "deny" },
  };
  expectCode(() => openHybrid(tampered, recipient), "unwrap_failed");
  expectCode(
    () =>
      openHybrid(stanza, recipient, {
        expectedApprovalContext: { ...APPROVAL, ticket: 8 },
      }),
    "context_mismatch",
  );
});

test("expired stanza fails closed", () => {
  const recipient = generateHybridRecipientKey();
  const stanza = sealHybrid({ x: 1 }, recipient.public(), {
    purpose: PURPOSE,
    approvalContext: APPROVAL,
    createdAt: "2026-01-01T00:00:00.000Z",
    expiresAt: "2026-01-02T00:00:00.000Z",
  });
  expectCode(
    () => openHybrid(stanza, recipient, { now: new Date("2026-01-03T00:00:00.000Z") }),
    "expired_envelope",
  );
  // Altering expires_at to extend life also fails (bound in KEK/AAD).
  expectCode(
    () =>
      openHybrid({ ...stanza, expires_at: EXPIRES }, recipient, {
        now: new Date("2026-01-03T00:00:00.000Z"),
      }),
    "unwrap_failed",
  );
});

test("tampered encapsulations fail closed", () => {
  const { recipient, stanza } = sealed();
  const flip = (s: string) => (s[0] === "A" ? "B" : "A") + s.slice(1);
  expectCode(
    () =>
      openHybrid(
        {
          ...stanza,
          enc: { ...stanza.enc, mlkem768_ciphertext: flip(stanza.enc.mlkem768_ciphertext) },
        },
        recipient,
      ),
    "unwrap_failed",
  );
  expectCode(
    () =>
      openHybrid(
        {
          ...stanza,
          enc: {
            ...stanza.enc,
            x25519_ephemeral_public_key: flip(stanza.enc.x25519_ephemeral_public_key),
          },
        },
        recipient,
      ),
    "unwrap_failed",
  );
});

test("unknown fields and stripped experimental label are rejected", () => {
  const { recipient, stanza } = sealed();
  expectCode(() => openHybrid({ ...stanza, extra: 1 }, recipient), "malformed_envelope");
  expectCode(
    () => openHybrid({ ...stanza, experimental: false }, recipient),
    "malformed_envelope",
  );
  expectCode(
    () => openHybrid({ ...stanza, compliance: "RFC 9180 HPKE" }, recipient),
    "malformed_envelope",
  );
});

test("seal requires purpose, approval context, and future expiry", () => {
  const recipient = generateHybridRecipientKey();
  expectCode(
    () =>
      sealHybrid({ x: 1 }, recipient.public(), {
        purpose: "",
        approvalContext: APPROVAL,
        expiresAt: EXPIRES,
      }),
    "malformed_envelope",
  );
  expectCode(
    () =>
      sealHybrid({ x: 1 }, recipient.public(), {
        purpose: PURPOSE,
        approvalContext: APPROVAL,
        createdAt: EXPIRES,
        expiresAt: EXPIRES,
      }),
    "malformed_envelope",
  );
});

test("public key JSON round-trips and key id is verified", () => {
  const key = generateHybridRecipientKey();
  const pub = HybridPublicKey.fromJSON(key.public().toJSON());
  assert.equal(pub.recipientKeyId, key.recipientKeyId);
  assert.throws(
    () => HybridPublicKey.fromJSON({ ...key.public().toJSON(), recipient_key_id: "hybrid-exp-0000000000000000" }),
    EnvelopeError,
  );
});

test("v2 envelope opener still rejects the experimental hybrid KEM", () => {
  const alice = generateIdentity();
  const bob = generateIdentity();
  const env = seal({ hello: "world" }, alice, bob.public());
  env.encryption.kem = HYBRID_KEM_ID;
  expectCode(() => openEnvelope(env, bob, alice.public()), "malformed_envelope");
});
