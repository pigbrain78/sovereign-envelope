// Regenerate fixtures/hybrid-vectors.json (TEST VALUES ONLY).
//
// The stanza is produced deterministically by the TypeScript
// implementation in its explicitly labelled test-vector mode
// (seeded ML-KEM encapsulation via @noble/post-quantum). Python's
// `cryptography` has no seeded encapsulation API, so Python
// verifies these vectors by opening them, not by reproducing the
// seal byte-for-byte; TypeScript reproduces them exactly. Live
// cross-sealing both directions is proved by hybrid_demo.py and
// tools/cross-check.sh.
//
// Run: typescript/node_modules/.bin/tsx tools/generate_hybrid_vectors.ts

import { writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { HybridRecipientKey, sealHybrid } from "../typescript/src/hybrid.ts";
import { b64uEncode } from "../typescript/src/keys.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

function fixedBytes(start: number, length: number): Buffer {
  return Buffer.from(Array.from({ length }, (_, i) => (start + i) & 0xff));
}

const recipient = new HybridRecipientKey(fixedBytes(0x10, 32), fixedBytes(0x00, 64));

const vectors = [
  {
    name: "hybrid-basic-01",
    description:
      "Experimental X25519+ML-KEM-768 stanza; fixed keys/randomness (TEST VALUES ONLY).",
    payload: { hello: "hybrid", n: 1 },
    purpose: "test.hybrid-vector",
    approvalContext: { approver: "test-vector", decision: "approve", ticket: 123 },
    createdAt: "2026-12-12T00:00:00.000Z",
    expiresAt: "2027-12-12T00:00:00.000Z",
    vector: {
      ephemeralX25519PrivateHex: fixedBytes(0x40, 32).toString("hex"),
      mlkemEncapsSeedHex: fixedBytes(0xa0, 32).toString("hex"),
      saltB64u: b64uEncode(fixedBytes(0x50, 16)),
      nonceB64u: b64uEncode(fixedBytes(0x60, 12)),
      wrapNonceB64u: b64uEncode(fixedBytes(0x70, 12)),
      dekHex: fixedBytes(0x80, 32).toString("hex"),
    },
  },
  {
    name: "hybrid-unicode-02",
    description:
      "Experimental stanza with unicode payload and different purpose/approval context (TEST VALUES ONLY).",
    payload: { msg: "héllo \u{1F600}", nested: { a: [1, 2, 3] } },
    purpose: "test.hybrid-vector-2",
    approvalContext: { approver: "test-vector", decision: "approve", scope: "unicode" },
    createdAt: "2026-12-12T01:00:00.000Z",
    expiresAt: "2027-06-12T01:00:00.000Z",
    vector: {
      ephemeralX25519PrivateHex: fixedBytes(0x41, 32).toString("hex"),
      mlkemEncapsSeedHex: fixedBytes(0xb0, 32).toString("hex"),
      saltB64u: b64uEncode(fixedBytes(0x51, 16)),
      nonceB64u: b64uEncode(fixedBytes(0x61, 12)),
      wrapNonceB64u: b64uEncode(fixedBytes(0x71, 12)),
      dekHex: fixedBytes(0x81, 32).toString("hex"),
    },
  },
];

const fixture = {
  _warning:
    "TEST VALUES ONLY. Published fixed keys/randomness for the EXPERIMENTAL HPKE-inspired hybrid stanza (not RFC 9180 HPKE, not X-Wing). Never use as defaults; production code never reads this file.",
  recipient: {
    x25519_private_hex: recipient.x25519Private.toString("hex"),
    mlkem768_seed_hex: recipient.mlkem768Seed.toString("hex"),
    public: recipient.public().toJSON(),
  },
  open_now: "2026-12-13T00:00:00.000Z",
  vectors: vectors.map((v) => ({
    name: v.name,
    description: v.description,
    inputs: {
      payload: v.payload,
      purpose: v.purpose,
      approval_context: v.approvalContext,
      created_at: v.createdAt,
      expires_at: v.expiresAt,
      ephemeral_x25519_private_hex: v.vector.ephemeralX25519PrivateHex,
      mlkem_encaps_seed_hex: v.vector.mlkemEncapsSeedHex,
      salt_b64u: v.vector.saltB64u,
      nonce_b64u: v.vector.nonceB64u,
      wrap_nonce_b64u: v.vector.wrapNonceB64u,
      dek_hex: v.vector.dekHex,
    },
    expected_stanza: sealHybrid(v.payload, recipient.public(), {
      purpose: v.purpose,
      approvalContext: v.approvalContext,
      expiresAt: v.expiresAt,
      createdAt: v.createdAt,
      vector: v.vector,
    }),
  })),
};

const out = join(root, "fixtures", "hybrid-vectors.json");
writeFileSync(out, JSON.stringify(fixture, null, 2) + "\n");
console.log(`wrote ${out}: ${fixture.vectors.length} hybrid vectors`);
