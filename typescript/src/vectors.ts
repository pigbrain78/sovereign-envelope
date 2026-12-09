// Test-vector loading and reproduction (SPEC section 9).
//
// Positive vectors: `seal` in vector mode from `inputs` alone must
// reproduce every field in `expected` byte-for-byte. Vector keys are
// published test values, labelled as such in the fixture files, and
// must never be usable as defaults.

import * as fs from "node:fs";
import { GENESIS_DIGEST, openEnvelope, seal } from "./envelope.js";
import { Identity, PublicIdentity, ed25519PublicFromSeed, p256PublicFromScalar } from "./keys.js";

export interface Vector {
  name: string;
  description: string;
  inputs: Record<string, any>;
  expected: Record<string, string>;
}

export interface NegativeVector {
  name: string;
  description: string;
  tamper: string;
  expected_error: string;
  envelope: Record<string, any>;
  recipient_p256_scalar_hex: string;
  sender_ed25519_public_hex: string;
  expected_prev_digest?: string;
}

export function loadVectors(filePath: string): Vector[] {
  const data = JSON.parse(fs.readFileSync(filePath, "utf-8"));
  return data.vectors as Vector[];
}

export function loadNegativeVectors(filePath: string): NegativeVector[] {
  const data = JSON.parse(fs.readFileSync(filePath, "utf-8"));
  return data.vectors as NegativeVector[];
}

function recipientPublic(scalarHex: string): PublicIdentity {
  // The recipient's Ed25519 key is irrelevant to sealing; only the
  // P-256 public key is used. Use a fixed dummy Ed25519 public key
  // derived from a zero seed (never used for verification here).
  return new PublicIdentity(
    ed25519PublicFromSeed(Buffer.alloc(32, 0)),
    p256PublicFromScalar(Buffer.from(scalarHex, "hex")),
  );
}

export function sealFromVector(vector: Vector): Record<string, any> {
  const inputs = vector.inputs;
  const sender = new Identity(
    Buffer.from(inputs.sender_ed25519_seed_hex, "hex"),
    Buffer.from(inputs.sender_p256_scalar_hex, "hex"),
  );
  return seal(inputs.payload, sender, recipientPublic(inputs.recipient_p256_scalar_hex), {
    prevDigest: inputs.prev_digest,
    eventType: inputs.event_type,
    traceId: inputs.trace_id,
    createdAt: inputs.created_at,
    expiresAt: inputs.expires_at,
    vector: {
      ephemeralP256ScalarHex: inputs.ephemeral_p256_scalar_hex,
      saltB64u: inputs.salt_b64u,
      nonceB64u: inputs.nonce_b64u,
      wrapNonceB64u: inputs.wrap_nonce_b64u,
      dekHex: inputs.dek_hex,
    },
  });
}

export function checkVector(vector: Vector): { ok: boolean; mismatches: string[] } {
  const expected = vector.expected;
  let envelope: Record<string, any>;
  try {
    envelope = sealFromVector(vector);
  } catch (err) {
    return { ok: false, mismatches: [`seal raised ${err}`] };
  }
  const mismatches: string[] = [];
  for (const field of ["ciphertext", "digest", "signature", "seal_id"]) {
    if (envelope[field] !== expected[field]) {
      mismatches.push(`${field}: got ${envelope[field]}, expected ${expected[field]}`);
    }
  }
  return { ok: mismatches.length === 0, mismatches };
}

export function openNegativeVector(vector: NegativeVector): string {
  const recipient = new Identity(
    Buffer.alloc(32, 0),
    Buffer.from(vector.recipient_p256_scalar_hex, "hex"),
  );
  const senderPublic = new PublicIdentity(
    Buffer.from(vector.sender_ed25519_public_hex, "hex"),
    // P-256 public key of the sender is not needed for opening;
    // supply the recipient's point as a well-formed placeholder.
    recipient.p256Public,
  );
  try {
    openEnvelope(vector.envelope, recipient, senderPublic, {
      expectedPrevDigest: vector.expected_prev_digest ?? GENESIS_DIGEST,
    });
  } catch (err) {
    return (err as { code?: string }).code ?? (err as Error).name;
  }
  return "ok";
}
