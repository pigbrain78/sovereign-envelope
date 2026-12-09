// Seal / open / verify for Sovereign Envelope v2 (SPEC sections 5-7).
//
// Construction (SPEC section 6.2): ECDH P-256 + HKDF-SHA256
// (info `"sev2/kek/v1"`) derives a KEK that wraps a fresh 32-byte DEK
// with AES-256-GCM; the payload (canonical bytes) is encrypted with
// AES-256-GCM under the DEK. Digest is SHA-256 over the canonical body;
// the Ed25519 signature is over the raw digest bytes.
//
// DEVIATION D1 (SPEC sections 5 and 6.2 as written are circular): the
// header object H defined in section 5 contains the `encryption`
// object including `wrapped_dek`, and section 6.2 step 3 wraps the
// DEK with AAD = H. AAD containing the wrap output is uncomputable.
// Resolution, pinned by the test vectors and implemented identically
// in both reference implementations: the DEK wrap uses AAD =
// canonical bytes of the header with the `wrapped_dek` field
// removed from the `encryption` object; the payload encryption
// uses AAD = canonical bytes of the full header H (including
// `wrapped_dek`). `wrapped_dek` is still bound by the digest
// (section 5, checked before any unwrap) and by the payload AAD,
// so tampering with it is detected at the digest step. This
// resolution is recorded here and in README.md; SPEC.md itself
// was not silently changed.
//
// Verification order is exactly SPEC section 7.2, with the exact
// error names. No plaintext is released on any failure.

import {
  createCipheriv,
  createDecipheriv,
  createECDH,
  createHash,
  createHmac,
  randomBytes,
  randomUUID,
  sign as cryptoSign,
  timingSafeEqual,
  verify as cryptoVerify,
} from "node:crypto";
import { CanonicalizationError, canonicalBytes, canonicalize } from "./canonical.js";
import {
  Identity,
  PublicIdentity,
  b64uDecode,
  b64uEncode,
  ed25519PrivateKeyObject,
  ed25519PublicKeyObject,
  p256PublicFromScalar,
  P256_ORDER,
} from "./keys.js";

export const ENVELOPE_VERSION = "2.0";
export const CANONICALIZATION = "drquinn-c14n-v1";
export const GENESIS_DIGEST = "0".repeat(64);
export const KEM_ID = "ECDH-P256-HKDF-SHA256-v1";
export const AEAD_ID = "AES-256-GCM";
export const SIGNATURE_ALGORITHM = "ed25519";
export const HKDF_INFO = Buffer.from("sev2/kek/v1", "ascii");
export const EXPIRY_LEEWAY_SECONDS = 300;
export const MAX_PLAINTEXT_BYTES = 1024 * 1024; // 1 MiB default
export const MAX_ENVELOPE_BYTES = 2 * 1024 * 1024; // 2 MiB default

const KNOWN_KEMS = new Set([KEM_ID]);
const KNOWN_AEADS = new Set([AEAD_ID]);
const KNOWN_SIGNATURE_ALGORITHMS = new Set([SIGNATURE_ALGORITHM]);

export type Envelope = Record<string, any>;

export class EnvelopeError extends Error {
  readonly code: string;
  constructor(code: string, message = "") {
    super(message || code);
    this.code = code;
  }
}

const TOP_LEVEL_FIELDS = new Set([
  "envelope_version",
  "trace_id",
  "event_type",
  "prev_digest",
  "created_at",
  "expires_at",
  "canonicalization",
  "encryption",
  "ciphertext",
  "digest",
  "signature",
  "seal_id",
]);
const REQUIRED_FIELDS = new Set([
  "envelope_version",
  "trace_id",
  "event_type",
  "prev_digest",
  "created_at",
  "canonicalization",
  "encryption",
  "ciphertext",
  "digest",
]);
const ENCRYPTION_FIELDS = new Set([
  "kem",
  "aead",
  "signature_algorithm",
  "ephemeral_public_key",
  "salt",
  "nonce",
  "wrap_nonce",
  "wrapped_dek",
  "sender_key_id",
  "recipient_key_id",
]);
const HEX64 = /^[0-9a-f]{64}$/;
const HEX128 = /^[0-9a-f]{128}$/;
const B64U = /^[A-Za-z0-9_-]*={0,2}$/;

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

function b64uDecodeChecked(text: unknown, expectedLen?: number): Buffer {
  if (typeof text !== "string" || !B64U.test(text)) {
    throw new EnvelopeError("malformed_envelope", "binary field is not valid base64url");
  }
  let raw: Buffer;
  try {
    raw = b64uDecode(text);
  } catch {
    throw new EnvelopeError("malformed_envelope", "binary field is not valid base64url");
  }
  if (expectedLen !== undefined && raw.length !== expectedLen) {
    throw new EnvelopeError(
      "malformed_envelope",
      `binary field has length ${raw.length}, expected ${expectedLen}`,
    );
  }
  return raw;
}

function hkdfKek(sharedSecret: Buffer, salt: Buffer): Buffer {
  // HKDF-SHA256, RFC 5869, one expand step: PRK = HMAC(salt, Z);
  // KEK = HMAC(PRK, info || 0x01) truncated to 32 bytes.
  const prk = createHmac("sha256", salt).update(sharedSecret).digest();
  return createHmac("sha256", prk)
    .update(Buffer.concat([HKDF_INFO, Buffer.from([0x01])]))
    .digest();
}

function ecdh(privateScalar: Buffer, peerPublicBytes: Buffer): Buffer {
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(privateScalar);
  try {
    return ecdh.computeSecret(peerPublicBytes);
  } catch {
    throw new EnvelopeError("unwrap_failed", "ephemeral public key is not a valid curve point");
  }
}

function parseTimestamp(text: string): number {
  const ms = Date.parse(text);
  if (Number.isNaN(ms)) {
    throw new EnvelopeError("malformed_envelope", `unparsable timestamp: ${text}`);
  }
  return ms;
}

export function headerOf(envelope: Envelope): Envelope {
  const header: Envelope = {};
  for (const [key, value] of Object.entries(envelope)) {
    if (!["ciphertext", "digest", "signature", "seal_id"].includes(key)) {
      header[key] = value;
    }
  }
  return header;
}

function wrapHeaderOf(envelope: Envelope): Envelope {
  // Header used as AAD for the DEK wrap (see Deviation D1): the header
  // with the `wrapped_dek` field removed from `encryption`.
  const header = headerOf(envelope);
  const encryption = { ...(header.encryption as Envelope) };
  delete encryption.wrapped_dek;
  return { ...header, encryption };
}

export function bodyOf(envelope: Envelope): Envelope {
  const body: Envelope = {};
  for (const [key, value] of Object.entries(envelope)) {
    if (!["digest", "signature", "seal_id"].includes(key)) {
      body[key] = value;
    }
  }
  return body;
}

export function digestOf(envelope: Envelope): string {
  return createHash("sha256").update(canonicalBytes(bodyOf(envelope))).digest("hex");
}

function aesGcmEncrypt(key: Buffer, nonce: Buffer, plaintext: Buffer, aad: Buffer): Buffer {
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(aad);
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

function aesGcmDecrypt(key: Buffer, nonce: Buffer, data: Buffer, aad: Buffer): Buffer {
  if (data.length < 16) throw new Error("ciphertext shorter than the 16-byte tag");
  const ciphertext = data.subarray(0, data.length - 16);
  const tag = data.subarray(data.length - 16);
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAuthTag(tag);
  decipher.setAAD(aad);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]);
}

// ---------------------------------------------------------------------------
// Seal
// ---------------------------------------------------------------------------

export interface SealOptions {
  prevDigest?: string;
  eventType?: string;
  traceId?: string;
  createdAt?: string;
  expiresAt?: string;
  /** Explicitly labelled test-vector mode (fixed keys/nonces). */
  vector?: {
    ephemeralP256ScalarHex: string;
    saltB64u: string;
    nonceB64u: string;
    wrapNonceB64u: string;
    dekHex: string;
  };
}

export function seal(
  payload: Record<string, unknown>,
  sender: Identity,
  recipient: PublicIdentity,
  options: SealOptions = {},
): Envelope {
  return sealPlaintextBytes(Buffer.from(canonicalBytes(payload)), sender, recipient, options, true);
}

/**
 * TEST-VECTOR USE ONLY. Seal already-encoded plaintext bytes without
 * canonicalizing them, so negative vectors can carry non-canonical
 * plaintext. Never used by `seal`.
 */
export function sealPlaintextBytes(
  plaintext: Buffer,
  sender: Identity,
  recipient: PublicIdentity,
  options: SealOptions = {},
  _fromSeal = false,
): Envelope {
  const prevDigest = options.prevDigest ?? GENESIS_DIGEST;
  const eventType = options.eventType ?? "envelope.sealed";
  if (plaintext.length > MAX_PLAINTEXT_BYTES) {
    throw new EnvelopeError("malformed_envelope", "plaintext exceeds the 1 MiB limit");
  }
  if (!HEX64.test(prevDigest)) {
    throw new EnvelopeError("malformed_envelope", "prev_digest must be 64 lowercase hex");
  }
  if (options.expiresAt !== undefined) parseTimestamp(options.expiresAt);

  let ephemeralScalar: Buffer;
  let salt: Buffer;
  let nonce: Buffer;
  let wrapNonce: Buffer;
  let dek: Buffer;
  if (options.vector !== undefined) {
    ephemeralScalar = Buffer.from(options.vector.ephemeralP256ScalarHex, "hex");
    salt = b64uDecode(options.vector.saltB64u);
    nonce = b64uDecode(options.vector.nonceB64u);
    wrapNonce = b64uDecode(options.vector.wrapNonceB64u);
    dek = Buffer.from(options.vector.dekHex, "hex");
  } else {
    do {
      ephemeralScalar = randomBytes(32);
    } while (
      BigInt("0x" + ephemeralScalar.toString("hex")) === 0n ||
      BigInt("0x" + ephemeralScalar.toString("hex")) >= P256_ORDER
    );
    salt = randomBytes(16);
    nonce = randomBytes(12);
    wrapNonce = randomBytes(12);
    dek = randomBytes(32);
  }

  const ephemeralPublic = p256PublicFromScalar(ephemeralScalar);
  const shared = ecdh(ephemeralScalar, recipient.p256Public);
  const kek = hkdfKek(shared, salt);

  const envelope: Envelope = {
    envelope_version: ENVELOPE_VERSION,
    trace_id: options.traceId ?? randomUUID(),
    event_type: eventType,
    prev_digest: prevDigest,
    created_at: options.createdAt ?? new Date().toISOString(),
    canonicalization: CANONICALIZATION,
    encryption: {
      kem: KEM_ID,
      aead: AEAD_ID,
      signature_algorithm: SIGNATURE_ALGORITHM,
      ephemeral_public_key: b64uEncode(ephemeralPublic),
      salt: b64uEncode(salt),
      nonce: b64uEncode(nonce),
      wrap_nonce: b64uEncode(wrapNonce),
      wrapped_dek: "", // placeholder; replaced after wrapping (D1)
      sender_key_id: sender.ed25519KeyId,
      recipient_key_id: recipient.p256KeyId,
    },
    ciphertext: "",
  };
  if (options.expiresAt !== undefined) envelope.expires_at = options.expiresAt;

  // Wrap the DEK under the KEK with AAD = header minus wrapped_dek (D1).
  const wrapAad = Buffer.from(canonicalBytes(wrapHeaderOf(envelope)));
  const wrappedDek = aesGcmEncrypt(kek, wrapNonce, dek, wrapAad);
  envelope.encryption.wrapped_dek = b64uEncode(wrappedDek);

  // Encrypt the payload under the DEK with AAD = full header.
  const aad = Buffer.from(canonicalBytes(headerOf(envelope)));
  envelope.ciphertext = b64uEncode(aesGcmEncrypt(dek, nonce, plaintext, aad));

  const digest = digestOf(envelope);
  envelope.digest = digest;
  envelope.signature = cryptoSign(
    null,
    Buffer.from(digest, "hex"),
    ed25519PrivateKeyObject(sender.ed25519Seed),
  ).toString("hex");
  envelope.seal_id = "sev2:envelope:" + digest;
  return envelope;
}

// ---------------------------------------------------------------------------
// Open (SPEC section 7.2, checks in order, no plaintext on failure)
// ---------------------------------------------------------------------------

function checkStructure(envelope: unknown): asserts envelope is Envelope {
  if (typeof envelope !== "object" || envelope === null || Array.isArray(envelope)) {
    throw new EnvelopeError("malformed_envelope", "envelope must be a JSON object");
  }
  let size: number;
  try {
    size = Buffer.byteLength(JSON.stringify(envelope), "utf-8");
  } catch {
    throw new EnvelopeError("malformed_envelope", "envelope is not JSON-serializable");
  }
  if (size > MAX_ENVELOPE_BYTES) {
    throw new EnvelopeError("malformed_envelope", "envelope exceeds the 2 MiB limit");
  }
  const env = envelope as Envelope;
  if ("payload" in env || "mac" in env) {
    throw new EnvelopeError("malformed_envelope", "v1 field payload/mac must be absent");
  }
  const unknown = Object.keys(env).filter((k) => !TOP_LEVEL_FIELDS.has(k));
  if (unknown.length > 0) {
    throw new EnvelopeError("malformed_envelope", `unknown top-level fields: ${unknown.sort()}`);
  }
  const missing = [...REQUIRED_FIELDS].filter((k) => !(k in env));
  if (missing.length > 0) {
    throw new EnvelopeError("malformed_envelope", `missing required fields: ${missing.sort()}`);
  }
  for (const field of [
    "envelope_version",
    "trace_id",
    "event_type",
    "prev_digest",
    "created_at",
    "canonicalization",
    "ciphertext",
    "digest",
  ]) {
    if (typeof env[field] !== "string") {
      throw new EnvelopeError("malformed_envelope", `${field} must be a string`);
    }
  }
  if (env.canonicalization !== CANONICALIZATION) {
    throw new EnvelopeError("malformed_envelope", "unknown canonicalization");
  }
  if (!HEX64.test(env.prev_digest)) {
    throw new EnvelopeError("malformed_envelope", "prev_digest must be 64 lowercase hex");
  }
  if (!HEX64.test(env.digest)) {
    throw new EnvelopeError("malformed_envelope", "digest must be 64 lowercase hex");
  }
  if ("signature" in env) {
    if (typeof env.signature !== "string" || !HEX128.test(env.signature)) {
      throw new EnvelopeError("malformed_envelope", "signature must be 128 lowercase hex");
    }
  }
  if ("seal_id" in env && typeof env.seal_id !== "string") {
    throw new EnvelopeError("malformed_envelope", "seal_id must be a string");
  }
  if ("expires_at" in env) {
    if (typeof env.expires_at !== "string") {
      throw new EnvelopeError("malformed_envelope", "expires_at must be a string");
    }
    parseTimestamp(env.expires_at);
  }
  parseTimestamp(env.created_at);
  const encryption = env.encryption;
  if (typeof encryption !== "object" || encryption === null || Array.isArray(encryption)) {
    throw new EnvelopeError("malformed_envelope", "encryption must be an object");
  }
  const unknownEnc = Object.keys(encryption).filter((k) => !ENCRYPTION_FIELDS.has(k));
  if (unknownEnc.length > 0) {
    throw new EnvelopeError("malformed_envelope", `unknown encryption fields: ${unknownEnc.sort()}`);
  }
  const missingEnc = [...ENCRYPTION_FIELDS].filter((k) => !(k in encryption));
  if (missingEnc.length > 0) {
    throw new EnvelopeError("malformed_envelope", `missing encryption fields: ${missingEnc.sort()}`);
  }
  for (const field of ["kem", "aead", "signature_algorithm", "sender_key_id", "recipient_key_id"]) {
    if (typeof encryption[field] !== "string") {
      throw new EnvelopeError("malformed_envelope", `encryption.${field} must be a string`);
    }
  }
  if (!KNOWN_KEMS.has(encryption.kem)) {
    throw new EnvelopeError("malformed_envelope", `unrecognized kem: ${encryption.kem}`);
  }
  if (!KNOWN_AEADS.has(encryption.aead)) {
    throw new EnvelopeError("malformed_envelope", `unrecognized aead: ${encryption.aead}`);
  }
  if (!KNOWN_SIGNATURE_ALGORITHMS.has(encryption.signature_algorithm)) {
    throw new EnvelopeError(
      "malformed_envelope",
      `unrecognized signature_algorithm: ${encryption.signature_algorithm}`,
    );
  }
  const ephemeral = b64uDecodeChecked(encryption.ephemeral_public_key, 65);
  if (ephemeral[0] !== 0x04) {
    throw new EnvelopeError("malformed_envelope", "ephemeral public key must be uncompressed (0x04)");
  }
  b64uDecodeChecked(encryption.salt, 16);
  b64uDecodeChecked(encryption.nonce, 12);
  b64uDecodeChecked(encryption.wrap_nonce, 12);
  b64uDecodeChecked(encryption.wrapped_dek, 48);
  const ciphertext = b64uDecodeChecked(env.ciphertext);
  if (ciphertext.length < 16) {
    throw new EnvelopeError("malformed_envelope", "ciphertext shorter than the 16-byte tag");
  }
}

export interface OpenOptions {
  expectedPrevDigest?: string;
  requireSignature?: boolean;
  now?: Date;
}

export function openEnvelope(
  envelope: Envelope,
  recipient: Identity,
  senderPublic: PublicIdentity,
  options: OpenOptions = {},
): Record<string, unknown> {
  const expectedPrevDigest = options.expectedPrevDigest ?? GENESIS_DIGEST;
  const requireSignature = options.requireSignature ?? true;
  const now = options.now ?? new Date();
  // 1. Version.
  if (typeof envelope !== "object" || envelope === null || Array.isArray(envelope)) {
    throw new EnvelopeError("malformed_envelope", "envelope must be a JSON object");
  }
  if ("envelope_version" in envelope && envelope.envelope_version !== ENVELOPE_VERSION) {
    throw new EnvelopeError(
      "unsupported_version",
      `envelope_version is ${JSON.stringify(envelope.envelope_version)}`,
    );
  }
  // 2. Structure.
  checkStructure(envelope);
  // 3. Expiry (300 s leeway).
  if ("expires_at" in envelope) {
    if (now.getTime() > parseTimestamp(envelope.expires_at) + EXPIRY_LEEWAY_SECONDS * 1000) {
      throw new EnvelopeError("expired_envelope", "envelope has expired");
    }
  }
  // 4. Digest (constant-time comparison).
  const recomputed = digestOf(envelope);
  if (
    !timingSafeEqual(Buffer.from(recomputed, "hex"), Buffer.from(envelope.digest, "hex"))
  ) {
    throw new EnvelopeError("digest_mismatch", "recomputed digest differs from digest");
  }
  // 5. Chain link.
  if (envelope.prev_digest !== expectedPrevDigest) {
    throw new EnvelopeError("chain_break", "prev_digest does not match the expected predecessor");
  }
  // 6. Signature.
  if (senderPublic.ed25519KeyId !== envelope.encryption.sender_key_id) {
    throw new EnvelopeError("signature_invalid", "sender_key_id does not match the sender public key");
  }
  const signature = envelope.signature as string | undefined;
  if (signature === undefined) {
    if (requireSignature) {
      throw new EnvelopeError("signature_missing", "signature is required but absent");
    }
  } else {
    let valid = false;
    try {
      valid = cryptoVerify(
        null,
        Buffer.from(envelope.digest, "hex"),
        ed25519PublicKeyObject(senderPublic.ed25519Public),
        Buffer.from(signature, "hex"),
      );
    } catch {
      valid = false;
    }
    if (!valid) {
      throw new EnvelopeError("signature_invalid", "signature verification failed");
    }
  }
  // 7. Key agreement + DEK unwrap.
  if (recipient.p256KeyId !== envelope.encryption.recipient_key_id) {
    throw new EnvelopeError("unwrap_failed", "recipient_key_id does not match the recipient key");
  }
  const encryption = envelope.encryption;
  const ephemeralPublic = b64uDecode(encryption.ephemeral_public_key);
  const salt = b64uDecode(encryption.salt);
  const wrapNonce = b64uDecode(encryption.wrap_nonce);
  const wrappedDek = b64uDecode(encryption.wrapped_dek);
  const shared = ecdh(recipient.p256Scalar, ephemeralPublic);
  const kek = hkdfKek(shared, salt);
  let dek: Buffer;
  try {
    dek = aesGcmDecrypt(
      kek,
      wrapNonce,
      wrappedDek,
      Buffer.from(canonicalBytes(wrapHeaderOf(envelope))),
    );
  } catch {
    throw new EnvelopeError("unwrap_failed", "DEK unwrap failed");
  }
  // 8. Decrypt.
  const nonce = b64uDecode(encryption.nonce);
  const ciphertext = b64uDecode(envelope.ciphertext);
  let plaintext: Buffer;
  try {
    plaintext = aesGcmDecrypt(dek, nonce, ciphertext, Buffer.from(canonicalBytes(headerOf(envelope))));
  } catch {
    throw new EnvelopeError("decrypt_failed", "AEAD open of the ciphertext failed");
  }
  if (plaintext.length > MAX_PLAINTEXT_BYTES) {
    throw new EnvelopeError("decrypt_failed", "plaintext exceeds the 1 MiB limit");
  }
  // 9. Plaintext must be canonical JSON.
  let text: string;
  let parsed: unknown;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(plaintext);
    parsed = JSON.parse(text);
  } catch {
    throw new EnvelopeError("plaintext_not_canonical", "decrypted bytes are not JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new EnvelopeError("plaintext_not_canonical", "payload must be a JSON object");
  }
  try {
    if (canonicalize(parsed) !== text) {
      throw new EnvelopeError("plaintext_not_canonical", "plaintext is not canonical");
    }
  } catch (err) {
    if (err instanceof EnvelopeError) throw err;
    if (err instanceof CanonicalizationError) {
      throw new EnvelopeError("plaintext_not_canonical", "plaintext is not canonical");
    }
    throw err;
  }
  return parsed as Record<string, unknown>;
}

// ---------------------------------------------------------------------------
// Verification without decryption (SPEC section 7.3)
// ---------------------------------------------------------------------------

export interface EnvelopeVerification {
  trace_id?: string;
  event_type?: string;
  digest?: string;
  ok: boolean;
  problems: string[];
}

export function verifyEnvelope(
  envelope: Envelope,
  senderPublic?: PublicIdentity,
  now?: Date,
): EnvelopeVerification {
  const problems: string[] = [];
  const traceId = typeof envelope === "object" && envelope !== null ? envelope.trace_id : undefined;
  const eventType =
    typeof envelope === "object" && envelope !== null ? envelope.event_type : undefined;
  const digest = typeof envelope === "object" && envelope !== null ? envelope.digest : undefined;
  const current = now ?? new Date();
  try {
    if (typeof envelope !== "object" || envelope === null || Array.isArray(envelope)) {
      throw new EnvelopeError("malformed_envelope", "envelope must be a JSON object");
    }
    if ("envelope_version" in envelope && envelope.envelope_version !== ENVELOPE_VERSION) {
      throw new EnvelopeError(
        "unsupported_version",
        `envelope_version is ${JSON.stringify(envelope.envelope_version)}`,
      );
    }
    checkStructure(envelope);
  } catch (err) {
    if (err instanceof EnvelopeError) {
      problems.push(`${err.code}: ${err.message}`);
      return { ok: false, problems, trace_id: traceId, event_type: eventType, digest };
    }
    throw err;
  }
  if ("expires_at" in envelope) {
    if (current.getTime() > parseTimestamp(envelope.expires_at) + EXPIRY_LEEWAY_SECONDS * 1000) {
      problems.push("expired_envelope: envelope has expired");
    }
  }
  const recomputed = digestOf(envelope);
  if (!timingSafeEqual(Buffer.from(recomputed, "hex"), Buffer.from(envelope.digest, "hex"))) {
    problems.push("digest_mismatch: recomputed digest differs from digest");
  }
  if (senderPublic !== undefined) {
    if (senderPublic.ed25519KeyId !== envelope.encryption.sender_key_id) {
      problems.push("signature_invalid: sender_key_id does not match the sender public key");
    }
    const signature = envelope.signature as string | undefined;
    if (signature === undefined) {
      problems.push("signature_missing: signature is required but absent");
    } else {
      let valid = false;
      try {
        valid = cryptoVerify(
          null,
          Buffer.from(envelope.digest, "hex"),
          ed25519PublicKeyObject(senderPublic.ed25519Public),
          Buffer.from(signature, "hex"),
        );
      } catch {
        valid = false;
      }
      if (!valid) problems.push("signature_invalid: signature verification failed");
    }
  } else if (envelope.signature === undefined) {
    problems.push("signature_missing: signature is required but absent");
  }
  return { ok: problems.length === 0, problems, trace_id: traceId, event_type: eventType, digest };
}

export interface ChainVerification {
  valid: boolean;
  events: number;
  broken_at: number | null;
  results: EnvelopeVerification[];
}

export function verifyChain(
  envelopes: Envelope[],
  senderPublic?: PublicIdentity,
  now?: Date,
): ChainVerification {
  const results: EnvelopeVerification[] = [];
  let prev = GENESIS_DIGEST;
  let brokenAt: number | null = null;
  for (let index = 0; index < envelopes.length; index++) {
    const envelope = envelopes[index];
    const result = verifyEnvelope(envelope, senderPublic, now);
    if (
      typeof envelope === "object" &&
      envelope !== null &&
      envelope.prev_digest !== prev
    ) {
      result.ok = false;
      result.problems.push(
        `chain_break: prev_digest ${envelope.prev_digest} does not match the preceding digest ${prev}`,
      );
    }
    if (!result.ok && brokenAt === null) brokenAt = index;
    results.push(result);
    if (typeof envelope === "object" && envelope !== null && typeof envelope.digest === "string") {
      prev = envelope.digest;
    }
  }
  return {
    valid: brokenAt === null && results.every((r) => r.ok),
    events: envelopes.length,
    broken_at: brokenAt,
    results,
  };
}
