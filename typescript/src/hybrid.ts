// EXPERIMENTAL hybrid recipient stanza: X25519 + ML-KEM-768.
//
// Labelling (precise, do not upgrade without a compliance proof):
// this is an HPKE-INSPIRED experimental prototype. It is NOT
// RFC 9180 HPKE, it is NOT X-Wing, and it is not part of the
// Sovereign Envelope v2 conformance contract (SPEC.md section 6.1
// keeps HYBRID-X25519-MLKEM768-v1 reserved; the v2 envelope opener
// still rejects this KEM id). No claim is made that this is
// "quantum-proof", unbreakable, or audited.
//
// Construction (single-shot, HPKE base-mode analogue: the sender is
// NOT authenticated by the stanza itself; pair it with the v2
// envelope's Ed25519 signature if sender authentication is needed):
//   ss_mlkem  = ML-KEM-768 encapsulate(recipient_mlkem_public)
//   ss_x25519 = X25519(ephemeral_private, recipient_x25519_public)
//   context   = {kem, recipient_key_id, recipient public keys
//                (x25519 raw, mlkem by SHA-256), encapsulations
//                (x25519 ephemeral raw, mlkem ciphertext by SHA-256),
//                purpose, approval_context, created_at, expires_at}
//   info      = "sev2/hybrid-exp/kek/v1" || 0x00 ||
//               SHA-256(canonical_bytes(context))
//   KEK       = HKDF-SHA256(ikm = ss_mlkem || ss_x25519,
//                           salt = 16 random bytes, info, 32)
//   wrapped_dek = AES-256-GCM(KEK, wrap_nonce, DEK,
//                             AAD = canonical header minus
//                                   wrapped_dek and ciphertext)
//   ciphertext  = AES-256-GCM(DEK, nonce, canonical payload,
//                             AAD = canonical header minus ciphertext)
// Purpose, approval context, and expiry are therefore bound three
// ways: HKDF info, wrap AAD, and payload AAD. Altering any of them,
// opening with the wrong recipient, or opening after expiry fails
// closed and releases no plaintext.
//
// Primitives are established libraries only, nothing hand-rolled:
// ML-KEM-768 from @noble/post-quantum (MIT), X25519 from
// @noble/curves (MIT), HKDF-SHA256 / AES-256-GCM / SHA-256 from
// Node `crypto`. The Python counterpart
// (python/sovereign_envelope/hybrid.py) uses `cryptography`
// (MLKEM768, X25519, HKDF, AESGCM) and opens the same vectors.

import {
  createCipheriv,
  createDecipheriv,
  createHash,
  hkdfSync,
  randomBytes,
} from "node:crypto";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { x25519 } from "@noble/curves/ed25519.js";
import { CanonicalizationError, canonicalBytes, canonicalize } from "./canonical.js";
import { EnvelopeError, EXPIRY_LEEWAY_SECONDS, MAX_PLAINTEXT_BYTES } from "./envelope.js";
import { b64uDecode, b64uEncode } from "./keys.js";

export const HYBRID_STANZA_VERSION = "exp-1";
export const HYBRID_STANZA_TYPE = "sev-hybrid-recipient-stanza";
export const HYBRID_KEM_ID = "EXP-HYBRID-X25519-MLKEM768-HKDF-SHA256-v1";
export const HYBRID_COMPLIANCE_LABEL =
  "HPKE-inspired experimental prototype; not RFC 9180 HPKE, not X-Wing";

const X25519_PUBLIC_LEN = 32;
const X25519_PRIVATE_LEN = 32;
const MLKEM768_PUBLIC_LEN = 1184;
const MLKEM768_SEED_LEN = 64;
const MLKEM768_CIPHERTEXT_LEN = 1088;
const MAX_STANZA_BYTES = 2 * 1024 * 1024;

const TOP_LEVEL_FIELDS = new Set([
  "stanza_version",
  "type",
  "kem",
  "aead",
  "experimental",
  "compliance",
  "recipient_key_id",
  "purpose",
  "approval_context",
  "created_at",
  "expires_at",
  "enc",
  "salt",
  "nonce",
  "wrap_nonce",
  "wrapped_dek",
  "ciphertext",
]);
const ENC_FIELDS = new Set(["x25519_ephemeral_public_key", "mlkem768_ciphertext"]);
const B64U = /^[A-Za-z0-9_-]*={0,2}$/;

export type HybridStanza = Record<string, any>;

function sha256Hex(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function hybridRecipientKeyId(
  x25519Public: Uint8Array,
  mlkem768Public: Uint8Array,
): string {
  const digest = createHash("sha256")
    .update(Buffer.from("sev2/hybrid-exp/recipient/v1\0", "ascii"))
    .update(x25519Public)
    .update(mlkem768Public)
    .digest("hex");
  return "hybrid-exp-" + digest.slice(0, 16);
}

export class HybridPublicKey {
  readonly x25519Public: Buffer;
  readonly mlkem768Public: Buffer;

  constructor(x25519Public: Uint8Array, mlkem768Public: Uint8Array) {
    if (x25519Public.length !== X25519_PUBLIC_LEN) {
      throw new EnvelopeError("malformed_envelope", "X25519 public key must be 32 bytes");
    }
    if (mlkem768Public.length !== MLKEM768_PUBLIC_LEN) {
      throw new EnvelopeError("malformed_envelope", "ML-KEM-768 public key must be 1184 bytes");
    }
    this.x25519Public = Buffer.from(x25519Public);
    this.mlkem768Public = Buffer.from(mlkem768Public);
  }

  get recipientKeyId(): string {
    return hybridRecipientKeyId(this.x25519Public, this.mlkem768Public);
  }

  toJSON(): Record<string, string> {
    return {
      x25519_public_b64u: b64uEncode(this.x25519Public),
      mlkem768_public_b64u: b64uEncode(this.mlkem768Public),
      recipient_key_id: this.recipientKeyId,
    };
  }

  static fromJSON(data: Record<string, any>): HybridPublicKey {
    const pub = new HybridPublicKey(
      b64uDecode(data.x25519_public_b64u),
      b64uDecode(data.mlkem768_public_b64u),
    );
    if (data.recipient_key_id !== undefined && data.recipient_key_id !== pub.recipientKeyId) {
      throw new EnvelopeError(
        "malformed_envelope",
        "recipient_key_id does not hash from the public keys",
      );
    }
    return pub;
  }
}

export class HybridRecipientKey {
  readonly x25519Private: Buffer;
  readonly mlkem768Seed: Buffer;
  private readonly mlkemSecretKey: Uint8Array;
  private readonly mlkemPublicKey: Uint8Array;

  constructor(x25519Private: Uint8Array, mlkem768Seed: Uint8Array) {
    if (x25519Private.length !== X25519_PRIVATE_LEN) {
      throw new EnvelopeError("malformed_envelope", "X25519 private key must be 32 bytes");
    }
    if (mlkem768Seed.length !== MLKEM768_SEED_LEN) {
      throw new EnvelopeError("malformed_envelope", "ML-KEM-768 seed must be 64 bytes");
    }
    this.x25519Private = Buffer.from(x25519Private);
    this.mlkem768Seed = Buffer.from(mlkem768Seed);
    const kp = ml_kem768.keygen(new Uint8Array(this.mlkem768Seed));
    this.mlkemSecretKey = kp.secretKey;
    this.mlkemPublicKey = kp.publicKey;
  }

  public(): HybridPublicKey {
    return new HybridPublicKey(
      x25519.getPublicKey(new Uint8Array(this.x25519Private)),
      this.mlkemPublicKey,
    );
  }

  get recipientKeyId(): string {
    return this.public().recipientKeyId;
  }

  /** Internal: expanded ML-KEM secret key for decapsulation. */
  mlkemSecret(): Uint8Array {
    return this.mlkemSecretKey;
  }

  toJSON(): Record<string, string> {
    return {
      x25519_private_hex: this.x25519Private.toString("hex"),
      mlkem768_seed_hex: this.mlkem768Seed.toString("hex"),
      recipient_key_id: this.recipientKeyId,
    };
  }

  static fromJSON(data: Record<string, any>): HybridRecipientKey {
    const key = new HybridRecipientKey(
      Buffer.from(data.x25519_private_hex, "hex"),
      Buffer.from(data.mlkem768_seed_hex, "hex"),
    );
    if (data.recipient_key_id !== undefined && data.recipient_key_id !== key.recipientKeyId) {
      throw new EnvelopeError(
        "malformed_envelope",
        "recipient_key_id does not hash from the private keys",
      );
    }
    return key;
  }
}

export function generateHybridRecipientKey(): HybridRecipientKey {
  return new HybridRecipientKey(randomBytes(32), randomBytes(64));
}

// ---------------------------------------------------------------------------
// Helpers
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

function parseTimestamp(text: unknown, field: string): number {
  if (typeof text !== "string") {
    throw new EnvelopeError("malformed_envelope", `${field} must be a string`);
  }
  const ms = Date.parse(text);
  if (Number.isNaN(ms)) {
    throw new EnvelopeError("malformed_envelope", `unparsable timestamp: ${text}`);
  }
  return ms;
}

function aesGcmEncrypt(key: Buffer, nonce: Buffer, plaintext: Buffer, aad: Buffer): Buffer {
  const cipher = createCipheriv("aes-256-gcm", key, nonce);
  cipher.setAAD(aad);
  return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

function aesGcmDecrypt(key: Buffer, nonce: Buffer, data: Buffer, aad: Buffer): Buffer {
  if (data.length < 16) throw new Error("ciphertext shorter than the 16-byte tag");
  const decipher = createDecipheriv("aes-256-gcm", key, nonce);
  decipher.setAuthTag(data.subarray(data.length - 16));
  decipher.setAAD(aad);
  return Buffer.concat([decipher.update(data.subarray(0, data.length - 16)), decipher.final()]);
}

function headerWithout(stanza: HybridStanza, fields: string[]): HybridStanza {
  const header: HybridStanza = {};
  for (const [key, value] of Object.entries(stanza)) {
    if (!fields.includes(key)) header[key] = value;
  }
  return header;
}

interface ContextParts {
  recipient: HybridPublicKey;
  ephemeralX25519Public: Uint8Array;
  mlkemCiphertext: Uint8Array;
  purpose: string;
  approvalContext: Record<string, unknown>;
  createdAt: string;
  expiresAt: string;
}

function deriveKek(
  mlkemSharedSecret: Uint8Array,
  x25519SharedSecret: Uint8Array,
  salt: Buffer,
  parts: ContextParts,
): Buffer {
  if (mlkemSharedSecret.length !== 32 || x25519SharedSecret.length !== 32) {
    throw new EnvelopeError("unwrap_failed", "shared secret has unexpected length");
  }
  if (x25519SharedSecret.every((b) => b === 0)) {
    // RFC 7748 contributory-behaviour check: an all-zero X25519
    // output means a low-order peer point; never derive from it.
    throw new EnvelopeError("unwrap_failed", "X25519 shared secret is all zero");
  }
  const context = {
    kem: HYBRID_KEM_ID,
    recipient_key_id: parts.recipient.recipientKeyId,
    recipient_x25519_public_key: b64uEncode(parts.recipient.x25519Public),
    recipient_mlkem768_public_key_sha256: sha256Hex(parts.recipient.mlkem768Public),
    enc_x25519_ephemeral_public_key: b64uEncode(Buffer.from(parts.ephemeralX25519Public)),
    enc_mlkem768_ciphertext_sha256: sha256Hex(parts.mlkemCiphertext),
    purpose: parts.purpose,
    approval_context: parts.approvalContext,
    created_at: parts.createdAt,
    expires_at: parts.expiresAt,
  };
  const info = Buffer.concat([
    Buffer.from("sev2/hybrid-exp/kek/v1\0", "ascii"),
    createHash("sha256").update(canonicalBytes(context)).digest(),
  ]);
  const ikm = Buffer.concat([Buffer.from(mlkemSharedSecret), Buffer.from(x25519SharedSecret)]);
  return Buffer.from(hkdfSync("sha256", ikm, salt, info, 32));
}

function validatePurposeAndContext(
  purpose: unknown,
  approvalContext: unknown,
): { purpose: string; approvalContext: Record<string, unknown> } {
  if (typeof purpose !== "string" || purpose.length === 0) {
    throw new EnvelopeError("malformed_envelope", "purpose must be a non-empty string");
  }
  if (
    typeof approvalContext !== "object" ||
    approvalContext === null ||
    Array.isArray(approvalContext)
  ) {
    throw new EnvelopeError("malformed_envelope", "approval_context must be a JSON object");
  }
  try {
    canonicalize(approvalContext);
  } catch (err) {
    if (err instanceof CanonicalizationError) {
      throw new EnvelopeError("malformed_envelope", "approval_context is not canonicalizable");
    }
    throw err;
  }
  return { purpose, approvalContext: approvalContext as Record<string, unknown> };
}

// ---------------------------------------------------------------------------
// Seal
// ---------------------------------------------------------------------------

export interface HybridSealOptions {
  /** Required: what this stanza is for. Bound into the KEK and AAD. */
  purpose: string;
  /** Required: approval context object. Bound into the KEK and AAD. */
  approvalContext: Record<string, unknown>;
  /** Required ISO-8601 UTC expiry. Opening after it fails closed. */
  expiresAt: string;
  createdAt?: string;
  /**
   * Explicitly labelled test-vector mode (fixed keys/randomness).
   * Production callers must never pass this.
   */
  vector?: {
    ephemeralX25519PrivateHex: string;
    mlkemEncapsSeedHex: string;
    saltB64u: string;
    nonceB64u: string;
    wrapNonceB64u: string;
    dekHex: string;
  };
}

export function sealHybrid(
  payload: Record<string, unknown>,
  recipient: HybridPublicKey,
  options: HybridSealOptions,
): HybridStanza {
  const { purpose, approvalContext } = validatePurposeAndContext(
    options.purpose,
    options.approvalContext,
  );
  const createdAt = options.createdAt ?? new Date().toISOString();
  const createdMs = parseTimestamp(createdAt, "created_at");
  const expiresMs = parseTimestamp(options.expiresAt, "expires_at");
  if (expiresMs <= createdMs) {
    throw new EnvelopeError("malformed_envelope", "expires_at must be after created_at");
  }
  const plaintext = Buffer.from(canonicalBytes(payload));
  if (plaintext.length > MAX_PLAINTEXT_BYTES) {
    throw new EnvelopeError("malformed_envelope", "plaintext exceeds the 1 MiB limit");
  }

  let ephemeralPrivate: Buffer;
  let mlkemEncapsSeed: Uint8Array | undefined;
  let salt: Buffer;
  let nonce: Buffer;
  let wrapNonce: Buffer;
  let dek: Buffer;
  if (options.vector !== undefined) {
    ephemeralPrivate = Buffer.from(options.vector.ephemeralX25519PrivateHex, "hex");
    mlkemEncapsSeed = new Uint8Array(Buffer.from(options.vector.mlkemEncapsSeedHex, "hex"));
    salt = b64uDecode(options.vector.saltB64u);
    nonce = b64uDecode(options.vector.nonceB64u);
    wrapNonce = b64uDecode(options.vector.wrapNonceB64u);
    dek = Buffer.from(options.vector.dekHex, "hex");
  } else {
    ephemeralPrivate = randomBytes(32);
    salt = randomBytes(16);
    nonce = randomBytes(12);
    wrapNonce = randomBytes(12);
    dek = randomBytes(32);
  }
  if (ephemeralPrivate.length !== 32 || dek.length !== 32) {
    throw new EnvelopeError("malformed_envelope", "test-vector key material has wrong length");
  }

  let ephemeralPublic: Uint8Array;
  let x25519Shared: Uint8Array;
  let mlkemCiphertext: Uint8Array;
  let mlkemShared: Uint8Array;
  try {
    ephemeralPublic = x25519.getPublicKey(new Uint8Array(ephemeralPrivate));
    x25519Shared = x25519.getSharedSecret(
      new Uint8Array(ephemeralPrivate),
      new Uint8Array(recipient.x25519Public),
    );
    const enc = ml_kem768.encapsulate(
      new Uint8Array(recipient.mlkem768Public),
      mlkemEncapsSeed,
    );
    mlkemCiphertext = enc.cipherText;
    mlkemShared = enc.sharedSecret;
  } catch (err) {
    if (err instanceof EnvelopeError) throw err;
    throw new EnvelopeError("unwrap_failed", "hybrid encapsulation failed");
  }

  const kek = deriveKek(mlkemShared, x25519Shared, salt, {
    recipient,
    ephemeralX25519Public: ephemeralPublic,
    mlkemCiphertext,
    purpose,
    approvalContext,
    createdAt,
    expiresAt: options.expiresAt,
  });

  const stanza: HybridStanza = {
    stanza_version: HYBRID_STANZA_VERSION,
    type: HYBRID_STANZA_TYPE,
    kem: HYBRID_KEM_ID,
    aead: "AES-256-GCM",
    experimental: true,
    compliance: HYBRID_COMPLIANCE_LABEL,
    recipient_key_id: recipient.recipientKeyId,
    purpose,
    approval_context: approvalContext,
    created_at: createdAt,
    expires_at: options.expiresAt,
    enc: {
      x25519_ephemeral_public_key: b64uEncode(Buffer.from(ephemeralPublic)),
      mlkem768_ciphertext: b64uEncode(Buffer.from(mlkemCiphertext)),
    },
    salt: b64uEncode(salt),
    nonce: b64uEncode(nonce),
    wrap_nonce: b64uEncode(wrapNonce),
    wrapped_dek: "", // placeholder; replaced after wrapping
    ciphertext: "",
  };

  const wrapAad = Buffer.from(
    canonicalBytes(headerWithout(stanza, ["wrapped_dek", "ciphertext"])),
  );
  stanza.wrapped_dek = b64uEncode(aesGcmEncrypt(kek, wrapNonce, dek, wrapAad));
  const aad = Buffer.from(canonicalBytes(headerWithout(stanza, ["ciphertext"])));
  stanza.ciphertext = b64uEncode(aesGcmEncrypt(dek, nonce, plaintext, aad));
  return stanza;
}

// ---------------------------------------------------------------------------
// Open (fail closed, no plaintext on any failure)
// ---------------------------------------------------------------------------

export interface HybridOpenOptions {
  now?: Date;
  /** If given, the stanza purpose must equal this exactly. */
  expectedPurpose?: string;
  /** If given, the stanza approval context must equal this exactly. */
  expectedApprovalContext?: Record<string, unknown>;
}

function checkStructure(stanza: unknown): asserts stanza is HybridStanza {
  if (typeof stanza !== "object" || stanza === null || Array.isArray(stanza)) {
    throw new EnvelopeError("malformed_envelope", "stanza must be a JSON object");
  }
  const size = Buffer.byteLength(JSON.stringify(stanza), "utf-8");
  if (size > MAX_STANZA_BYTES) {
    throw new EnvelopeError("malformed_envelope", "stanza exceeds the 2 MiB limit");
  }
  const s = stanza as HybridStanza;
  const unknown = Object.keys(s).filter((k) => !TOP_LEVEL_FIELDS.has(k));
  if (unknown.length > 0) {
    throw new EnvelopeError("malformed_envelope", `unknown stanza fields: ${unknown.sort()}`);
  }
  const missing = [...TOP_LEVEL_FIELDS].filter((k) => !(k in s));
  if (missing.length > 0) {
    throw new EnvelopeError("malformed_envelope", `missing stanza fields: ${missing.sort()}`);
  }
  if (s.stanza_version !== HYBRID_STANZA_VERSION || s.type !== HYBRID_STANZA_TYPE) {
    throw new EnvelopeError("unsupported_version", "not an exp-1 hybrid recipient stanza");
  }
  if (s.kem !== HYBRID_KEM_ID) {
    throw new EnvelopeError("malformed_envelope", `unrecognized kem: ${s.kem}`);
  }
  if (s.aead !== "AES-256-GCM") {
    throw new EnvelopeError("malformed_envelope", `unrecognized aead: ${s.aead}`);
  }
  if (s.experimental !== true || s.compliance !== HYBRID_COMPLIANCE_LABEL) {
    throw new EnvelopeError(
      "malformed_envelope",
      "stanza must carry the experimental HPKE-inspired label",
    );
  }
  if (typeof s.recipient_key_id !== "string" || s.recipient_key_id.length === 0) {
    throw new EnvelopeError("malformed_envelope", "recipient_key_id must be a string");
  }
  validatePurposeAndContext(s.purpose, s.approval_context);
  parseTimestamp(s.created_at, "created_at");
  parseTimestamp(s.expires_at, "expires_at");
  const enc = s.enc;
  if (typeof enc !== "object" || enc === null || Array.isArray(enc)) {
    throw new EnvelopeError("malformed_envelope", "enc must be an object");
  }
  const unknownEnc = Object.keys(enc).filter((k) => !ENC_FIELDS.has(k));
  if (unknownEnc.length > 0) {
    throw new EnvelopeError("malformed_envelope", `unknown enc fields: ${unknownEnc.sort()}`);
  }
  b64uDecodeChecked(enc.x25519_ephemeral_public_key, X25519_PUBLIC_LEN);
  b64uDecodeChecked(enc.mlkem768_ciphertext, MLKEM768_CIPHERTEXT_LEN);
  b64uDecodeChecked(s.salt, 16);
  b64uDecodeChecked(s.nonce, 12);
  b64uDecodeChecked(s.wrap_nonce, 12);
  b64uDecodeChecked(s.wrapped_dek, 48);
  const ciphertext = b64uDecodeChecked(s.ciphertext);
  if (ciphertext.length < 16) {
    throw new EnvelopeError("malformed_envelope", "ciphertext shorter than the 16-byte tag");
  }
}

export function openHybrid(
  stanza: HybridStanza,
  recipient: HybridRecipientKey,
  options: HybridOpenOptions = {},
): Record<string, unknown> {
  checkStructure(stanza);
  const now = options.now ?? new Date();
  // Expiry before any key work (300 s leeway, as in SPEC section 7.2).
  if (now.getTime() > parseTimestamp(stanza.expires_at, "expires_at") + EXPIRY_LEEWAY_SECONDS * 1000) {
    throw new EnvelopeError("expired_envelope", "hybrid stanza has expired");
  }
  // Caller-expected context, checked before unwrap.
  if (options.expectedPurpose !== undefined && stanza.purpose !== options.expectedPurpose) {
    throw new EnvelopeError("context_mismatch", "stanza purpose does not match expected purpose");
  }
  if (
    options.expectedApprovalContext !== undefined &&
    canonicalize(stanza.approval_context) !== canonicalize(options.expectedApprovalContext)
  ) {
    throw new EnvelopeError(
      "context_mismatch",
      "stanza approval_context does not match expected approval context",
    );
  }
  const recipientPublic = recipient.public();
  if (stanza.recipient_key_id !== recipientPublic.recipientKeyId) {
    throw new EnvelopeError("unwrap_failed", "recipient_key_id does not match the recipient key");
  }

  const ephemeralPublic = b64uDecode(stanza.enc.x25519_ephemeral_public_key);
  const mlkemCiphertext = b64uDecode(stanza.enc.mlkem768_ciphertext);
  let x25519Shared: Uint8Array;
  let mlkemShared: Uint8Array;
  try {
    x25519Shared = x25519.getSharedSecret(
      new Uint8Array(recipient.x25519Private),
      new Uint8Array(ephemeralPublic),
    );
    mlkemShared = ml_kem768.decapsulate(
      new Uint8Array(mlkemCiphertext),
      recipient.mlkemSecret(),
    );
  } catch {
    throw new EnvelopeError("unwrap_failed", "hybrid decapsulation failed");
  }

  const kek = deriveKek(mlkemShared, x25519Shared, b64uDecode(stanza.salt), {
    recipient: recipientPublic,
    ephemeralX25519Public: ephemeralPublic,
    mlkemCiphertext,
    purpose: stanza.purpose,
    approvalContext: stanza.approval_context,
    createdAt: stanza.created_at,
    expiresAt: stanza.expires_at,
  });

  let dek: Buffer;
  try {
    dek = aesGcmDecrypt(
      kek,
      b64uDecode(stanza.wrap_nonce),
      b64uDecode(stanza.wrapped_dek),
      Buffer.from(canonicalBytes(headerWithout(stanza, ["wrapped_dek", "ciphertext"]))),
    );
  } catch {
    throw new EnvelopeError("unwrap_failed", "DEK unwrap failed");
  }
  let plaintext: Buffer;
  try {
    plaintext = aesGcmDecrypt(
      dek,
      b64uDecode(stanza.nonce),
      b64uDecode(stanza.ciphertext),
      Buffer.from(canonicalBytes(headerWithout(stanza, ["ciphertext"]))),
    );
  } catch {
    throw new EnvelopeError("decrypt_failed", "AEAD open of the ciphertext failed");
  }
  if (plaintext.length > MAX_PLAINTEXT_BYTES) {
    throw new EnvelopeError("decrypt_failed", "plaintext exceeds the 1 MiB limit");
  }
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
    throw new EnvelopeError("plaintext_not_canonical", "plaintext is not canonical");
  }
  return parsed as Record<string, unknown>;
}
