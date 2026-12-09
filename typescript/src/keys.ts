// Identity keys for Sovereign Envelope v2 (SPEC section 8).
//
// Each actor holds two long-term keypairs, never reused across
// algorithms: an Ed25519 signing keypair and a P-256 ECDH keypair.
//
// Key id: `"<alg>-" + hex(SHA-256(raw_public_key))[:16]`.
// Key ids are lookup hints, not trust anchors: loading code verifies
// a public key hashes to its claimed id.
//
// Key resolution order: explicit key, then environment variable
// (hex-encoded), then a file at mode 0600 in a private directory,
// then an ephemeral per-process keypair with `key_source` reported
// as `"ephemeral"`.
//
// Environment variables (hex-encoded):
// - `<PREFIX>_ED25519_SEED_HEX` (32-byte Ed25519 seed)
// - `<PREFIX>_P256_SCALAR_HEX` (32-byte P-256 private scalar)
//
// Identity file format (JSON, written at mode 0600, directory 0700)
// and public-key file format are shared with the Python CLI; see
// python/sovereign_envelope/keys.py for the field layout.

import {
  createHash,
  createECDH,
  createPrivateKey,
  createPublicKey,
  randomBytes,
} from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import type { KeyObject } from "node:crypto";

export const P256_ORDER = BigInt(
  "0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551",
);

export function keyId(alg: string, rawPublicKey: Buffer): string {
  if (alg !== "ed25519" && alg !== "p256") {
    throw new Error(`unknown key algorithm for key id: ${alg}`);
  }
  return (
    alg + "-" + createHash("sha256").update(rawPublicKey).digest("hex").slice(0, 16)
  );
}

export function b64uEncode(data: Buffer | Uint8Array): string {
  return Buffer.from(data).toString("base64url");
}

const B64U_RE = /^[A-Za-z0-9_-]*={0,2}$/;

export function b64uDecode(text: string): Buffer {
  if (typeof text !== "string" || !B64U_RE.test(text)) {
    throw new Error("value is not valid base64url");
  }
  return Buffer.from(text, "base64url");
}

// PKCS#8 DER prefix for a raw 32-byte Ed25519 seed (RFC 8410).
const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");

export function ed25519PrivateKeyObject(seed: Buffer): KeyObject {
  if (seed.length !== 32) throw new Error("Ed25519 seed must be 32 bytes");
  return createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  });
}

export function ed25519PublicKeyObject(rawPublic: Buffer): KeyObject {
  if (rawPublic.length !== 32) throw new Error("Ed25519 public key must be 32 bytes");
  return createPublicKey({
    key: { kty: "OKP", crv: "Ed25519", x: rawPublic.toString("base64url") },
    format: "jwk",
  });
}

export function ed25519PublicFromSeed(seed: Buffer): Buffer {
  const privateKey = ed25519PrivateKeyObject(seed);
  const publicKey = createPublicKey(privateKey);
  return Buffer.from(
    (publicKey.export({ format: "jwk" }).x as string) ?? "",
    "base64url",
  );
}

export function p256PublicFromScalar(scalar: Buffer): Buffer {
  if (scalar.length !== 32) throw new Error("P-256 scalar must be 32 bytes");
  const value = BigInt("0x" + scalar.toString("hex"));
  if (value < 1n || value >= P256_ORDER) {
    throw new Error("P-256 scalar out of range");
  }
  const ecdh = createECDH("prime256v1");
  ecdh.setPrivateKey(scalar);
  return Buffer.from(ecdh.getPublicKey());
}

export interface IdentityData {
  ed25519Seed: Buffer;
  p256Scalar: Buffer;
}

export class Identity {
  readonly ed25519Seed: Buffer;
  readonly p256Scalar: Buffer;

  constructor(ed25519Seed: Buffer, p256Scalar: Buffer) {
    if (ed25519Seed.length !== 32) throw new Error("Ed25519 seed must be 32 bytes");
    if (p256Scalar.length !== 32) throw new Error("P-256 scalar must be 32 bytes");
    const value = BigInt("0x" + p256Scalar.toString("hex"));
    if (value < 1n || value >= P256_ORDER) {
      throw new Error("P-256 scalar out of range");
    }
    this.ed25519Seed = Buffer.from(ed25519Seed);
    this.p256Scalar = Buffer.from(p256Scalar);
  }

  get ed25519Public(): Buffer {
    return ed25519PublicFromSeed(this.ed25519Seed);
  }

  get p256Public(): Buffer {
    return p256PublicFromScalar(this.p256Scalar);
  }

  get ed25519KeyId(): string {
    return keyId("ed25519", this.ed25519Public);
  }

  get p256KeyId(): string {
    return keyId("p256", this.p256Public);
  }

  public(): PublicIdentity {
    return new PublicIdentity(this.ed25519Public, this.p256Public);
  }

  toDict(): Record<string, string> {
    return {
      ed25519_seed_hex: this.ed25519Seed.toString("hex"),
      p256_scalar_hex: this.p256Scalar.toString("hex"),
      ed25519_public_hex: this.ed25519Public.toString("hex"),
      p256_public_b64u: b64uEncode(this.p256Public),
      ed25519_key_id: this.ed25519KeyId,
      p256_key_id: this.p256KeyId,
    };
  }

  static fromDict(data: Record<string, unknown>): Identity {
    const identity = new Identity(
      Buffer.from(data.ed25519_seed_hex as string, "hex"),
      Buffer.from(data.p256_scalar_hex as string, "hex"),
    );
    if (
      data.ed25519_public_hex !== undefined &&
      data.ed25519_public_hex !== identity.ed25519Public.toString("hex")
    ) {
      throw new Error("Ed25519 public key does not match private seed");
    }
    if (
      data.p256_public_b64u !== undefined &&
      !b64uDecode(data.p256_public_b64u as string).equals(identity.p256Public)
    ) {
      throw new Error("P-256 public key does not match private scalar");
    }
    if (data.ed25519_key_id !== undefined && data.ed25519_key_id !== identity.ed25519KeyId) {
      throw new Error("Ed25519 key id does not match public key");
    }
    if (data.p256_key_id !== undefined && data.p256_key_id !== identity.p256KeyId) {
      throw new Error("P-256 key id does not match public key");
    }
    return identity;
  }
}

export class PublicIdentity {
  readonly ed25519Public: Buffer;
  readonly p256Public: Buffer;

  constructor(ed25519Public: Buffer, p256Public: Buffer) {
    if (ed25519Public.length !== 32) {
      throw new Error("Ed25519 public key must be 32 bytes");
    }
    if (p256Public.length !== 65 || p256Public[0] !== 0x04) {
      throw new Error("P-256 public key must be a 65-byte uncompressed point");
    }
    // Reject points not on the curve before use: ECDH with a throwaway
    // private key fails on an invalid peer point.
    const ecdh = createECDH("prime256v1");
    ecdh.setPrivateKey(Buffer.concat([Buffer.alloc(31, 0), Buffer.from([1])]));
    ecdh.computeSecret(p256Public);
    this.ed25519Public = Buffer.from(ed25519Public);
    this.p256Public = Buffer.from(p256Public);
  }

  get ed25519KeyId(): string {
    return keyId("ed25519", this.ed25519Public);
  }

  get p256KeyId(): string {
    return keyId("p256", this.p256Public);
  }

  toDict(): Record<string, string> {
    return {
      ed25519_public_hex: this.ed25519Public.toString("hex"),
      p256_public_b64u: b64uEncode(this.p256Public),
      ed25519_key_id: this.ed25519KeyId,
      p256_key_id: this.p256KeyId,
    };
  }

  static fromDict(data: Record<string, unknown>): PublicIdentity {
    const pub = new PublicIdentity(
      Buffer.from(data.ed25519_public_hex as string, "hex"),
      b64uDecode(data.p256_public_b64u as string),
    );
    if (data.ed25519_key_id !== undefined && data.ed25519_key_id !== pub.ed25519KeyId) {
      throw new Error("Ed25519 key id does not match public key");
    }
    if (data.p256_key_id !== undefined && data.p256_key_id !== pub.p256KeyId) {
      throw new Error("P-256 key id does not match public key");
    }
    return pub;
  }
}

export function generateIdentity(): Identity {
  let scalar: Buffer;
  do {
    scalar = randomBytes(32);
  } while (BigInt("0x" + scalar.toString("hex")) < 1n ||
    BigInt("0x" + scalar.toString("hex")) >= P256_ORDER);
  return new Identity(randomBytes(32), scalar);
}

export function saveIdentity(identity: Identity, filePath: string): string {
  fs.mkdirSync(path.dirname(filePath), { recursive: true, mode: 0o700 });
  try {
    fs.chmodSync(path.dirname(filePath), 0o700);
  } catch {
    // Directory may be shared; best effort only.
  }
  fs.writeFileSync(filePath, JSON.stringify(identity.toDict(), null, 2) + "\n", {
    encoding: "utf-8",
  });
  fs.chmodSync(filePath, 0o600);
  return filePath;
}

export function loadIdentityFile(filePath: string): Identity {
  return Identity.fromDict(JSON.parse(fs.readFileSync(filePath, "utf-8")));
}

export function savePublicIdentity(pub: PublicIdentity, filePath: string): string {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(pub.toDict(), null, 2) + "\n", {
    encoding: "utf-8",
  });
  return filePath;
}

export function loadPublicIdentityFile(filePath: string): PublicIdentity {
  return PublicIdentity.fromDict(JSON.parse(fs.readFileSync(filePath, "utf-8")));
}

export function loadIdentity(
  explicit?: Identity | Record<string, unknown>,
  keyDir?: string,
  envPrefix = "SEV2",
): { identity: Identity; keySource: string } {
  if (explicit !== undefined) {
    if (explicit instanceof Identity) return { identity: explicit, keySource: "explicit" };
    return { identity: Identity.fromDict(explicit), keySource: "explicit" };
  }
  const seedHex = process.env[`${envPrefix}_ED25519_SEED_HEX`];
  const scalarHex = process.env[`${envPrefix}_P256_SCALAR_HEX`];
  if (seedHex && scalarHex) {
    return {
      identity: new Identity(Buffer.from(seedHex, "hex"), Buffer.from(scalarHex, "hex")),
      keySource: "env",
    };
  }
  if (keyDir !== undefined) {
    const candidate = path.join(keyDir, "identity.json");
    if (fs.existsSync(candidate)) {
      return { identity: loadIdentityFile(candidate), keySource: "file" };
    }
  }
  return { identity: generateIdentity(), keySource: "ephemeral" };
}
