# Sovereign Envelope v2 — Specification (normative)

**Spec version:** 2.0
**Status:** v1.0, 2026-12-08. This document is the implementable
contract. The reasoning behind it lives in `DESIGN.md`; where the
two disagree, this document governs and `DESIGN.md` is corrected.

**Honest scope.** This is an open specification composed from proven
primitives. It is not a NIST, IETF, or FIPS standard, it has not been
formally audited, and it must never be described as "quantum-proof",
"unbreakable", or "military-grade". See `DESIGN.md` §2.2 and §12.5.

## 1. Notation and encodings

- `hex(x)`: lowercase hexadecimal encoding.
- `b64u(x)`: unpadded base64url (RFC 4648 §5, no `=` padding).
  Producers MUST emit unpadded. Consumers MUST accept both padded
  and unpadded input.
- `||`: byte concatenation. `u32be(n)`: 4-byte big-endian encoding
  (used only where the spec says so; the v1 constructions do not
  need it).
- `c14n(v)`: the canonical string of `v` under `drquinn-c14n-v1`
  (§2). `cbytes(v)`: `c14n(v)` encoded as UTF-8.
- JSON objects in this spec are unordered unless stated; wherever
  bytes matter, `c14n` sorts keys.
- All integers in canonicalized values MUST be within ±(2⁵³−1).

## 2. Canonicalization: drquinn-c14n-v1 (unchanged from v1)

- UTF-8 JSON, no insignificant whitespace.
- Object keys sorted ascending by Unicode **code point** (not UTF-16
  code unit). Implementations in JavaScript MUST use an explicit
  code-point comparator; `Array.prototype.sort()` with no comparator
  is non-conformant.
- Array order preserved.
- Strings escaped per RFC 8259; non-ASCII emitted raw.
- Numbers: integers only. A non-integer number is rejected, never
  rounded. Integers outside ±(2⁵³−1) are rejected.
- Object keys MUST be strings.
- Absent members are absent, never null.
- `null`, `true`, `false` encode as `null`, `true`, `false`.

## 3. Envelope format

A v2 envelope is a JSON object with these fields. `R` = required,
`O` = optional. Unknown top-level fields MUST be rejected by
`open()` (strict parsing: an envelope carrying fields the reader
does not understand may be carrying an attack).

| Field | Req | Type | Value |
|---|---|---|---|
| `envelope_version` | R | string | `"2.0"` |
| `trace_id` | R | string | Unique per envelope. UUIDv4 recommended. MUST be unique. |
| `event_type` | R | string | Application-defined event type, e.g. `"skill.promotion"`. |
| `prev_digest` | R | string | 64 lowercase hex. Previous envelope's `digest`, or `GENESIS_DIGEST` (64 zeros) for the first envelope. |
| `created_at` | R | string | ISO-8601 UTC timestamp, e.g. `"2026-12-08T22:00:00.000Z"`. |
| `expires_at` | O | string | ISO-8601 UTC timestamp. If present, `open()` MUST reject the envelope after this time (300 s leeway, §7). |
| `canonicalization` | R | string | `"drquinn-c14n-v1"`. |
| `encryption` | R | object | §4. |
| `ciphertext` | R | string | `b64u` of the AES-256-GCM output (ciphertext bytes followed by the 16-byte tag). |
| `digest` | R | string | 64 lowercase hex. §5. |
| `signature` | O* | string | 128 lowercase hex. Ed25519 signature over the raw digest bytes. *Required for sealed envelopes; `open()` MUST require it by default (§7). |
| `seal_id` | O | string | `"sev2:envelope:<digest>"`. Derived label; carries no security meaning. |

Rules:

- The v1 field `payload` MUST be absent. An envelope carrying
  both `payload` and `ciphertext` MUST be rejected.
- The v1 field `mac` MUST be absent. There is no HMAC in v2.
- Field order on the wire is irrelevant.

## 4. The `encryption` object

All fields required unless marked optional. Unknown fields MUST
be rejected.

| Field | Type | Value |
|---|---|---|
| `kem` | string | KEM identifier (§6). v1: `"ECDH-P256-HKDF-SHA256-v1"`. |
| `aead` | string | AEAD identifier. v1: `"AES-256-GCM"`. |
| `signature_algorithm` | string | `"ed25519"`. |
| `ephemeral_public_key` | string | `b64u` of the 65-byte uncompressed P-256 point (`0x04` prefix). |
| `salt` | string | `b64u` of 16 random bytes (HKDF salt). |
| `nonce` | string | `b64u` of 12 random bytes (payload AEAD nonce). |
| `wrap_nonce` | string | `b64u` of 12 random bytes (DEK-wrap AEAD nonce). |
| `wrapped_dek` | string | `b64u` of the AES-256-GCM output wrapping the DEK (32-byte DEK followed by the 16-byte tag = 48 bytes). |
| `sender_key_id` | string | Key id of the sender's Ed25519 identity key (§8). |
| `recipient_key_id` | string | Key id of the recipient's P-256 identity key (§8). |

## 5. Digest, AAD, and signature

Let `E` be the envelope object.

- **Header object** `H` = `E` with `ciphertext`, `digest`,
  `signature`, and `seal_id` removed.
- **AAD** = `cbytes(H)`.
- **Wrap AAD** (spec correction 2026-12-09, deviation D1): the DEK
  wrap in §6.2 step 3 uses AAD = `cbytes(H)` with the
  `wrapped_dek` field removed from the `encryption` object.
  The spec as first written defined the wrap AAD as the full
  header H, which contains `wrapped_dek` — the output of the
  wrap itself — and is therefore uncomputable. The payload
  encryption in §6.2 step 4 uses the full AAD as defined above.
  `wrapped_dek` remains bound by the digest (verified before
  any unwrap, §7.2 step 4) and by the payload AAD, so tampering
  with it is detected at the digest step.
- **Body object** `B` = `E` with `digest`, `signature`, and
  `seal_id` removed (i.e. `H` plus `ciphertext`).
- **Digest** = `hex(SHA-256(cbytes(B)))`.
- **Signature** = `hex(Ed25519_sign(sender_private_key,
  bytes_from_hex(digest)))`. The message signed is the 32 raw
  digest bytes, exactly as in v1.
- **Seal id** = `"sev2:envelope:" + digest`.

Verification of the digest uses a constant-time comparison.

## 6. Key agreement (KEM) and wrapping

### 6.1 Registered KEMs

| KEM id | Status |
|---|---|
| `ECDH-P256-HKDF-SHA256-v1` | v1, implemented. §6.2. |
| `X25519-HKDF-SHA256-v1` | Reserved for v1.1. Not implemented. |
| `HYBRID-X25519-MLKEM768-v1` | Reserved for v1.1. Not implemented. |

An implementation MUST reject an envelope whose `kem` is not
in its implemented set. It MUST NOT fall back to another KEM.

### 6.2 `ECDH-P256-HKDF-SHA256-v1` (normative steps)

Inputs: sender's fresh ephemeral P-256 keypair `(e_priv,
e_pub)`; recipient's P-256 identity public key `R_pub`;
` salt` (16 random bytes, in the header).

1. `Z = ECDH(e_priv, R_pub)` (sender) or `ECDH(R_priv, e_pub)`
   (recipient). Reject invalid points (not on the curve, or the
   point at infinity) before use.
2. `KEK = HKDF-SHA256(Z, salt, info)`, where `info` is the
   ASCII bytes of `"sev2/kek/v1"`, output length 32 bytes.
   HKDF per RFC 5869: `PRK = HMAC-SHA256(salt, Z)`;
   `KEK = HMAC-SHA256(PRK, info || 0x01)` truncated to 32 bytes.
3. `DEK`: 32 fresh random bytes (seal time). Wrap:
   `wrapped_dek = AES-256-GCM-Encrypt(KEK, wrap_nonce, DEK,
   AAD_wrap)`; unwrap: `DEK = AES-256-GCM-Decrypt(KEK, wrap_nonce,
   wrapped_dek, AAD_wrap)`. `AAD_wrap` is the wrap AAD defined
   in §5 (header with `wrapped_dek` removed). Do NOT use the
   full header AAD here — it contains the wrap output (D1).
4. Payload: `ciphertext = AES-256-GCM-Encrypt(DEK, nonce,
   cbytes(payload), AAD)`; open:
   `plaintext_bytes = AES-256-GCM-Decrypt(DEK, nonce,
   ciphertext, AAD)`. `AAD` here is the full header AAD (§5).

AES-256-GCM: 256-bit key, 96-bit nonce, 128-bit tag, tag
appended to the ciphertext. Nonces are random per envelope;
implementations MUST generate them with the platform CSPRNG
and MUST NOT accept caller-supplied nonces or keys except in
explicitly labelled test-vector mode.

## 7. Seal and open (normative order)

### 7.1 `seal(payload, sender_keys, recipient_pub, prev_digest, options)`

1. Validate the payload canonicalizes under §2; reject
   otherwise. Enforce the plaintext size limit (default 1 MiB).
2. Generate DEK (32 random bytes), ephemeral P-256 keypair,
   salt (16 random bytes), `nonce` and `wrap_nonce` (12 random
   bytes each).
3. Compute `Z`, `KEK` (§6.2 steps 1–2); wrap the DEK (§6.2
   step 3). Compute `ciphertext` (§6.2 step 4). The AAD used
   in both operations is §5's AAD, computed over the header
   as it will be transmitted.
4. Assemble the envelope; compute `digest` (§5); sign it;
   set `seal_id`. Return the envelope object.
5. Discard the ephemeral private key, `Z`, `KEK`, and `DEK`
   (best-effort memory overwrite where the language allows).

Any failure aborts before any envelope is produced.

### 7.2 `open(envelope, recipient_keys, sender_pub, options)`

Perform these checks in order; stop at the first failure and
release no plaintext. Error names are normative (the exact
string an implementation reports for each failure):

1. `unsupported_version` — `envelope_version` is not `"2.0"`.
2. `malformed_envelope` — a required field is missing or of
   the wrong type; a binary field is not valid `b64u` of the
   expected length; `kem`, `aead`, or `signature_algorithm`
   is unrecognized; `payload` or `mac` is present; an unknown
   field is present; the total serialized size exceeds the
   limit (default 2 MiB).
3. `expired_envelope` — `expires_at` is present and the
   current time (plus 300 s leeway) is past it.
4. `digest_mismatch` — recomputed digest differs from
   `digest` (constant-time comparison).
5. `chain_break` — `prev_digest` does not equal the expected
   predecessor digest supplied by the caller (or
   `GENESIS_DIGEST` for the first envelope).
6. `signature_missing` / `signature_invalid` — no signature
   where one is required (default: required), or verification
   against `sender_pub` fails. Verification is over the raw
   digest bytes.
7. `unwrap_failed` — KEK derivation or DEK unwrap fails
   (including wrong recipient key).
8. `decrypt_failed` — AEAD open of the ciphertext fails.
9. `plaintext_not_canonical` — the decrypted bytes do not
   parse as JSON, or re-canonicalizing the parsed value does
   not reproduce the decrypted bytes exactly.

On success, return the parsed payload object.

### 7.3 `verify_envelope(envelope, sender_pub)` and `verify_chain(envelopes, sender_pub)`

`verify_envelope` performs §7.2 steps 1–6 only (no
decryption) and returns `{ok, problems[]}` in the v1 style.
`verify_chain` verifies each envelope in order (including
the `prev_digest` linkage, starting at `GENESIS_DIGEST`)
and returns `{valid, events, broken_at, results[]}`.
Both work without any private key.

## 8. Keys and key ids

- **Identity keys.** Each actor holds an Ed25519 signing
  keypair and a P-256 ECDH keypair, generated with the
  platform CSPRNG. Keys are never reused across algorithms.
- **Key id.** `key_id = "<alg>-" + hex(SHA-256(raw_public_key))[:16]`,
  where `<alg>` is `ed25519` (raw key = 32-byte public key)
  or `p256` (raw key = 65-byte uncompressed point). Key ids
  are lookup hints: implementations MUST verify a loaded
  public key hashes to its claimed id and MUST NOT trust a
  key on its id alone.
- **Key storage.** Private keys are stored in an OS key store
  where available; otherwise in a file at mode `0600` in a
  private, gitignored directory; otherwise in an environment
  variable (hex-encoded); otherwise generated ephemerally
  per-process with `key_source` reported as `"ephemeral"`.
  Private keys are never committed, logged, or transmitted.
- **Rotation.** Identity keys rotate by generating a new
  keypair and publishing its key id. Old keys are retained in
  a decrypt-only archive, then destroyed. Envelope keys are
  per-envelope and never stored.

## 9. Test vectors

Vectors are JSON files in `fixtures/`. Each vector:

```json
{
  "name": "seal-basic-01",
  "description": "Seal a small payload; fixed keys and nonces.",
  "inputs": {
    "sender_ed25519_seed_hex": "<64 hex>",
    "sender_p256_scalar_hex": "<64 hex>",
    "recipient_p256_scalar_hex": "<64 hex>",
    "ephemeral_p256_scalar_hex": "<64 hex>",
    "salt_b64u": "<b64u, 16 bytes>",
    "nonce_b64u": "<b64u, 12 bytes>",
    "wrap_nonce_b64u": "<b64u, 12 bytes>",
    "dek_hex": "<64 hex>",
    "trace_id": "<uuid>",
    "event_type": "test.vector",
    "payload": {"hello": "world", "n": 1},
    "prev_digest": "<64 hex>",
    "created_at": "2026-12-08T00:00:00.000Z"
  },
  "expected": {
    "ciphertext": "<b64u>",
    "digest": "<64 hex>",
    "signature": "<128 hex>",
    "seal_id": "sev2:envelope:<digest>"
  }
}
```

Rules:

- All byte fields in `expected` MUST be reproduced exactly by
  every conformant implementation from `inputs` alone.
- Vector keys are published test values, labelled as such in
  the fixture file header, and MUST NOT be usable as defaults.
- Negative vectors have the same shape with an `expected_error`
  field naming the §7.2 error and a `tamper` description of
  what was changed relative to a valid envelope.
- The cross-check script MUST prove both implementations
  reproduce every positive vector and report the same error for
  every negative vector.

## 10. Conformance

An implementation is conformant with Sovereign Envelope v2 iff:

1. It reproduces every positive test vector in `fixtures/`
   byte-for-byte.
2. It reports the specified error for every negative vector.
3. It passes the cross-check against at least one other
   conformant implementation (seal in one, open in the other,
   identical digests).
4. It rejects unknown versions, KEMs, AEADs, signature
   algorithms, and unknown fields.
5. It releases no plaintext on any verification failure.

Conformance is demonstrated by running the test suites and the
cross-check, not by assertion. The cross-check script MUST
observe counts directly from the test runners; a parse failure
MUST fail the run (never default to zero). No conformance number
may be derived by subtracting from a constant.

## 11. Appendix (non-normative): experimental hybrid stanza

An experimental hybrid recipient stanza (X25519 + ML-KEM-768)
exists alongside this specification in `HYBRID-EXPERIMENTAL.md`,
`typescript/src/hybrid.ts`, and `python/sovereign_envelope/hybrid.py`,
with shared vectors in `fixtures/hybrid-vectors.json`. It is
HPKE-inspired only: it is NOT RFC 9180 HPKE, NOT X-Wing, and NOT
part of v2 conformance. Its KEM id
(`EXP-HYBRID-X25519-MLKEM768-HKDF-SHA256-v1`) is not a registered
v2 KEM; §6.1's `HYBRID-X25519-MLKEM768-v1` remains reserved and
unimplemented, and a conformant v2 `open()` MUST continue to
reject the experimental id as an unrecognized `kem`. Nothing in
this appendix changes §§1–10.
