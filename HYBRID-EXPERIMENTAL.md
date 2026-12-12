# Experimental hybrid recipient stanza (X25519 + ML-KEM-768)

**Status: experimental prototype. HPKE-inspired; NOT RFC 9180 HPKE
and NOT X-Wing.** Full RFC 9180 / X-Wing compliance was not verified
and is not claimed: the combiner, context encoding, and stanza
format below are this project's own, composed from established
library primitives. Do not describe this as "quantum-proof",
unbreakable, military-grade, NIST/FIPS-standard, or audited. It is
not part of Sovereign Envelope v2 conformance (`SPEC.md` §6.1 keeps
`HYBRID-X25519-MLKEM768-v1` reserved, and the v2 envelope opener
still rejects the experimental KEM id below — pinned by tests in
both suites). It is kept separate from any antivirus work.

## What it is

A single-shot recipient stanza that seals a small canonical-JSON
payload to a recipient holding two independent keypairs — X25519
and ML-KEM-768 — so that opening requires both private keys
(hybrid confidentiality: the KEK depends on both shared secrets).
Like HPKE base mode, the stanza does **not** authenticate the
sender; pair it with the v2 envelope's Ed25519 signature where
sender authentication is required. Headers (`purpose`,
`approval_context`, expiry, key id, sizes) are plaintext by design.

Implementations: `typescript/src/hybrid.ts` and
`python/sovereign_envelope/hybrid.py`, byte-compatible on the wire.
Helper CLI: `typescript/src/hybrid_cli.ts` (demo/cross-check only,
not part of the v2 CLI surface). Demo: `python/hybrid_demo.py`
(temp-dir keys only; nothing under `demo/keys`).

## Construction

```
ss_mlkem  = ML-KEM-768 encapsulate(recipient_mlkem_public)   # 32 B
ss_x25519 = X25519(ephemeral_private, recipient_x25519_pub)  # 32 B, all-zero rejected
context   = {kem, recipient_key_id,
             recipient_x25519_public_key,
             recipient_mlkem768_public_key_sha256,
             enc_x25519_ephemeral_public_key,
             enc_mlkem768_ciphertext_sha256,
             purpose, approval_context, created_at, expires_at}
info      = "sev2/hybrid-exp/kek/v1" || 0x00 || SHA-256(cbytes(context))
KEK       = HKDF-SHA256(ikm = ss_mlkem || ss_x25519,
                        salt = 16 random bytes, info, 32)
wrapped_dek = AES-256-GCM(KEK, wrap_nonce, DEK,
                          AAD = cbytes(header - wrapped_dek - ciphertext))
ciphertext  = AES-256-GCM(DEK, nonce, cbytes(payload),
                          AAD = cbytes(header - ciphertext))
recipient_key_id = "hybrid-exp-" ||
  hex(SHA-256("sev2/hybrid-exp/recipient/v1\0" || x_pub || mlkem_pub))[:16]
```

`purpose` (non-empty string), `approval_context` (canonicalizable
JSON object), and `expires_at` (after `created_at`) are required at
seal time and bound three ways: HKDF `info`, wrap AAD, payload AAD.

Stanza fields (strict parsing; unknown fields rejected):
`stanza_version="exp-1"`, `type="sev-hybrid-recipient-stanza"`,
`kem="EXP-HYBRID-X25519-MLKEM768-HKDF-SHA256-v1"`,
`aead="AES-256-GCM"`, `experimental=true`,
`compliance="HPKE-inspired experimental prototype; not RFC 9180 HPKE, not X-Wing"`
(the label is required on open — a stanza that strips or upgrades
it is rejected), `recipient_key_id`, `purpose`,
`approval_context`, `created_at`, `expires_at`,
`enc{x25519_ephemeral_public_key (32 B), mlkem768_ciphertext
(1088 B)}`, `salt` (16 B), `nonce`/`wrap_nonce` (12 B),
`wrapped_dek` (48 B), `ciphertext`. Binary fields are unpadded
base64url, as in SPEC §1. Recipient private material is the
32-byte X25519 private key plus the 64-byte ML-KEM-768 seed
(`cryptography` `from_seed_bytes` / noble `keygen(seed)` derive the
same public key — verified); private key files
(`hybrid-identity.json`) are gitignored and must be stored at mode
0600 like v2 identity files.

## Fail-closed behaviour (tested in both languages)

Opening checks, in order, releasing no plaintext on failure:
structure/label (`malformed_envelope` / `unsupported_version`) →
expiry with 300 s leeway (`expired_envelope`) → caller-expected
purpose/approval context (`context_mismatch`) → recipient key id,
decapsulation, DEK unwrap (`unwrap_failed`) → payload AEAD
(`decrypt_failed`) → canonical plaintext
(`plaintext_not_canonical`). Specifically verified: wrong
recipient (including with a forged `recipient_key_id`, so the
failure is cryptographic, not just the id check), altered
`purpose`, altered `approval_context`, altered/extended
`expires_at`, tampered ML-KEM ciphertext or X25519 ephemeral key,
unknown fields, stripped experimental label.

## Test vectors

`fixtures/hybrid-vectors.json` (2 vectors, **TEST VALUES ONLY**):
produced deterministically by the TypeScript implementation in its
labelled test-vector mode (seeded ML-KEM encapsulation) via
`tools/generate_hybrid_vectors.ts`. TypeScript reproduces each
stanza byte-for-byte from the inputs and opens it; Python opens
the same stanzas (its `cryptography` MLKEM768 has no seeded
encapsulation API, so a Python seal is not byte-reproducible from
vector inputs — stated here rather than papered over). Live
cross-sealing both directions is proved by `python/hybrid_demo.py`
and by `tools/cross-check.sh`.

## Dependencies and licenses

| Dependency | Version | License | Used for |
|---|---|---|---|
| `@noble/post-quantum` | 0.8.0 (exact pin) | MIT | ML-KEM-768 (TS) |
| `@noble/curves` | 2.5.0 (exact pin) | MIT | X25519 (TS) |
| `@noble/hashes` | 2.5.0 (transitive via the two above) | MIT | noble internals |
| Node `crypto` | stdlib | — | HKDF-SHA256, AES-256-GCM, SHA-256 (TS) |
| `cryptography` | >=51 (verified 51.0.1) | Apache-2.0 OR BSD-3-Clause | MLKEM768, X25519, HKDF, AESGCM (Python) |

No ML-KEM, X25519, HKDF, or AEAD code is hand-rolled here; the new
work is the stanza format and combiner context above. TypeScript
runtime dependencies are exact-pinned in
`typescript/package.json` / `package-lock.json` (previously the TS
implementation was stdlib-only at runtime; that is no longer true
for the hybrid module — the v2 envelope modules still are).
`node_modules/`, caches, and demo/hybrid private keys are
gitignored and must never be committed.

## Limits

Not audited; no formal analysis of the combiner; recipient-side
forward secrecy is absent (compromise of both long-term recipient
keys exposes past stanzas, as with v2 — `DESIGN.md` §7.3);
metadata is plaintext; replay protection belongs to the
application. Promotion path, if ever wanted: replace the combiner
with a verified RFC 9180 HPKE KEM or X-Wing from a maintained
library, re-issue vectors against that standard's test vectors,
and only then change the label.
