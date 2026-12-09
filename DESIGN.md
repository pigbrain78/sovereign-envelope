# Sovereign Envelope v2 — Design Document

**Project:** Sovereign Envelope v2 (SEv2), specification version 2.0
**Status:** Design v1.0 (2026-12-08) — accompanies the v1 reference
implementations in this repository. The normative, implementable contract
is extracted in `SPEC.md`; this document is the reasoning behind it. Where
the two disagree, `SPEC.md` governs what is built and this document is
corrected — never the other way around.

## 0. What this is, in one paragraph

Sovereign Envelope v2 is an **open envelope specification** for sealing
small JSON payloads so that only a chosen recipient can read them, anyone
can verify they have not been tampered with and who sealed them, and
sealed envelopes link into a hash chain exactly like the v1 envelope
already does. It invents nothing cryptographic: every primitive is a
proven, audited one taken from standard libraries
(AES-256-GCM, ECDH P-256, HKDF-SHA256, Ed25519, SHA-256, HMAC-SHA256).
What is new is the composition — the format, the key hierarchy, the exact
domain separation, and a cross-implementation proof harness that shows
two independent implementations producing identical bytes. It is a
specification with reference implementations, not a standards-body
standard, and this document says so wherever it matters.

## 1. Problem statement

### 1.1 What the v1 envelope already solves

The v1 Governance Event Envelope (implemented three times — TypeScript,
Python, browser JavaScript — and proven live to agree byte for byte)
gives the stack:

- **Canonical bytes** (`drquinn-c14n-v1`): key-sorted JSON, code-point
  order, integers only within ±(2⁵³−1), absent members absent. Every
  implementation produces identical bytes for the same input, so digests
  agree across languages.
- **Integrity:** SHA-256 digest over the canonical body.
- **Authenticity:** Ed25519 signature over the digest.
- **Ordering:** `prev_digest` hash-chains envelopes into a ledger;
  `verifyChain` reports the first broken position.
- **Interoperability:** a shared fixture set (13 conformance vectors)
  and a cross-check script that proves mutual verification.

### 1.2 What v1 does not do

The v1 envelope is **signed, not encrypted**. Everything in it —
`payload` included — is readable by anyone who holds the envelope.
That is correct for a governance ledger, where transparency is the
point. It is wrong the moment a payload carries anything that must
stay private between sender and recipient: a repair patch, a
credential, a diagnosis, a quote, a negotiation. Today the stack has
no standard way to move such a payload, so each project either leaves
it in the clear or invents its own ad-hoc encryption — which is how
real systems get hurt.

### 1.3 The problem, stated

Design a v2 envelope that adds **confidentiality and forward secrecy**
to the v1 envelope **without breaking anything v1 already proves**:
same canonicalization, same digest and chain mechanics, same signature
scheme, same cross-implementation proof discipline — and do it in a
form that can be implemented in a day, in two languages, from standard
libraries, with test vectors that pin every byte.

## 2. Goals and non-goals

### 2.1 Goals

1. **Confidentiality:** only the intended recipient can read the
   payload. A passive observer holding the envelope learns nothing
   about the payload's contents.
2. **Authenticity and integrity:** any tampering with the header, the
   ciphertext, or the chain link is detected. The recipient knows who
   sealed the envelope (by Ed25519 identity key).
3. **Forward secrecy (as far as public-key encryption allows):** an
   ephemeral sender key per envelope, so compromise of the sender's
   long-term keys does not expose past envelopes. See §7.3 for the
   honest limit on the recipient side.
4. **Chain compatibility:** v2 envelopes chain exactly like v1
   envelopes. A ledger may mix v1 and v2 envelopes; each is verified
   under its own version. No flag day.
5. **Cross-implementation proof:** Python and TypeScript
   implementations must produce identical ciphertexts, digests, and
   signatures for identical inputs, demonstrated by a live cross-check,
   not asserted.
6. **Pluggable key agreement:** the key-encapsulation mechanism (KEM)
   is named by an algorithm identifier in the header, so a
   post-quantum hybrid can be added later without redesigning the
   format.
7. **Fail closed, everywhere:** every verification failure rejects
   the envelope and releases no plaintext, partial or otherwise.
8. **Implementable in a day:** two reference implementations, standard
   libraries only, deterministic test vectors, no new dependencies at
   runtime.

### 2.2 Non-goals

- **No new ciphers, primitives, or math.** If a construction needs a
  primitive that is not in the standard libraries of Python, Node, the
  browser, and Swift, it is out of scope.
- **No anonymity or metadata protection.** Envelope headers
  (`trace_id`, `event_type`, key ids, sizes, timing) are plaintext
  by design. Hiding who talks to whom, when, and how much is a
  different system (mix networks, padding schemes) and is not attempted
  here.
- **No protection against endpoint compromise.** If the sender's or
  recipient's machine is compromised, or their long-term keys are
  stolen, the envelope cannot help. Key management (§8) reduces the
  blast radius; it does not eliminate it.
- **No protection against bad randomness.** Every security property
  here depends on a working CSPRNG. A broken or backdoored RNG breaks
  everything, silently. Implementations must use the platform CSPRNG
  and must never accept caller-supplied keys or nonces except in
  explicitly labelled test-vector mode.
- **No formal standard status.** This is an open specification with
  reference implementations and conformance tests. It is not a NIST,
  IETF, or FIPS standard, has not been formally audited, and must
  never be described as one.
- **No post-quantum security in v1.** P-256 and Ed25519 are not
  quantum-resistant. A hybrid PQ KEM is a defined v1.1 step (§13),
  not a v1 claim.
- **No general-purpose messaging protocol.** This is an envelope
  format, not a transport, not a session protocol, not a ratchet.
  Replay protection, delivery, and ordering beyond the hash chain
  belong to the application (§7.4).

## 3. Design principles

1. **Compose, don't invent.** Every cryptographic operation is a
   standard construction used exactly as its designers intended:
   ECDH for agreement, HKDF for derivation, AES-GCM for authenticated
   encryption, Ed25519 for signatures, SHA-256 for digests. The design
   work is in the composition and the domain separation, not in new
   algorithms.
2. **One mechanism per property.** Confidentiality comes from exactly
   one place (AES-256-GCM under a fresh DEK). Authenticity of the
   payload comes from exactly one place (the AEAD tag). Authenticity
   of the envelope comes from exactly one place (the Ed25519
   signature over the digest). No redundant MACs, no belt-and-braces
   double encryption that would only add attack surface.
3. **Plaintext headers, encrypted payload.** Only the payload is
   secret. Everything a verifier or a ledger needs — version, ids,
   chain link, key ids, algorithm identifiers — is plaintext, so
   verification and chaining work without decryption. This is what
   lets a mixed v1/v2 ledger exist.
4. **Bind everything to everything.** The AAD binds the header to the
   ciphertext; the digest binds header + ciphertext to the chain; the
   signature binds the digest to the sender. There is no field that
   an attacker can change without breaking at least one check.
5. **Fresh keys per envelope.** The data-encryption key, the
   key-encryption key, the ephemeral keypair, the salt, and both
   nonces are all fresh per envelope. Nothing is reused across
   envelopes, so a single compromise is contained to a single
   envelope (except a recipient long-term key compromise — see §7.3).
6. **Strict versioning, no downgrade.** An implementation must check
   `envelope_version` first and reject anything it does not
   understand. It must never silently interpret a v2 envelope as v1
   or fall back to weaker handling. Version confusion is a classic
   attack; the design closes it by making the version the first
   thing checked and the last thing negotiable.
7. **Fail closed, say why.** Every rejection carries a reason
   (a named error, a `problems` list in verification results).
   Silent success is forbidden; silent failure is forbidden too —
   callers must be able to tell *which* check failed.
8. **Test vectors are the spec.** A construction that cannot be
   pinned by deterministic vectors is not finished. Every byte that
   matters — ciphertext, digest, signature — must be reproducible
   from published test inputs.

## 4. Relation to the v1 envelope

v2 is a strict extension of v1, not a replacement.

| Aspect | v1 (Governance Event Envelope 1.0) | v2 (this spec) |
|---|---|---|
| Canonicalization | `drquinn-c14n-v1` | unchanged |
| Body fields | version, trace_id, event_type, payload, prev_digest, created_at, canonicalization | same, plus `encryption` object, `ciphertext` instead of `payload`, optional `expires_at` |
| Digest | SHA-256 over canonical body | unchanged mechanics; body now includes ciphertext |
| Signature | Ed25519 over digest (hex) | unchanged |
| Chain | `prev_digest`, `GENESIS_DIGEST` all-zero | unchanged |
| `seal_id` | `drquinn:envelope:<digest>` | `sev2:envelope:<digest>` |
| `mac` (HMAC) | optional | **removed** — the AEAD tag is the authentication mechanism for the payload; a second MAC would be redundant |
| Confidentiality | none (payload in clear) | AES-256-GCM under a per-envelope DEK |
| Key agreement | none | ECDH P-256 + HKDF-SHA256 (pluggable KEM) |
| Forward secrecy | n/a | ephemeral sender keys (§7.3) |

**Migration path.** v1 envelopes remain valid forever; nothing
re-seals them. A ledger may contain v1 envelopes followed by v2
envelopes (or the reverse) because the chain only links digests, and
each envelope is verified under its own version. Readers must
dispatch on `envelope_version` and must reject unknown versions.
Writers choose v2 whenever the payload is private and v1 whenever
it is meant to be public and auditable. There is no migration
deadline and no flag day.

**What v2 deliberately keeps from v1's mistakes.** The v1 review
found a real bug in the suite's *status generator* (it parsed `# tests
N` while the runner prints `ℹ tests N`, and so fabricated a
`PRODUCTION_COMPATIBLE` verdict from zero observed tests). The lesson
is carried into v2 as a rule: **no derived number may be computed by
subtracting from a constant.** Counts in v2 tooling must be observed
directly from the test runner, and any parse failure must fail the
run, not default to zero. The v2 cross-check script follows this
rule, and its tests assert it.

## 5. Threat model

### 5.1 Adversary capabilities assumed

- **Passive network observer:** can read every envelope in transit
  or at rest, including headers, ciphertext, sizes, and timing.
- **Active network attacker:** can intercept, modify, replay, drop,
  or inject envelopes, and can present envelopes sealed by keys they
  control.
- **Ledger attacker:** can append to or reorder a ledger they
  control, and can present a forked chain.
- **Stolen-envelope attacker:** holds old envelopes and later
  obtains a compromised key (see §7.3 for exactly which keys expose
  what).

### 5.2 What v2 protects against

- **Payload disclosure to anyone but the recipient** (§6):
  AES-256-GCM under a fresh DEK, itself protected by ECDH+HKDF.
- **Tampering with the payload or header:** the AEAD tag, the
  digest, and the signature each independently detect modification.
- **Impersonation of the sender:** Ed25519 signature under the
  sender's long-term identity key.
- **Silent chain tampering:** any altered, removed, or reordered
  envelope breaks the digest chain at a reported position.
- **Replay into a *chained ledger* undetected:** a replayed envelope
  carries the same digest, so a ledger that enforces unique digests
  detects it. (Replay into an *un chained* consumer is an
  application concern — §7.4.)
- **Version-downgrade attacks:** strict version checking (§3.6).

### 5.3 What v2 explicitly does NOT protect against

- **Metadata disclosure.** Headers are plaintext: who sent to whom
  (key ids), what kind of event it is, when, how large the payload
  is (ciphertext length reveals plaintext length within ~16 bytes),
  and chain position. Anyone who needs metadata protection needs a
  different system.
- **Traffic analysis.** Timing, frequency, and volume are visible.
- **Anonymity.** Key ids identify sender and recipient to anyone
  holding the envelope.
- **Endpoint compromise.** A compromised sender or recipient leaks
  keys and plaintext. Nothing in an envelope format prevents this.
- **Side channels.** Timing, cache, power, and acoustic leakage
  from implementations are out of scope for the spec; implementers
  must use constant-time primitives where the library provides them
  (all chosen libraries do) and must not add branching on secret
  data.
- **Implementation bugs.** A bug in an implementation can void
  every property here. That is why the spec pins test vectors, why
  the cross-check exists, and why §12 requires an audit roadmap
  before any "production" claim.
- **Bad randomness.** See §2.2.
- **Quantum adversaries.** P-256, Ed25519, and AES-256 are not
  quantum-resistant at the security levels claimed here (AES-256
  retains a meaningful margin against Grover; P-256 and Ed25519 do
  not). The v1.1 hybrid (§13) addresses this; v1 does not claim to.
- **Key management failures.** Lost keys, keys committed to a
  repository, keys shared over insecure channels, keys without
  rotation — the envelope cannot fix operational failures. §8 is
  the operational companion to this spec.
- **Denial of service.** An attacker can send unlimited invalid
  envelopes; verification is cheap but not free. Receivers must
  rate-limit and bound payload sizes (§9.5).

## 6. The construction, step by step

### 6.1 Overview

Sealing a payload for a recipient takes five steps. Opening reverses
them, verifying at every layer before releasing anything.

```
SEAL (sender)
  1. plaintext  = canonical_bytes(payload)          # drquinn-c14n-v1
  2. DEK        = random 32 bytes                   # per-envelope data key
  3. Z          = ECDH(ephemeral_priv, recipient_P256_pub)
     KEK        = HKDF-SHA256(Z, salt=random 16B, info="sev2/kek/v1")
     wrapped    = AES-256-GCM(KEK, wrap_nonce, DEK, AAD=header)
  4. ciphertext = AES-256-GCM(DEK, nonce, plaintext, AAD=header)
  5. digest     = SHA-256(canonical(header + encryption + ciphertext))
     signature  = Ed25519_sign(sender_priv, digest)

OPEN (recipient)
  1. check version, structure, expiry
  2. recompute digest; check chain link; verify signature
  3. Z          = ECDH(recipient_priv, ephemeral_pub)
     KEK        = HKDF-SHA256(Z, salt, info="sev2/kek/v1")
     DEK        = AES-256-GCM-open(KEK, wrap_nonce, wrapped, AAD=header)
  4. plaintext  = AES-256-GCM-open(DEK, nonce, ciphertext, AAD=header)
  5. parse plaintext as JSON; re-canonicalize; must match byte-for-byte
```

Note what is *not* in the construction: no HMAC over the envelope
(the AEAD tag and the signature cover authentication), no password
derivation (no passwords in v1 — keys are keys), no compression
(compression before encryption leaks plaintext length information
through CRIME-style attacks, and the payloads are small).

### 6.2 Key hierarchy

```
Identity layer (long-term, per actor)
  ├─ Ed25519 signing keypair      — "who sealed this"
  │   private: held by the actor, never transmitted
  │   public:  distributed out of band, pinned by key_id
  └─ P-256 ECDH keypair           — "who can read this"
      private: held by the actor, never transmitted
      public:  distributed out of band, pinned by key_id

Envelope layer (fresh per envelope)
  ├─ ephemeral P-256 keypair      — sender generates, public key in header,
  │                                private key discarded after sealing
  ├─ salt (16 bytes random)       — HKDF salt, in header
  ├─ Z (ECDH shared secret)       — never stored, never transmitted
  ├─ KEK (32 bytes)               — HKDF-SHA256(Z, salt, "sev2/kek/v1")
  ├─ DEK (32 bytes random)        — the AES key; wrapped, never in clear
  ├─ wrap_nonce (12 bytes random) — for wrapping the DEK under the KEK
  └─ nonce (12 bytes random)      — for encrypting the payload under the DEK
```

**Why a DEK/KEK split instead of deriving the AEAD key directly
from the ECDH exchange?** Three reasons, all operational rather than
cryptographic:

1. **Re-wrapping without re-encryption.** If a recipient's identity
   key rotates, the DEK can be re-wrapped under a new KEK without
   touching the (potentially large) payload ciphertext. With a
   directly derived AEAD key, rotation would require re-encrypting
   every envelope.
2. **Multi-recipient later.** The same DEK can be wrapped under
   several recipients' KEKs, producing one ciphertext with several
   `wrapped_dek` entries. v1 implements single-recipient only, but
   the format does not need to change to add this.
3. **Separation of concerns.** The KEK's only job is protecting
   keys; the DEK's only job is protecting data. A flaw or compromise
   in one layer's handling does not automatically become a flaw in
   the other.

The cost is one extra AES-GCM operation and two header fields
(`wrapped_dek`, `wrap_nonce`). That is a fair price for the
flexibility, and it is the standard structure (envelope encryption)
used by AWS KMS, Google Tink's envelope AEAD, and age.

**Rejected alternative — direct derivation (HPKE single-shot
style).** Derive the AEAD key directly as
`HKDF(Z, salt, "sev2/aead/v1")` and drop the DEK/KEK split. Simpler,
one fewer operation, one fewer nonce. Rejected because it gives up
re-wrapping and multi-recipient without any security gain: the
security of both designs reduces to the same ECDH exchange. The
added complexity of the wrap is small and the operational options
it buys are large.

**Rejected alternative — AES-KW for wrapping.** RFC 3394 key wrap
is designed for wrapping keys, but Node's `crypto` exposes no
AES-KW, so a cross-implementation v1 would need a hand-rolled wrap
in TypeScript — exactly the kind of new code this spec forbids.
AES-256-GCM wrapping is available everywhere and additionally
authenticates the wrap under the header AAD.

### 6.3 Key agreement (KEM): ECDH-P256-HKDF-SHA256-v1

- **Algorithm identifier:** `ECDH-P256-HKDF-SHA256-v1`.
- **Curve:** NIST P-256 (secp256r1, prime256v1). Chosen because it is
  in the standard library of every target platform (§10) and
  because its public keys are compact (65-byte uncompressed points).
  X25519 is the more modern choice and is *not* chosen for v1,
  because WebCrypto does not expose X25519 — a v1 that cannot run
  in the browser leg would break the stack's three-implementation
  discipline. X25519 is registered as the first v1.1 KEM (§13).
- **Ephemeral keypair:** the sender generates a fresh P-256
  keypair per envelope with the platform CSPRNG. The public key is
  transmitted in the header as an uncompressed point (65 bytes,
  `0x04` prefix), base64url-encoded. The private key is discarded
  immediately after sealing; it must never be stored or logged.
- **Shared secret:** `Z = ECDH(ephemeral_priv, recipient_pub)`.
  The recipient computes the identical `Z` as
  `ECDH(recipient_priv, ephemeral_pub)`. Implementations must use
  their library's ECDH and must reject invalid points (a peer
  public key that is not a valid curve point, or the point at
  infinity, must be rejected before use — libraries do this, but
  the spec requires the check rather than assuming it).
- **Salt:** 16 bytes, fresh random per envelope, transmitted in
  the header. A random salt per envelope guarantees that the same
  ECDH exchange never yields the same KEK twice, even if an
  ephemeral key were somehow reused.
- **HKDF:** HKDF-SHA256 per RFC 5869, exactly:
  `PRK = HMAC-SHA256(salt, Z)`, `KEK = HMAC-SHA256(PRK,
  info || 0x01)` truncated to 32 bytes, with
  `info = "sev2/kek/v1"` (ASCII, no trailing newline). One HKDF
  expand step, one output block — no ambiguity about counter
  handling. The info string is deliberately *fixed*, not
  parameterized by the envelope: all envelope-specific context
  (key ids, trace id, version) is bound by the AAD instead (§6.5),
  which keeps the KDF simple and the binding in exactly one place.
- **Why HKDF and not a raw hash of Z:** raw `SHA-256(Z)` is a
  common shortcut and a known weakness — it has no salt, no domain
  separation, and no extraction step for a possibly biased shared
  secret. HKDF costs nothing (it is in every standard library)
  and is the correct construction.

### 6.4 Authenticated encryption: AES-256-GCM

- **Algorithm identifier:** `AES-256-GCM`.
- **Key:** the per-envelope DEK, 32 bytes, fresh random.
- **Nonce:** 96 bits (12 bytes), fresh random per envelope,
  transmitted in the header. Random (not counter) nonces are
  correct here because the key is never reused: with a fresh key
  per envelope, nonce uniqueness across envelopes is irrelevant,
  and a random nonce needs no state. See §7.2 for the full
  nonce-reuse analysis.
- **Plaintext:** the canonical bytes of the payload object
  (`drquinn-c14n-v1`, §6.7). The plaintext is a JSON object, not
  an arbitrary string — the envelope seals structured payloads,
  matching v1.
- **AAD:** the canonical bytes of the header object (§6.5). The
  AAD binds every header field — including both key ids, the
  version, and the chain link — to the ciphertext. Changing any
  header field after sealing makes decryption fail.
- **Ciphertext format:** as produced by the platform AEAD: the
  ciphertext bytes followed by the 16-byte authentication tag.
  Both Python `AESGCM` and Node `createCipheriv` produce this
  layout (tag appended). The field is base64url-encoded.
- **Tag length:** 16 bytes (128 bits). Shorter tags are not
  permitted.
- **Payload size:** the spec sets no hard maximum, but
  implementations SHOULD enforce a configurable maximum (default
  1 MiB of plaintext) and reject larger payloads before
  decryption, as a denial-of-service guard (§9.5).

### 6.5 What is signed, what is encrypted, what is plaintext

| Field | Plaintext? | Encrypted? | In AAD? | In digest? | Signed? |
|---|---|---|---|---|---|
| `envelope_version` | yes | no | yes | yes | via digest |
| `trace_id` | yes | no | yes | yes | via digest |
| `event_type` | yes | no | yes | yes | via digest |
| `prev_digest` | yes | no | yes | yes | via digest |
| `created_at` | yes | no | yes | yes | via digest |
| `expires_at` (optional) | yes | no | yes | yes | via digest |
| `canonicalization` | yes | no | yes | yes | via digest |
| `encryption` object | yes | no | yes | yes | via digest |
| `ciphertext` | no (it *is* the ciphertext) | — | no | yes | via digest |
| `digest` | yes | no | no | no (self-reference) | yes, directly |
| `signature` | yes | no | no | no | — (it is the signature) |
| `seal_id` | yes | no | no | no | no (derived label) |
| payload contents | no | yes | — | via ciphertext | via digest |

Definitions, exact:

- **Header object** (for AAD): the envelope with `ciphertext`,
  `digest`, `signature`, and `seal_id` removed. If `expires_at`
  is absent, it is absent from the header object too (c14n rule).
  Exception (spec correction 2026-12-09, deviation D1): the DEK
  wrap uses AAD = canonical bytes of the header object with the
  `wrapped_dek` field removed from the `encryption` object,
  because the full header contains the wrap output itself and
  is uncomputable as a wrap AAD. The payload encryption uses
  the full header AAD. `wrapped_dek` remains bound by the digest
  (checked before any unwrap) and by the payload AAD.
- **AAD** = `canonical_bytes(header object)`.
- **Body object** (for the digest): the envelope with `digest`,
  `signature`, and `seal_id` removed — i.e. header object plus
  `ciphertext`.
- **Digest** = `SHA-256(canonical_bytes(body object))`, hex-encoded.
- **Signature** = Ed25519 signature over the raw digest bytes
  (32 bytes, decoded from hex), hex-encoded (128 hex characters),
  exactly as v1 signs. Signing the digest rather than the body
  keeps the signature verification path identical to v1.

Layering summary: the AAD binds the header to the ciphertext; the
digest binds the header *and* the ciphertext to the chain; the
signature binds the digest to the sender. An attacker who modifies
any header field breaks the AAD check at decryption *and* the
digest *and* the signature. An attacker who modifies the ciphertext
breaks the AEAD tag *and* the digest *and* the signature. There is
no single point of failure: the AEAD tag alone would be enough to
detect tampering, and the signature alone would be enough — both
are present because they serve different verifiers (the recipient
checks the tag; anyone checks the signature and digest without
decrypting).

### 6.6 Envelope format (v2)

A v2 envelope is a JSON object. Field order on the wire is
irrelevant (canonicalization sorts keys wherever bytes matter);
human-readable order below is for documentation only.

```json
{
  "envelope_version": "2.0",
  "trace_id": "550e8400-e29b-41d4-a716-446655440000",
  "event_type": "skill.promotion",
  "payload": null,
  "prev_digest": "0000000000000000000000000000000000000000000000000000000000000000",
  "created_at": "2026-12-08T22:00:00.000Z",
  "expires_at": "2026-12-09T22:00:00.000Z",
  "canonicalization": "drquinn-c14n-v1",
  "encryption": {
    "kem": "ECDH-P256-HKDF-SHA256-v1",
    "aead": "AES-256-GCM",
    "signature_algorithm": "ed25519",
    "ephemeral_public_key": "<base64url, 65 bytes>",
    "salt": "<base64url, 16 bytes>",
    "nonce": "<base64url, 12 bytes>",
    "wrap_nonce": "<base64url, 12 bytes>",
    "wrapped_dek": "<base64url, 48 bytes: 32-byte DEK + 16-byte tag>",
    "sender_key_id": "ed25519-9f8e7d6c5b4a3921",
    "recipient_key_id": "p256-1a2b3c4d5e6f7081"
  },
  "ciphertext": "<base64url>",
  "digest": "<64 hex>",
  "signature": "<128 hex>",
  "seal_id": "sev2:envelope:<digest>"
}
```

Notes on the fields:

- **`payload` is absent in v2.** The v1 `payload` field does not
  appear; the encrypted payload is in `ciphertext`. An envelope
  carrying both `payload` and `ciphertext` is invalid and must be
  rejected — otherwise a reader could be tricked into using the
  wrong one. (The JSON sketch above shows `"payload": null` only
  to make the absence visible; on the wire it is absent.)
- **`expires_at` is optional.** When present it is an ISO-8601 UTC
  timestamp; `open()` rejects expired envelopes (§9.2). When
  absent, the envelope does not expire. The twin's lease model
  (5 min / 15 min / 1 h) maps onto this field directly.
- **`encryption.signature_algorithm`** is `"ed25519"` in v1 of
  this spec. It is present so a future signature algorithm
  (e.g. `ecdsa-p256-sha256` for the browser leg, or a PQ
  signature) can be registered without a format change.
- **Binary fields** (`ephemeral_public_key`, `salt`, `nonce`,
  `wrap_nonce`, `wrapped_dek`, `ciphertext`) are **unpadded
  base64url** (RFC 4648 §5, no `=` padding). Producers must emit
  unpadded; consumers must accept both padded and unpadded input,
  because strictness here has historically broken interop for no
  security benefit.
- **`digest` and `signature` are lowercase hex**, matching v1.
- **`seal_id`** is `sev2:envelope:<digest>`, a human-readable
  label, not a security input. It is derived from the digest and
  carries no independent meaning.
- **`trace_id` must be unique per envelope.** UUIDv4 is
  recommended. Uniqueness is a MUST, not a SHOULD — replay
  detection (§7.4) and the chain both depend on it.

### 6.7 Canonicalization: drquinn-c14n-v1, unchanged

The v2 envelope reuses `drquinn-c14n-v1` exactly as specified in
v1 and proven live across three implementations:

- UTF-8 JSON, no insignificant whitespace.
- Object keys sorted ascending by Unicode **code point** (not
  UTF-16 code unit — JavaScript's default sort disagrees with
  Python for astral characters; the explicit code-point comparator
  from v1 is mandatory).
- Array order preserved.
- Strings escaped per RFC 8259; non-ASCII emitted raw.
- Integers only; a non-integer number is rejected, never rounded
  (JSON and JavaScript disagree on `1.0`).
- Integers within ±(2⁵³−1).
- Object keys must be strings.
- Absent members are absent, never null.

The plaintext payload is canonicalized with the same rules before
encryption, and the recipient re-canonicalizes the decrypted
plaintext and compares byte-for-byte (§9.3). This closes a subtle
hole: without it, a sender could encrypt non-canonical JSON whose
parsed form differs from its bytes, and two verifiers could
disagree about what the payload "says". Canonical-plaintext is
what makes the digest-over-ciphertext and the plaintext agree
about content.

### 6.8 Domain separation

Every derived value carries a domain string so that the same key
material can never be accidentally reused across contexts:

| Derived value | Domain string | Where it appears |
|---|---|---|
| KEK | `sev2/kek/v1` | HKDF info |
| AAD | (the header itself) | AES-GCM AAD, both wraps |
| Digest | (the body itself) | SHA-256 input |
| Signature | (the digest) | Ed25519 message |
| Seal id | `sev2:envelope:` | label prefix |
| Key ids | `ed25519-` / `p256-` | key id prefix |

The HKDF info string is deliberately fixed rather than
parameterized by envelope fields. All envelope-specific context
(key ids, trace id, version) is bound by the AAD, which is the
single place context binding happens. Splitting context binding
across both HKDF info and AAD would create two places to get
wrong; one place is better.

Future versions must change the domain strings: a v2.1 that
changes any construction step must use `sev2/kek/v2` (or
equivalent) so that keys derived under different constructions
can never collide.

### 6.9 The KEM registry (pluggability)

The `kem` field names the key agreement mechanism. v1 of this
spec registers exactly one:

| KEM id | Construction | Status |
|---|---|---|
| `ECDH-P256-HKDF-SHA256-v1` | §6.3 | **v1, implemented** |

Reserved for v1.1 (see §13), not implemented in v1:

| KEM id | Construction | Status |
|---|---|---|
| `X25519-HKDF-SHA256-v1` | X25519 + HKDF-SHA256, same salt/info layout | reserved |
| `HYBRID-X25519-MLKEM768-v1` | X25519 + ML-KEM-768, both shared secrets concatenated, then HKDF | reserved |

Rules: an implementation must reject an envelope whose `kem` it
does not recognize. It must never fall back to a different KEM.
New KEMs are added by registering a new id and a new construction
section; the envelope format, the AAD, the digest, and the
signature do not change. That is the whole point of the registry:
the format is stable while the cryptography inside it can evolve.

## 7. Security analysis

### 7.1 What the construction reduces to

Each security property reduces to a standard assumption about a
standard primitive — there is no novel hardness claim anywhere:

- **Confidentiality** reduces to the security of AES-256-GCM under
  a fresh random key, plus the security of ECDH on P-256 and
  HKDF-SHA256 for deriving the wrapping key. An attacker who
  breaks confidentiality breaks one of those.
- **Payload authenticity** reduces to the unforgeability of the
  AES-GCM tag (128-bit).
- **Envelope authenticity** reduces to the unforgeability of
  Ed25519 signatures.
- **Chain integrity** reduces to the collision resistance of
  SHA-256.
- **Canonicalization agreement** reduces to the determinism of
  `drquinn-c14n-v1`, demonstrated by the cross-check, not assumed.

No step relies on obscurity, on a secret algorithm, or on the
attacker not reading the spec. Kerckhoffs's principle holds
throughout: everything except the keys is public, including this
document.

### 7.2 Nonce-reuse analysis

AES-GCM's catastrophic failure mode is nonce reuse under the same
key: it leaks the authentication key and destroys confidentiality.
The design prevents this structurally, not by policy:

- The DEK is a fresh random 32-byte key per envelope. The payload
  nonce is used exactly once under that DEK, because the DEK is
  never used for a second envelope. Even if the RNG produced the
  same nonce twice, the keys differ, so no reuse occurs.
- The KEK is derived from a fresh ephemeral ECDH exchange plus a
  fresh random salt per envelope. The wrap nonce is used exactly
  once under that KEK, for the same reason.
- The two nonces in one envelope (`nonce`, `wrap_nonce`) are
  independent random draws under *different* keys (DEK vs KEK), so
  their values are unrelated even if they happened to coincide.
- **What could still go wrong:** a broken RNG that returns the
  same "random" bytes repeatedly. If the RNG repeats the DEK, the
  nonce, the ephemeral key, and the salt all together, two
  envelopes would be identical in key material — but they would
  still differ in `trace_id` and `created_at`, so the AAD and
  digest would differ and the AEAD tag would still hold; the
  failure would be detectable, not silent. This is not a defense
  against a broken RNG — nothing is — it is a note that the design
  does not amplify RNG failure into silent plaintext recovery.
- **Test-vector mode is the one exception.** Vectors use fixed
  keys and nonces so outputs are reproducible. Vector keys are
  published in the fixtures, labelled as test values, and must
  never be usable as defaults. Implementations must have separate
  code paths for vector mode and production mode, and production
  mode must never accept a caller-supplied nonce or DEK.

### 7.3 Forward secrecy — the honest version

"Forward secrecy" is often claimed loosely. Here is exactly what
v2 provides and what it does not:

- **Sender long-term key compromise:** if the sender's Ed25519
  signing key is stolen, the attacker can *forge new* envelopes
  as the sender, but cannot *read past* envelopes — those were
  sealed under ephemeral ECDH keys that no longer exist. The
  sender's P-256 identity key is not used in sealing at all
  (only the ephemeral key is), so its compromise also exposes
  nothing past. This is real forward secrecy for the sender.
- **Recipient long-term key compromise:** if the recipient's P-256
  private key is stolen, the attacker can recompute `Z` for every
  past envelope (the ephemeral public key is in the header) and
  decrypt all of them. **This is not a flaw in the implementation;
  it is inherent to non-interactive public-key encryption.** Any
  system where the recipient decrypts alone with a long-term key
  has this property. True protection against it requires an
  interactive ratchet (Signal's double ratchet) in which keys
  evolve per message and old keys are deleted — that is out of
  scope for v1 and is named as a possible v2.0 direction in §13.
  The design is honest about this limit rather than hiding it
  behind the phrase "forward secrecy".
- **Ephemeral key compromise:** if one envelope's ephemeral
  private key leaks (it should not exist after sealing, but suppose
  it is captured in memory), only that one envelope is exposed.
- **DEK/KEK compromise:** same — one envelope only, because both
  are per-envelope and never stored.
- **Practical consequence:** recipients should treat their P-256
  private key as the crown jewels (§8), rotate it on a schedule,
  and assume that any envelope sealed to a compromised key is
  readable by the attacker. Forward secrecy in v2 protects the
  sender's past, not the recipient's past.

### 7.4 Replay

A v2 envelope is not inherently replay-proof: a copied envelope is
a valid envelope. Replay protection is layered, and the envelope
provides the bottom two layers:

1. **Uniqueness.** `trace_id` MUST be unique per envelope.
   A recipient that has seen a `trace_id` (or digest) before can
   reject the duplicate. Recipients SHOULD maintain a bounded
   seen-digest cache (e.g. 10,000 entries with a TTL, or a
   persistent set for a ledger consumer). The cache is an
   application component; the spec requires the uniqueness
   property that makes it possible.
2. **Chain position.** In a ledger, each envelope's `prev_digest`
   links it to exactly one predecessor. A replayed envelope
   carries the same digest as the original, so a ledger that
   enforces digest uniqueness detects the replay at append time.
   A forked or reordered chain fails `verifyChain` at a reported
   position.
3. **Application binding.** The strongest replay protection is
   binding the envelope to an application-level nonce, lease, or
   sequence number inside the *payload* (e.g. the twin's lease
   ids, or a monotonic counter the application tracks). The
   spec recommends this for any application where replaying an
   old instruction would cause harm, and notes that the envelope
   alone cannot provide it.

### 7.5 Downgrade and version confusion

- `open()` checks `envelope_version` before any other field. An
  unknown version is rejected. A v2 envelope is never processed
  as v1, and a v1 envelope is never processed as v2.
- The KEM and AEAD identifiers are checked against the registry
  before use; unknown ids are rejected, never defaulted.
- The signature algorithm identifier is checked the same way.
- A v1 reader that receives a v2 envelope must reject it (it will:
  v1 has no `ciphertext` field and no `encryption` object, and its
  strict body-field check fails). A v2 reader that receives a v1
  envelope must either handle it under the v1 rules or reject it —
  never silently reinterpret it.

## 8. Key management

The envelope is only as good as its keys. This section is the
operational companion to the spec, following the patterns already
established in this stack (env-var-or-ephemeral resolution from
`drquinn_v3/crypto`, spine-key files at 0600 from SIC-001's wallet,
the twin's lease model).

### 8.1 Identity keys

Each actor holds two long-term keypairs:

- **Ed25519 signing keypair** — identity for sealing.
- **P-256 ECDH keypair** — identity for receiving.

**Generation.** Use the platform CSPRNG via the standard library
(`Ed25519PrivateKey.generate()`, `ec.generate_private_key(
SECP256R1)` in Python; `generateKeyPairSync('ed25519')` and
`generateKeyPairSync('ec', {namedCurve: 'P-256'})` in Node).
Never generate keys from passwords, never derive them from a
seed phrase in v1, never reuse a key across algorithms (an Ed25519
key is never used for ECDH and vice versa).

**Key ids.** `key_id = "<alg>-" + hex(SHA-256(raw public key))[:16]`,
where `alg` is `ed25519` or `p256` and the raw public key is the
32-byte Ed25519 public key or the 65-byte uncompressed P-256
point. Key ids are **lookup hints, not trust anchors**:
implementations must verify that a loaded public key hashes to
its claimed id, and must never accept a key on the strength of
its id alone. A 16-hex-character (64-bit) id is enough for
identification; it is not a security boundary, and the design
does not pretend it is.

**Storage.** In decreasing order of preference:

1. **OS key store / hardware** (Keychain, TPM, HSM) where
   available — the right answer for production, out of scope for
   the v1 reference implementations to mandate.
2. **A file at 0600** in a private directory (the SIC spine-key
   pattern: `.secure_vault/<name>.key`, directory gitignored,
   never committed). Private keys in PEM (PKCS#8) or raw hex.
3. **Environment variable** (hex-encoded) for services — the
   stack's established pattern (`DR_QUINN_ATOMIC_KEY` precedent).
   Acceptable for a daemon; the variable must not be logged.
4. **Ephemeral per-process** (generated at startup, never
   persisted) — valid for a session or a test, and the
   implementation must report `key_source: "ephemeral"` so the
   operator knows signatures from this process will not verify
   elsewhere.

**Never:** commit a private key to a repository; embed one in
source, fixtures, or documentation; log one; transmit one over
any channel the envelope itself would protect. Test vectors use
fixed keys that are published as test values and labelled as
such; they are never valid defaults.

### 8.2 Per-envelope keys

The DEK, KEK, ephemeral keypair, salt, and both nonces are
generated fresh per envelope and are never stored after sealing
(sender) or after opening (recipient). Implementations should
overwrite key material in memory after use where the language
allows it (Python: `bytes` are immutable, so this is best-effort
— drop references promptly; Node: `Buffer.fill(0)` on the
working buffers). The spec is honest that memory zeroing in
managed languages is best-effort and must not be relied on as a
security property; short-lived processes and OS key stores are
the real mitigations.

### 8.3 Rotation

- **Identity keys** rotate by generating a new keypair and
  publishing its key id. Envelopes carry `sender_key_id` and
  `recipient_key_id`, so rotation is transparent to verifiers
  that hold a set of trusted keys. Old keys are retained in a
  decrypt-only archive for as long as old envelopes must remain
  readable, then destroyed. Recommended rotation: identity keys
  at least annually, immediately on suspected compromise.
- **Envelope keys** rotate automatically — they are per-envelope
  and never reused, so there is nothing to schedule.
- **Re-wrapping on recipient rotation:** when a recipient's P-256
  key rotates, old envelopes can be re-wrapped without
  re-encryption *if the plaintext is available*: unwrap the DEK
  with the old KEK, re-wrap it with a new KEK under the new
  recipient key, and update the header. If the plaintext is not
  available (the recipient is offline), re-wrapping is impossible
  — which is why rotation must be planned, not sprung.

### 8.4 Revocation

v1 has no global PKI and no revocation list. Trust is by explicit
key distribution: each actor holds a pinned set of trusted public
keys (by key id, verified against the full key). Revocation is
removal from that set; envelopes sealed under a revoked key fail
to open because the sender/recipient key is no longer trusted.
This is deliberately simple and deliberately limited: it fits
small sovereign deployments where the operator knows every actor.
A PKI, a transparency log, or a web of trust is a later design
step, not a v1 feature — and the spec says so rather than
implying the pinned set scales to strangers.

### 8.5 Compromise response

1. **Recipient P-256 key compromised:** rotate immediately;
   assume every envelope ever sealed to that key is readable by
   the attacker (§7.3). Notify senders. Re-wrap or re-seal
   anything still sensitive.
2. **Sender Ed25519 key compromised:** rotate immediately;
   revoke the old key id from every trust set. Past envelopes
   remain confidential (ephemeral keys), but the attacker can
   forge new envelopes as the sender until revocation propagates.
3. **Ephemeral key or DEK compromised:** one envelope is
   exposed. No rotation is needed beyond normal operation.
4. **Spine/ledger key compromised:** the ledger's integrity
   guarantees weaken; re-verify the chain from genesis and
   investigate the break position.

## 9. Verification, failure modes, and the open() order

### 9.1 The verification order (normative)

`open()` must perform checks in this order, and must stop at the
first failure, releasing no plaintext:

1. **Version:** `envelope_version` is `"2.0"`. Anything else:
   reject (`unsupported_version`).
2. **Structure:** required fields present, correct types, binary
   fields valid base64url of the expected length, `encryption.kem`
   and `encryption.aead` recognized, no `payload` field present.
   Reject (`malformed_envelope`).
3. **Expiry:** if `expires_at` is present and now (plus 300 s
   leeway) is past it: reject (`expired_envelope`).
4. **Digest:** recompute SHA-256 over the canonical body; compare
   with `digest` using a constant-time comparison. Mismatch:
   reject (`digest_mismatch`).
5. **Chain link:** `prev_digest` equals the expected predecessor
   digest (the caller's last verified digest, or genesis for the
   first envelope). Mismatch: reject (`chain_break`).
6. **Signature:** if a signature is present, verify it against
   the sender's public key over the digest bytes. If the envelope
   is sealed (the normal case) and no signature is present, or
   the signature fails: reject (`signature_missing` /
   `signature_invalid`). Signature verification is required by
   default; callers may explicitly opt out only for envelopes
   they are inspecting, never for envelopes they act on.
7. **Key agreement:** compute `Z`, derive the KEK, unwrap the
   DEK. Any failure: reject (`unwrap_failed`). Note that a wrong
   recipient key produces exactly this failure — indistinguishable
   from tampering, by design.
8. **Decryption:** open the AEAD. Any failure: reject
   (`decrypt_failed`). No partial plaintext is ever returned.
9. **Plaintext canonicalization:** parse the decrypted bytes as
   JSON, re-canonicalize, and compare byte-for-byte with the
   decrypted bytes. Mismatch: reject
   (`plaintext_not_canonical`). Then return the parsed payload.

The order matters: the cheap, keyless checks (version, structure,
digest, signature) run before any decryption, so an attacker
cannot make a recipient spend its keys or its time on garbage,
and so that a tampered envelope is caught before the AEAD path
is ever touched.

### 9.2 Failure-mode table

| Failure | Detected by | Result | Plaintext released? |
|---|---|---|---|
| Tampered ciphertext | AEAD tag, then digest, then signature | reject | no |
| Tampered header field | AAD (at decrypt), digest, signature | reject | no |
| Tampered `prev_digest` | chain-link check | reject | no |
| Tampered digest | digest recomputation | reject | no |
| Tampered signature | signature verification | reject | no |
| Wrong recipient key | DEK unwrap fails | reject | no |
| Wrong sender key | signature fails | reject | no |
| Unknown KEM/AEAD/signature id | registry check | reject | no |
| Unknown version | version check | reject | no |
| Expired envelope | expiry check | reject | no |
| Replayed envelope (ledger) | duplicate digest in chain | reject | no |
| Replayed envelope (no ledger) | application replay cache (§7.4) | reject (if cached) | no |
| Broken chain | `verifyChain`, `broken_at` reported | reject chain at position | no |
| Non-canonical plaintext | re-canonicalization check | reject | no |
| Oversized payload | size limit before decryption | reject | no |
| Missing field / bad type | structure check | reject | no |
| `payload` + `ciphertext` both present | structure check | reject | no |

### 9.3 What "reject" means

Rejection is total: `open()` raises (or returns an error,
per language convention) and yields no payload, no partial
plaintext, and no decrypted prefix. Verification functions
return a `problems` list in the v1 style so callers can tell
*which* check failed. Logging a rejection must not log the
envelope's plaintext or any key material.

### 9.4 Sealing failures

`seal()` fails closed too: invalid recipient public key (not a
valid curve point), missing sender key, uncanonicalizable
payload, oversized payload, or a CSPRNG failure all abort
before any envelope is produced. There is no partial envelope.

### 9.5 Resource limits (DoS)

- Plaintext payloads: implementations SHOULD enforce a
  configurable maximum (default 1 MiB) and reject larger ones
  before encryption or decryption.
- Envelopes: reject any envelope whose total serialized size
  exceeds a configurable maximum (default 2 MiB).
- Verification is cheap (one SHA-256, one Ed25519 verify, one
  ECDH, two AES-GCM operations), but receivers facing the
  network must rate-limit seal/open attempts and must not let
  an attacker drive unbounded key generation.

## 10. Interoperability across platforms

The v1 reference implementations are Python and TypeScript
(Node). The design is chosen so the same envelope works in the
browser and in Swift with no format change.

| Primitive | Python (`cryptography`) | Node (`crypto`) | Browser (WebCrypto) | Swift (CryptoKit) |
|---|---|---|---|---|
| AES-256-GCM | `AESGCM` | `createCipheriv('aes-256-gcm')` | `AES-GCM`, 256-bit | `AES.GCM` (sealed box) |
| ECDH P-256 | `ec.SECP256R1` | `createECDH('prime256v1')` | `ECDH`, `P-256` | `P256.KeyAgreement` |
| HKDF-SHA256 | `HKDF` | `hkdf('sha256', ...)` | `HKDF`, `SHA-256` | `HKDF<SHA256>` |
| Ed25519 sign/verify | `ed25519` | `generateKeyPairSync('ed25519')`, `sign`/`verify` | **not available** | `Curve25519.Signing` |
| SHA-256 | `hashlib` | `createHash('sha256')` | `SHA-256` | `SHA256` |
| CSPRNG | `os.urandom` / `secrets` | `randomBytes` | `getRandomValues` | `SecRandomCopyBytes` |
| Base64url | `base64.urlsafe_b64encode` | `Buffer.toString('base64url')` | manual / `btoa`+replace | `Data.base64EncodedString` + replace |

**The browser gap, stated plainly.** WebCrypto has no Ed25519.
A browser implementation therefore has exactly two honest
options: (a) use `@noble/curves` ed25519 (audited, dependency —
the only dependency the browser leg would need), or (b) register
a second signature algorithm, `ecdsa-p256-sha256`, for the
browser leg. v1 does not implement the browser leg; the spec
reserves the `signature_algorithm` field for exactly this choice
and requires that a future browser implementation pick one and
document it. What v1 must *not* do is pretend WebCrypto can do
Ed25519.

**Swift.** CryptoKit covers everything: P-256 key agreement,
AES-GCM, HKDF, Ed25519 (Curve25519.Signing), SHA-256. A Swift
implementation is a v1.1 step with no format change.

**Encoding notes that have bitten cross-implementation work
before:**

- P-256 public keys are transmitted as **uncompressed points**
  (65 bytes, `0x04` prefix). Compressed points save 32 bytes
  and cost every implementer a decompression path; not worth it.
- Ed25519 keys are **raw 32-byte** public keys and **raw 32-byte**
  seeds for private keys in test vectors. PEM/DER encodings are
  for storage and transport of key *files*, never for envelope
  fields.
- Base64url is **unpadded** on the wire; decoders accept padded
  input (§6.6).
- Hex is **lowercase**, matching v1.
- Timestamps are **ISO-8601 UTC** (`2026-12-08T22:00:00.000Z`),
  matching v1.

## 11. Test plan

Testing is not an afterthought in this spec; it is one of the
deliverables, and the cross-implementation proof is the feature
that distinguishes this project from a sketch.

### 11.1 Unit tests (per implementation)

- **Canonicalization:** the v1 conformance vectors (13 cases,
  including astral-vs-BMP-high key ordering and unicode-key
  ordering) must pass in both implementations. A new vector is
  added for canonicalizing a payload that contains an
  `expires_at` field and a nested `encryption` object.
- **Key generation and ids:** generated keys are valid curve
  points; key ids match the specified derivation; loading a key
  whose id does not match its bytes is rejected.
- **KDF:** HKDF against the RFC 5869 test vectors (independent
  of this project) plus the project's own vectors for the exact
  info string `sev2/kek/v1`.
- **AEAD:** round-trip seal/open; wrong key fails; flipped
  ciphertext bit fails; flipped AAD byte fails; wrong nonce fails;
  empty payload seals and opens.
- **Signatures:** valid signatures verify; flipped signature byte
  fails; signature over a different digest fails; wrong public
  key fails.
- **Chain:** append/verify over a multi-envelope chain; tamper at
  each position reports the correct `broken_at`; genesis handling.
- **Expiry:** expired envelopes rejected; not-yet-expired accepted;
  missing `expires_at` accepted; the 300 s leeway applied.
- **Limits:** oversized payload rejected before encryption;
  oversized envelope rejected before decryption.
- **Vector mode:** fixed keys/nonces reproduce the published
  vectors byte-for-byte; production mode refuses caller-supplied
  nonces and keys.

### 11.2 Deterministic test vectors (`fixtures/`)

Vectors are JSON, one file per suite, in the format defined in
`SPEC.md` §8. Each vector names its inputs (keys, ephemeral
key, salt, nonces, plaintext, header fields) and its expected
outputs (ciphertext, digest, signature). Because Ed25519 is
deterministic, ECDH is deterministic, and AES-GCM with fixed
key and nonce is deterministic, the *entire* envelope is
reproducible from the vector inputs. Both implementations must
reproduce every vector byte-for-byte, and the vectors are the
arbitration mechanism when the implementations disagree: the
vector is right, the implementation is wrong.

Negative vectors pin the failure modes: tampered ciphertext,
wrong recipient key, wrong sender key, replayed envelope,
broken chain, bad version, unknown KEM, expired envelope,
non-canonical plaintext, `payload` and `ciphertext` both present.
Each negative vector names the expected rejection reason.

Vector keys are published test values, labelled as such in every
file that contains them, and must never be usable as defaults.
Vector mode is a separate, explicit code path.

### 11.3 Cross-implementation proof (`tools/cross-check`)

The cross-check script (run live, not asserted) must prove:

1. Python seals → TypeScript opens (payload identical).
2. TypeScript seals → Python opens (payload identical).
3. Both sealers, given the same vector inputs, produce
   identical ciphertexts, digests, and signatures.
4. A mixed chain (Python-sealed envelopes followed by
   TypeScript-sealed envelopes) verifies under both
   implementations, with the same `broken_at` on a tampered copy.
5. Negative vectors fail identically in both implementations
   (same rejection reason for the same tamper).

The cross-check follows the rule learned from the v1 status
bug (§4): **counts are observed directly from the test
runners; a parse failure fails the run.** No number is ever
derived by subtracting from a constant, and the script exits
non-zero on any mismatch.

### 11.4 Negative and adversarial tests

- Fuzz the envelope parser with random mutations of valid
  envelopes; every mutation must either open to the identical
  payload (if the mutation was in a field that does not affect
  security, such as whitespace in the JSON serialization) or
  be rejected. No mutation may produce a *different* payload.
- Attempt version confusion: feed v1 envelopes to the v2
  opener and vice versa; both must reject.
- Attempt algorithm confusion: envelopes naming unknown KEMs,
  AEADs, or signature algorithms must be rejected.
- Attempt key-id confusion: an envelope whose `sender_key_id`
  does not match the signing key must be rejected; an envelope
  whose `recipient_key_id` does not match the opening key must
  fail to unwrap.

### 11.5 What tests do not prove

Tests prove the implementations match the spec and each other.
They do not prove the spec is secure — that requires review
(§12.4). They do not prove the primitives are secure — that
requires the cryptographic community. The test plan is necessary
and not sufficient, and the README says so.

## 12. Open-source plan

### 12.1 License: Apache-2.0

The project is licensed under the **Apache License 2.0**.
Reason: for a cryptographic specification, the patent grant
matters. The MIT license has no express patent licence; Apache
2.0 grants one and terminates it for patent litigants. A
specification that others are meant to implement should not
leave its implementers exposed to patent claims from its own
authors. Apache-2.0 is also the license of the surrounding
ecosystem's most relevant projects and is compatible with the
stack's existing MIT-licensed code.

### 12.2 Repository layout

```
SovereignEnvelope/
  DESIGN.md            # this document (the reasoning)
  SPEC.md              # the normative contract (the build target)
  README.md            # what it is / is not, quickstart, security notes
  LICENSE              # Apache-2.0
  .gitignore
  python/
    pyproject.toml
    sovereign_envelope/
      __init__.py
      canonical.py     # drquinn-c14n-v1 (ported from the v1 Python impl)
      keys.py          # keygen, key ids, key loading (env/ephemeral/file)
      envelope.py      # seal / open / verify / verify_chain
      vectors.py       # test-vector loading (shared format)
    tests/
      test_*.py
    demo.py            # seal in Python, open in TypeScript (via CLI)
  typescript/
    package.json       # stdlib only at runtime; tsx + typescript as devDeps
    tsconfig.json
    src/
      canonical.ts
      keys.ts
      envelope.ts
      vectors.ts
    tests/
      *.test.ts
    demo.mjs / demo.ts
  fixtures/
    vectors.json       # deterministic test vectors (labelled test values)
    negative-vectors.json
  tools/
    cross-check.sh     # the live cross-implementation proof
    keygen.py / keygen.mjs (or one CLI per implementation)
  docs/
    MIGRATION-v1-v2.md # the v1 → v2 story, in operator language
```

### 12.3 Versioning

- **Spec version** (`2.0` in `envelope_version`) changes only
  when the wire format or a construction step changes.
- **Implementation versions** follow semantic versioning
  independently per language. A bug fix that does not change
  bytes is a patch; a new registered KEM is a minor; a format
  change is a major and requires a spec version bump.
- **Domain strings** change with the spec version (§6.8), so
  keys derived under different spec versions can never collide.

### 12.4 Audit roadmap (honest)

| Stage | What happens | Claim allowed after it |
|---|---|---|
| v1.0 (this release) | Design review by the authors, full tests, cross-check, published vectors | "Reference implementation of an open spec. Not audited." |
| v1.1 | External review by at least one cryptographer not involved in writing it; all findings addressed or documented | "Externally reviewed." |
| v1.2 | Independent implementation in a third language (Swift) passing the same vectors; fuzzing campaign | "Three implementations agree." |
| v2.0 | Formal third-party audit with a published report; hybrid PQ KEM | "Audited" — only with the report linked |

Until a stage is complete, the project must not claim it. The
README carries a status box stating the current stage.

### 12.5 What "standard" means here

This project uses the word "standard" only in the sense of "an
open specification with multiple interoperating implementations
and conformance tests". It is not a standard of any standards
body. If the project ever seeks formal standardization, that is
a separate decision, a separate process, and a separate
document. Until then, the honest description is: *an open
envelope specification composed from proven primitives, with a
cross-implementation proof harness.*

## 13. Roadmap: what v1.1 and v2.0 add

**v1.1 — post-quantum hybrid KEM (the defined next step).**
Register `HYBRID-X25519-MLKEM768-v1`: run X25519 and ML-KEM-768
key encapsulation in parallel, concatenate both shared secrets
(`Z = Z_x25519 || Z_mlkem`), and feed the concatenation to the
same HKDF with a new info string (`sev2/kek/v1.1-hybrid` — a
new info string, because the construction changed). The hybrid
is secure if *either* component holds. ML-KEM-768 is available
in Python `cryptography` (≥42) and in Node 22+ (`crypto`
`ml-kem-768` — check availability at implementation time; if a
platform lacks it, that platform stays on the P-256 KEM and
says so). The format does not change: only a new KEM id and a
new construction section. The hybrid is never described as
"quantum-proof" — it is described as "resistant to a quantum
adversary if either the elliptic-curve or the lattice
assumption holds", which is the accurate claim.

Also in v1.1: `X25519-HKDF-SHA256-v1` as a standalone KEM
(for platforms where X25519 is native and P-256 is not), the
Swift implementation, and the browser leg (resolving the
Ed25519 gap per §10).

**v2.0 — directions, not commitments.** A double ratchet for
recipient-side forward secrecy (§7.3); multi-recipient envelopes
(same DEK, several `wrapped_dek` entries); a transparency log
for key ids; formal audit (§12.4). Each needs its own design
document. None is promised by v1.

## 14. Deployment story: usable in a day

The design is deployable in a day because it asks almost
nothing of the deployer:

1. **Install.** Python: `pip install` the package (one
   dependency, `cryptography`, already in the stack's venv).
   TypeScript: copy the `src/` directory — zero runtime
   dependencies.
2. **Generate identity keys.** `sev keygen --out .secure_vault/`
   writes an Ed25519 keypair and a P-256 keypair at 0600 and
   prints their key ids. Exchange public keys with your
   counterpart out of band (the same way you would exchange any
   public key) and pin them.
3. **Seal.** `sev seal --to <recipient_key_id> --in payload.json
   --out envelope.jsonl` appends a sealed envelope to a JSONL
   ledger. Or import the library: `seal(payload, sender_keys,
   recipient_pub, prev_digest)`.
4. **Open.** `sev open --in envelope.jsonl` verifies the chain
   and prints the payload, or raises with a named reason.
5. **Verify without decrypting.** `sev verify --in
   envelope.jsonl` checks digests, signatures, and chain links
   — the same operation a public auditor runs on a v1 ledger,
   unchanged for v2.

There is no server to run, no database to provision, no network
service, and no account. The envelope is a file format with a
library; the ledger is a JSONL file. That is the whole
deployment.

## 15. Decision log

Decisions that were considered and settled during this design,
kept here so a future reader can see what was rejected and why:

1. **P-256, not X25519, for the v1 KEM.** X25519 is the more
   modern curve, but WebCrypto does not expose it, and the
   stack's three-implementation discipline matters more than
   curve fashion. X25519 is the first v1.1 KEM.
2. **AES-256-GCM, not ChaCha20-Poly1305.** ChaCha is excellent
   and is the better choice on hardware without AES
   acceleration; but AES-GCM is in the standard library of
   every target platform including WebCrypto and CryptoKit,
   while ChaCha20-Poly1305 is not (WebCrypto has no ChaCha).
   Interoperability wins. A `CHACHA20-POLY1305` AEAD id is
   reserved for a future revision.
3. **DEK/KEK split, not direct derivation.** Justified in
   §6.2: re-wrapping and multi-recipient. Cost accepted.
4. **HKDF info fixed, context bound by AAD.** Justified in
   §6.8: one place for context binding, not two.
5. **Digest over the transmitted body, not over the plaintext.**
   A plaintext digest would make chain verification require
   decryption, which would break public auditability of the
   ledger. The AEAD tag authenticates the plaintext; the digest
   authenticates the envelope.
6. **No HMAC field in v2.** The v1 `mac` is removed; the AEAD
   tag does the job. HMAC remains in the stack for leases and
   spine keys, where it belongs.
7. **Unpadded base64url, lenient decoders.** Producers emit
   unpadded; consumers accept padded or unpadded. Strictness
   here has historically broken interop for no security gain.
8. **Apache-2.0, not MIT.** Patent grant (§12.1).
9. **No compression before encryption.** CRIME-style length
   leakage, no benefit at these payload sizes.
10. **Expiry is optional, not mandatory.** The stack has
    both long-lived records and short-lived leases; forcing
    expiry on every envelope would break the former.
11. **No PKI in v1.** Pinned keys and explicit distribution.
    A PKI is a separate design problem.
12. **The status-generator lesson is a rule, not a note.**
    Counts are observed, never derived by subtraction (§4).
13. **Spec correction 2026-12-09 (deviation D1).** As first
    written, §6.5/§6.2 defined the DEK-wrap AAD as the full
    header, which contains `wrapped_dek` — the output of the
    wrap itself. The builder caught the circularity during
    implementation (it is uncomputable, not a matter of taste),
    resolved it identically in both implementations (wrap AAD =
    header minus `wrapped_dek`; payload AAD = full header),
    and the spec was corrected to state that explicitly rather
    than leaving the deviation open. No security property
    changed: `wrapped_dek` is still bound by the digest and by
    the payload AAD.

## Appendix A. Worked shape of a seal/open round trip

Inputs: a payload object, a sender with Ed25519 + P-256
identity keys, a recipient with a P-256 identity key, and the
previous envelope's digest (or genesis). The full byte-level
trace for a fixed set of inputs is a test vector in
`fixtures/vectors.json` (generated in vector mode by the
reference implementations); the narrative trace is:

1. Canonicalize the payload → bytes.
2. Generate DEK, ephemeral keypair, salt, nonces (CSPRNG).
3. ECDH → Z; HKDF → KEK; wrap the DEK.
4. AES-GCM the plaintext under the DEK with the header AAD.
5. Assemble the header; compute the digest; sign it.
6. The envelope is a JSON object, one line in a JSONL ledger.

Opening reverses the steps in the order of §9.1, and any
failure at any step rejects the envelope with a named reason
and no plaintext.

## Appendix B. Glossary

- **AEAD:** authenticated encryption with associated data
  (AES-256-GCM here).
- **AAD:** additional authenticated data — header bytes that
  are authenticated but not encrypted.
- **DEK:** data-encryption key (per envelope, random).
- **KEK:** key-encryption key (per envelope, derived).
- **KEM:** key-encapsulation mechanism (here: ECDH + HKDF).
- **CSPRNG:** cryptographically secure pseudorandom number
  generator.
- **Seal / open:** seal = encrypt + authenticate + sign;
  open = verify + decrypt.
- **Envelope:** the JSON object that carries a sealed payload
  plus everything needed to verify and open it.
- **Ledger:** a hash-chained sequence of envelopes (JSONL).
