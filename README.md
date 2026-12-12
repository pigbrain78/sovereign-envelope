# Sovereign Envelope v2

An open envelope specification for sealing small JSON payloads so that
only a chosen recipient can read them, anyone can verify they have not
been tampered with and who sealed them, and sealed envelopes link into
a hash chain. It composes proven primitives from standard libraries
only: AES-256-GCM, ECDH P-256, HKDF-SHA256, Ed25519, SHA-256, HMAC-SHA256.
Nothing cryptographic is invented here; the new work is the format,
the key hierarchy, the exact domain separation, and a live
cross-implementation proof that two independent implementations
produce identical bytes.

The normative contract is [`SPEC.md`](SPEC.md). The reasoning behind
it — threat model, key management, failure modes, interop table —
is [`DESIGN.md`](DESIGN.md). Where the two disagree, `SPEC.md`
governs. Two reference implementations are provided: Python
(stdlib + `cryptography`) and TypeScript (Node `crypto`; the v2
modules are stdlib-only at runtime, the experimental hybrid module
adds exact-pinned `@noble/*` dependencies — see below).

**Status: v1.0 reference implementation of an open spec. Not audited.**
See the audit roadmap in `DESIGN.md` §12.4 for what each later stage
may claim.

## What it is NOT

- Not a formal standard of any standards body, and it has not been
  formally audited.
- Not anonymous and not metadata-protecting: headers (`trace_id`,
  `event_type`, key ids, sizes, timing) are plaintext by design.
- Not a messaging protocol, transport, session protocol, or ratchet.
  Replay protection beyond the hash chain belongs to the application.
- Not recipient-side forward secret: if a recipient's long-term P-256
  key is stolen, past envelopes sealed to it can be decrypted
  (`DESIGN.md` §7.3). Sender-side past envelopes stay safe.
- We do NOT claim this is quantum-proof, unbreakable, military-grade, or a NIST/FIPS standard.

## Quickstart

### Python

```bash
cd python
~/workspace/venvs/main-venv/bin/python -m pytest tests -q   # 80 tests (68 v2 + 12 experimental hybrid)
```

### TypeScript

```bash
cd typescript
npm install            # dev: tsx, typescript, @types/node; runtime (hybrid only): @noble/*
npm test               # node:test, 77 tests (65 v2 + 12 experimental hybrid)
npm run typecheck      # tsc --noEmit
```

### Demo (both directions, exit 0)

```bash
~/workspace/venvs/main-venv/bin/python python/demo.py
```

Seals in Python to `demo/envelope.jsonl`, opens it with the
TypeScript CLI, seals a chained reply in TypeScript to
`demo/reply.jsonl`, and opens it in Python.

### Live cross-check

```bash
bash tools/cross-check.sh
```

Proves Python seals → TypeScript opens and the reverse, both
implementations reproduce every positive vector byte-for-byte,
a mixed Python/TypeScript chain verifies under both (same
`broken_at` on a tampered copy), and negative vectors fail
identically in both, and the experimental hybrid stanza cross-seals
both ways. Counts are observed directly from the test
runners; a parse failure fails the run.

## Usage

### Generate identity keys

```bash
# Python CLI
PYTHONPATH=python python -m sovereign_envelope keygen --out .secure_vault/alice
# TypeScript CLI
./node_modules/.bin/tsx src/cli.ts keygen --out .secure_vault/alice
```

Writes `identity.json` (private, mode 0600) and `identity.pub.json`
(public, safe to share). Exchange public files out of band and pin
them. Keys resolve in this order: explicit key, environment variable
(`SEV2_ED25519_SEED_HEX` / `SEV2_P256_SCALAR_HEX`, hex-encoded),
file, then an ephemeral per-process keypair with `key_source`
reported as `"ephemeral"`.

### Seal and open

```bash
# Seal a payload for Bob (Alice signs, Bob reads)
python -m sovereign_envelope seal \
  --sender-key .secure_vault/alice/identity.json \
  --recipient-pub .secure_vault/bob/identity.pub.json \
  --in payload.json --out envelope.json

# Open it (Bob reads, Alice's signature is verified)
python -m sovereign_envelope open \
  --recipient-key .secure_vault/bob/identity.json \
  --sender-pub .secure_vault/alice/identity.pub.json \
  --in envelope.json
```

The TypeScript CLI takes the same flags and reads/writes the same
key and envelope formats. Append `--append` to `seal` to build a
JSONL ledger; `verify --in chain.jsonl --sender-pub ...` checks
digests, signatures, and chain links without decrypting.

### Library

```python
from sovereign_envelope import generate_identity, seal, open_envelope

alice, bob = generate_identity(), generate_identity()
env = seal({"hello": "world"}, alice, bob.public())
payload = open_envelope(env, bob, alice.public())
```

```typescript
import { generateIdentity } from "./src/keys.js";
import { seal, openEnvelope } from "./src/envelope.js";

const alice = generateIdentity();
const bob = generateIdentity();
const env = seal({ hello: "world" }, alice, bob.public());
const payload = openEnvelope(env, bob, alice.public());
```

`open()` requires a signature by default and raises a named error
on the first failed check (`unsupported_version`,
`malformed_envelope`, `expired_envelope`, `digest_mismatch`,
`chain_break`, `signature_missing`, `signature_invalid`,
`unwrap_failed`, `decrypt_failed`, `plaintext_not_canonical`),
releasing no plaintext. Checks run in exactly the order of
`SPEC.md` §7.2.

## Test vectors

`fixtures/vectors.json` (5 positive) and
`fixtures/negative-vectors.json` (9 negative) are deterministic:
fixed keys, nonces, salts, and DEKs, labelled **TEST VALUES ONLY**
in the file headers. They are published test values and must never
be used as defaults; production code paths never read them.
Regenerate them with:

```bash
PYTHONPATH=python python tools/generate_vectors.py
```

Both implementations reproduce every positive vector byte-for-byte
(ciphertext, digest, signature, seal id) and report the specified
error for every negative vector.

## Security notes

- Fresh keys per envelope: DEK, ephemeral keypair, salt, and both
  nonces are random per envelope from the platform CSPRNG. Production
  code never accepts caller-supplied nonces or keys except in the
  explicitly labelled test-vector mode.
- Plaintext headers, encrypted payload. Only the payload is secret.
- Limits: plaintext 1 MiB, envelope 2 MiB by default; expiry is
  optional, checked with a 300 s leeway.
- Private keys are never committed, logged, or transmitted. Test
  vectors use published fixed keys and are never valid defaults.
- Recipient P-256 keys are the crown jewels: compromise exposes all
  past envelopes sealed to that key. Rotate on a schedule and on
  any suspected compromise (`DESIGN.md` §7.3, §8.3).

## Known deviation from SPEC.md as written (D1) — resolved by spec correction 2026-12-09

`SPEC.md` §5 as first written defined the header object H as containing the
`encryption` object including `wrapped_dek`, and §6.2 step 3 wrapped
the DEK with AAD = H. AAD containing the wrap output is
uncomputable — the spec as written was circular on this point, and
`DESIGN.md` §6.5 repeated the same definition. The reference
implementations resolved it in the minimal way that preserves every
security property: the DEK wrap uses AAD = canonical bytes of the
header with the `wrapped_dek` field removed; the payload encryption
uses AAD = canonical bytes of the full header H (including
`wrapped_dek`). `wrapped_dek` is still bound by the digest (checked
before any unwrap) and by the payload AAD, so tampering with it is
detected at the digest step. This resolution is pinned by the test
vectors — both implementations agree byte-for-byte — and is
documented identically in the code (`envelope.py` / `envelope.ts`
headers). The spec has now been corrected to state the wrap AAD
explicitly (`SPEC.md` §5–§6.2, `DESIGN.md` §6.5 and decision log
item 13), so D1 is closed, not open.

## Experimental hybrid recipient stanza (X25519 + ML-KEM-768)

**Experimental prototype, HPKE-inspired only — NOT RFC 9180 HPKE
and NOT X-Wing, and not part of v2 conformance.** See
[`HYBRID-EXPERIMENTAL.md`](HYBRID-EXPERIMENTAL.md) for the full
construction, labelling, fail-closed behaviour, and limits, and
`SPEC.md` §11 for its non-normative status. In short: a
single-shot stanza (`typescript/src/hybrid.ts`,
`python/sovereign_envelope/hybrid.py`) seals to a recipient's
X25519 + ML-KEM-768 keys; `purpose`, `approval_context`, and
`expires_at` are required and bound into the HKDF info and both
AEAD AADs, so wrong recipient, altered purpose/approval context,
and expiry all fail closed with no plaintext released. The v2
envelope opener still rejects the experimental KEM id. Shared
vectors: `fixtures/hybrid-vectors.json` (TEST VALUES ONLY;
TypeScript reproduces them byte-for-byte, Python opens the same
stanzas — `cryptography` has no seeded ML-KEM encapsulation).

```bash
~/workspace/venvs/main-venv/bin/python python/hybrid_demo.py  # both directions, temp-dir keys
```

Dependencies (exact-pinned in `typescript/package.json` /
`package-lock.json`; `node_modules/`, caches, and demo/hybrid
private keys are gitignored and never committed):

| Dependency | Version | License |
|---|---|---|
| `@noble/post-quantum` | 0.8.0 | MIT |
| `@noble/curves` | 2.5.0 | MIT |
| `@noble/hashes` (transitive) | 2.5.0 | MIT |
| `cryptography` (Python) | >=51, verified 51.0.1 | Apache-2.0 OR BSD-3-Clause |

## Layout

```
SovereignEnvelope/
  SPEC.md, DESIGN.md     # normative contract + reasoning
  README.md, LICENSE     # Apache-2.0
  python/                # reference implementation (stdlib + cryptography)
    sovereign_envelope/  # canonical.py, keys.py, envelope.py, vectors.py, cli.py
    tests/               # pytest
    demo.py
  typescript/            # reference implementation (Node crypto; hybrid adds @noble/*)
    src/                 # canonical.ts, keys.ts, envelope.ts, vectors.ts, cli.ts
    tests/               # node:test
  fixtures/              # vectors.json, negative-vectors.json, hybrid-vectors.json (TEST VALUES ONLY)
  tools/                 # cross-check.sh, generate_vectors.py, generate_hybrid_vectors.ts
  demo/                  # demo output (keys/ is gitignored)
```

## License

Apache License 2.0 — see [`LICENSE`](LICENSE).
