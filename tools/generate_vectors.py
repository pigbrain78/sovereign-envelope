#!/usr/bin/env python3
"""Generate fixtures/vectors.json and fixtures/negative-vectors.json.

TEST VALUES ONLY. All keys, nonces, salts and DEKs below are fixed,
published test values. They are labelled as such in the fixture
files and must never be usable as defaults.

Run from the project root:
    PYTHONPATH=python ~/workspace/venvs/main-venv/bin/python tools/generate_vectors.py
"""

from __future__ import annotations

import base64
import copy
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))

from sovereign_envelope.envelope import GENESIS_DIGEST, seal, seal_plaintext_bytes  # noqa: E402
from sovereign_envelope.keys import (  # noqa: E402
    Identity,
    PublicIdentity,
    b64u_encode,
    ed25519_public_from_seed,
    p256_public_from_scalar,
)

HEADER = (
    "TEST VALUES ONLY — fixed keys, nonces, salts and DEKs published "
    "for conformance testing (SPEC section 9). These values are public, "
    "must never be used as defaults, and must never be used to seal "
    "real payloads."
)


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def sender(byte: int) -> Identity:
    return Identity(bytes([byte]) * 32, bytes([byte + 1]) * 32)


def recipient_pub(byte: int) -> PublicIdentity:
    return PublicIdentity(
        ed25519_public_from_seed(bytes([byte]) * 32),
        p256_public_from_scalar(bytes([byte]) * 32),
    )


def recipient_identity(byte: int) -> Identity:
    return Identity(bytes([byte]) * 32, bytes([byte]) * 32)


def vector_inputs(byte: int, salt_base: int, nonce_base: int, wrap_base: int, dek_base: int):
    return {
        "ephemeral_p256_scalar_hex": (bytes([byte]) * 32).hex(),
        "salt_b64u": b64u(bytes(range(salt_base, salt_base + 16))),
        "nonce_b64u": b64u(bytes(range(nonce_base, nonce_base + 12))),
        "wrap_nonce_b64u": b64u(bytes(range(wrap_base, wrap_base + 12))),
        "dek_hex": bytes(range(dek_base, dek_base + 32)).hex(),
    }


def seal_vector(vector: dict) -> dict:
    inputs = vector["inputs"]
    envelope = seal(
        inputs["payload"],
        Identity(bytes.fromhex(inputs["sender_ed25519_seed_hex"]),
                 bytes.fromhex(inputs["sender_p256_scalar_hex"])),
        recipient_pub_from_scalar(inputs["recipient_p256_scalar_hex"]),
        prev_digest=inputs["prev_digest"],
        event_type=inputs["event_type"],
        trace_id=inputs["trace_id"],
        created_at=inputs["created_at"],
        expires_at=inputs.get("expires_at"),
        vector={
            "ephemeral_p256_scalar_hex": inputs["ephemeral_p256_scalar_hex"],
            "salt_b64u": inputs["salt_b64u"],
            "nonce_b64u": inputs["nonce_b64u"],
            "wrap_nonce_b64u": inputs["wrap_nonce_b64u"],
            "dek_hex": inputs["dek_hex"],
        },
    )
    vector["expected"] = {
        "ciphertext": envelope["ciphertext"],
        "digest": envelope["digest"],
        "signature": envelope["signature"],
        "seal_id": envelope["seal_id"],
    }
    return envelope


def recipient_pub_from_scalar(scalar_hex: str) -> PublicIdentity:
    return PublicIdentity(
        ed25519_public_from_seed(bytes(32)),
        p256_public_from_scalar(bytes.fromhex(scalar_hex)),
    )


def main() -> int:
    fixtures = ROOT / "fixtures"
    fixtures.mkdir(exist_ok=True)

    # --- Positive vectors -------------------------------------------------
    vectors = []

    base_inputs = {
        "sender_ed25519_seed_hex": (bytes([0x11]) * 32).hex(),
        "sender_p256_scalar_hex": (bytes([0x12]) * 32).hex(),
        "recipient_p256_scalar_hex": (bytes([0x22]) * 32).hex(),
        "event_type": "test.vector",
        "prev_digest": GENESIS_DIGEST,
        "created_at": "2026-12-08T00:00:00.000Z",
    }

    v1 = {
        "name": "seal-basic-01",
        "description": "Seal a small payload; fixed keys and nonces.",
        "inputs": {**base_inputs, **vector_inputs(0x33, 0x40, 0x50, 0x60, 0x70),
                   "trace_id": "11111111-1111-4111-8111-111111111111",
                   "payload": {"hello": "world", "n": 1}},
    }
    env1 = seal_vector(v1)
    vectors.append(v1)

    v2 = {
        "name": "seal-empty-01",
        "description": "Seal an empty payload {}.",
        "inputs": {**base_inputs, **vector_inputs(0x34, 0x41, 0x51, 0x61, 0x71),
                   "trace_id": "22222222-2222-4222-8222-222222222222",
                   "payload": {}},
    }
    seal_vector(v2)
    vectors.append(v2)

    v3 = {
        "name": "seal-unicode-01",
        "description": (
            "Nested/unicode payload with an astral character key (U+1F600) "
            "and a BMP private-use key (U+E000) to exercise code-point "
            "key ordering, plus nested objects, arrays and non-ASCII values."
        ),
        "inputs": {**base_inputs, **vector_inputs(0x35, 0x42, 0x52, 0x62, 0x72),
                   "trace_id": "33333333-3333-4333-8333-333333333333",
                   "payload": {
                       "\ue000": "bmp-private-use",
                       "\U0001F600": "astral-grinning-face",
                       "emoji": "\U0001F389 party",
                       "nested": {"z": [1, 2, {"é": "e-acute", "ß": "sharp-s"}], "a": True},
                       "nullv": None,
                   }},
    }
    seal_vector(v3)
    vectors.append(v3)

    v4 = {
        "name": "seal-expiring-01",
        "description": "Expiring envelope with expires_at in the future.",
        "inputs": {**base_inputs, **vector_inputs(0x36, 0x43, 0x53, 0x63, 0x73),
                   "trace_id": "44444444-4444-4444-8444-444444444444",
                   "expires_at": "2030-01-01T00:00:00.000Z",
                   "payload": {"lease": "abc-123", "ttl": 300}},
    }
    seal_vector(v4)
    vectors.append(v4)

    v5 = {
        "name": "seal-chained-01",
        "description": "Second envelope in a chain; prev_digest is seal-basic-01's digest.",
        "inputs": {**base_inputs, **vector_inputs(0x37, 0x44, 0x54, 0x64, 0x74),
                   "trace_id": "55555555-5555-4555-8555-555555555555",
                   "prev_digest": env1["digest"],
                   "payload": {"step": 2, "note": "chained after seal-basic-01"}},
    }
    seal_vector(v5)
    vectors.append(v5)

    with open(fixtures / "vectors.json", "w", encoding="utf-8") as fh:
        json.dump({"header": HEADER, "vectors": vectors}, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    # --- Negative vectors -------------------------------------------------
    # Base envelope: sealed to recipient scalar 0x22, sender seed 0x11.
    base_sender = sender(0x11)
    base_recipient = recipient_identity(0x22)
    base_env = seal(
        {"hello": "world", "n": 1},
        base_sender,
        base_recipient.public(),
        prev_digest=GENESIS_DIGEST,
        event_type="test.vector",
        trace_id="99999999-9999-4999-8999-999999999999",
        created_at="2026-12-08T00:00:00.000Z",
        vector={
            "ephemeral_p256_scalar_hex": (bytes([0x38]) * 32).hex(),
            "salt_b64u": b64u(bytes(range(0x45, 0x45 + 16))),
            "nonce_b64u": b64u(bytes(range(0x55, 0x55 + 12))),
            "wrap_nonce_b64u": b64u(bytes(range(0x65, 0x65 + 12))),
            "dek_hex": bytes(range(0x75, 0x75 + 32)).hex(),
        },
    )
    sender_pub_hex = base_sender.ed25519_public.hex()
    recipient_scalar_hex = (bytes([0x22]) * 32).hex()

    def neg(name, description, tamper, expected_error, envelope,
            recipient_scalar=recipient_scalar_hex, sender_pub=sender_pub_hex,
            expected_prev=None):
        entry = {
            "name": name,
            "description": description,
            "tamper": tamper,
            "expected_error": expected_error,
            "envelope": envelope,
            "recipient_p256_scalar_hex": recipient_scalar,
            "sender_ed25519_public_hex": sender_pub,
        }
        if expected_prev is not None:
            entry["expected_prev_digest"] = expected_prev
        return entry

    def flip_b64u_char(text: str) -> str:
        first = "A" if text[0] != "A" else "B"
        return first + text[1:]

    negatives = []

    env = copy.deepcopy(base_env)
    env["ciphertext"] = flip_b64u_char(env["ciphertext"])
    negatives.append(neg(
        "tampered-ciphertext", "First character of the ciphertext changed.",
        "ciphertext[0] replaced with a different valid base64url character",
        "digest_mismatch", env))

    negatives.append(neg(
        "wrong-recipient-key", "Envelope opened with a different recipient private key.",
        "recipient P-256 private key replaced (scalar 0x44 instead of 0x22)",
        "unwrap_failed", copy.deepcopy(base_env),
        recipient_scalar=(bytes([0x44]) * 32).hex()))

    negatives.append(neg(
        "wrong-sender-key", "Envelope verified against a different sender Ed25519 key.",
        "sender Ed25519 public key replaced (seed 0x66 instead of 0x11)",
        "signature_invalid", copy.deepcopy(base_env),
        sender_pub=ed25519_public_from_seed(bytes([0x66]) * 32).hex()))

    negatives.append(neg(
        "broken-chain", "Caller supplies a predecessor digest that does not match prev_digest.",
        "expected_prev_digest supplied as 64 'f' characters instead of GENESIS_DIGEST",
        "chain_break", copy.deepcopy(base_env), expected_prev="f" * 64))

    env = copy.deepcopy(base_env)
    env["envelope_version"] = "1.0"
    negatives.append(neg(
        "bad-version", "Envelope version is 1.0, not 2.0.",
        "envelope_version changed from '2.0' to '1.0'",
        "unsupported_version", env))

    env = copy.deepcopy(base_env)
    env["encryption"]["kem"] = "X25519-HKDF-SHA256-v1"
    negatives.append(neg(
        "unknown-kem", "KEM is the reserved (unimplemented) X25519 id.",
        "encryption.kem changed to 'X25519-HKDF-SHA256-v1'",
        "malformed_envelope", env))

    expired_env = seal(
        {"hello": "world", "n": 1},
        base_sender, base_recipient.public(),
        prev_digest=GENESIS_DIGEST, event_type="test.vector",
        trace_id="88888888-8888-4888-8888-888888888888",
        created_at="2020-01-01T00:00:00.000Z",
        expires_at="2020-01-01T01:00:00.000Z",
        vector={
            "ephemeral_p256_scalar_hex": (bytes([0x39]) * 32).hex(),
            "salt_b64u": b64u(bytes(range(0x46, 0x46 + 16))),
            "nonce_b64u": b64u(bytes(range(0x56, 0x56 + 12))),
            "wrap_nonce_b64u": b64u(bytes(range(0x66, 0x66 + 12))),
            "dek_hex": bytes(range(0x76, 0x76 + 32)).hex(),
        },
    )
    negatives.append(neg(
        "expired-envelope", "Envelope whose expires_at is in the past.",
        "expires_at set to 2020-01-01T01:00:00.000Z (long past)",
        "expired_envelope", expired_env))

    raw_env = seal_plaintext_bytes(
        b'{"b":1,"a":2}',
        base_sender, base_recipient.public(),
        prev_digest=GENESIS_DIGEST, event_type="test.vector",
        trace_id="77777777-7777-4777-8777-777777777777",
        created_at="2026-12-08T00:00:00.000Z",
        vector={
            "ephemeral_p256_scalar_hex": (bytes([0x3A]) * 32).hex(),
            "salt_b64u": b64u(bytes(range(0x47, 0x47 + 16))),
            "nonce_b64u": b64u(bytes(range(0x57, 0x57 + 12))),
            "wrap_nonce_b64u": b64u(bytes(range(0x67, 0x67 + 12))),
            "dek_hex": bytes(range(0x77, 0x77 + 32)).hex(),
        },
    )
    negatives.append(neg(
        "non-canonical-plaintext", "Decrypted plaintext is valid JSON but not canonical (keys unsorted).",
        "plaintext sealed as the raw bytes {\"b\":1,\"a\":2} instead of canonical {\"a\":2,\"b\":1}",
        "plaintext_not_canonical", raw_env))

    env = copy.deepcopy(base_env)
    env["payload"] = {"hello": "world"}
    negatives.append(neg(
        "payload-and-ciphertext", "v1 payload field present alongside ciphertext.",
        "payload field added to a valid v2 envelope",
        "malformed_envelope", env))

    with open(fixtures / "negative-vectors.json", "w", encoding="utf-8") as fh:
        json.dump({"header": HEADER, "vectors": negatives}, fh, indent=2, ensure_ascii=False)
        fh.write("\n")

    print(f"wrote {len(vectors)} positive vectors, {len(negatives)} negative vectors")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
