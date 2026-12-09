"""Test-vector loading and reproduction (SPEC section 9).

Positive vectors: ``seal`` in vector mode from ``inputs`` alone must
reproduce every field in ``expected`` byte-for-byte. Vector keys are
published test values, labelled as such in the fixture files, and
must never be usable as defaults.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Tuple

from .envelope import GENESIS_DIGEST, open_envelope, seal
from .keys import Identity, PublicIdentity


def load_vectors(path: str | Path) -> List[Dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return data["vectors"]


def load_negative_vectors(path: str | Path) -> List[Dict[str, Any]]:
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    return data["vectors"]


def seal_from_vector(vector: Dict[str, Any]) -> Dict[str, Any]:
    """Seal a positive vector's envelope from its ``inputs`` alone."""
    inputs = vector["inputs"]
    sender = Identity(
        bytes.fromhex(inputs["sender_ed25519_seed_hex"]),
        bytes.fromhex(inputs["sender_p256_scalar_hex"]),
    )
    recipient = _recipient_public(inputs["recipient_p256_scalar_hex"])
    envelope = seal(
        inputs["payload"],
        sender,
        recipient,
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
    return envelope


def _recipient_public(scalar_hex: str) -> PublicIdentity:
    from .keys import ed25519_public_from_seed, p256_public_from_scalar

    # The recipient's Ed25519 key is irrelevant to sealing; only the
    # P-256 public key is used. Use a fixed dummy Ed25519 public key
    # derived from a zero seed (never used for verification here).
    return PublicIdentity(
        ed25519_public_from_seed(bytes(32)),
        p256_public_from_scalar(bytes.fromhex(scalar_hex)),
    )


def check_vector(vector: Dict[str, Any]) -> Tuple[bool, List[str]]:
    """Reproduce a positive vector; return (ok, mismatches)."""
    expected = vector["expected"]
    try:
        envelope = seal_from_vector(vector)
    except Exception as exc:  # noqa: BLE001 - report any failure as a mismatch
        return False, [f"seal raised {type(exc).__name__}: {exc}"]
    mismatches = []
    for field in ("ciphertext", "digest", "signature", "seal_id"):
        if envelope.get(field) != expected.get(field):
            mismatches.append(
                f"{field}: got {envelope.get(field)}, expected {expected.get(field)}"
            )
    return (not mismatches), mismatches


def open_negative_vector(vector: Dict[str, Any]) -> str:
    """Open a negative vector's envelope; return the error code raised.

    Returns ``"ok"`` if the envelope opens (a harness failure: every
    negative vector must fail). Raises if the vector itself is malformed.
    """
    recipient = Identity(bytes(32), bytes.fromhex(vector["recipient_p256_scalar_hex"]))
    sender_public = PublicIdentity(
        bytes.fromhex(vector["sender_ed25519_public_hex"]),
        # P-256 public key of the sender is not needed for opening;
        # supply the recipient's point as a well-formed placeholder.
        recipient.p256_public,
    )
    expected_prev = vector.get("expected_prev_digest", GENESIS_DIGEST)
    try:
        open_envelope(
            vector["envelope"],
            recipient,
            sender_public,
            expected_prev_digest=expected_prev,
        )
    except Exception as exc:  # noqa: BLE001 - the error code is the result
        return getattr(exc, "code", type(exc).__name__)
    return "ok"
