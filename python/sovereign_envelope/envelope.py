"""Seal / open / verify for Sovereign Envelope v2 (SPEC sections 5-7).

Construction (SPEC section 6.2): ECDH P-256 + HKDF-SHA256
(info ``"sev2/kek/v1"``) derives a KEK that wraps a fresh 32-byte DEK
with AES-256-GCM; the payload (canonical bytes) is encrypted with
AES-256-GCM under the DEK. Digest is SHA-256 over the canonical body;
the Ed25519 signature is over the raw digest bytes.

DEVIATION D1 (SPEC sections 5 and 6.2 as written are circular): the
header object H defined in section 5 contains the ``encryption``
object including ``wrapped_dek``, and section 6.2 step 3 wraps the
DEK with AAD = H. AAD containing the wrap output is uncomputable.
Resolution, pinned by the test vectors and implemented identically
in both reference implementations: the DEK wrap uses AAD =
canonical bytes of the header with the ``wrapped_dek`` field
removed from the ``encryption`` object; the payload encryption
uses AAD = canonical bytes of the full header H (including
``wrapped_dek``). ``wrapped_dek`` is still bound by the digest
(section 5, checked before any unwrap) and by the payload AAD,
so tampering with it is detected at the digest step. This
resolution is recorded here and in README.md; SPEC.md itself
was not silently changed.

Verification order is exactly SPEC section 7.2, with the exact
error names. No plaintext is released on any failure.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .canonical import CanonicalizationError, canonical_bytes, canonicalize
from .keys import Identity, PublicIdentity, b64u_decode, b64u_encode, key_id

ENVELOPE_VERSION = "2.0"
CANONICALIZATION = "drquinn-c14n-v1"
GENESIS_DIGEST = "0" * 64
KEM_ID = "ECDH-P256-HKDF-SHA256-v1"
AEAD_ID = "AES-256-GCM"
SIGNATURE_ALGORITHM = "ed25519"
HKDF_INFO = b"sev2/kek/v1"
EXPIRY_LEEWAY_SECONDS = 300
MAX_PLAINTEXT_BYTES = 1024 * 1024  # 1 MiB default
MAX_ENVELOPE_BYTES = 2 * 1024 * 1024  # 2 MiB default

KNOWN_KEMS = {KEM_ID}
KNOWN_AEADS = {AEAD_ID}
KNOWN_SIGNATURE_ALGORITHMS = {SIGNATURE_ALGORITHM}

_TOP_LEVEL_FIELDS = {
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
}
_REQUIRED_FIELDS = {
    "envelope_version",
    "trace_id",
    "event_type",
    "prev_digest",
    "created_at",
    "canonicalization",
    "encryption",
    "ciphertext",
    "digest",
}
_ENCRYPTION_FIELDS = {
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
}
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_HEX128 = re.compile(r"^[0-9a-f]{128}$")
_B64U = re.compile(r"^[A-Za-z0-9_-]*={0,2}$")


class EnvelopeError(ValueError):
    """A seal/open failure carrying the normative SPEC section 7.2 error name."""

    def __init__(self, code: str, message: str = ""):
        super().__init__(message or code)
        self.code = code


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _b64u_decode_checked(text: Any, expected_len: Optional[int] = None) -> bytes:
    if not isinstance(text, str) or not _B64U.match(text):
        raise EnvelopeError("malformed_envelope", "binary field is not valid base64url")
    try:
        raw = b64u_decode(text)
    except Exception:
        raise EnvelopeError("malformed_envelope", "binary field is not valid base64url")
    if expected_len is not None and len(raw) != expected_len:
        raise EnvelopeError(
            "malformed_envelope",
            f"binary field has length {len(raw)}, expected {expected_len}",
        )
    return raw


def _hkdf_kek(shared_secret: bytes, salt: bytes) -> bytes:
    """HKDF-SHA256, RFC 5869, one expand step: PRK = HMAC(salt, Z);
    KEK = HMAC(PRK, info || 0x01) truncated to 32 bytes."""
    prk = hmac.new(salt, shared_secret, hashlib.sha256).digest()
    return hmac.new(prk, HKDF_INFO + b"\x01", hashlib.sha256).digest()


def _ecdh(private_scalar: bytes, peer_public_bytes: bytes) -> bytes:
    try:
        peer = ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP256R1(), peer_public_bytes
        )
    except Exception:
        raise EnvelopeError("unwrap_failed", "ephemeral public key is not a valid curve point")
    private = ec.derive_private_key(int.from_bytes(private_scalar, "big"), ec.SECP256R1())
    return private.exchange(ec.ECDH(), peer)


def _parse_timestamp(text: str) -> datetime:
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise EnvelopeError("malformed_envelope", f"unparsable timestamp: {text!r}")
    if parsed.tzinfo is None:
        raise EnvelopeError("malformed_envelope", f"timestamp must be UTC: {text!r}")
    return parsed.astimezone(timezone.utc)


def header_of(envelope: Dict[str, Any]) -> Dict[str, Any]:
    """Header object H: envelope with ciphertext, digest, signature,
    seal_id removed (SPEC section 5)."""
    return {
        key: value
        for key, value in envelope.items()
        if key not in ("ciphertext", "digest", "signature", "seal_id")
    }


def _wrap_header_of(envelope: Dict[str, Any]) -> Dict[str, Any]:
    """Header used as AAD for the DEK wrap (see Deviation D1): the
    header with the ``wrapped_dek`` field removed from ``encryption``."""
    header = header_of(envelope)
    encryption = dict(header["encryption"])
    encryption.pop("wrapped_dek", None)
    header = dict(header)
    header["encryption"] = encryption
    return header


def body_of(envelope: Dict[str, Any]) -> Dict[str, Any]:
    """Body object B: envelope with digest, signature, seal_id removed."""
    return {
        key: value
        for key, value in envelope.items()
        if key not in ("digest", "signature", "seal_id")
    }


def digest_of(envelope: Dict[str, Any]) -> str:
    """hex(SHA-256(canonical bytes of the body)) (SPEC section 5)."""
    return hashlib.sha256(canonical_bytes(body_of(envelope))).hexdigest()


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------
# Seal
# ---------------------------------------------------------------------------

def seal(
    payload: Dict[str, Any],
    sender: Identity,
    recipient: PublicIdentity,
    prev_digest: str = GENESIS_DIGEST,
    event_type: str = "envelope.sealed",
    trace_id: Optional[str] = None,
    created_at: Optional[str] = None,
    expires_at: Optional[str] = None,
    vector: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Seal a payload for ``recipient`` (SPEC section 7.1).

    ``vector`` is the explicitly labelled test-vector mode: it may
    supply ``ephemeral_p256_scalar_hex``, ``salt_b64u``, ``nonce_b64u``,
    ``wrap_nonce_b64u`` and ``dek_hex``. Production callers must never
    pass it; nonces and keys are otherwise always drawn from the
    platform CSPRNG.
    """
    return _seal_plaintext_bytes(
        canonical_bytes(payload),
        sender,
        recipient,
        prev_digest=prev_digest,
        event_type=event_type,
        trace_id=trace_id,
        created_at=created_at,
        expires_at=expires_at,
        vector=vector,
    )


def seal_plaintext_bytes(
    plaintext: bytes,
    sender: Identity,
    recipient: PublicIdentity,
    prev_digest: str = GENESIS_DIGEST,
    event_type: str = "envelope.sealed",
    trace_id: Optional[str] = None,
    created_at: Optional[str] = None,
    expires_at: Optional[str] = None,
    vector: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """TEST-VECTOR USE ONLY. Seal already-encoded plaintext bytes
    without canonicalizing them, so negative vectors can carry
    non-canonical plaintext. Never used by :func:`seal`."""
    # No JSON/canonicality check here on purpose: this path exists so
    # adversarial tests can seal non-canonical or non-JSON plaintext.
    return _seal_plaintext_bytes(
        plaintext,
        sender,
        recipient,
        prev_digest=prev_digest,
        event_type=event_type,
        trace_id=trace_id,
        created_at=created_at,
        expires_at=expires_at,
        vector=vector,
    )


def _seal_plaintext_bytes(
    plaintext: bytes,
    sender: Identity,
    recipient: PublicIdentity,
    prev_digest: str,
    event_type: str,
    trace_id: Optional[str],
    created_at: Optional[str],
    expires_at: Optional[str],
    vector: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise EnvelopeError("malformed_envelope", "plaintext exceeds the 1 MiB limit")
    if not _HEX64.match(prev_digest or ""):
        raise EnvelopeError("malformed_envelope", "prev_digest must be 64 lowercase hex")
    if expires_at is not None:
        _parse_timestamp(expires_at)

    if vector is not None:
        ephemeral_scalar = bytes.fromhex(vector["ephemeral_p256_scalar_hex"])
        salt = b64u_decode(vector["salt_b64u"])
        nonce = b64u_decode(vector["nonce_b64u"])
        wrap_nonce = b64u_decode(vector["wrap_nonce_b64u"])
        dek = bytes.fromhex(vector["dek_hex"])
    else:
        from .keys import p256_public_from_scalar  # local import, avoids cycle

        while True:
            ephemeral_scalar = secrets.token_bytes(32)
            if 1 <= int.from_bytes(ephemeral_scalar, "big") < 2**256:
                try:
                    p256_public_from_scalar(ephemeral_scalar)
                    break
                except ValueError:
                    continue
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        wrap_nonce = secrets.token_bytes(12)
        dek = secrets.token_bytes(32)

    from .keys import p256_public_from_scalar

    ephemeral_public = p256_public_from_scalar(ephemeral_scalar)
    shared = _ecdh(ephemeral_scalar, recipient.p256_public)
    kek = _hkdf_kek(shared, salt)

    envelope: Dict[str, Any] = {
        "envelope_version": ENVELOPE_VERSION,
        "trace_id": trace_id or str(uuid.uuid4()),
        "event_type": event_type,
        "prev_digest": prev_digest,
        "created_at": created_at or _now().isoformat().replace("+00:00", "Z"),
        "canonicalization": CANONICALIZATION,
        "encryption": {
            "kem": KEM_ID,
            "aead": AEAD_ID,
            "signature_algorithm": SIGNATURE_ALGORITHM,
            "ephemeral_public_key": b64u_encode(ephemeral_public),
            "salt": b64u_encode(salt),
            "nonce": b64u_encode(nonce),
            "wrap_nonce": b64u_encode(wrap_nonce),
            "wrapped_dek": "",  # placeholder; replaced after wrapping (D1)
            "sender_key_id": sender.ed25519_key_id,
            "recipient_key_id": recipient.p256_key_id,
        },
        "ciphertext": "",
    }
    if expires_at is not None:
        envelope["expires_at"] = expires_at

    # Wrap the DEK under the KEK with AAD = header minus wrapped_dek (D1).
    wrap_aad = canonical_bytes(_wrap_header_of(envelope))
    wrapped_dek = AESGCM(kek).encrypt(wrap_nonce, dek, wrap_aad)
    envelope["encryption"]["wrapped_dek"] = b64u_encode(wrapped_dek)

    # Encrypt the payload under the DEK with AAD = full header.
    aad = canonical_bytes(header_of(envelope))
    envelope["ciphertext"] = b64u_encode(AESGCM(dek).encrypt(nonce, plaintext, aad))

    digest = digest_of(envelope)
    envelope["digest"] = digest
    private = Ed25519PrivateKey.from_private_bytes(sender.ed25519_seed)
    envelope["signature"] = private.sign(bytes.fromhex(digest)).hex()
    envelope["seal_id"] = "sev2:envelope:" + digest
    return envelope


# ---------------------------------------------------------------------------
# Open (SPEC section 7.2, checks in order, no plaintext on failure)
# ---------------------------------------------------------------------------

def _check_structure(envelope: Any) -> None:
    if not isinstance(envelope, dict):
        raise EnvelopeError("malformed_envelope", "envelope must be a JSON object")
    try:
        size = len(json.dumps(envelope).encode("utf-8"))
    except (TypeError, ValueError):
        raise EnvelopeError("malformed_envelope", "envelope is not JSON-serializable")
    if size > MAX_ENVELOPE_BYTES:
        raise EnvelopeError("malformed_envelope", "envelope exceeds the 2 MiB limit")
    if "payload" in envelope or "mac" in envelope:
        raise EnvelopeError("malformed_envelope", "v1 field payload/mac must be absent")
    unknown = set(envelope) - _TOP_LEVEL_FIELDS
    if unknown:
        raise EnvelopeError("malformed_envelope", f"unknown top-level fields: {sorted(unknown)}")
    missing = _REQUIRED_FIELDS - set(envelope)
    if missing:
        raise EnvelopeError("malformed_envelope", f"missing required fields: {sorted(missing)}")
    for field in ("envelope_version", "trace_id", "event_type", "prev_digest",
                  "created_at", "canonicalization", "ciphertext", "digest"):
        if not isinstance(envelope[field], str):
            raise EnvelopeError("malformed_envelope", f"{field} must be a string")
    if envelope["canonicalization"] != CANONICALIZATION:
        raise EnvelopeError("malformed_envelope", "unknown canonicalization")
    if not _HEX64.match(envelope["prev_digest"]):
        raise EnvelopeError("malformed_envelope", "prev_digest must be 64 lowercase hex")
    if not _HEX64.match(envelope["digest"]):
        raise EnvelopeError("malformed_envelope", "digest must be 64 lowercase hex")
    if "signature" in envelope:
        if not isinstance(envelope["signature"], str) or not _HEX128.match(envelope["signature"]):
            raise EnvelopeError("malformed_envelope", "signature must be 128 lowercase hex")
    if "seal_id" in envelope and not isinstance(envelope["seal_id"], str):
        raise EnvelopeError("malformed_envelope", "seal_id must be a string")
    if "expires_at" in envelope:
        if not isinstance(envelope["expires_at"], str):
            raise EnvelopeError("malformed_envelope", "expires_at must be a string")
        _parse_timestamp(envelope["expires_at"])
    _parse_timestamp(envelope["created_at"])
    encryption = envelope["encryption"]
    if not isinstance(encryption, dict):
        raise EnvelopeError("malformed_envelope", "encryption must be an object")
    unknown_enc = set(encryption) - _ENCRYPTION_FIELDS
    if unknown_enc:
        raise EnvelopeError("malformed_envelope", f"unknown encryption fields: {sorted(unknown_enc)}")
    missing_enc = _ENCRYPTION_FIELDS - set(encryption)
    if missing_enc:
        raise EnvelopeError("malformed_envelope", f"missing encryption fields: {sorted(missing_enc)}")
    for field in ("kem", "aead", "signature_algorithm", "sender_key_id", "recipient_key_id"):
        if not isinstance(encryption[field], str):
            raise EnvelopeError("malformed_envelope", f"encryption.{field} must be a string")
    if encryption["kem"] not in KNOWN_KEMS:
        raise EnvelopeError("malformed_envelope", f"unrecognized kem: {encryption['kem']}")
    if encryption["aead"] not in KNOWN_AEADS:
        raise EnvelopeError("malformed_envelope", f"unrecognized aead: {encryption['aead']}")
    if encryption["signature_algorithm"] not in KNOWN_SIGNATURE_ALGORITHMS:
        raise EnvelopeError(
            "malformed_envelope",
            f"unrecognized signature_algorithm: {encryption['signature_algorithm']}",
        )
    ephemeral = _b64u_decode_checked(encryption["ephemeral_public_key"], 65)
    if ephemeral[0] != 0x04:
        raise EnvelopeError("malformed_envelope", "ephemeral public key must be uncompressed (0x04)")
    _b64u_decode_checked(encryption["salt"], 16)
    _b64u_decode_checked(encryption["nonce"], 12)
    _b64u_decode_checked(encryption["wrap_nonce"], 12)
    wrapped = _b64u_decode_checked(encryption["wrapped_dek"], 48)
    ciphertext = _b64u_decode_checked(envelope["ciphertext"])
    if len(ciphertext) < 16:
        raise EnvelopeError("malformed_envelope", "ciphertext shorter than the 16-byte tag")


def open_envelope(
    envelope: Dict[str, Any],
    recipient: Identity,
    sender_public: PublicIdentity,
    expected_prev_digest: str = GENESIS_DIGEST,
    require_signature: bool = True,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Open an envelope (SPEC section 7.2). Returns the payload object.

    Raises :class:`EnvelopeError` with the normative error name on the
    first failed check, releasing no plaintext.
    """
    # 1. Version.
    if not isinstance(envelope, dict):
        raise EnvelopeError("malformed_envelope", "envelope must be a JSON object")
    if "envelope_version" in envelope and envelope["envelope_version"] != ENVELOPE_VERSION:
        raise EnvelopeError("unsupported_version", f"envelope_version is {envelope['envelope_version']!r}")
    # 2. Structure.
    _check_structure(envelope)
    # 3. Expiry (300 s leeway).
    current = now or _now()
    if "expires_at" in envelope:
        if current.timestamp() > _parse_timestamp(envelope["expires_at"]).timestamp() + EXPIRY_LEEWAY_SECONDS:
            raise EnvelopeError("expired_envelope", "envelope has expired")
    # 4. Digest (constant-time comparison).
    recomputed = digest_of(envelope)
    if not hmac.compare_digest(recomputed, envelope["digest"]):
        raise EnvelopeError("digest_mismatch", "recomputed digest differs from digest")
    # 5. Chain link.
    if envelope["prev_digest"] != expected_prev_digest:
        raise EnvelopeError("chain_break", "prev_digest does not match the expected predecessor")
    # 6. Signature.
    if sender_public.ed25519_key_id != envelope["encryption"]["sender_key_id"]:
        raise EnvelopeError("signature_invalid", "sender_key_id does not match the sender public key")
    signature = envelope.get("signature")
    if signature is None:
        if require_signature:
            raise EnvelopeError("signature_missing", "signature is required but absent")
    else:
        try:
            Ed25519PublicKey.from_public_bytes(sender_public.ed25519_public).verify(
                bytes.fromhex(signature), bytes.fromhex(envelope["digest"])
            )
        except Exception:
            raise EnvelopeError("signature_invalid", "signature verification failed")
    # 7. Key agreement + DEK unwrap.
    if recipient.p256_key_id != envelope["encryption"]["recipient_key_id"]:
        raise EnvelopeError("unwrap_failed", "recipient_key_id does not match the recipient key")
    encryption = envelope["encryption"]
    ephemeral_public = b64u_decode(encryption["ephemeral_public_key"])
    salt = b64u_decode(encryption["salt"])
    wrap_nonce = b64u_decode(encryption["wrap_nonce"])
    wrapped_dek = b64u_decode(encryption["wrapped_dek"])
    try:
        shared = _ecdh(recipient.p256_scalar, ephemeral_public)
    except EnvelopeError:
        raise
    except Exception:
        raise EnvelopeError("unwrap_failed", "ECDH failed")
    kek = _hkdf_kek(shared, salt)
    try:
        dek = AESGCM(kek).decrypt(wrap_nonce, wrapped_dek, canonical_bytes(_wrap_header_of(envelope)))
    except InvalidTag:
        raise EnvelopeError("unwrap_failed", "DEK unwrap failed")
    except Exception:
        raise EnvelopeError("unwrap_failed", "DEK unwrap failed")
    # 8. Decrypt.
    nonce = b64u_decode(encryption["nonce"])
    ciphertext = b64u_decode(envelope["ciphertext"])
    try:
        plaintext = AESGCM(dek).decrypt(nonce, ciphertext, canonical_bytes(header_of(envelope)))
    except InvalidTag:
        raise EnvelopeError("decrypt_failed", "AEAD open of the ciphertext failed")
    except Exception:
        raise EnvelopeError("decrypt_failed", "AEAD open of the ciphertext failed")
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise EnvelopeError("decrypt_failed", "plaintext exceeds the 1 MiB limit")
    # 9. Plaintext must be canonical JSON.
    try:
        text = plaintext.decode("utf-8")
        parsed = json.loads(text)
    except Exception:
        raise EnvelopeError("plaintext_not_canonical", "decrypted bytes are not JSON")
    if not isinstance(parsed, dict):
        raise EnvelopeError("plaintext_not_canonical", "payload must be a JSON object")
    try:
        if canonicalize(parsed) != text:
            raise EnvelopeError("plaintext_not_canonical", "plaintext is not canonical")
    except CanonicalizationError:
        raise EnvelopeError("plaintext_not_canonical", "plaintext is not canonical")
    return parsed


# ---------------------------------------------------------------------------
# Verification without decryption (SPEC section 7.3)
# ---------------------------------------------------------------------------

def verify_envelope(
    envelope: Dict[str, Any],
    sender_public: Optional[PublicIdentity] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Verify steps 1-6 of section 7.2 only (no decryption).

    The chain link is checked for well-formedness here; linkage
    against a predecessor is :func:`verify_chain`'s job, since
    this function takes no expected predecessor digest.
    Returns ``{"ok", "problems", "trace_id", "event_type", "digest"}``.
    """
    problems: List[str] = []
    trace_id = envelope.get("trace_id") if isinstance(envelope, dict) else None
    event_type = envelope.get("event_type") if isinstance(envelope, dict) else None
    digest = envelope.get("digest") if isinstance(envelope, dict) else None
    try:
        if not isinstance(envelope, dict):
            raise EnvelopeError("malformed_envelope", "envelope must be a JSON object")
        if "envelope_version" in envelope and envelope["envelope_version"] != ENVELOPE_VERSION:
            raise EnvelopeError("unsupported_version", f"envelope_version is {envelope['envelope_version']!r}")
        _check_structure(envelope)
    except EnvelopeError as exc:
        problems.append(f"{exc.code}: {exc}")
        return {"ok": False, "problems": problems, "trace_id": trace_id,
                "event_type": event_type, "digest": digest}
    current = now or _now()
    if "expires_at" in envelope:
        if current.timestamp() > _parse_timestamp(envelope["expires_at"]).timestamp() + EXPIRY_LEEWAY_SECONDS:
            problems.append("expired_envelope: envelope has expired")
    recomputed = digest_of(envelope)
    if not hmac.compare_digest(recomputed, envelope["digest"]):
        problems.append("digest_mismatch: recomputed digest differs from digest")
    if sender_public is not None:
        if sender_public.ed25519_key_id != envelope["encryption"]["sender_key_id"]:
            problems.append("signature_invalid: sender_key_id does not match the sender public key")
        signature = envelope.get("signature")
        if signature is None:
            problems.append("signature_missing: signature is required but absent")
        else:
            try:
                Ed25519PublicKey.from_public_bytes(sender_public.ed25519_public).verify(
                    bytes.fromhex(signature), bytes.fromhex(envelope["digest"])
                )
            except Exception:
                problems.append("signature_invalid: signature verification failed")
    elif envelope.get("signature") is None:
        problems.append("signature_missing: signature is required but absent")
    return {"ok": not problems, "problems": problems, "trace_id": trace_id,
            "event_type": event_type, "digest": digest}


def verify_chain(
    envelopes: List[Dict[str, Any]],
    sender_public: Optional[PublicIdentity] = None,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Verify each envelope in order, including prev_digest linkage
    starting at GENESIS_DIGEST. Returns
    ``{"valid", "events", "broken_at", "results"}``."""
    results: List[Dict[str, Any]] = []
    prev = GENESIS_DIGEST
    broken_at: Optional[int] = None
    for index, envelope in enumerate(envelopes):
        result = verify_envelope(envelope, sender_public, now=now)
        if isinstance(envelope, dict) and envelope.get("prev_digest") != prev:
            result["ok"] = False
            result["problems"].append(
                f"chain_break: prev_digest {envelope.get('prev_digest')} "
                f"does not match the preceding digest {prev}"
            )
        if not result["ok"] and broken_at is None:
            broken_at = index
        results.append(result)
        if isinstance(envelope, dict) and isinstance(envelope.get("digest"), str):
            prev = envelope["digest"]
    return {
        "valid": broken_at is None and all(r["ok"] for r in results),
        "events": len(envelopes),
        "broken_at": broken_at,
        "results": results,
    }
