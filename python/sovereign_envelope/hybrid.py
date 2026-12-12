"""EXPERIMENTAL hybrid recipient stanza: X25519 + ML-KEM-768.

Labelling (precise, do not upgrade without a compliance proof):
this is an HPKE-INSPIRED experimental prototype. It is NOT
RFC 9180 HPKE, it is NOT X-Wing, and it is not part of the
Sovereign Envelope v2 conformance contract (SPEC.md section 6.1
keeps HYBRID-X25519-MLKEM768-v1 reserved; the v2 envelope opener
still rejects this KEM id). No claim is made that this is
"quantum-proof", unbreakable, or audited.

Construction (single-shot, HPKE base-mode analogue: the sender is
NOT authenticated by the stanza itself; pair it with the v2
envelope's Ed25519 signature if sender authentication is needed)::

    ss_mlkem  = ML-KEM-768 encapsulate(recipient_mlkem_public)
    ss_x25519 = X25519(ephemeral_private, recipient_x25519_public)
    context   = {kem, recipient_key_id, recipient public keys
                 (x25519 raw, mlkem by SHA-256), encapsulations
                 (x25519 ephemeral raw, mlkem ciphertext by SHA-256),
                 purpose, approval_context, created_at, expires_at}
    info      = "sev2/hybrid-exp/kek/v1" || 0x00 ||
                SHA-256(canonical_bytes(context))
    KEK       = HKDF-SHA256(ikm = ss_mlkem || ss_x25519,
                            salt = 16 random bytes, info, 32)
    wrapped_dek = AES-256-GCM(KEK, wrap_nonce, DEK,
                              AAD = canonical header minus
                                    wrapped_dek and ciphertext)
    ciphertext  = AES-256-GCM(DEK, nonce, canonical payload,
                              AAD = canonical header minus ciphertext)

Purpose, approval context, and expiry are therefore bound three
ways: HKDF info, wrap AAD, and payload AAD. Altering any of them,
opening with the wrong recipient, or opening after expiry fails
closed and releases no plaintext.

Primitives are established libraries only, nothing hand-rolled:
``cryptography`` MLKEM768 / X25519 / HKDF / AESGCM (requires
cryptography >= 51 for MLKEM768; verified with 51.0.1). The
TypeScript counterpart (typescript/src/hybrid.ts) uses
@noble/post-quantum + @noble/curves + Node ``crypto`` and opens
the same vectors (fixtures/hybrid-vectors.json).

Note on test vectors: ``cryptography`` exposes no seeded ML-KEM
encapsulation, so Python cannot reproduce a sealed stanza
byte-for-byte from vector inputs. The fixture stanza is produced
deterministically by the TypeScript implementation (seeded
encapsulation) and Python verifies it by opening it; live
cross-sealing both directions is proved by hybrid_demo.py and
tools/cross-check.sh.
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .canonical import CanonicalizationError, canonical_bytes, canonicalize
from .envelope import (
    EXPIRY_LEEWAY_SECONDS,
    MAX_PLAINTEXT_BYTES,
    EnvelopeError,
)
from .keys import b64u_decode, b64u_encode

HYBRID_STANZA_VERSION = "exp-1"
HYBRID_STANZA_TYPE = "sev-hybrid-recipient-stanza"
HYBRID_KEM_ID = "EXP-HYBRID-X25519-MLKEM768-HKDF-SHA256-v1"
HYBRID_COMPLIANCE_LABEL = (
    "HPKE-inspired experimental prototype; not RFC 9180 HPKE, not X-Wing"
)

_X25519_LEN = 32
_MLKEM768_PUBLIC_LEN = 1184
_MLKEM768_SEED_LEN = 64
_MLKEM768_CIPHERTEXT_LEN = 1088
_MAX_STANZA_BYTES = 2 * 1024 * 1024

_TOP_LEVEL_FIELDS = {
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
}
_ENC_FIELDS = {"x25519_ephemeral_public_key", "mlkem768_ciphertext"}
_B64U = re.compile(r"^[A-Za-z0-9_-]*={0,2}$")


def hybrid_recipient_key_id(x25519_public: bytes, mlkem768_public: bytes) -> str:
    digest = hashlib.sha256(
        b"sev2/hybrid-exp/recipient/v1\x00" + x25519_public + mlkem768_public
    ).hexdigest()
    return "hybrid-exp-" + digest[:16]


@dataclass
class HybridPublicKey:
    x25519_public: bytes
    mlkem768_public: bytes

    def __post_init__(self) -> None:
        if len(self.x25519_public) != _X25519_LEN:
            raise EnvelopeError("malformed_envelope", "X25519 public key must be 32 bytes")
        if len(self.mlkem768_public) != _MLKEM768_PUBLIC_LEN:
            raise EnvelopeError(
                "malformed_envelope", "ML-KEM-768 public key must be 1184 bytes"
            )

    @property
    def recipient_key_id(self) -> str:
        return hybrid_recipient_key_id(self.x25519_public, self.mlkem768_public)

    def to_dict(self) -> Dict[str, str]:
        return {
            "x25519_public_b64u": b64u_encode(self.x25519_public),
            "mlkem768_public_b64u": b64u_encode(self.mlkem768_public),
            "recipient_key_id": self.recipient_key_id,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HybridPublicKey":
        pub = cls(
            b64u_decode(data["x25519_public_b64u"]),
            b64u_decode(data["mlkem768_public_b64u"]),
        )
        claimed = data.get("recipient_key_id")
        if claimed is not None and claimed != pub.recipient_key_id:
            raise EnvelopeError(
                "malformed_envelope",
                "recipient_key_id does not hash from the public keys",
            )
        return pub


@dataclass
class HybridRecipientKey:
    x25519_private: bytes
    mlkem768_seed: bytes

    def __post_init__(self) -> None:
        if len(self.x25519_private) != _X25519_LEN:
            raise EnvelopeError("malformed_envelope", "X25519 private key must be 32 bytes")
        if len(self.mlkem768_seed) != _MLKEM768_SEED_LEN:
            raise EnvelopeError("malformed_envelope", "ML-KEM-768 seed must be 64 bytes")

    def _mlkem_private(self) -> MLKEM768PrivateKey:
        return MLKEM768PrivateKey.from_seed_bytes(self.mlkem768_seed)

    def public(self) -> HybridPublicKey:
        x_pub = (
            X25519PrivateKey.from_private_bytes(self.x25519_private)
            .public_key()
            .public_bytes(
                serialization.Encoding.Raw, serialization.PublicFormat.Raw
            )
        )
        return HybridPublicKey(
            x_pub, self._mlkem_private().public_key().public_bytes_raw()
        )

    @property
    def recipient_key_id(self) -> str:
        return self.public().recipient_key_id

    def to_dict(self) -> Dict[str, str]:
        return {
            "x25519_private_hex": self.x25519_private.hex(),
            "mlkem768_seed_hex": self.mlkem768_seed.hex(),
            "recipient_key_id": self.recipient_key_id,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "HybridRecipientKey":
        key = cls(
            bytes.fromhex(data["x25519_private_hex"]),
            bytes.fromhex(data["mlkem768_seed_hex"]),
        )
        claimed = data.get("recipient_key_id")
        if claimed is not None and claimed != key.recipient_key_id:
            raise EnvelopeError(
                "malformed_envelope",
                "recipient_key_id does not hash from the private keys",
            )
        return key


def generate_hybrid_recipient_key() -> HybridRecipientKey:
    return HybridRecipientKey(secrets.token_bytes(32), secrets.token_bytes(64))


# ---------------------------------------------------------------------------
# Helpers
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


def _parse_timestamp(text: Any, field: str) -> datetime:
    if not isinstance(text, str):
        raise EnvelopeError("malformed_envelope", f"{field} must be a string")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        raise EnvelopeError("malformed_envelope", f"unparsable timestamp: {text!r}")
    if parsed.tzinfo is None:
        raise EnvelopeError("malformed_envelope", f"timestamp must be UTC: {text!r}")
    return parsed.astimezone(timezone.utc)


def _header_without(stanza: Dict[str, Any], fields) -> Dict[str, Any]:
    return {k: v for k, v in stanza.items() if k not in fields}


def _derive_kek(
    mlkem_shared: bytes,
    x25519_shared: bytes,
    salt: bytes,
    recipient: HybridPublicKey,
    ephemeral_x25519_public: bytes,
    mlkem_ciphertext: bytes,
    purpose: str,
    approval_context: Dict[str, Any],
    created_at: str,
    expires_at: str,
) -> bytes:
    if len(mlkem_shared) != 32 or len(x25519_shared) != 32:
        raise EnvelopeError("unwrap_failed", "shared secret has unexpected length")
    if x25519_shared == b"\x00" * 32:
        # RFC 7748 contributory-behaviour check: an all-zero X25519
        # output means a low-order peer point; never derive from it.
        raise EnvelopeError("unwrap_failed", "X25519 shared secret is all zero")
    context = {
        "kem": HYBRID_KEM_ID,
        "recipient_key_id": recipient.recipient_key_id,
        "recipient_x25519_public_key": b64u_encode(recipient.x25519_public),
        "recipient_mlkem768_public_key_sha256": hashlib.sha256(
            recipient.mlkem768_public
        ).hexdigest(),
        "enc_x25519_ephemeral_public_key": b64u_encode(ephemeral_x25519_public),
        "enc_mlkem768_ciphertext_sha256": hashlib.sha256(
            mlkem_ciphertext
        ).hexdigest(),
        "purpose": purpose,
        "approval_context": approval_context,
        "created_at": created_at,
        "expires_at": expires_at,
    }
    info = b"sev2/hybrid-exp/kek/v1\x00" + hashlib.sha256(
        canonical_bytes(context)
    ).digest()
    return HKDF(
        algorithm=hashes.SHA256(), length=32, salt=salt, info=info
    ).derive(mlkem_shared + x25519_shared)


def _validate_purpose_and_context(purpose: Any, approval_context: Any) -> None:
    if not isinstance(purpose, str) or not purpose:
        raise EnvelopeError("malformed_envelope", "purpose must be a non-empty string")
    if not isinstance(approval_context, dict):
        raise EnvelopeError(
            "malformed_envelope", "approval_context must be a JSON object"
        )
    try:
        canonicalize(approval_context)
    except CanonicalizationError:
        raise EnvelopeError(
            "malformed_envelope", "approval_context is not canonicalizable"
        )


# ---------------------------------------------------------------------------
# Seal
# ---------------------------------------------------------------------------


def seal_hybrid(
    payload: Dict[str, Any],
    recipient: HybridPublicKey,
    purpose: str,
    approval_context: Dict[str, Any],
    expires_at: str,
    created_at: Optional[str] = None,
    vector: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Seal ``payload`` to a hybrid recipient (experimental stanza).

    ``purpose``, ``approval_context`` and ``expires_at`` are required
    and bound into the KEK and both AADs. ``vector`` is the explicitly
    labelled test-vector mode (fixed ephemeral/salt/nonces/DEK);
    production callers must never pass it. ML-KEM encapsulation is
    always randomised here: ``cryptography`` has no seeded
    encapsulation API, so a Python-sealed stanza is never
    byte-reproducible from vector inputs (see module docstring).
    """
    _validate_purpose_and_context(purpose, approval_context)
    created = created_at or datetime.now(timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )
    if _parse_timestamp(expires_at, "expires_at") <= _parse_timestamp(
        created, "created_at"
    ):
        raise EnvelopeError("malformed_envelope", "expires_at must be after created_at")
    plaintext = canonical_bytes(payload)
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise EnvelopeError("malformed_envelope", "plaintext exceeds the 1 MiB limit")

    if vector is not None:
        ephemeral_private = bytes.fromhex(vector["ephemeral_x25519_private_hex"])
        salt = b64u_decode(vector["salt_b64u"])
        nonce = b64u_decode(vector["nonce_b64u"])
        wrap_nonce = b64u_decode(vector["wrap_nonce_b64u"])
        dek = bytes.fromhex(vector["dek_hex"])
    else:
        ephemeral_private = secrets.token_bytes(32)
        salt = secrets.token_bytes(16)
        nonce = secrets.token_bytes(12)
        wrap_nonce = secrets.token_bytes(12)
        dek = secrets.token_bytes(32)
    if len(ephemeral_private) != 32 or len(dek) != 32:
        raise EnvelopeError(
            "malformed_envelope", "test-vector key material has wrong length"
        )

    try:
        ephemeral_key = X25519PrivateKey.from_private_bytes(ephemeral_private)
        ephemeral_public = ephemeral_key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        x25519_shared = ephemeral_key.exchange(
            X25519PublicKey.from_public_bytes(recipient.x25519_public)
        )
        mlkem_shared, mlkem_ciphertext = MLKEM768PublicKey.from_public_bytes(
            recipient.mlkem768_public
        ).encapsulate()
    except EnvelopeError:
        raise
    except Exception:
        raise EnvelopeError("unwrap_failed", "hybrid encapsulation failed")

    kek = _derive_kek(
        mlkem_shared,
        x25519_shared,
        salt,
        recipient,
        ephemeral_public,
        mlkem_ciphertext,
        purpose,
        approval_context,
        created,
        expires_at,
    )

    stanza: Dict[str, Any] = {
        "stanza_version": HYBRID_STANZA_VERSION,
        "type": HYBRID_STANZA_TYPE,
        "kem": HYBRID_KEM_ID,
        "aead": "AES-256-GCM",
        "experimental": True,
        "compliance": HYBRID_COMPLIANCE_LABEL,
        "recipient_key_id": recipient.recipient_key_id,
        "purpose": purpose,
        "approval_context": approval_context,
        "created_at": created,
        "expires_at": expires_at,
        "enc": {
            "x25519_ephemeral_public_key": b64u_encode(ephemeral_public),
            "mlkem768_ciphertext": b64u_encode(mlkem_ciphertext),
        },
        "salt": b64u_encode(salt),
        "nonce": b64u_encode(nonce),
        "wrap_nonce": b64u_encode(wrap_nonce),
        "wrapped_dek": "",  # placeholder; replaced after wrapping
        "ciphertext": "",
    }

    wrap_aad = canonical_bytes(_header_without(stanza, ("wrapped_dek", "ciphertext")))
    stanza["wrapped_dek"] = b64u_encode(AESGCM(kek).encrypt(wrap_nonce, dek, wrap_aad))
    aad = canonical_bytes(_header_without(stanza, ("ciphertext",)))
    stanza["ciphertext"] = b64u_encode(AESGCM(dek).encrypt(nonce, plaintext, aad))
    return stanza


# ---------------------------------------------------------------------------
# Open (fail closed, no plaintext on any failure)
# ---------------------------------------------------------------------------


def _check_structure(stanza: Any) -> None:
    if not isinstance(stanza, dict):
        raise EnvelopeError("malformed_envelope", "stanza must be a JSON object")
    try:
        size = len(json.dumps(stanza).encode("utf-8"))
    except (TypeError, ValueError):
        raise EnvelopeError("malformed_envelope", "stanza is not JSON-serializable")
    if size > _MAX_STANZA_BYTES:
        raise EnvelopeError("malformed_envelope", "stanza exceeds the 2 MiB limit")
    unknown = set(stanza) - _TOP_LEVEL_FIELDS
    if unknown:
        raise EnvelopeError(
            "malformed_envelope", f"unknown stanza fields: {sorted(unknown)}"
        )
    missing = _TOP_LEVEL_FIELDS - set(stanza)
    if missing:
        raise EnvelopeError(
            "malformed_envelope", f"missing stanza fields: {sorted(missing)}"
        )
    if (
        stanza["stanza_version"] != HYBRID_STANZA_VERSION
        or stanza["type"] != HYBRID_STANZA_TYPE
    ):
        raise EnvelopeError(
            "unsupported_version", "not an exp-1 hybrid recipient stanza"
        )
    if stanza["kem"] != HYBRID_KEM_ID:
        raise EnvelopeError("malformed_envelope", f"unrecognized kem: {stanza['kem']}")
    if stanza["aead"] != "AES-256-GCM":
        raise EnvelopeError("malformed_envelope", f"unrecognized aead: {stanza['aead']}")
    if stanza["experimental"] is not True or stanza["compliance"] != HYBRID_COMPLIANCE_LABEL:
        raise EnvelopeError(
            "malformed_envelope",
            "stanza must carry the experimental HPKE-inspired label",
        )
    if not isinstance(stanza["recipient_key_id"], str) or not stanza["recipient_key_id"]:
        raise EnvelopeError("malformed_envelope", "recipient_key_id must be a string")
    _validate_purpose_and_context(stanza["purpose"], stanza["approval_context"])
    _parse_timestamp(stanza["created_at"], "created_at")
    _parse_timestamp(stanza["expires_at"], "expires_at")
    enc = stanza["enc"]
    if not isinstance(enc, dict):
        raise EnvelopeError("malformed_envelope", "enc must be an object")
    unknown_enc = set(enc) - _ENC_FIELDS
    if unknown_enc:
        raise EnvelopeError(
            "malformed_envelope", f"unknown enc fields: {sorted(unknown_enc)}"
        )
    if set(enc) != _ENC_FIELDS:
        raise EnvelopeError("malformed_envelope", "enc is missing fields")
    _b64u_decode_checked(enc["x25519_ephemeral_public_key"], _X25519_LEN)
    _b64u_decode_checked(enc["mlkem768_ciphertext"], _MLKEM768_CIPHERTEXT_LEN)
    _b64u_decode_checked(stanza["salt"], 16)
    _b64u_decode_checked(stanza["nonce"], 12)
    _b64u_decode_checked(stanza["wrap_nonce"], 12)
    _b64u_decode_checked(stanza["wrapped_dek"], 48)
    ciphertext = _b64u_decode_checked(stanza["ciphertext"])
    if len(ciphertext) < 16:
        raise EnvelopeError(
            "malformed_envelope", "ciphertext shorter than the 16-byte tag"
        )


def open_hybrid(
    stanza: Dict[str, Any],
    recipient: HybridRecipientKey,
    now: Optional[datetime] = None,
    expected_purpose: Optional[str] = None,
    expected_approval_context: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Open a hybrid stanza. Raises EnvelopeError, releasing no
    plaintext, on the first failed check: structure, expiry,
    expected purpose/approval context, recipient, decapsulation,
    unwrap, decrypt, canonical plaintext."""
    _check_structure(stanza)
    current = now or datetime.now(timezone.utc)
    # Expiry before any key work (300 s leeway, as in SPEC section 7.2).
    if current.timestamp() > (
        _parse_timestamp(stanza["expires_at"], "expires_at").timestamp()
        + EXPIRY_LEEWAY_SECONDS
    ):
        raise EnvelopeError("expired_envelope", "hybrid stanza has expired")
    # Caller-expected context, checked before unwrap.
    if expected_purpose is not None and stanza["purpose"] != expected_purpose:
        raise EnvelopeError(
            "context_mismatch", "stanza purpose does not match expected purpose"
        )
    if expected_approval_context is not None and canonicalize(
        stanza["approval_context"]
    ) != canonicalize(expected_approval_context):
        raise EnvelopeError(
            "context_mismatch",
            "stanza approval_context does not match expected approval context",
        )
    recipient_public = recipient.public()
    if stanza["recipient_key_id"] != recipient_public.recipient_key_id:
        raise EnvelopeError(
            "unwrap_failed", "recipient_key_id does not match the recipient key"
        )

    ephemeral_public = b64u_decode(stanza["enc"]["x25519_ephemeral_public_key"])
    mlkem_ciphertext = b64u_decode(stanza["enc"]["mlkem768_ciphertext"])
    try:
        x25519_shared = X25519PrivateKey.from_private_bytes(
            recipient.x25519_private
        ).exchange(X25519PublicKey.from_public_bytes(ephemeral_public))
        mlkem_shared = recipient._mlkem_private().decapsulate(mlkem_ciphertext)
    except Exception:
        raise EnvelopeError("unwrap_failed", "hybrid decapsulation failed")

    kek = _derive_kek(
        mlkem_shared,
        x25519_shared,
        b64u_decode(stanza["salt"]),
        recipient_public,
        ephemeral_public,
        mlkem_ciphertext,
        stanza["purpose"],
        stanza["approval_context"],
        stanza["created_at"],
        stanza["expires_at"],
    )
    try:
        dek = AESGCM(kek).decrypt(
            b64u_decode(stanza["wrap_nonce"]),
            b64u_decode(stanza["wrapped_dek"]),
            canonical_bytes(_header_without(stanza, ("wrapped_dek", "ciphertext"))),
        )
    except InvalidTag:
        raise EnvelopeError("unwrap_failed", "DEK unwrap failed")
    except Exception:
        raise EnvelopeError("unwrap_failed", "DEK unwrap failed")
    try:
        plaintext = AESGCM(dek).decrypt(
            b64u_decode(stanza["nonce"]),
            b64u_decode(stanza["ciphertext"]),
            canonical_bytes(_header_without(stanza, ("ciphertext",))),
        )
    except InvalidTag:
        raise EnvelopeError("decrypt_failed", "AEAD open of the ciphertext failed")
    except Exception:
        raise EnvelopeError("decrypt_failed", "AEAD open of the ciphertext failed")
    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise EnvelopeError("decrypt_failed", "plaintext exceeds the 1 MiB limit")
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
