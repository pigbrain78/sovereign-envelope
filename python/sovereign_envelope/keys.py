"""Identity keys for Sovereign Envelope v2 (SPEC section 8).

Each actor holds two long-term keypairs, never reused across algorithms:
an Ed25519 signing keypair and a P-256 ECDH keypair.

Key id: ``"<alg>-" + hex(SHA-256(raw_public_key))[:16]`` where ``<alg>``
is ``ed25519`` (raw key = 32-byte public key) or ``p256`` (raw key =
65-byte uncompressed point). Key ids are lookup hints, not trust
anchors: loading code verifies a public key hashes to its claimed id.

Key resolution order (SPEC section 8 / stack pattern): explicit key,
then environment variable (hex-encoded), then a file at mode 0600 in
a private directory, then an ephemeral per-process keypair with
``key_source`` reported as ``"ephemeral"``.

Environment variables (hex-encoded):
- ``<PREFIX>_ED25519_SEED_HEX`` (32-byte Ed25519 seed)
- ``<PREFIX>_P256_SCALAR_HEX`` (32-byte P-256 private scalar)

Identity file format (JSON, written at mode 0600, directory at 0700):
``{"ed25519_seed_hex": ..., "p256_scalar_hex": ...,
"ed25519_public_hex": ..., "p256_public_b64u": ...,
"ed25519_key_id": ..., "p256_key_id": ...}``

Public-key file format (JSON, safe to share):
``{"ed25519_public_hex": ..., "p256_public_b64u": ...,
"ed25519_key_id": ..., "p256_key_id": ...}``
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Optional, Tuple, Union

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

P256_ORDER = int(
    "FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16
)


def key_id(alg: str, raw_public_key: bytes) -> str:
    """``"<alg>-" + hex(SHA-256(raw_public_key))[:16]`` per SPEC section 8."""
    if alg not in ("ed25519", "p256"):
        raise ValueError(f"unknown key algorithm for key id: {alg!r}")
    return alg + "-" + hashlib.sha256(raw_public_key).hexdigest()[:16]


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    if not isinstance(text, str):
        raise ValueError("base64url value must be a string")
    padded = text + "=" * (-len(text) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def ed25519_public_from_seed(seed: bytes) -> bytes:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be 32 bytes")
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes_raw()


def p256_public_from_scalar(scalar: bytes) -> bytes:
    """65-byte uncompressed point (0x04 prefix) for a 32-byte scalar."""
    if len(scalar) != 32:
        raise ValueError("P-256 scalar must be 32 bytes")
    value = int.from_bytes(scalar, "big")
    if not 1 <= value < P256_ORDER:
        raise ValueError("P-256 scalar out of range")
    private = ec.derive_private_key(value, ec.SECP256R1())
    return private.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )


@dataclass
class Identity:
    """An actor's long-term identity: Ed25519 signing + P-256 ECDH keys."""

    ed25519_seed: bytes
    p256_scalar: bytes

    def __post_init__(self) -> None:
        if len(self.ed25519_seed) != 32:
            raise ValueError("Ed25519 seed must be 32 bytes")
        if len(self.p256_scalar) != 32:
            raise ValueError("P-256 scalar must be 32 bytes")
        if not 1 <= int.from_bytes(self.p256_scalar, "big") < P256_ORDER:
            raise ValueError("P-256 scalar out of range")

    @property
    def ed25519_public(self) -> bytes:
        return ed25519_public_from_seed(self.ed25519_seed)

    @property
    def p256_public(self) -> bytes:
        return p256_public_from_scalar(self.p256_scalar)

    @property
    def ed25519_key_id(self) -> str:
        return key_id("ed25519", self.ed25519_public)

    @property
    def p256_key_id(self) -> str:
        return key_id("p256", self.p256_public)

    def public(self) -> "PublicIdentity":
        return PublicIdentity(self.ed25519_public, self.p256_public)

    def to_dict(self) -> dict:
        return {
            "ed25519_seed_hex": self.ed25519_seed.hex(),
            "p256_scalar_hex": self.p256_scalar.hex(),
            "ed25519_public_hex": self.ed25519_public.hex(),
            "p256_public_b64u": b64u_encode(self.p256_public),
            "ed25519_key_id": self.ed25519_key_id,
            "p256_key_id": self.p256_key_id,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Identity":
        seed = bytes.fromhex(data["ed25519_seed_hex"])
        scalar = bytes.fromhex(data["p256_scalar_hex"])
        identity = cls(seed, scalar)
        # Verify any claimed public values / key ids instead of trusting them.
        if "ed25519_public_hex" in data and data["ed25519_public_hex"] != identity.ed25519_public.hex():
            raise ValueError("ed25519 public key does not match private seed")
        if "p256_public_b64u" in data and b64u_decode(data["p256_public_b64u"]) != identity.p256_public:
            raise ValueError("P-256 public key does not match private scalar")
        if "ed25519_key_id" in data and data["ed25519_key_id"] != identity.ed25519_key_id:
            raise ValueError("ed25519 key id does not match public key")
        if "p256_key_id" in data and data["p256_key_id"] != identity.p256_key_id:
            raise ValueError("P-256 key id does not match public key")
        return identity


@dataclass
class PublicIdentity:
    """An actor's public identity keys (safe to share / pin)."""

    ed25519_public: bytes
    p256_public: bytes

    def __post_init__(self) -> None:
        if len(self.ed25519_public) != 32:
            raise ValueError("Ed25519 public key must be 32 bytes")
        if len(self.p256_public) != 65 or self.p256_public[0] != 0x04:
            raise ValueError("P-256 public key must be a 65-byte uncompressed point")
        # Reject points not on the curve before use.
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), self.p256_public)

    @property
    def ed25519_key_id(self) -> str:
        return key_id("ed25519", self.ed25519_public)

    @property
    def p256_key_id(self) -> str:
        return key_id("p256", self.p256_public)

    def to_dict(self) -> dict:
        return {
            "ed25519_public_hex": self.ed25519_public.hex(),
            "p256_public_b64u": b64u_encode(self.p256_public),
            "ed25519_key_id": self.ed25519_key_id,
            "p256_key_id": self.p256_key_id,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PublicIdentity":
        public = cls(
            bytes.fromhex(data["ed25519_public_hex"]),
            b64u_decode(data["p256_public_b64u"]),
        )
        if "ed25519_key_id" in data and data["ed25519_key_id"] != public.ed25519_key_id:
            raise ValueError("ed25519 key id does not match public key")
        if "p256_key_id" in data and data["p256_key_id"] != public.p256_key_id:
            raise ValueError("P-256 key id does not match public key")
        return public


def generate_identity() -> Identity:
    """Generate a fresh identity with the platform CSPRNG."""
    while True:
        scalar = secrets.token_bytes(32)
        if 1 <= int.from_bytes(scalar, "big") < P256_ORDER:
            break
    return Identity(secrets.token_bytes(32), scalar)


def save_identity(identity: Identity, path: Union[str, Path]) -> Path:
    """Write an identity file at mode 0600 (directory at 0700)."""
    path = Path(path)
    path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    try:
        os.chmod(path.parent, 0o700)
    except OSError:
        pass
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(identity.to_dict(), fh, indent=2)
        fh.write("\n")
    os.chmod(path, 0o600)
    return path


def load_identity_file(path: Union[str, Path]) -> Identity:
    with open(path, encoding="utf-8") as fh:
        return Identity.from_dict(json.load(fh))


def save_public_identity(public: PublicIdentity, path: Union[str, Path]) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(public.to_dict(), fh, indent=2)
        fh.write("\n")
    return path


def load_public_identity_file(path: Union[str, Path]) -> PublicIdentity:
    with open(path, encoding="utf-8") as fh:
        return PublicIdentity.from_dict(json.load(fh))


def load_identity(
    explicit: Optional[Union[Identity, dict]] = None,
    key_dir: Optional[Union[str, Path]] = None,
    env_prefix: str = "SEV2",
) -> Tuple[Identity, str]:
    """Resolve an identity: explicit key, env var, file, then ephemeral.

    Returns ``(identity, key_source)`` where ``key_source`` is one of
    ``"explicit"``, ``"env"``, ``"file"``, ``"ephemeral"``.
    """
    if explicit is not None:
        if isinstance(explicit, Identity):
            return explicit, "explicit"
        return Identity.from_dict(explicit), "explicit"
    seed_hex = os.environ.get(f"{env_prefix}_ED25519_SEED_HEX")
    scalar_hex = os.environ.get(f"{env_prefix}_P256_SCALAR_HEX")
    if seed_hex and scalar_hex:
        return Identity(bytes.fromhex(seed_hex), bytes.fromhex(scalar_hex)), "env"
    if key_dir is not None:
        candidate = Path(key_dir) / "identity.json"
        if candidate.exists():
            return load_identity_file(candidate), "file"
    return generate_identity(), "ephemeral"
