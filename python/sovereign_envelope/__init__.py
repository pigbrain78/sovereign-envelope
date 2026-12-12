"""Sovereign Envelope v2 — Python reference implementation."""

from .canonical import CanonicalizationError, canonical_bytes, canonicalize
from .envelope import (
    AEAD_ID,
    CANONICALIZATION,
    ENVELOPE_VERSION,
    GENESIS_DIGEST,
    KEM_ID,
    SIGNATURE_ALGORITHM,
    EnvelopeError,
    digest_of,
    open_envelope,
    seal,
    verify_chain,
    verify_envelope,
)
from .hybrid import (
    HYBRID_COMPLIANCE_LABEL,
    HYBRID_KEM_ID,
    HybridPublicKey,
    HybridRecipientKey,
    generate_hybrid_recipient_key,
    open_hybrid,
    seal_hybrid,
)
from .keys import Identity, PublicIdentity, generate_identity, key_id, load_identity

__version__ = "2.0.0"
__all__ = [
    "AEAD_ID",
    "CANONICALIZATION",
    "ENVELOPE_VERSION",
    "GENESIS_DIGEST",
    "KEM_ID",
    "SIGNATURE_ALGORITHM",
    "CanonicalizationError",
    "EnvelopeError",
    "HYBRID_COMPLIANCE_LABEL",
    "HYBRID_KEM_ID",
    "HybridPublicKey",
    "HybridRecipientKey",
    "Identity",
    "PublicIdentity",
    "canonical_bytes",
    "canonicalize",
    "digest_of",
    "generate_hybrid_recipient_key",
    "generate_identity",
    "key_id",
    "load_identity",
    "open_envelope",
    "open_hybrid",
    "seal",
    "seal_hybrid",
    "verify_chain",
    "verify_envelope",
]
