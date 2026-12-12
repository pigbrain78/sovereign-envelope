"""EXPERIMENTAL hybrid stanza tests (HPKE-inspired prototype;
not RFC 9180 HPKE, not X-Wing)."""

import copy
import json
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sovereign_envelope.envelope import EnvelopeError, open_envelope, seal
from sovereign_envelope.hybrid import (
    HYBRID_COMPLIANCE_LABEL,
    HYBRID_KEM_ID,
    HybridPublicKey,
    HybridRecipientKey,
    generate_hybrid_recipient_key,
    open_hybrid,
    seal_hybrid,
)
from sovereign_envelope.keys import generate_identity

PURPOSE = "test.hybrid"
APPROVAL = {"approver": "test", "decision": "approve", "ticket": 7}
EXPIRES = "2099-01-01T00:00:00.000Z"
FIXTURE = Path(__file__).resolve().parents[2] / "fixtures" / "hybrid-vectors.json"


def sealed(payload=None):
    recipient = generate_hybrid_recipient_key()
    payload = {"hello": "hybrid", "n": 1} if payload is None else payload
    stanza = seal_hybrid(payload, recipient.public(), PURPOSE, APPROVAL, EXPIRES)
    return recipient, stanza, payload


def expect_code(code, fn):
    with pytest.raises(EnvelopeError) as excinfo:
        fn()
    assert excinfo.value.code == code


def test_hybrid_roundtrip_with_experimental_labelling():
    recipient, stanza, payload = sealed()
    assert stanza["kem"] == HYBRID_KEM_ID
    assert stanza["experimental"] is True
    assert stanza["compliance"] == HYBRID_COMPLIANCE_LABEL
    assert "not RFC 9180 HPKE, not X-Wing" in stanza["compliance"]
    assert (
        open_hybrid(
            stanza,
            recipient,
            expected_purpose=PURPOSE,
            expected_approval_context=APPROVAL,
        )
        == payload
    )


def test_hybrid_vectors_open_in_python():
    """Same fixture the TypeScript suite reproduces byte-for-byte.
    Python verifies by opening (cryptography has no seeded ML-KEM
    encapsulation, so the seal itself is not byte-reproducible here).
    """
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    recipient = HybridRecipientKey(
        bytes.fromhex(fixture["recipient"]["x25519_private_hex"]),
        bytes.fromhex(fixture["recipient"]["mlkem768_seed_hex"]),
    )
    assert recipient.public().to_dict() == fixture["recipient"]["public"]
    now = datetime.fromisoformat(fixture["open_now"].replace("Z", "+00:00"))
    for vector in fixture["vectors"]:
        opened = open_hybrid(
            vector["expected_stanza"],
            recipient,
            now=now,
            expected_purpose=vector["inputs"]["purpose"],
            expected_approval_context=vector["inputs"]["approval_context"],
        )
        assert opened == vector["inputs"]["payload"], vector["name"]


def test_wrong_recipient_fails_closed():
    _, stanza, _ = sealed()
    expect_code(
        "unwrap_failed",
        lambda: open_hybrid(stanza, generate_hybrid_recipient_key()),
    )


def test_wrong_recipient_with_forged_key_id_still_fails_cryptographically():
    _, stanza, _ = sealed()
    wrong = generate_hybrid_recipient_key()
    forged = {**stanza, "recipient_key_id": wrong.recipient_key_id}
    expect_code("unwrap_failed", lambda: open_hybrid(forged, wrong))


def test_altered_purpose_fails_closed():
    recipient, stanza, _ = sealed()
    expect_code(
        "unwrap_failed",
        lambda: open_hybrid({**stanza, "purpose": "test.other"}, recipient),
    )
    expect_code(
        "context_mismatch",
        lambda: open_hybrid(stanza, recipient, expected_purpose="test.other"),
    )


def test_altered_approval_context_fails_closed():
    recipient, stanza, _ = sealed()
    tampered = copy.deepcopy(stanza)
    tampered["approval_context"]["decision"] = "deny"
    expect_code("unwrap_failed", lambda: open_hybrid(tampered, recipient))
    expect_code(
        "context_mismatch",
        lambda: open_hybrid(
            stanza,
            recipient,
            expected_approval_context={**APPROVAL, "ticket": 8},
        ),
    )


def test_expired_stanza_fails_closed():
    recipient = generate_hybrid_recipient_key()
    stanza = seal_hybrid(
        {"x": 1},
        recipient.public(),
        PURPOSE,
        APPROVAL,
        "2026-01-02T00:00:00.000Z",
        created_at="2026-01-01T00:00:00.000Z",
    )
    later = datetime(2026, 1, 3, tzinfo=timezone.utc)
    expect_code(
        "expired_envelope", lambda: open_hybrid(stanza, recipient, now=later)
    )
    # Altering expires_at to extend life also fails (bound in KEK/AAD).
    expect_code(
        "unwrap_failed",
        lambda: open_hybrid({**stanza, "expires_at": EXPIRES}, recipient, now=later),
    )


def test_tampered_encapsulations_fail_closed():
    recipient, stanza, _ = sealed()

    def flip(text):
        return ("B" if text[0] == "A" else "A") + text[1:]

    for field in ("mlkem768_ciphertext", "x25519_ephemeral_public_key"):
        tampered = copy.deepcopy(stanza)
        tampered["enc"][field] = flip(tampered["enc"][field])
        expect_code("unwrap_failed", lambda t=tampered: open_hybrid(t, recipient))


def test_unknown_fields_and_stripped_label_rejected():
    recipient, stanza, _ = sealed()
    expect_code(
        "malformed_envelope",
        lambda: open_hybrid({**stanza, "extra": 1}, recipient),
    )
    expect_code(
        "malformed_envelope",
        lambda: open_hybrid({**stanza, "experimental": False}, recipient),
    )
    expect_code(
        "malformed_envelope",
        lambda: open_hybrid({**stanza, "compliance": "RFC 9180 HPKE"}, recipient),
    )


def test_seal_requires_purpose_approval_and_future_expiry():
    recipient = generate_hybrid_recipient_key()
    expect_code(
        "malformed_envelope",
        lambda: seal_hybrid({"x": 1}, recipient.public(), "", APPROVAL, EXPIRES),
    )
    expect_code(
        "malformed_envelope",
        lambda: seal_hybrid(
            {"x": 1},
            recipient.public(),
            PURPOSE,
            APPROVAL,
            EXPIRES,
            created_at=EXPIRES,
        ),
    )


def test_public_key_dict_roundtrip_and_key_id_verified():
    key = generate_hybrid_recipient_key()
    pub = HybridPublicKey.from_dict(key.public().to_dict())
    assert pub.recipient_key_id == key.recipient_key_id
    bad = {**key.public().to_dict(), "recipient_key_id": "hybrid-exp-0000000000000000"}
    with pytest.raises(EnvelopeError):
        HybridPublicKey.from_dict(bad)


def test_v2_envelope_opener_still_rejects_experimental_hybrid_kem():
    alice, bob = generate_identity(), generate_identity()
    env = seal({"hello": "world"}, alice, bob.public())
    env["encryption"]["kem"] = HYBRID_KEM_ID
    expect_code("malformed_envelope", lambda: open_envelope(env, bob, alice.public()))
