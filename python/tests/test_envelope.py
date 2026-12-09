"""Seal / open / verify / verify_chain tests (SPEC sections 6-7)."""

from datetime import datetime, timedelta, timezone

import pytest

from sovereign_envelope.canonical import CanonicalizationError
from sovereign_envelope.envelope import (
    GENESIS_DIGEST,
    EnvelopeError,
    digest_of,
    open_envelope,
    seal,
    seal_plaintext_bytes,
    verify_chain,
    verify_envelope,
)
from sovereign_envelope.keys import Identity, generate_identity


@pytest.fixture()
def alice():
    return generate_identity()


@pytest.fixture()
def bob():
    return generate_identity()


@pytest.fixture()
def carol():
    return generate_identity()


def test_roundtrip(alice, bob):
    payload = {"hello": "world", "n": 1}
    env = seal(payload, alice, bob.public(), event_type="test.roundtrip")
    assert env["envelope_version"] == "2.0"
    assert env["seal_id"] == "sev2:envelope:" + env["digest"]
    assert env["digest"] == digest_of(env)
    assert open_envelope(env, bob, alice.public()) == payload


def test_empty_payload(alice, bob):
    env = seal({}, alice, bob.public())
    assert open_envelope(env, bob, alice.public()) == {}


def test_nested_unicode_payload(alice, bob):
    payload = {"\ue000": "bmp", "\U0001F600": "astral", "nested": {"a": [1, 2, 3]}}
    env = seal(payload, alice, bob.public())
    assert open_envelope(env, bob, alice.public()) == payload


def test_uncannonicalizable_payload_rejected(alice, bob):
    with pytest.raises(CanonicalizationError):
        seal({"x": 1.5}, alice, bob.public())
    with pytest.raises(CanonicalizationError):
        seal({"x": 2**53}, alice, bob.public())


def test_wrong_recipient_key(alice, bob, carol):
    env = seal({"a": 1}, alice, bob.public())
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, carol, alice.public())
    assert exc_info.value.code == "unwrap_failed"


def test_wrong_sender_key(alice, bob, carol):
    env = seal({"a": 1}, alice, bob.public())
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, carol.public())
    assert exc_info.value.code == "signature_invalid"


def test_tampered_ciphertext_reports_digest_mismatch(alice, bob):
    env = seal({"a": 1}, alice, bob.public())
    env["ciphertext"] = ("A" if env["ciphertext"][0] != "A" else "B") + env["ciphertext"][1:]
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "digest_mismatch"


def test_tampered_header_reports_digest_mismatch(alice, bob):
    env = seal({"a": 1}, alice, bob.public())
    env["event_type"] = "tampered.event"
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "digest_mismatch"


def test_tampered_signature(alice, bob):
    env = seal({"a": 1}, alice, bob.public())
    bad = ("0" if env["signature"][0] != "0" else "1") + env["signature"][1:]
    env["signature"] = bad
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "signature_invalid"


def test_missing_signature(alice, bob):
    env = seal({"a": 1}, alice, bob.public())
    del env["signature"]
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "signature_missing"
    # Opt-out is explicit only.
    assert open_envelope(env, bob, alice.public(), require_signature=False) == {"a": 1}


def test_bad_version(alice, bob):
    env = seal({"a": 1}, alice, bob.public())
    env["envelope_version"] = "1.0"
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "unsupported_version"


def test_unknown_kem(alice, bob):
    env = seal({"a": 1}, alice, bob.public())
    env["encryption"]["kem"] = "X25519-HKDF-SHA256-v1"
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "malformed_envelope"


def test_unknown_aead_and_signature_algorithm(alice, bob):
    env = seal({"a": 1}, alice, bob.public())
    env["encryption"]["aead"] = "CHACHA20-POLY1305"
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "malformed_envelope"
    env = seal({"a": 1}, alice, bob.public())
    env["encryption"]["signature_algorithm"] = "ecdsa-p256-sha256"
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "malformed_envelope"


def test_unknown_fields_rejected(alice, bob):
    env = seal({"a": 1}, alice, bob.public())
    env["surprise"] = 1
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "malformed_envelope"
    env = seal({"a": 1}, alice, bob.public())
    env["encryption"]["surprise"] = 1
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "malformed_envelope"


def test_payload_and_mac_fields_rejected(alice, bob):
    env = seal({"a": 1}, alice, bob.public())
    env["payload"] = {"a": 1}
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "malformed_envelope"
    env = seal({"a": 1}, alice, bob.public())
    env["mac"] = "00" * 32
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "malformed_envelope"


def test_expired_envelope(alice, bob):
    past = (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    env = seal({"a": 1}, alice, bob.public(), expires_at=past)
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "expired_envelope"


def test_expiry_leeway(alice, bob):
    # Expired 200 s ago: inside the 300 s leeway, still accepted.
    just_past = (datetime.now(timezone.utc) - timedelta(seconds=200)).isoformat().replace("+00:00", "Z")
    env = seal({"a": 1}, alice, bob.public(), expires_at=just_past)
    assert open_envelope(env, bob, alice.public()) == {"a": 1}
    # Expired 400 s ago: outside the leeway, rejected.
    past = (datetime.now(timezone.utc) - timedelta(seconds=400)).isoformat().replace("+00:00", "Z")
    env = seal({"a": 1}, alice, bob.public(), expires_at=past)
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "expired_envelope"


def test_not_yet_expired_accepted(alice, bob):
    future = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat().replace("+00:00", "Z")
    env = seal({"a": 1}, alice, bob.public(), expires_at=future)
    assert open_envelope(env, bob, alice.public()) == {"a": 1}


def test_chain_break(alice, bob):
    env = seal({"a": 1}, alice, bob.public())
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public(), expected_prev_digest="f" * 64)
    assert exc_info.value.code == "chain_break"


def test_non_canonical_plaintext(alice, bob):
    env = seal_plaintext_bytes(b'{"b":1,"a":2}', alice, bob.public())
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "plaintext_not_canonical"


def test_non_json_plaintext(alice, bob):
    env = seal_plaintext_bytes(b"not json at all", alice, bob.public())
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "plaintext_not_canonical"


def test_oversized_payload_rejected(alice, bob):
    with pytest.raises(EnvelopeError) as exc_info:
        seal({"pad": "x" * (1024 * 1024)}, alice, bob.public())
    assert exc_info.value.code == "malformed_envelope"


def test_oversized_envelope_rejected(alice, bob):
    env = seal({"a": 1}, alice, bob.public())
    env["ciphertext"] = "A" * (2 * 1024 * 1024)
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "malformed_envelope"


def test_padded_base64url_accepted(alice, bob):
    import base64

    env = seal({"a": 1}, alice, bob.public())
    # Re-encode the ciphertext with padding; the digest still matches
    # because the digest is over the canonical body, which now carries
    # the padded string... so instead verify the decoder directly:
    raw = base64.urlsafe_b64decode(env["ciphertext"] + "=" * (-len(env["ciphertext"]) % 4))
    assert len(raw) >= 16
    # Padded input to the b64u decoder used by open():
    from sovereign_envelope.keys import b64u_decode

    assert b64u_decode(env["encryption"]["salt"] + "==") == b64u_decode(env["encryption"]["salt"])


def test_verify_envelope_ok(alice, bob):
    env = seal({"a": 1}, alice, bob.public())
    result = verify_envelope(env, alice.public())
    assert result["ok"] is True
    assert result["problems"] == []
    assert result["digest"] == env["digest"]


def test_verify_envelope_reports_problems(alice, bob, carol):
    env = seal({"a": 1}, alice, bob.public())
    env["ciphertext"] = ("A" if env["ciphertext"][0] != "A" else "B") + env["ciphertext"][1:]
    result = verify_envelope(env, alice.public())
    assert result["ok"] is False
    assert any(p.startswith("digest_mismatch") for p in result["problems"])
    # Wrong sender key is a signature problem, not a digest problem.
    env = seal({"a": 1}, alice, bob.public())
    result = verify_envelope(env, carol.public())
    assert result["ok"] is False
    assert any(p.startswith("signature_invalid") for p in result["problems"])


def test_verify_chain(alice, bob):
    env1 = seal({"step": 1}, alice, bob.public())
    env2 = seal({"step": 2}, alice, bob.public(), prev_digest=env1["digest"])
    env3 = seal({"step": 3}, alice, bob.public(), prev_digest=env2["digest"])
    chain = verify_chain([env1, env2, env3], alice.public())
    assert chain["valid"] is True
    assert chain["events"] == 3
    assert chain["broken_at"] is None
    # Tamper at position 1: the digest of env2 no longer matches, and
    # env3's prev_digest no longer matches env2's digest either, so
    # the first broken position is 1.
    env2_bad = dict(env2)
    env2_bad["ciphertext"] = ("A" if env2["ciphertext"][0] != "A" else "B") + env2["ciphertext"][1:]
    chain = verify_chain([env1, env2_bad, env3], alice.public())
    assert chain["valid"] is False
    assert chain["broken_at"] == 1


def test_verify_chain_genesis_link(alice, bob):
    env1 = seal({"step": 1}, alice, bob.public(), prev_digest="f" * 64)
    chain = verify_chain([env1], alice.public())
    assert chain["valid"] is False
    assert chain["broken_at"] == 0


def test_sender_key_id_mismatch(alice, bob):
    env = seal({"a": 1}, alice, bob.public())
    env["encryption"]["sender_key_id"] = "ed25519-0000000000000000"
    # Digest is now wrong too, and digest is checked before signature.
    with pytest.raises(EnvelopeError) as exc_info:
        open_envelope(env, bob, alice.public())
    assert exc_info.value.code == "digest_mismatch"


def test_no_plaintext_on_failure(alice, bob):
    env = seal({"secret": "do-not-leak"}, alice, bob.public())
    env["ciphertext"] = ("A" if env["ciphertext"][0] != "A" else "B") + env["ciphertext"][1:]
    try:
        open_envelope(env, bob, alice.public())
    except EnvelopeError as exc:
        assert "do-not-leak" not in str(exc)
        assert exc.code == "digest_mismatch"
    else:  # pragma: no cover
        raise AssertionError("open should have failed")
