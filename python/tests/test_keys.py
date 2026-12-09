"""Key generation, key ids, and key loading (SPEC section 8)."""

import os

import pytest

from sovereign_envelope.keys import (
    Identity,
    PublicIdentity,
    generate_identity,
    key_id,
    load_identity,
    save_identity,
)


def test_key_id_format():
    identity = generate_identity()
    assert identity.ed25519_key_id.startswith("ed25519-")
    assert len(identity.ed25519_key_id) == len("ed25519-") + 16
    assert identity.p256_key_id.startswith("p256-")
    assert len(identity.p256_key_id) == len("p256-") + 16


def test_key_id_is_sha256_prefix():
    import hashlib

    identity = generate_identity()
    expected = "ed25519-" + hashlib.sha256(identity.ed25519_public).hexdigest()[:16]
    assert identity.ed25519_key_id == expected
    expected_p = "p256-" + hashlib.sha256(identity.p256_public).hexdigest()[:16]
    assert identity.p256_key_id == expected_p


def test_generated_keys_are_valid_points():
    identity = generate_identity()
    assert len(identity.ed25519_public) == 32
    assert len(identity.p256_public) == 65
    assert identity.p256_public[0] == 0x04


def test_key_id_unknown_alg_rejected():
    with pytest.raises(ValueError):
        key_id("rsa", b"\x00" * 32)


def test_identity_roundtrip_dict():
    identity = generate_identity()
    restored = Identity.from_dict(identity.to_dict())
    assert restored.ed25519_public == identity.ed25519_public
    assert restored.p256_public == identity.p256_public
    assert restored.ed25519_key_id == identity.ed25519_key_id


def test_identity_dict_with_wrong_key_id_rejected():
    identity = generate_identity()
    data = identity.to_dict()
    data["ed25519_key_id"] = "ed25519-0000000000000000"
    with pytest.raises(ValueError):
        Identity.from_dict(data)


def test_public_identity_wrong_key_id_rejected():
    identity = generate_identity()
    data = identity.public().to_dict()
    data["p256_key_id"] = "p256-0000000000000000"
    with pytest.raises(ValueError):
        PublicIdentity.from_dict(data)


def test_public_identity_bad_point_rejected():
    with pytest.raises(ValueError):
        PublicIdentity(b"\x00" * 32, b"\x04" + b"\x00" * 64)


def test_invalid_scalar_rejected():
    with pytest.raises(ValueError):
        Identity(bytes(32), bytes(32))  # scalar 0
    with pytest.raises(ValueError):
        Identity(bytes(32), b"\xff" * 32)  # scalar >= curve order


def test_load_identity_explicit():
    identity = generate_identity()
    loaded, source = load_identity(explicit=identity)
    assert source == "explicit"
    assert loaded.ed25519_public == identity.ed25519_public


def test_load_identity_env(monkeypatch):
    identity = generate_identity()
    monkeypatch.setenv("SEV2_ED25519_SEED_HEX", identity.ed25519_seed.hex())
    monkeypatch.setenv("SEV2_P256_SCALAR_HEX", identity.p256_scalar.hex())
    loaded, source = load_identity()
    assert source == "env"
    assert loaded.ed25519_public == identity.ed25519_public


def test_load_identity_file(tmp_path):
    identity = generate_identity()
    save_identity(identity, tmp_path / "identity.json")
    loaded, source = load_identity(key_dir=tmp_path)
    assert source == "file"
    assert loaded.ed25519_public == identity.ed25519_public
    assert (tmp_path / "identity.json").stat().st_mode & 0o777 == 0o600


def test_load_identity_ephemeral_reports_source():
    identity, source = load_identity()
    assert source == "ephemeral"
    assert isinstance(identity, Identity)
    # Ephemeral identity must not read any file or env var.
    assert os.environ.get("SEV2_ED25519_SEED_HEX") is None
