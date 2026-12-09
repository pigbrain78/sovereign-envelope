"""Fixture conformance: reproduce every positive vector byte-for-byte
and report the specified error for every negative vector."""

from pathlib import Path

import pytest

from sovereign_envelope.vectors import (
    check_vector,
    load_negative_vectors,
    load_vectors,
    open_negative_vector,
)

FIXTURES = Path(__file__).resolve().parent.parent.parent / "fixtures"


@pytest.mark.parametrize("vector", load_vectors(FIXTURES / "vectors.json"), ids=lambda v: v["name"])
def test_positive_vector(vector):
    ok, mismatches = check_vector(vector)
    assert ok, "; ".join(mismatches)


@pytest.mark.parametrize(
    "vector", load_negative_vectors(FIXTURES / "negative-vectors.json"), ids=lambda v: v["name"]
)
def test_negative_vector(vector):
    got = open_negative_vector(vector)
    assert got == vector["expected_error"], f"got {got}, expected {vector['expected_error']}"


def test_vector_count():
    assert len(load_vectors(FIXTURES / "vectors.json")) >= 4
    assert len(load_negative_vectors(FIXTURES / "negative-vectors.json")) >= 8
