"""drquinn-c14n-v1 tests, including the v1 conformance cases:
astral-vs-BMP-high key ordering and unicode-key ordering."""

import pytest

from sovereign_envelope.canonical import (
    CanonicalizationError,
    canonical_bytes,
    canonicalize,
)


def test_scalars():
    assert canonicalize(None) == "null"
    assert canonicalize(True) == "true"
    assert canonicalize(False) == "false"
    assert canonicalize(0) == "0"
    assert canonicalize(-42) == "-42"
    assert canonicalize(9007199254740991) == "9007199254740991"
    assert canonicalize("hi") == '"hi"'
    assert canonicalize("") == '""'


def test_floats_rejected():
    with pytest.raises(CanonicalizationError):
        canonicalize(1.0)
    with pytest.raises(CanonicalizationError):
        canonicalize(1.5)


def test_integer_out_of_range_rejected():
    with pytest.raises(CanonicalizationError):
        canonicalize(9007199254740992)
    with pytest.raises(CanonicalizationError):
        canonicalize(-9007199254740992)


def test_non_string_key_rejected():
    with pytest.raises(CanonicalizationError):
        canonicalize({1: "x"})


def test_unsupported_type_rejected():
    with pytest.raises(CanonicalizationError):
        canonicalize({1, 2, 3})
    with pytest.raises(CanonicalizationError):
        canonicalize(b"bytes")


def test_arrays_preserve_order():
    assert canonicalize([3, 1, 2]) == "[3,1,2]"
    assert canonicalize([{"b": 1, "a": 2}]) == '[{"a":2,"b":1}]'


def test_object_keys_sorted_by_code_point():
    # Astral U+1F600 (code point 128512) sorts AFTER BMP U+E000 (57344)
    # by code point, but BEFORE it by UTF-16 code unit (surrogate D83D).
    assert canonicalize({"\U0001F600": 1, "\ue000": 2}) == '{"\ue000":2,"\U0001F600":1}'
    assert canonicalize({"b": 1, "a": 2}) == '{"a":2,"b":1}'
    assert canonicalize({"é": 1, "z": 2, "ä": 3}) == '{"z":2,"ä":3,"é":1}'


def test_string_escaping():
    assert canonicalize('a"b\\c\nd') == '"a\\"b\\\\c\\nd"'
    assert canonicalize("tab\there") == '"tab\\there"'
    assert canonicalize("\x01\x1f") == '"\\u0001\\u001f"'
    # Non-ASCII emitted raw.
    assert canonicalize("héllo 🎉") == '"héllo 🎉"'


def test_nested_and_absent():
    assert canonicalize({"a": {"b": [1, {"d": 4, "c": 3}]}}) == '{"a":{"b":[1,{"c":3,"d":4}]}}'
    assert canonical_bytes({"a": 1}) == b'{"a":1}'


def test_canonical_bytes_utf8():
    assert canonical_bytes({"é": "🎉"}) == '{"é":"🎉"}'.encode("utf-8")
