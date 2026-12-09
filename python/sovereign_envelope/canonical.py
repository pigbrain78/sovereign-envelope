"""drquinn-c14n-v1 canonicalization (ported from the v1 Python
implementation in governance_envelope.py, exact semantics preserved).

- UTF-8 JSON, no insignificant whitespace.
- Object keys sorted ascending by Unicode code point (Python's default
  str sort already compares by code point).
- Array order preserved.
- Strings escaped per RFC 8259; non-ASCII emitted raw.
- Integers only; a non-integer number is rejected, never rounded.
- Integers must be within +/-(2**53 - 1).
- Object keys must be strings.
- Absent members are absent, never null.
"""

from __future__ import annotations

import json
from typing import Any

MAX_SAFE_INTEGER = 2**53 - 1


class CanonicalizationError(ValueError):
    """Raised when a value cannot be canonicalized under drquinn-c14n-v1."""


def canonicalize(value: Any) -> str:
    """Return the canonical JSON text for value."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise CanonicalizationError(
                f"integer {value} exceeds the safe range for canonicalization"
            )
        return str(value)
    if isinstance(value, float):
        raise CanonicalizationError(
            "non-integer numbers are not permitted under drquinn-c14n-v1"
        )
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize(item) for item in value) + "]"
    if isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise CanonicalizationError(f"object key {key!r} is not a string")
        entries = []
        for key in sorted(value.keys()):
            entries.append(
                json.dumps(key, ensure_ascii=False) + ":" + canonicalize(value[key])
            )
        return "{" + ",".join(entries) + "}"
    raise CanonicalizationError(f"unsupported type in canonical payload: {type(value)!r}")


def canonical_bytes(value: Any) -> bytes:
    """Return the canonical UTF-8 bytes for value."""
    return canonicalize(value).encode("utf-8")
