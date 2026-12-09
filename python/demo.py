#!/usr/bin/env python3
"""Demo: seal in Python, open in TypeScript — and the reverse.

Seals an envelope in Python to ``demo/envelope.jsonl``, opens it with
the TypeScript CLI, then seals a chained reply in TypeScript to
``demo/reply.jsonl`` and opens it in Python. Exit 0 on success.

Run from the project root:
    ~/workspace/venvs/main-venv/bin/python python/demo.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))

from sovereign_envelope.envelope import open_envelope  # noqa: E402
from sovereign_envelope.keys import (  # noqa: E402
    generate_identity,
    load_identity_file,
    load_public_identity_file,
    save_identity,
    save_public_identity,
)
from sovereign_envelope.envelope import seal  # noqa: E402

DEMO_DIR = ROOT / "demo"
TSX = ROOT / "typescript" / "node_modules" / ".bin" / "tsx"
TS_CLI = ROOT / "typescript" / "src" / "cli.ts"


def run(cmd, **kwargs):
    print("$ " + " ".join(str(c) for c in cmd))
    return subprocess.run(cmd, check=True, text=True, **kwargs)


def main() -> int:
    DEMO_DIR.mkdir(exist_ok=True)
    keys_dir = DEMO_DIR / "keys"
    keys_dir.mkdir(exist_ok=True)

    alice = generate_identity()
    bob = generate_identity()
    save_identity(alice, keys_dir / "alice" / "identity.json")
    save_public_identity(alice.public(), keys_dir / "alice" / "identity.pub.json")
    save_identity(bob, keys_dir / "bob" / "identity.json")
    save_public_identity(bob.public(), keys_dir / "bob" / "identity.pub.json")

    # 1. Python seals -> demo/envelope.jsonl
    payload = {"demo": "sovereign-envelope-v2", "from": "python", "n": 1}
    envelope = seal(payload, alice, bob.public(), event_type="demo.python-to-typescript")
    envelope_path = DEMO_DIR / "envelope.jsonl"
    envelope_path.write_text(json.dumps(envelope) + "\n", encoding="utf-8")
    print(f"Python sealed: {envelope['seal_id']}")

    # 2. TypeScript opens it.
    result = run([
        str(TSX), str(TS_CLI), "open",
        "--recipient-key", str(keys_dir / "bob" / "identity.json"),
        "--sender-pub", str(keys_dir / "alice" / "identity.pub.json"),
        "--in", str(envelope_path),
    ], capture_output=True)
    opened = json.loads(result.stdout)
    print(f"TypeScript opened: {opened}")
    assert opened == payload, f"payload mismatch: {opened} != {payload}"

    # 3. TypeScript seals a chained reply -> demo/reply.jsonl
    reply_payload = {"demo": "sovereign-envelope-v2", "from": "typescript", "n": 2}
    reply_in = DEMO_DIR / "reply-payload.json"
    reply_in.write_text(json.dumps(reply_payload), encoding="utf-8")
    reply_path = DEMO_DIR / "reply.jsonl"
    run([
        str(TSX), str(TS_CLI), "seal",
        "--sender-key", str(keys_dir / "bob" / "identity.json"),
        "--recipient-pub", str(keys_dir / "alice" / "identity.pub.json"),
        "--in", str(reply_in),
        "--out", str(reply_path),
        "--prev-digest", envelope["digest"],
        "--event-type", "demo.typescript-to-python",
    ], capture_output=True)
    print(f"TypeScript sealed reply, chained to {envelope['digest'][:16]}...")

    # 4. Python opens it.
    reply_env = json.loads(reply_path.read_text(encoding="utf-8"))
    opened_reply = open_envelope(
        reply_env, alice, bob.public(), expected_prev_digest=envelope["digest"]
    )
    print(f"Python opened: {opened_reply}")
    assert opened_reply == reply_payload, f"payload mismatch: {opened_reply} != {reply_payload}"

    print("DEMO OK (both directions)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
