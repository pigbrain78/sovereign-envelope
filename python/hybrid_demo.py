#!/usr/bin/env python3
"""Demo: EXPERIMENTAL hybrid stanza, Python <-> TypeScript.

HPKE-inspired prototype (X25519 + ML-KEM-768); NOT RFC 9180 HPKE
and NOT X-Wing. Seals in Python and opens in TypeScript, then seals
in TypeScript and opens in Python, with purpose/approval-context
binding checked on open. All key material lives in a temp directory
and is deleted on exit; nothing is written under demo/keys.

Run from the project root:
    ~/workspace/venvs/main-venv/bin/python python/hybrid_demo.py
"""

import json
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "python"))

from sovereign_envelope.hybrid import (  # noqa: E402
    generate_hybrid_recipient_key,
    open_hybrid,
    seal_hybrid,
)

TSX = ROOT / "typescript" / "node_modules" / ".bin" / "tsx"
TS_HELPER = ROOT / "typescript" / "src" / "hybrid_cli.ts"
PURPOSE = "demo.hybrid-stanza"
APPROVAL = {"approver": "demo", "decision": "approve"}


def run(cmd):
    print("$ " + " ".join(str(c) for c in cmd))
    return subprocess.run(cmd, check=True, text=True, capture_output=True)


def main() -> int:
    expires = (
        (datetime.now(timezone.utc) + timedelta(hours=1))
        .isoformat()
        .replace("+00:00", "Z")
    )
    recipient = generate_hybrid_recipient_key()
    print(f"recipient: {recipient.recipient_key_id} (experimental stanza)")

    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        (work / "hybrid-identity.json").write_text(json.dumps(recipient.to_dict()))
        (work / "hybrid-identity.pub.json").write_text(
            json.dumps(recipient.public().to_dict())
        )

        # 1. Python seals -> TypeScript opens (expected purpose checked).
        payload = {"demo": "hybrid-stanza", "from": "python", "n": 1}
        stanza = seal_hybrid(
            payload, recipient.public(), PURPOSE, APPROVAL, expires
        )
        stanza_path = work / "stanza-py.json"
        stanza_path.write_text(json.dumps(stanza))
        print(f"Python sealed stanza for {stanza['recipient_key_id']}")
        result = run(
            [
                str(TSX),
                str(TS_HELPER),
                "open",
                "--recipient-key",
                str(work / "hybrid-identity.json"),
                "--in",
                str(stanza_path),
                "--expected-purpose",
                PURPOSE,
            ]
        )
        opened = json.loads(result.stdout)
        print(f"TypeScript opened: {opened}")
        assert opened == payload, f"payload mismatch: {opened} != {payload}"

        # 2. TypeScript seals -> Python opens (context checked).
        reply = {"demo": "hybrid-stanza", "from": "typescript", "n": 2}
        reply_in = work / "reply.json"
        reply_in.write_text(json.dumps(reply))
        reply_path = work / "stanza-ts.json"
        run(
            [
                str(TSX),
                str(TS_HELPER),
                "seal",
                "--recipient-pub",
                str(work / "hybrid-identity.pub.json"),
                "--in",
                str(reply_in),
                "--out",
                str(reply_path),
                "--purpose",
                PURPOSE,
                "--approval-context-json",
                json.dumps(APPROVAL),
                "--expires-at",
                expires,
            ]
        )
        print("TypeScript sealed stanza")
        opened_reply = open_hybrid(
            json.loads(reply_path.read_text()),
            recipient,
            expected_purpose=PURPOSE,
            expected_approval_context=APPROVAL,
        )
        print(f"Python opened: {opened_reply}")
        assert opened_reply == reply, f"payload mismatch: {opened_reply} != {reply}"

    print("HYBRID DEMO OK (both directions, experimental HPKE-inspired stanza)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
