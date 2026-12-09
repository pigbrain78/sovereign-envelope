"""Command-line interface for the Python reference implementation.

Subcommands: keygen, seal, open, verify, vectors, negative.

Key files share one JSON format with the TypeScript CLI:
identity files hold ``ed25519_seed_hex`` / ``p256_scalar_hex`` plus
derived public values; public files hold ``ed25519_public_hex`` /
``p256_public_b64u`` plus key ids.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .envelope import (
    GENESIS_DIGEST,
    EnvelopeError,
    open_envelope,
    seal,
    verify_chain,
    verify_envelope,
)
from .keys import (
    generate_identity,
    load_identity_file,
    load_public_identity_file,
    save_identity,
    save_public_identity,
)
from .vectors import check_vector, load_negative_vectors, load_vectors, open_negative_vector


def _read_json(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def _read_jsonl(path: str):
    with open(path, encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


def _write_json(path: str, value) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(value, fh, indent=2)
        fh.write("\n")


def cmd_keygen(args) -> int:
    identity = generate_identity()
    out_dir = Path(args.out)
    save_identity(identity, out_dir / "identity.json")
    save_public_identity(identity.public(), out_dir / "identity.pub.json")
    print(json.dumps({
        "ed25519_key_id": identity.ed25519_key_id,
        "p256_key_id": identity.p256_key_id,
        "key_source": "generated",
    }))
    return 0


def cmd_seal(args) -> int:
    sender = load_identity_file(args.sender_key)
    recipient = load_public_identity_file(args.recipient_pub)
    payload = _read_json(args.input)
    envelope = seal(
        payload,
        sender,
        recipient,
        prev_digest=args.prev_digest or GENESIS_DIGEST,
        event_type=args.event_type or "envelope.sealed",
        trace_id=args.trace_id,
        created_at=args.created_at,
        expires_at=args.expires_at,
    )
    if args.append:
        with open(args.output, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(envelope) + "\n")
    else:
        _write_json(args.output, envelope)
    print(json.dumps({"digest": envelope["digest"], "seal_id": envelope["seal_id"]}))
    return 0


def cmd_open(args) -> int:
    recipient = load_identity_file(args.recipient_key)
    sender_public = load_public_identity_file(args.sender_pub)
    envelope = _read_json(args.input)
    try:
        payload = open_envelope(
            envelope,
            recipient,
            sender_public,
            expected_prev_digest=args.prev_digest or GENESIS_DIGEST,
        )
    except EnvelopeError as exc:
        print(f"open failed: {exc.code}: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(payload, ensure_ascii=False))
    return 0


def cmd_verify(args) -> int:
    sender_public = None
    if args.sender_pub:
        sender_public = load_public_identity_file(args.sender_pub)
    envelopes = _read_jsonl(args.input)
    if len(envelopes) == 1 and args.single:
        result = verify_envelope(envelopes[0], sender_public)
        print(json.dumps(result, ensure_ascii=False))
        return 0 if result["ok"] else 1
    result = verify_chain(envelopes, sender_public)
    print(json.dumps(result, ensure_ascii=False))
    return 0 if result["valid"] else 1


def cmd_vectors(args) -> int:
    vectors = load_vectors(args.fixtures)
    reproduced = 0
    for vector in vectors:
        ok, mismatches = check_vector(vector)
        if ok:
            reproduced += 1
        else:
            print(f"FAIL {vector['name']}: {'; '.join(mismatches)}", file=sys.stderr)
    print(f"vectors reproduced: {reproduced}/{len(vectors)}")
    return 0 if reproduced == len(vectors) else 1


def cmd_negative(args) -> int:
    vectors = load_negative_vectors(args.fixtures)
    matched = 0
    for vector in vectors:
        got = open_negative_vector(vector)
        expected = vector["expected_error"]
        status = "OK" if got == expected else "FAIL"
        if got == expected:
            matched += 1
        print(f"{status} {vector['name']}: {got} (expected {expected})")
    print(f"negative vectors matched: {matched}/{len(vectors)}")
    return 0 if matched == len(vectors) else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="sev", description="Sovereign Envelope v2 (Python)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("keygen", help="generate an identity keypair")
    p.add_argument("--out", required=True, help="output directory")
    p.set_defaults(func=cmd_keygen)

    p = sub.add_parser("seal", help="seal a payload JSON file")
    p.add_argument("--sender-key", required=True, help="sender identity.json")
    p.add_argument("--recipient-pub", required=True, help="recipient identity.pub.json")
    p.add_argument("--in", dest="input", required=True, help="payload JSON file")
    p.add_argument("--out", dest="output", required=True, help="envelope JSON output")
    p.add_argument("--append", action="store_true", help="append as one JSONL line")
    p.add_argument("--prev-digest", default=None)
    p.add_argument("--event-type", default=None)
    p.add_argument("--trace-id", default=None)
    p.add_argument("--created-at", default=None)
    p.add_argument("--expires-at", default=None)
    p.set_defaults(func=cmd_seal)

    p = sub.add_parser("open", help="open an envelope JSON file")
    p.add_argument("--recipient-key", required=True, help="recipient identity.json")
    p.add_argument("--sender-pub", required=True, help="sender identity.pub.json")
    p.add_argument("--in", dest="input", required=True, help="envelope JSON file")
    p.add_argument("--prev-digest", default=None)
    p.set_defaults(func=cmd_open)

    p = sub.add_parser("verify", help="verify a JSONL chain (or one envelope with --single)")
    p.add_argument("--in", dest="input", required=True, help="JSONL file")
    p.add_argument("--sender-pub", default=None, help="sender identity.pub.json")
    p.add_argument("--single", action="store_true")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("vectors", help="reproduce positive test vectors")
    p.add_argument("--fixtures", required=True)
    p.set_defaults(func=cmd_vectors)

    p = sub.add_parser("negative", help="check negative test vectors")
    p.add_argument("--fixtures", required=True)
    p.set_defaults(func=cmd_negative)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
