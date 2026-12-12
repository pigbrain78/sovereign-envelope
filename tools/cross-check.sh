#!/usr/bin/env bash
# Live cross-implementation proof for Sovereign Envelope v2.
#
# Proves, by running (not asserting):
#   1. Python seals -> TypeScript opens (identical payload).
#   2. TypeScript seals -> Python opens (identical payload).
#   3. Both reproduce every positive vector byte-for-byte.
#   4. A mixed chain (Python, TypeScript, Python) verifies under both,
#      with the same broken_at on a tampered copy.
#   5. Negative vectors fail identically in both implementations.
#   6. EXPERIMENTAL hybrid stanza (HPKE-inspired X25519+ML-KEM-768;
#      not RFC 9180 HPKE, not X-Wing) cross-seals/opens both ways.
#      Its shared vectors are opened by both suites in step 0
#      (TypeScript also reproduces them byte-for-byte).
#
# COUNT RULE (learned from the v1 status-generator bug): counts are
# observed directly from the test runners; a parse failure FAILS the
# run (never defaults to zero) and no count is ever derived by
# subtracting from a constant.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VPY="$ROOT/../venvs/main-venv/bin/python"
export PYTHONPATH="$ROOT/python"
TSX="$ROOT/typescript/node_modules/.bin/tsx"
TS_CLI="$ROOT/typescript/src/cli.ts"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

fail() { echo "CROSS-CHECK FAIL: $*" >&2; exit 1; }

# --- 0. Full test suites, counts observed directly from the runners. ---
echo "== pytest =="
"$VPY" -m pytest python/tests -q > "$WORK/pytest.log" 2>&1
PYTEST_LINE="$(grep -E '^[0-9]+ passed' "$WORK/pytest.log" | tail -n 1 || true)"
[ -n "$PYTEST_LINE" ] || fail "could not parse pytest count (see $WORK/pytest.log)"
PYTEST_PASSED="$(printf '%s' "$PYTEST_LINE" | sed -E 's/^([0-9]+) passed.*/\1/')"
[ -n "$PYTEST_PASSED" ] || fail "pytest count empty"
grep -qE '^[0-9]+ passed' "$WORK/pytest.log" || fail "pytest did not pass"
echo "pytest: $PYTEST_PASSED passed"

echo "== node:test =="
"$TSX" --test typescript/tests/*.test.ts > "$WORK/nodetest.log" 2>&1
NODE_PASS_LINE="$(grep -E '^ℹ pass [0-9]+$' "$WORK/nodetest.log" | tail -n 1 || true)"
NODE_FAIL_LINE="$(grep -E '^ℹ fail [0-9]+$' "$WORK/nodetest.log" | tail -n 1 || true)"
[ -n "$NODE_PASS_LINE" ] || fail "could not parse node:test pass count"
[ -n "$NODE_FAIL_LINE" ] || fail "could not parse node:test fail count"
NODE_PASSED="$(printf '%s' "$NODE_PASS_LINE" | sed -E 's/^ℹ pass ([0-9]+)$/\1/')"
NODE_FAILED="$(printf '%s' "$NODE_FAIL_LINE" | sed -E 's/^ℹ fail ([0-9]+)$/\1/')"
[ "$NODE_FAILED" = "0" ] || fail "node:test had $NODE_FAILED failures"
echo "node:test: $NODE_PASSED passed, $NODE_FAILED failed"

# --- 1. Positive vectors, reproduced by both implementations. ---
echo "== positive vectors =="
"$VPY" -m sovereign_envelope vectors --fixtures fixtures/vectors.json > "$WORK/vec-py.log" 2>&1
PY_VEC_LINE="$(grep -E '^vectors reproduced: [0-9]+/[0-9]+$' "$WORK/vec-py.log" | tail -n 1 || true)"
[ -n "$PY_VEC_LINE" ] || fail "could not parse Python vector count"
PY_VEC="$(printf '%s' "$PY_VEC_LINE" | sed -E 's/^vectors reproduced: ([0-9]+)\/([0-9]+)$/\1\/\2/')"
PY_VEC_OK="$(printf '%s' "$PY_VEC_LINE" | sed -E 's/^vectors reproduced: ([0-9]+)\/([0-9]+)$/\1/')"
PY_VEC_TOTAL="$(printf '%s' "$PY_VEC_LINE" | sed -E 's/^vectors reproduced: ([0-9]+)\/([0-9]+)$/\2/')"
[ "$PY_VEC_OK" = "$PY_VEC_TOTAL" ] || fail "Python reproduced $PY_VEC vectors"

"$TSX" "$TS_CLI" vectors --fixtures fixtures/vectors.json > "$WORK/vec-ts.log" 2>&1
TS_VEC_LINE="$(grep -E '^vectors reproduced: [0-9]+/[0-9]+$' "$WORK/vec-ts.log" | tail -n 1 || true)"
[ -n "$TS_VEC_LINE" ] || fail "could not parse TypeScript vector count"
TS_VEC="$(printf '%s' "$TS_VEC_LINE" | sed -E 's/^vectors reproduced: ([0-9]+)\/([0-9]+)$/\1\/\2/')"
[ "$TS_VEC" = "$PY_VEC" ] || fail "vector counts differ: Python $PY_VEC, TypeScript $TS_VEC"
echo "positive vectors reproduced: Python $PY_VEC, TypeScript $TS_VEC"

# --- 2. Negative vectors, same error in both implementations. ---
echo "== negative vectors =="
"$VPY" -m sovereign_envelope negative --fixtures fixtures/negative-vectors.json > "$WORK/neg-py.log" 2>&1
"$TSX" "$TS_CLI" negative --fixtures fixtures/negative-vectors.json > "$WORK/neg-ts.log" 2>&1
PY_NEG_LINE="$(grep -E '^negative vectors matched: [0-9]+/[0-9]+$' "$WORK/neg-py.log" | tail -n 1 || true)"
TS_NEG_LINE="$(grep -E '^negative vectors matched: [0-9]+/[0-9]+$' "$WORK/neg-ts.log" | tail -n 1 || true)"
[ -n "$PY_NEG_LINE" ] || fail "could not parse Python negative count"
[ -n "$TS_NEG_LINE" ] || fail "could not parse TypeScript negative count"
PY_NEG="$(printf '%s' "$PY_NEG_LINE" | sed -E 's/^negative vectors matched: ([0-9]+)\/([0-9]+)$/\1\/\2/')"
TS_NEG="$(printf '%s' "$TS_NEG_LINE" | sed -E 's/^negative vectors matched: ([0-9]+)\/([0-9]+)$/\1\/\2/')"
[ "$PY_NEG" = "$TS_NEG" ] || fail "negative counts differ: Python $PY_NEG, TypeScript $TS_NEG"
# The per-vector error lines must also agree exactly.
diff <(grep -E '^(OK|FAIL) ' "$WORK/neg-py.log") <(grep -E '^(OK|FAIL) ' "$WORK/neg-ts.log") \
  || fail "negative vector error lines differ between implementations"
echo "negative vectors matched: Python $PY_NEG, TypeScript $TS_NEG (identical errors)"

# --- 3. Cross-seal / cross-open, both directions. ---
echo "== cross-seal / cross-open =="
"$VPY" -m sovereign_envelope keygen --out "$WORK/alice" > /dev/null
"$VPY" -m sovereign_envelope keygen --out "$WORK/bob" > /dev/null
printf '{"hello":"from python","n":42}' > "$WORK/payload.json"
"$VPY" -m sovereign_envelope seal \
  --sender-key "$WORK/alice/identity.json" \
  --recipient-pub "$WORK/bob/identity.pub.json" \
  --in "$WORK/payload.json" --out "$WORK/env-py.json" > /dev/null
TS_OPENED="$("$TSX" "$TS_CLI" open \
  --recipient-key "$WORK/bob/identity.json" \
  --sender-pub "$WORK/alice/identity.pub.json" \
  --in "$WORK/env-py.json")"
"$VPY" -c "
import json, sys
assert json.loads('''$TS_OPENED''') == {'hello': 'from python', 'n': 42}, '''$TS_OPENED'''
" || fail "TypeScript opened Python envelope to $TS_OPENED"
printf '{"reply":"from typescript"}' > "$WORK/reply.json"
"$TSX" "$TS_CLI" seal \
  --sender-key "$WORK/bob/identity.json" \
  --recipient-pub "$WORK/alice/identity.pub.json" \
  --in "$WORK/reply.json" --out "$WORK/env-ts.json" > /dev/null
PY_OPENED="$("$VPY" -m sovereign_envelope open \
  --recipient-key "$WORK/alice/identity.json" \
  --sender-pub "$WORK/bob/identity.pub.json" \
  --in "$WORK/env-ts.json")"
"$VPY" -c "
import json
assert json.loads('''$PY_OPENED''') == {'reply': 'from typescript'}, '''$PY_OPENED'''
" || fail "Python opened TypeScript envelope to $PY_OPENED"
echo "cross-seal: Python->TypeScript OK, TypeScript->Python OK"

# --- 4. Mixed chain, verified under both; same broken_at on tamper. ---
echo "== mixed chain =="
printf '{"step":1}' > "$WORK/step1.json"
printf '{"step":2}' > "$WORK/step2.json"
printf '{"step":3}' > "$WORK/step3.json"
"$VPY" -m sovereign_envelope seal \
  --sender-key "$WORK/alice/identity.json" \
  --recipient-pub "$WORK/bob/identity.pub.json" \
  --in "$WORK/step1.json" --out "$WORK/chain.jsonl" --append > /dev/null
DIGEST1="$("$VPY" -c "import json; print(json.load(open('$WORK/chain.jsonl'))['digest'])")"
"$TSX" "$TS_CLI" seal \
  --sender-key "$WORK/alice/identity.json" \
  --recipient-pub "$WORK/bob/identity.pub.json" \
  --in "$WORK/step2.json" --out "$WORK/chain.jsonl" --append \
  --prev-digest "$DIGEST1" > /dev/null
DIGEST2="$("$VPY" -c "import json; print([json.loads(l) for l in open('$WORK/chain.jsonl')][1]['digest'])")"
"$VPY" -m sovereign_envelope seal \
  --sender-key "$WORK/alice/identity.json" \
  --recipient-pub "$WORK/bob/identity.pub.json" \
  --in "$WORK/step3.json" --out "$WORK/chain.jsonl" --append \
  --prev-digest "$DIGEST2" > /dev/null
"$VPY" -m sovereign_envelope verify --in "$WORK/chain.jsonl" \
  --sender-pub "$WORK/alice/identity.pub.json" > "$WORK/chain-py.json"
"$TSX" "$TS_CLI" verify --in "$WORK/chain.jsonl" \
  --sender-pub "$WORK/alice/identity.pub.json" > "$WORK/chain-ts.json"
"$VPY" -c "
import json, sys
py = json.load(open('$WORK/chain-py.json'))
ts = json.load(open('$WORK/chain-ts.json'))
assert py['valid'] is True and ts['valid'] is True, (py, ts)
assert py['events'] == ts['events'] == 3, (py, ts)
assert py['broken_at'] is None and ts['broken_at'] is None
" || fail "mixed chain did not verify under both implementations"
# Tamper the middle envelope's ciphertext; both must report broken_at 1.
"$VPY" -c "
import json
lines = [json.loads(l) for l in open('$WORK/chain.jsonl')]
env = lines[1]
env['ciphertext'] = ('A' if env['ciphertext'][0] != 'A' else 'B') + env['ciphertext'][1:]
with open('$WORK/chain-tampered.jsonl', 'w') as fh:
    for e in lines:
        fh.write(json.dumps(e) + '\n')
"
"$VPY" -m sovereign_envelope verify --in "$WORK/chain-tampered.jsonl" \
  --sender-pub "$WORK/alice/identity.pub.json" > "$WORK/chain-tampered-py.json" || true
"$TSX" "$TS_CLI" verify --in "$WORK/chain-tampered.jsonl" \
  --sender-pub "$WORK/alice/identity.pub.json" > "$WORK/chain-tampered-ts.json" || true
TAMPERED="$("$VPY" -c "
import json
py = json.load(open('$WORK/chain-tampered-py.json'))
ts = json.load(open('$WORK/chain-tampered-ts.json'))
assert py['valid'] is False and ts['valid'] is False, (py, ts)
assert py['broken_at'] == ts['broken_at'] == 1, (py, ts)
print(py['broken_at'])
")"
[ -n "$TAMPERED" ] || fail "could not read tampered-chain broken_at"
echo "mixed chain: verified under both; tampered copy broken_at=$TAMPERED under both"

# --- 5. Experimental hybrid stanza: live cross-seal both directions. ---
echo "== experimental hybrid stanza (HPKE-inspired, not RFC 9180/X-Wing) =="
"$VPY" python/hybrid_demo.py > "$WORK/hybrid-demo.log" 2>&1 \
  || { cat "$WORK/hybrid-demo.log" >&2; fail "hybrid demo failed"; }
grep -q '^HYBRID DEMO OK' "$WORK/hybrid-demo.log" \
  || fail "hybrid demo did not report HYBRID DEMO OK"
echo "hybrid stanza: Python->TypeScript OK, TypeScript->Python OK"

echo "CROSS-CHECK PASS: pytest $PYTEST_PASSED passed; node:test $NODE_PASSED passed; positive vectors $PY_VEC; negative vectors $PY_NEG; cross-seal 2/2; mixed chain broken_at=$TAMPERED (both); hybrid cross-seal 2/2"
