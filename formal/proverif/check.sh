#!/bin/sh
# Runs all Wicket ProVerif 2.05 models and compares the full RESULT output
# against the committed baseline (formal/proverif/expected_results.txt).
# Fails closed if any query is added, removed, weakened, returns the wrong
# verdict, or cannot be proved.
set -eu

PROVERIF="${PROVERIF:-$(command -v proverif || echo "$HOME/.opam/default/bin/proverif")}"
if [ ! -x "$PROVERIF" ]; then
  echo "error: proverif binary not found (set PROVERIF or install ProVerif 2.05 via opam)" >&2
  exit 1
fi

EXPECTED="formal/proverif/expected_results.txt"
if [ ! -f "$EXPECTED" ]; then
  echo "error: expected results file not found: $EXPECTED" >&2
  exit 1
fi

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

actual="${tmpdir}/actual_results.txt"
: > "$actual"

check_model() {
  mode="$1"      # "sym", "deep", or "hax"
  file="$2"
  out="${tmpdir}/${file}.raw"

  if [ "$mode" = "hax" ]; then
    "$PROVERIF" \
      -lib formal/proverif/hax_prooflibs/primitives.pvl \
      -lib formal/proverif/hax_prooflibs/result.pvl \
      -lib formal/proverif/hax_prooflibs/cryptolib.pvl \
      -lib formal/proverif/wicket_crypto_prelude.pvl \
      -lib formal/proverif/generated/lib.pvl \
      "formal/proverif/${file}" > "$out" || { cat "$out" >&2; exit 1; }
  elif [ "$mode" = "deep" ]; then
    "$PROVERIF" \
      -lib formal/proverif/wicket_e2ee_lib.pvl \
      -lib formal/proverif/wicket_e2ee_deep_lib.pvl \
      "formal/proverif/${file}" > "$out" || { cat "$out" >&2; exit 1; }
  else
    "$PROVERIF" \
      -lib formal/proverif/wicket_e2ee_lib.pvl \
      "formal/proverif/${file}" > "$out" || { cat "$out" >&2; exit 1; }
  fi

  {
    echo "=== ${file} ==="
    grep '^RESULT ' "$out"
  } >> "$actual"
}

check_model sym  wicket_e2ee.pv
check_model sym  wicket_e2ee_pq.pv
check_model sym  wicket_e2ee_spk.pv
check_model deep wicket_e2ee_deep.pv
check_model hax  wicket_e2ee_hax.pv

if ! diff -u "$EXPECTED" "$actual"; then
  echo "FAIL: ProVerif RESULT output drifted from $EXPECTED" >&2
  exit 1
fi

cat "$actual"
total_checks="$(grep -c '^RESULT ' "$actual")"
echo "OK: all 5 ProVerif models matched $EXPECTED (${total_checks} checks)."
