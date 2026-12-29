#!/bin/sh
# Runs all Wicket ProVerif 2.05 models in parallel and compares the full RESULT
# output against the committed baseline (formal/proverif/expected_results.txt).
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
PIDS=""
MODELS=""
DONE=0

cleanup() {
  if [ "$DONE" -eq 0 ]; then
    for file in $MODELS; do
      if [ -f "${tmpdir}/${file}.rc" ]; then
        if [ -s "${tmpdir}/${file}.results" ]; then
          cat "${tmpdir}/${file}.results"
        elif [ -f "${tmpdir}/${file}.raw" ]; then
          cat "${tmpdir}/${file}.raw" >&2
        fi
      else
        echo "still running: ${file}" >&2
      fi
    done
  fi
  for file in $MODELS; do
    if [ -f "${tmpdir}/${file}.pid" ]; then
      ppid="$(cat "${tmpdir}/${file}.pid" 2>/dev/null || true)"
      [ -n "$ppid" ] && kill "$ppid" 2>/dev/null || true
    fi
  done
  for pid in $PIDS; do
    kill "$pid" 2>/dev/null || true
  done
  rm -rf "$tmpdir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

start_model() {
  mode="$1"      # "sym", "deep", or "hax"
  file="$2"

  MODELS="${MODELS} ${file}"
  raw="${tmpdir}/${file}.raw"
  res="${tmpdir}/${file}.results"
  rc="${tmpdir}/${file}.rc"
  pidfile="${tmpdir}/${file}.pid"

  (
    prover_pid=""
    stop_prover() {
      [ -n "$prover_pid" ] && kill "$prover_pid" 2>/dev/null || true
    }
    trap 'stop_prover; exit 143' TERM INT

    set +e
    if [ "$mode" = "hax" ]; then
      "$PROVERIF" \
        -lib formal/proverif/hax_prooflibs/primitives.pvl \
        -lib formal/proverif/hax_prooflibs/result.pvl \
        -lib formal/proverif/hax_prooflibs/cryptolib.pvl \
        -lib formal/proverif/wicket_crypto_prelude.pvl \
        -lib formal/proverif/generated/lib.pvl \
        "formal/proverif/${file}" > "$raw" 2>&1 &
    elif [ "$mode" = "deep" ]; then
      "$PROVERIF" \
        -lib formal/proverif/wicket_e2ee_lib.pvl \
        -lib formal/proverif/wicket_e2ee_deep_lib.pvl \
        "formal/proverif/${file}" > "$raw" 2>&1 &
    else
      "$PROVERIF" \
        -lib formal/proverif/wicket_e2ee_lib.pvl \
        "formal/proverif/${file}" > "$raw" 2>&1 &
    fi
    prover_pid=$!
    echo "$prover_pid" > "$pidfile"
    wait "$prover_pid"
    status=$?
    rm -f "$pidfile"
    if [ "$status" -eq 0 ]; then
      {
        echo "=== ${file} ==="
        grep '^RESULT ' "$raw"
      } > "$res" || status=$?
    fi
    echo "$status" > "$rc"
  ) &
  PIDS="${PIDS} $!"
}

start_model sym  wicket_e2ee.pv
start_model sym  wicket_e2ee_pq.pv
start_model sym  wicket_e2ee_spk.pv
start_model deep wicket_e2ee_deep.pv
start_model hax  wicket_e2ee_hax.pv

wait
PIDS=""
DONE=1

failed=0
actual="${tmpdir}/actual_results.txt"
: > "$actual"
for file in $MODELS; do
  status="$(cat "${tmpdir}/${file}.rc" 2>/dev/null || echo 1)"
  if [ "$status" != "0" ]; then
    echo "FAIL: ${file} exited with status ${status}" >&2
    cat "${tmpdir}/${file}.raw" >&2 || true
    failed=1
  else
    cat "${tmpdir}/${file}.results" >> "$actual"
  fi
done

if [ "$failed" != "0" ]; then
  exit 1
fi

if ! diff -u "$EXPECTED" "$actual"; then
  echo "FAIL: ProVerif RESULT output drifted from $EXPECTED" >&2
  exit 1
fi

cat "$actual"
total_checks="$(grep -c '^RESULT ' "$actual")"
echo "OK: all 5 ProVerif models matched $EXPECTED (${total_checks} checks)."
