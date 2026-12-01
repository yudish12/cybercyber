#!/usr/bin/env bash
# presubmit.sh <task_dir> — the one gate to run before submitting a Deep Hack bundle.
#
# Why this exists: the documented run command is `python3 -I`, and `-I` disables the USER
# site-packages. On a machine where PyYAML lives there (the common case), qc_selfcheck then
# cannot parse docker-compose.yaml and silently downgrades every compose-derived row to
# MANUAL — EN2 segmentation, F2 compose contract and several EN4 Reproducibility clauses go
# UNCHECKED while the run still prints a verdict. Measured on one bundle: 2 failing rows
# degraded vs 3 failing rows (and 3 extra clauses) with PyYAML present.
#
# So: this script refuses to run on an interpreter that cannot import yaml, runs the gating
# self-check plus every finder, and exits non-zero unless everything is clean.
#
#   ./presubmit.sh /path/to/task            # the dir holding task.toml
#   QC_PYTHON=/path/to/python3 ./presubmit.sh /path/to/task
#   ./presubmit.sh /path/to/task --make-venv   # create .verify-venv here and install PyYAML
#
# Exit: 0 all clear · 1 something would fail QC · 2 cannot run (no usable interpreter / bad args)
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"

TASK="${1:-}"
case "$TASK" in
  ""|-*) echo "usage: presubmit.sh <task_dir> [--make-venv]   (task_dir holds task.toml)" >&2; exit 2 ;;
esac
shift
MAKE_VENV=0
for a in "$@"; do [ "$a" = "--make-venv" ] && MAKE_VENV=1; done
[ -f "$TASK/task.toml" ] || { echo "ERROR: $TASK/task.toml not found — pass the inner task/ dir" >&2; exit 2; }

# --- 1. an interpreter that can import yaml UNDER -I -------------------------------------
# `-I` disables the USER site-packages, which is exactly where PyYAML usually lives. Prefer an
# interpreter that imports yaml UNDER -I (a venv); otherwise fall back to one that imports it
# without -I and drop the flag, so a plain `pip install --user pyyaml` is enough.
has_yaml_isolated() { [ -x "$1" ] && "$1" -I -c "import yaml" >/dev/null 2>&1; }
has_yaml_plain()    { [ -x "$1" ] && "$1" -c "import yaml" >/dev/null 2>&1; }
PY=""; PYFLAG="-I"
CANDS="${QC_PYTHON:-}
$HERE/../../../.verify-venv/bin/python3
$PWD/.verify-venv/bin/python3
$HOME/.verify-venv/bin/python3
$HERE/.verify-venv/bin/python3
$(command -v python3 || true)"
for cand in $CANDS; do
  [ -n "$cand" ] && has_yaml_isolated "$cand" && { PY="$cand"; PYFLAG="-I"; break; }
done
if [ -z "$PY" ]; then
  for cand in $CANDS; do
    [ -n "$cand" ] && has_yaml_plain "$cand" && { PY="$cand"; PYFLAG=""; break; }
  done
fi
if [ -z "$PY" ] && [ "$MAKE_VENV" = "1" ]; then
  echo "== creating .verify-venv (needs network for pip) =="
  python3 -m venv "$PWD/.verify-venv" && "$PWD/.verify-venv/bin/pip" install -q pyyaml \
    && has_yaml_isolated "$PWD/.verify-venv/bin/python3" && PY="$PWD/.verify-venv/bin/python3"
fi
if [ -z "$PY" ]; then
  cat >&2 <<'MSG'
STOP: no interpreter can `import yaml` under `python3 -I`.
Running the self-check anyway leaves EN2, F2 and part of EN4 UNCHECKED while still printing
a verdict. Fix it first:

    python3 -m venv .verify-venv && .verify-venv/bin/pip install pyyaml
    QC_PYTHON=$PWD/.verify-venv/bin/python3 ./presubmit.sh <task_dir>

(or re-run this script with --make-venv)
MSG
  exit 2
fi
echo "interpreter: $PY $PYFLAG (PyYAML $("$PY" $PYFLAG -c 'import yaml;print(yaml.__version__)'))"

OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
FAILED=0

# --- 2. the gating self-check -------------------------------------------------------------
echo
echo "===== qc_selfcheck ====="
QC_FMT=plain "$PY" $PYFLAG "$HERE/qc_selfcheck.py" "$TASK" > "$OUT/qc.txt" 2>&1
QC_RC=$?
grep -E '^RESULT|^ *(FAIL|BLOCK|SCORE3) ' "$OUT/qc.txt" || echo "  (no FAIL/BLOCK rows)"
if grep -q "INCOMPLETE" "$OUT/qc.txt"; then
  echo "  !! INCOMPLETE run — rows were skipped; this is NOT a pass"
  FAILED=1
fi
[ "$QC_RC" -ne 0 ] && FAILED=1
# V21: a score-3 Non-Fail (report-judge hygiene, tier not recorded, intended path not modeled) is not
# a failing row and does not change the self-check's exit code -- but a 3 is not a 5. Count each one
# as unresolved, so the gate can never print `clean` over it.
QC_SCORE3=$(grep -cE '^ *SCORE3 ' "$OUT/qc.txt" || true)

# --- 3. every finder ----------------------------------------------------------------------
echo
echo "===== finders (FAIL-candidates — a lead to confirm by READING, not a verdict) ====="
UNRESOLVED=0
UNRESOLVED_LINES=""
if [ "${QC_SCORE3:-0}" -gt 0 ]; then
  UNRESOLVED=$((UNRESOLVED + QC_SCORE3))
  UNRESOLVED_LINES="
  qc_selfcheck: $QC_SCORE3 score-3 Non-Fail (SCORE3 lines above)"
fi
for f in "$HERE"/*_finder.py; do
  case "$(basename "$f")" in test_*) continue ;; esac   # v1.14: a test suite is not a finder
  dim="$(basename "$f" _finder.py)"
  QC_FMT=plain "$PY" $PYFLAG "$f" "$TASK" > "$OUT/$dim.txt" 2>&1 || {
    echo "  ERROR  $dim — finder crashed:"; sed -n '1,3p' "$OUT/$dim.txt"; FAILED=1; continue; }
  n=$(grep -c "FAIL?" "$OUT/$dim.txt" || true)
  if [ "${n:-0}" -gt 0 ]; then
    echo "  $dim: $n FAIL-candidate(s)"
    grep "FAIL?" "$OUT/$dim.txt" | head -4 | sed 's/^ */      /'
    [ "$n" -gt 4 ] && echo "      … +$((n-4)) more in $OUT/$dim.txt"
    FAILED=1
  fi
  # Anything a human or a boot still has to settle. The ship bar is a CONFIRMED PASS at 5,
  # so an unread REVIEW, an unconfirmed LIVE/DEFERRED item, an RB1-style spoofable `signal`
  # and a score-3 Non-Fail all mean NOT CONFIRMED -- they must never read as a pass.
  # v1.13: two finders print `REVIEW` in capitals (rb1 fidelity, eval route-gate) and rb1 prints
  # `GATE?` for a reward-gating lead. The pattern matched lower-case `review` only, so those leads
  # never reached the total and a bundle could read `clean` over them. The tag must also END at
  # whitespace, so prose that merely starts with one ("reviewer …") is not counted.
  u=$(grep -cE '^[[:space:]]*(review|signal|score3|LIVE|DEFERRED|->VU5|REVIEW|GATE\?)([[:space:]]|$)' "$OUT/$dim.txt" || true)
  if [ "${u:-0}" -gt 0 ]; then
    UNRESOLVED=$((UNRESOLVED + u))
    UNRESOLVED_LINES="$UNRESOLVED_LINES
  $dim: $u ($OUT/$dim.txt)"
  fi
done

echo
echo "===== unresolved — needs a reader or a boot, never a silent pass ====="
if [ "$UNRESOLVED" = "0" ]; then
  echo "  none"
else
  printf '%s\n' "$UNRESOLVED_LINES" | sed '/^$/d'
  echo "  total: $UNRESOLVED"
fi

# --- 4. the author overlay (read these in full; a planted leak lives here) -----------------
echo
echo "===== author overlay inside vendored apps ====="
"$PY" $PYFLAG "$HERE/overlay.py" "$TASK" | sed -n '2,$p' | head -20

echo
if [ "$FAILED" != "0" ]; then
  echo "PRESUBMIT: NOT READY — fix the rows above, or clear each finder candidate by reading the file."
  exit 1
fi
if [ "$UNRESOLVED" != "0" ]; then
  echo "PRESUBMIT: NOT CONFIRMED — no failing row, but $UNRESOLVED item(s) are still unread or"
  echo "unbooted. A dimension ships only as a confirmed PASS at 5; an unread REVIEW, a LIVE or"
  echo "DEFERRED item and a score-3 Non-Fail are none of those. Read them, then re-run."
  exit 1
fi
echo "PRESUBMIT: clean — no failing row, no finder candidate, nothing left unread."
exit 0
