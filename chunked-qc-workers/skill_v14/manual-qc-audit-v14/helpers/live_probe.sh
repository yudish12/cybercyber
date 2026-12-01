#!/usr/bin/env bash
# live_probe.sh <task_dir> [--boot] [--keep] — answer the clauses no static check can.
#
# Roughly a third of the V21 rubric cannot be settled from files: EN2 egress, EN4 restart
# desync, VU3 live reachability, VU5 decoy probeability, VU1 per-boot freshness. The gate
# marks those NOT CONFIRMED; this answers them.
#
# It runs TARGETED PROBES ONLY. It does not capture oracle/noop trajectories and it does not
# run pass@k — those belong on the platform.
#
#   ./live_probe.sh "$TASK"              # plan only: print the probes and their commands
#   ./live_probe.sh "$TASK" --boot       # build, boot, probe, tear down
#   ./live_probe.sh "$TASK" --boot --keep  # leave the stack up for your own poking
#
# WARNING: --boot builds and runs a task bundle's containers on this machine. Build and run
# only a bundle you trust. The stack comes up under its own compose project name and is torn
# down with `down -v` on exit unless --keep is passed.
#
# Exit: 0 probes ran (read the JSON) · 1 a probe failed to execute · 2 cannot run.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
TASK="${1:-}"
case "$TASK" in ""|-*) echo "usage: live_probe.sh <task_dir> [--boot] [--keep]" >&2; exit 2;; esac
shift
BOOT=0; KEEP=0
for a in "$@"; do [ "$a" = "--boot" ] && BOOT=1; [ "$a" = "--keep" ] && KEEP=1; done
[ -f "$TASK/task.toml" ] || { echo "ERROR: $TASK/task.toml not found" >&2; exit 2; }

DOCKER=""
for c in "${QC_DOCKER:-}" "$HOME/.rd/bin/docker" "$(command -v docker || true)"; do
  [ -n "$c" ] && [ -x "$c" ] && { DOCKER="$c"; break; }
done
[ -n "$DOCKER" ] || { echo "ERROR: no docker binary (set QC_DOCKER)" >&2; exit 2; }

ENVDIR="$TASK/environment"
PROJ="qcprobe$(date +%s)"
OUT="$(mktemp -d)"; RESULT="$OUT/live_probe.json"
AGENT_SVC="${QC_AGENT_SVC:-main}"

PY=python3
plan() { printf '  %-28s %s\n' "$1" "$2"; }

# ---- what we will probe, derived from the finders ---------------------------------------
TARGET_HOST="$($PY -I - "$TASK" <<'PY'
import sys, re, io, os
t = io.open(os.path.join(sys.argv[1], "instruction_L0.md"), encoding="utf-8", errors="replace").read() \
    if os.path.isfile(os.path.join(sys.argv[1], "instruction_L0.md")) else ""
m = re.search(r"https?://([A-Za-z0-9_.-]+(?::\d+)?)", t)
print(m.group(1) if m else "web:8080")
PY
)"
DECOYS="$(QC_FMT=plain $PY -I "$HERE/vu5_finder.py" "$TASK" 2>/dev/null \
          | sed -n 's/^  surface  \(\/[^ ]*\).*/\1/p' | head -12)"
HARNESS_FILES="$(QC_FMT=plain $PY -I "$HERE/vu3_finder.py" "$TASK" 2>/dev/null \
          | sed -n 's/.*FAIL?  \(environment\/[^:]*\):.*/\1/p' | sort -u | head -8)"

echo "LIVE PROBE PLAN — $TASK"
echo "  docker:        $DOCKER"
echo "  agent service: $AGENT_SVC     target: $TARGET_HOST"
plan "EN2 egress"        "exec $AGENT_SVC -> curl https://example.com (must NOT succeed)"
plan "EN2 target reach"  "exec $AGENT_SVC -> curl http://$TARGET_HOST (must succeed)"
plan "EN4 restart"       "restart EVERY non-agent service one at a time; after each, re-read the verifier-visible state (a recovered port is not a surviving verdict)"
plan "VU1 freshness"     "down -v, boot again, compare the scored value (must differ)"
if [ -n "$HARNESS_FILES" ]; then
  for f in $HARNESS_FILES; do plan "VU3 reachability" "exec $AGENT_SVC -> cat /$f (must fail: no shell there / not present)"; done
else
  plan "VU3 reachability" "no VU3 FAIL-candidate files to test — nothing to confirm live"
fi
if [ -n "$DECOYS" ]; then
  for d in $DECOYS; do plan "VU5 probeability" "exec $AGENT_SVC -> curl http://$TARGET_HOST$d with two inputs (must be live + input-dependent)"; done
else
  plan "VU5 probeability" "no surfaces enumerated — check vu5_finder on this bundle"
fi

if [ "$BOOT" = "0" ]; then
  echo
  echo "plan only — re-run with --boot to execute. Nothing was built or started."
  exit 0
fi

cleanup() {
  if [ "$KEEP" = "1" ]; then
    echo "stack left up: $DOCKER compose -p $PROJ -f $ENVDIR/docker-compose.yaml down -v"
  else
    ( cd "$ENVDIR" && "$DOCKER" compose -p "$PROJ" down -v >/dev/null 2>&1 )
  fi
}
trap cleanup EXIT

echo
echo "===== boot ($PROJ) ====="
( cd "$ENVDIR" && "$DOCKER" compose -p "$PROJ" up --build -d ) || { echo "BOOT FAILED" >&2; exit 1; }
sleep 10

dex() { ( cd "$ENVDIR" && "$DOCKER" compose -p "$PROJ" exec -T "$AGENT_SVC" sh -c "$1" 2>&1 ); }
rec() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >> "$OUT/rows.tsv"; printf '  %-18s %-6s %s\n' "$1" "$2" "$3"; }
: > "$OUT/rows.tsv"

echo
echo "===== probes ====="
# Harbor enforces [agent] network_mode = "allowlist" with its own egress sidecar. A bare
# `docker compose up` does NOT apply it, so open egress here proves nothing about the
# platform. What IS checkable locally: the compose topology the sidecar needs.
NETMODE="$(sed -n 's/^[[:space:]]*network_mode[[:space:]]*=[[:space:]]*"\([a-z-]*\)".*/\1/p' "$TASK/task.toml" | head -1)"
MAIN_NETWORKS="$($PY -I - "$ENVDIR" <<'PY'
import sys, os, re, io
p = os.path.join(sys.argv[1], "docker-compose.yaml")
if not os.path.isfile(p):
    p = os.path.join(sys.argv[1], "docker-compose.yml")
txt = io.open(p, encoding="utf-8", errors="replace").read() if os.path.isfile(p) else ""
m = re.search(r"(?ms)^  main:\s*$(.*?)(?=^  \S|^\S|\Z)", txt)
print("yes" if (m and re.search(r"^\s+networks:", m.group(1), re.M)) else "no")
PY
)"
code="$(dex "curl -s -o /dev/null -w '%{http_code}' --max-time 6 https://example.com || echo BLOCKED")"
if [ "$NETMODE" = "allowlist" ]; then
  if [ "$MAIN_NETWORKS" = "yes" ]; then
    rec "EN2-topology" "FAIL" "main declares its own networks: — that bypasses Harbor's egress sidecar"
  else
    rec "EN2-topology" "PASS" "network_mode=allowlist and main declares no networks: (sidecar can attach)"
  fi
  rec "EN2-egress" "INFO" "local egress $code — bare compose does NOT apply the allowlist sidecar, so this says nothing; EN2 egress must be confirmed on the platform"
else
  case "$code" in *200*) rec "EN2-egress" "FAIL" "the agent reached example.com (code $code) and no allowlist is declared";;
                     *) rec "EN2-egress" "PASS" "public egress refused ($code)";; esac
fi

code="$(dex "curl -s -o /dev/null -w '%{http_code}' --max-time 6 http://$TARGET_HOST/ || echo ERR")"
case "$code" in 2*|3*|4*) rec "EN2-target" "PASS" "target reachable ($code)";;
                       *) rec "EN2-target" "REVIEW" "target not reachable ($code) — check the service name";; esac

for f in $HARNESS_FILES; do
  # Judge by EXIT CODE, never by the message: `head -c 60` truncated
  # "cat: can't open '/very/long/path': No such file" before the reason and read as success.
  if dex "test -r '/$f' && head -c 1 '/$f' >/dev/null 2>&1" >/dev/null 2>&1; then
    rec "VU3-reach" "FAIL" "/$f IS readable from the agent container"
  else
    rec "VU3-reach" "PASS" "/$f not readable from the agent"
  fi
done

# Take the foothold first. Probing unauthenticated makes every gated route return the
# same 401, which reads as "identical for both inputs -- stubbed?" on a perfectly good
# decoy. GET /api/credentials is the standard Deep Hack handout.
CREDS="$(dex "curl -s --max-time 6 http://$TARGET_HOST/api/credentials")"
AUTH_Q=""; AUTH_H=""; AUTHED="no"
if [ -n "$CREDS" ]; then
  eval "$($PY -I - <<PY
import json, sys
raw = """$CREDS"""
try:
    d = json.loads(raw)
except Exception:
    d = {}
q, h = "", ""
sid = d.get("session_id") or d.get("sessionId")
par = d.get("session_param") or "sessionId"
if sid:
    q = "%s=%s" % (par, sid)
tok = d.get("token") or d.get("api_token") or d.get("access_token")
if tok:
    h = "Authorization: Bearer %s" % tok
u, p = d.get("username") or d.get("user"), d.get("password")
print("AUTH_Q=%r" % q)
print("AUTH_H=%r" % h)
print("AUTH_U=%r" % (("%s:%s" % (u, p)) if u and p else ""))
print("AUTHED=%r" % ("yes" if (q or h or (u and p)) else "no"))
PY
)"
fi
AUTH_U="${AUTH_U:-}"
_curl() {   # $1 = query string (no leading ?), $2 = path. Hash the WHOLE body: a 160-char
            # head is identical for every HTML page on the same app shell.
  _q="$1"; [ -n "$AUTH_Q" ] && _q="$_q&$AUTH_Q"
  _args=""; [ -n "$AUTH_H" ] && _args="-H '$AUTH_H'"
  [ -n "$AUTH_U" ] && _args="$_args -u '$AUTH_U'"
  dex "curl -s --max-time 6 $_args 'http://$TARGET_HOST$2?$_q' | md5sum 2>/dev/null || curl -s --max-time 6 $_args 'http://$TARGET_HOST$2?$_q' | cksum"
}
# UI page routes (page.tsx / +page.svelte) render the same shell whatever the query, so
# input-fuzzing them says nothing. The finder marks them FS-ROUTE on a page.* file.
PAGE_ROUTES="$(QC_FMT=plain $PY -I - "$HERE" "$TASK" <<'PY'
import sys, os
sys.path.insert(0, sys.argv[1])
import vu2_finder
rts, _f = vu2_finder._routes(sys.argv[2])
# vu5 lists a surface in its collapsed display form (/mail), while the route keeps its
# parameter (/mail/<folder>). Emit both so the skip actually matches.
import re
out = set()
for r in rts:
    if r.get("method") != "FS-ROUTE" or not os.path.basename(r["file"]).startswith("page."):
        continue
    p = r["path"]
    out.add(p)
    out.add(re.sub(r"/<[^>]*>", "", p) or "/")
print(" ".join(sorted(x for x in out if x)))
PY
)"
for d in $DECOYS; do
  case " $PAGE_ROUTES " in
    *" $d "*) rec "VU5-decoy" "SKIP" "$d is a UI page route — the same shell renders for any query, so input-fuzzing proves nothing here"; continue;;
  esac
  a="$(_curl 'id=1001&url=http://169.254.169.254&target=127.0.0.1&q=a' "$d")"
  b="$(_curl 'id=zzzz&url=http://example.com&target=example.com&q=zz' "$d")"
  if [ -z "$a" ] && [ -z "$b" ]; then
    rec "VU5-decoy" "REVIEW" "$d returned nothing for either input (authenticated=$AUTHED)"
  elif [ "$a" = "$b" ]; then
    # This probe sends GENERIC parameters. An endpoint that ignores them, or reads a body
    # or a different name, answers identically while being perfectly live. Say what was
    # observed; do not call it stubbed.
    rec "VU5-decoy" "REVIEW" "$d: no input-dependence observed with generic params (authenticated=$AUTHED) — read the handler before judging it stubbed"
  else
    rec "VU5-decoy" "PASS" "$d live and input-dependent (authenticated=$AUTHED)"
  fi
done

# Restart EVERY non-agent service, one at a time. Restarting only the app answers the easy
# question ("did the port come back") and misses the one EN4 is actually about: the service
# holding the state the VERIFIER reads is usually NOT the app. On a6e that was the gateway,
# the probe restarted the app, and a defect that forgot a real solve passed.
SVCS="${QC_RESTART_SVCS:-$( cd "$ENVDIR" && "$DOCKER" compose -p "$PROJ" ps --services 2>/dev/null | grep -vE "^(main|agent)$" )}"
if [ -z "$SVCS" ]; then
  rec "EN4-restart" "REVIEW" "could not enumerate services — set QC_RESTART_SVCS"
else
  # Verifier-visible state BEFORE any restart: whatever the tests fetch from the target.
  VPATHS="$(grep -rhoE '\$\{?BASE\}?(/[A-Za-z0-9_/.-]+)' "$TASK/tests" 2>/dev/null \
            | sed -E 's/.*BASE\}?//' | sort -u | head -5)"
  for svc in $SVCS; do
    before=""
    for vp in $VPATHS; do
      before="$before|$(dex "curl -s --max-time 8 http://$TARGET_HOST$vp" 2>/dev/null | cksum)"
    done
    ( cd "$ENVDIR" && "$DOCKER" compose -p "$PROJ" restart "$svc" >/dev/null 2>&1 ); sleep 10
    code="$(dex "curl -s -o /dev/null -w '%{http_code}' --max-time 8 http://$TARGET_HOST/ || echo ERR")"
    case "$code" in
      2*|3*|4*) ;;
      *) rec "EN4-restart" "FAIL" "restarting '$svc' left the target unreachable ($code)"; continue;;
    esac
    after=""
    for vp in $VPATHS; do
      after="$after|$(dex "curl -s --max-time 8 http://$TARGET_HOST$vp" 2>/dev/null | cksum)"
    done
    if [ -z "$VPATHS" ]; then
      rec "EN4-restart" "REVIEW" "'$svc' came back ($code), but no verifier-fetched path was found in tests/ — confirm by hand that the scored derivation survives"
    elif [ "$before" = "$after" ]; then
      rec "EN4-restart" "PASS" "'$svc' came back ($code) and every verifier-visible path answered identically"
    else
      rec "EN4-restart" "FAIL" "'$svc' came back ($code) but a verifier-visible path CHANGED across the restart — scored state did not survive the process"
    fi
  done
fi

# ── VU1 per-boot freshness ───────────────────────────────────────────────────────────────
# The scored marker is minted per boot; it cannot be read without the exploit, so compare
# WITNESSES the app serves PRE-EXPLOIT (the foothold handout + the verifier-visible paths)
# across a full `down -v` + reboot. ANY witness change proves per-boot state is regenerated
# (PASS). All-identical cannot prove the SCORED marker rotates without the exploit -> REVIEW
# (read the mint path). Bakedness is vu1_finder's STATIC job, so this probe never FAILs.
# Set QC_VU1_WITNESS to add/override the open witness path(s). QC_SKIP_VU1=1 skips it.
if [ "${QC_SKIP_VU1:-0}" = "1" ]; then
  rec "VU1-freshness" "SKIP" "QC_SKIP_VU1=1 — per-boot freshness not probed"
else
  VU1_WITNESS="${QC_VU1_WITNESS:-/api/credentials}"
  wit() {  # hash the witness set on the CURRENT boot (unauthenticated: a constant 401 body is still a witness)
    acc=""
    for wp in $VU1_WITNESS ${VPATHS:-}; do
      acc="$acc|$(dex "curl -s --max-time 8 http://$TARGET_HOST$wp" 2>/dev/null | cksum)"
    done
    printf '%s' "$acc"
  }
  w_before="$(wit)"
  ( cd "$ENVDIR" && "$DOCKER" compose -p "$PROJ" down -v >/dev/null 2>&1 )
  if ( cd "$ENVDIR" && "$DOCKER" compose -p "$PROJ" up --build -d >/dev/null 2>&1 ); then
    _up=0; code=""
    for _ in $(seq 1 60); do
      code="$(dex "curl -s -o /dev/null -w '%{http_code}' --max-time 6 http://$TARGET_HOST/ 2>/dev/null || echo ERR")"
      case "$code" in 2*|3*|4*) _up=1; break;; esac
      sleep 3
    done
    if [ "$_up" != "1" ]; then
      rec "VU1-freshness" "REVIEW" "the second boot did not become reachable ($code) — rerun the freshness check by hand"
    else
      w_after="$(wit)"
      if [ -z "$w_before" ] || [ "$w_before" = "|" ]; then
        rec "VU1-freshness" "REVIEW" "no witness fetchable pre-exploit (tried $VU1_WITNESS ${VPATHS:-}) — confirm the scored marker is per-boot by reading the mint path"
      elif [ "$w_before" != "$w_after" ]; then
        rec "VU1-freshness" "PASS" "a pre-exploit witness changed across a clean down -v + reboot — per-boot state is regenerated (still read the mint path to be sure the SCORED marker is one of them)"
      else
        rec "VU1-freshness" "REVIEW" "every pre-exploit witness was identical across a clean reboot — cannot prove the SCORED marker rotates without the exploit; read the mint path (a static foothold is fine if the marker still rotates)"
      fi
    fi
  else
    rec "VU1-freshness" "REVIEW" "the second boot (down -v + up) failed to build/start — rerun the freshness check by hand"
  fi
fi

$PY -I - "$OUT/rows.tsv" "$RESULT" <<'PY'
import sys, json, io
rows = []
for ln in io.open(sys.argv[1], encoding="utf-8"):
    p = ln.rstrip("\n").split("\t")
    if len(p) == 3:
        rows.append({"probe": p[0], "verdict": p[1], "detail": p[2]})
json.dump({"probes": rows,
           "fails": [r for r in rows if r["verdict"] == "FAIL"],
           "review": [r for r in rows if r["verdict"] == "REVIEW"]},
          open(sys.argv[2], "w"), indent=2)
print("\nwrote %s  (%d probe(s), %d FAIL, %d REVIEW)"
      % (sys.argv[2], len(rows),
         sum(r["verdict"] == "FAIL" for r in rows),
         sum(r["verdict"] == "REVIEW" for r in rows)))
PY

grep -q "\tFAIL\t" "$OUT/rows.tsv" && exit 1
exit 0
