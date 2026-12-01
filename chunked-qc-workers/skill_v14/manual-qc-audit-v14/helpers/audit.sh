#!/usr/bin/env bash
# audit.sh <task.zip | task.tar.gz | task_dir> [--boot] [--out DIR]
#
# ONE command for a whole audit: extracts the bundle if it is an archive, runs the gating
# self-check and every finder once (in parallel), keeps every output, and writes one report with
# a row per rubric dimension plus the reader packets. See audit.py for the details.
#
#   ./audit.sh task.tar.gz                    # gate + report + reader passes
#   ./audit.sh task.tar.gz --boot             # ... and the live probes (a bundle you trust)
#   ./audit.sh --verdicts OUT reply1.json …   # fold the readers' replies into the final table
#
# Exit: 0 clean · 1 NOT READY or NOT CONFIRMED · 2 cannot run
HERE="$(cd "$(dirname "$0")" && pwd)"
exec python3 -B "$HERE/audit.py" "$@"
