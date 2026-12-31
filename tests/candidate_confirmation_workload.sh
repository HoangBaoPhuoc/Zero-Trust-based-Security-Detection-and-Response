#!/usr/bin/env bash
# Runs only under collect_chunked.py, which owns and terminates this process group.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
: "${RESULTS_ROUND:?}" "${RUNS_FILE:?}" "${SPLIT_FILE:?}"
start_epoch=$(date +%s)
DURATION=8400 WORKERS=8 bash tests/crapi_load_n1.sh &
n1_pid=$!
DURATION=8400 N2_ATTACKER_PCT=10 bash tests/crapi_noise_n2.sh &
n2_pid=$!
sleep 1800
kill -0 "$n1_pid" "$n2_pid"
CHUNK_DEADLINE_EPOCH=$(( start_epoch + 7200 - 180 )) \
  bash tests/crapi_campaign_phaseb.sh --families bola --groups train,holdout --repeat 2 --gap 600 &
campaign_pid=$!
# Never start an unlabelled attack after N1 has failed. The collector terminates
# this entire process group at the deadline; completed run records are retained.
# N1/N2 end on their own at DURATION (chunk - 10 min). That is the NORMAL end of a chunk: exit 0.
# Fail (rc=1) only if N1 or N2 exited non-zero (real failure).
rc=0
wait "$n1_pid" || rc=1
wait "$n2_pid" || rc=1
kill "$campaign_pid" 2>/dev/null || true
wait "$campaign_pid" 2>/dev/null || true
[[ $rc -eq 0 ]] || echo "Confirmation background (N1/N2) exited with error" >&2
exit "$rc"
