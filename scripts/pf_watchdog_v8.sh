#!/usr/bin/env bash
# Restarts the ingress-gateway port-forward when it HANGS (v7 lost its runner to a >30 min hang of
# `kubectl port-forward svc/istio-ingressgateway 18444:8443`; the daemon loop only restarts a port-forward that EXITS).
# Probe: a TLS handshake to the local end of the tunnel must return a server certificate within 8 s. A hung tunnel accepts the TCP
# connection and never answers. After FAILS consecutive failures only the exact kubectl process for 18444:8443 is killed; the
# existing daemon loop (scripts/open-admin-uis.sh start_pf_daemon) starts a new one. Nothing else is touched.
#   usage: scripts/pf_watchdog_v8.sh <logfile> [interval-seconds=20] [fails=3]
set -uo pipefail
LOG="${1:?logfile}"; INTERVAL="${2:-20}"; FAILS="${3:-3}"; PORT=18444; HOST="${CRAPI_HOST:-crapi.ztlab.local}"
bad=0
while true; do
  if timeout 8 openssl s_client -connect "127.0.0.1:$PORT" -servername "$HOST" </dev/null 2>/dev/null | grep -q 'BEGIN CERTIFICATE'; then
    bad=0
  else
    bad=$((bad + 1))
    echo "$(date -u +%FT%TZ) handshake failed ($bad/$FAILS)" >> "$LOG"
    if (( bad >= FAILS )); then
      # anchored at the start: an unanchored pattern also matches the shell that runs this very command line
      pids=$(pgrep -f "^[^ ]*kubectl .*port-forward svc/istio-ingressgateway .*${PORT}:8443" || true)
      echo "$(date -u +%FT%TZ) restarting port-forward pids=[${pids//$'\n'/ }]" >> "$LOG"
      [[ -z "$pids" ]] || kill $pids 2>/dev/null
      bad=0; sleep 15
    fi
  fi
  sleep "$INTERVAL"
done
