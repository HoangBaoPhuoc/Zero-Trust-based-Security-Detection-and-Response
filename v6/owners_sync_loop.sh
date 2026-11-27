#!/usr/bin/env bash
# Every INTERVAL seconds: read the BFF's grants from Redis (inside the bff pod) and publish them as the ConfigMap the PDP watches.
# Writes only when the content changed. Meant to run inside tmux:  tmux new -d -s v6-owners 'bash v6/owners_sync_loop.sh'
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CTX="${CTX:-ctx-aws}"; NS="${NS:-crapi}"; INTERVAL="${INTERVAL:-20}"
KC=(kubectl --context "$CTX" -n "$NS")
tmp="$(mktemp)"; last=""
trap 'rm -f "$tmp"' EXIT
while true; do
  if "${KC[@]}" exec -i deploy/bff -c bff -- python - --out - < "$ROOT/v6/bff/owners_sync.py" > "$tmp" 2>/dev/null \
     && python3 -I -c "import json,sys; d=json.load(open('$tmp')); assert isinstance(d.get('zta_owners'),dict)" 2>/dev/null; then
    now="$(sha256sum "$tmp" | cut -d' ' -f1)"
    if [[ "$now" != "$last" ]]; then
      if "${KC[@]}" create configmap opa-owners-data --from-file=data.json="$tmp" --dry-run=client -o yaml | "${KC[@]}" apply -f - >/dev/null 2>&1; then
        last="$now"; echo "[$(date -u +%FT%TZ)] published owners ($(wc -c < "$tmp") bytes)"
      else
        echo "[$(date -u +%FT%TZ)] WARN: could not write ConfigMap"
      fi
    fi
  else
    echo "[$(date -u +%FT%TZ)] WARN: sync read failed; keeping last published data"
  fi
  sleep "$INTERVAL"
done
