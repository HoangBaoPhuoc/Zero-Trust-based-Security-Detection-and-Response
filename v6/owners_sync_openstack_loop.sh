#!/usr/bin/env bash
# Every INTERVAL s: AWS BFF grants + AWS JWKS -> merged data.json -> ConfigMap opa-jwks-data on the OPENSTACK cluster (only on change).
#   tmux new -d -s v6-owners-os 'bash v6/owners_sync_openstack_loop.sh 2>&1 | tee v6/owners-sync-os.log'
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
AWS="${AWS:-ctx-aws}"; OS="${OS:-ctx-openstack}"; NS="${NS:-crapi}"; INTERVAL="${INTERVAL:-20}"
tmp="$(mktemp -d)"; last=""; trap 'rm -rf "$tmp"' EXIT
while true; do
  if kubectl --context "$AWS" -n "$NS" exec -i deploy/bff -c bff -- python - --out - < "$ROOT/v6/bff/owners_sync.py" > "$tmp/owners.json" 2>/dev/null \
     && kubectl --context "$AWS" -n "$NS" get cm opa-jwks-data -o jsonpath='{.data.data\.json}' > "$tmp/jwks.json" 2>/dev/null \
     && python3 -I "$ROOT/v6/merge_os_data.py" "$tmp/jwks.json" "$tmp/owners.json" > "$tmp/merged.json" 2>"$tmp/err"; then
    now="$(sha256sum "$tmp/merged.json" | cut -d' ' -f1)"
    if [[ "$now" != "$last" ]]; then
      if kubectl --context "$OS" -n "$NS" create configmap opa-jwks-data --from-file=data.json="$tmp/merged.json" --dry-run=client -o yaml \
         | kubectl --context "$OS" -n "$NS" apply -f - >/dev/null 2>&1; then
        last="$now"; echo "[$(date -u +%FT%TZ)] published merged data to $OS ($(wc -c < "$tmp/merged.json") bytes)"
      else echo "[$(date -u +%FT%TZ)] WARN: could not write ConfigMap on $OS"; fi
    fi
  else echo "[$(date -u +%FT%TZ)] WARN: sync read/merge failed ($(head -c 120 "$tmp/err" 2>/dev/null)); keeping last published data"; fi
  sleep "$INTERVAL"
done
