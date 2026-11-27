#!/usr/bin/env bash
# Puts every logging setting touched by scripts/logging_v8_apply.sh back to its ORIGINAL value (recorded 19/11 before any change).
#   bash scripts/logging_v8_revert.sh          # preview only (read-only)
#   bash scripts/logging_v8_revert.sh --yes    # reverts
# Original values: promtail namespaces `crapi|identity|plg-stack`; Keycloak env var absent; Postgres log_statement=none, log_connections=off,
# log_disconnections=off, log_line_prefix='%m [%p] '; MongoDB profile 0, slowms 100.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
YES=""; [[ "${1:-}" == "--yes" ]] && YES=1
AWS=ctx-aws; OS=ctx-openstack
K="kubectl --request-timeout=30s"
if [[ -z "$YES" ]]; then
  echo "PREVIEW (nothing changed): would restore promtail namespaces to crapi|identity|plg-stack on both clusters, remove the Keycloak env var,"
  echo "RESET the four Postgres log settings on postgresdb-0 and keycloak-db, and set MongoDB profile 0 / slowms 100. Re-run with --yes."; exit 0
fi
for c in $AWS $OS; do
  $K --context $c -n plg-stack get cm promtail-config -o json > /tmp/promtail-$c.json || exit 1
  python3 -I - "$c" <<'PY' || exit 1
import json, re, sys
c = sys.argv[1]
txt = json.load(open(f'/tmp/promtail-{c}.json'))['data']['promtail-config.yml']
new, n = re.subn(r'regex: crapi\|identity\|plg-stack[^\n]*', 'regex: crapi|identity|plg-stack', txt)
assert n == 1, f'expected exactly one namespace regex, found {n}'
json.dump({'data': {'promtail-config.yml': new}}, open(f'/tmp/promtail-patch-{c}.json', 'w'))
PY
  $K --context $c -n plg-stack patch cm promtail-config --type merge --patch-file /tmp/promtail-patch-$c.json
  $K --context $c -n plg-stack rollout restart ds/promtail
  $K --context $c -n plg-stack rollout status ds/promtail --timeout=150s
done
$K --context $OS -n identity set env deploy/keycloak KC_SPI_EVENTS_LISTENER_JBOSS_LOGGING_SUCCESS_LEVEL-
$K --context $OS -n identity rollout status deploy/keycloak --timeout=200s
RESET="-c 'ALTER SYSTEM RESET log_statement' -c 'ALTER SYSTEM RESET log_connections' -c 'ALTER SYSTEM RESET log_disconnections' -c 'ALTER SYSTEM RESET log_line_prefix' -c 'SELECT pg_reload_conf()'"
$K --context $OS -n crapi exec postgresdb-0 -- sh -c "psql -U \"\$POSTGRES_USER\" -d postgres -At $RESET"
$K --context $OS -n identity exec deploy/keycloak-db -- sh -c "psql -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -At $RESET"
$K --context $AWS -n crapi exec mongodb-0 -- sh -c 'mongo --quiet -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --eval "printjson(db.adminCommand({profile:0, slowms:100}))"'
echo "reverted. Check with: bash scripts/logging_v8_apply.sh   (preview shows the current state)"
