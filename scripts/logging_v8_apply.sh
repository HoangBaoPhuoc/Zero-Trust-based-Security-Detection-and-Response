#!/usr/bin/env bash
# Turns on the extra log sources for the v8 dataset on the EXISTING components. No workload is installed. Run it yourself:
#   bash scripts/logging_v8_apply.sh          # preview only: prints the current state and what would change (read-only)
#   bash scripts/logging_v8_apply.sh --yes    # applies it
# Undo everything with scripts/logging_v8_revert.sh. Original values: v8/backup-logcoverage-20261119/.
# What it changes (all idempotent):
#   1. promtail (both clusters): also ship namespaces spire, istio-system, identity-directory (OpenLDAP), gatekeeper-system.
#      -> restarts promtail (positions are on a hostPath: no log is lost or re-read)
#   2. Keycloak (ctx-openstack): KC_SPI_EVENTS_LISTENER_JBOSS_LOGGING_SUCCESS_LEVEL=info  -> restarts Keycloak (~1 min, sessions dropped)
#   3. Postgres crAPI (postgresdb-0) and Keycloak DB: log_statement=all, log_connections/log_disconnections=on (reload, no restart)
#   4. MongoDB (ctx-aws mongodb-0): profile 0 + slowms 0, i.e. every operation is logged (no restart)
# Statement logs contain real values; the dataset exporter masks sensitive ones (tests/campaign_chunks_v8.py PgRedactor), Loki itself keeps raw lines.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
YES=""; [[ "${1:-}" == "--yes" ]] && YES=1
AWS=ctx-aws; OS=ctx-openstack
TARGET='crapi|identity|plg-stack|spire|istio-system|identity-directory|gatekeeper-system'
K="kubectl --request-timeout=30s"
psql_set() {  # <context> <namespace> <exec target> <db expr>
  $K --context "$1" -n "$2" exec "$3" -- sh -c "psql -U \"\$POSTGRES_USER\" -d $4 -At \
    -c \"ALTER SYSTEM SET log_statement='all'\" -c \"ALTER SYSTEM SET log_connections=on\" -c \"ALTER SYSTEM SET log_disconnections=on\" \
    -c \"ALTER SYSTEM SET log_line_prefix='%m [%p] %u@%d %a '\" -c 'SELECT pg_reload_conf()'"
}
show_state() {
  for c in $AWS $OS; do
    printf "promtail namespaces %-14s: " "$c"
    $K --context $c -n plg-stack get cm promtail-config -o json | python3 -I -c "import sys,json,re; print(re.findall(r'regex: (crapi\|[^\n]*)', json.load(sys.stdin)['data']['promtail-config.yml']))"
  done
  printf "Keycloak success-level env      : [%s]\n" "$($K --context $OS -n identity get deploy keycloak -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="KC_SPI_EVENTS_LISTENER_JBOSS_LOGGING_SUCCESS_LEVEL")].value}')"
  printf "postgres crAPI log_statement    : %s\n" "$($K --context $OS -n crapi exec postgresdb-0 -- sh -c "psql -U \"\$POSTGRES_USER\" -d postgres -Atc 'show log_statement'")"
  printf "postgres keycloak-db            : %s\n" "$($K --context $OS -n identity exec deploy/keycloak-db -- sh -c "psql -U \"\$POSTGRES_USER\" -d \"\$POSTGRES_DB\" -Atc 'show log_statement'")"
  printf "mongodb profile                 : %s\n" "$($K --context $AWS -n crapi exec mongodb-0 -- sh -c 'mongo --quiet -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --eval "printjson(db.adminCommand({profile:-1}))"' | head -1)"
}
echo "== current state"; show_state
if [[ -z "$YES" ]]; then
  echo; echo "== PREVIEW (nothing changed). Would set: promtail namespaces -> $TARGET ; Keycloak success-level=info ; both Postgres log_statement=all ; mongodb slowms=0"
  echo "   Re-run with --yes to apply."; exit 0
fi
echo; echo "== 1/4 promtail"
for c in $AWS $OS; do
  $K --context $c -n plg-stack get cm promtail-config -o json > /tmp/promtail-$c.json || exit 1
  python3 -I - "$c" "$TARGET" <<'PY' || exit 1
import json, re, sys
c, target = sys.argv[1], sys.argv[2]
cm = json.load(open(f'/tmp/promtail-{c}.json'))
txt = cm['data']['promtail-config.yml']
new, n = re.subn(r'regex: crapi\|identity\|plg-stack[^\n]*', 'regex: ' + target, txt)
assert n == 1, f'expected exactly one namespace regex, found {n}'
json.dump({'data': {'promtail-config.yml': new}}, open(f'/tmp/promtail-patch-{c}.json', 'w'))
PY
  $K --context $c -n plg-stack patch cm promtail-config --type merge --patch-file /tmp/promtail-patch-$c.json
  $K --context $c -n plg-stack rollout restart ds/promtail
  $K --context $c -n plg-stack rollout status ds/promtail --timeout=150s
done
echo "== 2/4 keycloak"
$K --context $OS -n identity set env deploy/keycloak KC_SPI_EVENTS_LISTENER_JBOSS_LOGGING_SUCCESS_LEVEL=info
$K --context $OS -n identity rollout status deploy/keycloak --timeout=200s
echo "== 3/4 postgres"
psql_set $OS crapi postgresdb-0 postgres
psql_set $OS identity deploy/keycloak-db '"$POSTGRES_DB"'
echo "== 4/4 mongodb"
$K --context $AWS -n crapi exec mongodb-0 -- sh -c 'mongo --quiet -u "$MONGO_INITDB_ROOT_USERNAME" -p "$MONGO_INITDB_ROOT_PASSWORD" --authenticationDatabase admin --eval "printjson(db.adminCommand({profile:0, slowms:0}))"'
echo; echo "== state after"; show_state
echo "Next: check with  python3 ml/dataset_readiness.py --campaign <campaign dir>  after a collection."
