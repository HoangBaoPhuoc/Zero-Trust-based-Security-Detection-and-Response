#!/usr/bin/env bash
# Smoke test only (not a dataset): own-list teaches grants, then own/foreign/unknown reads.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/../.."
source tests/lib/crapi_common.sh
crapi_preflight
declare -a TLS; mapfile -t TLS < <(crapi_curl_tls_opts)
J1=$(crapi_login victim01 'Test1234!'); J2=$(crapi_login victim02 'Test1234!')
trap 'rm -f "$J1" "$J2"' EXIT
get() { curl -s -o /tmp/smoke.body -w '%{http_code}' -A "$BROWSER_UA" "${TLS[@]}" -b "$1" --max-time 25 "$BFF_URL$2"; }
uuid() { grep -oE '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}' /tmp/smoke.body | head -1; }
c=$(get "$J1" /identity/api/v2/vehicle/vehicles); U1=$(uuid); echo "victim01 own-list: $c uuid=$U1"
c=$(get "$J2" /identity/api/v2/vehicle/vehicles); U2=$(uuid); echo "victim02 own-list: $c uuid=$U2"
sleep 1
echo "T0 $(date -u +%s)"
echo "victim01 reads OWN    : $(get "$J1" /identity/api/v2/vehicle/$U1/location)   (expect attr vehicle:owner)"
echo "victim01 reads FOREIGN: $(get "$J1" /identity/api/v2/vehicle/$U2/location)   (expect attr vehicle:foreign)"
echo "victim01 reads UNKNOWN: $(get "$J1" /identity/api/v2/vehicle/00000000-aaaa-bbbb-cccc-000000000001/location)   (expect attr vehicle:unknown)"
echo "victim01 spoof header : $(curl -s -o /dev/null -w '%{http_code}' -A "$BROWSER_UA" "${TLS[@]}" -b "$J1" -H 'x-object-authz: vehicle:owner' --max-time 25 "$BFF_URL/identity/api/v2/vehicle/$U2/location")   (client header must be stripped; expect foreign)"
