#!/usr/bin/env bash
# New origin/outcome contract. Creates development data only; never promotes models.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PY="${PY:-$HOME/ml-venv/bin/python}"
PROTOCOL="${PROTOCOL:-docs/THESIS-COLLECTION-V5.example.json}"
OUT="${OUT:-results/thesis-v5-$(date -u +%Y%m%dT%H%M%SZ)}"
[[ ! -e "$OUT" ]] || { echo "Preserve previous output: $OUT" >&2; exit 1; }
sha256sum -c docs/BOLA-VERIFICATION-V5-2026-11-17.sha256
exec 9>/tmp/ztlab-matched-v2.lock
flock -n 9 || { echo 'Another collector owns the lab'; exit 1; }
"$PY" - <<'PY'
import sys
sys.path.insert(0,'tests')
from matched_bola_v2 import ensure_isolation
ensure_isolation()
PY
mkdir -p "$OUT"
private_dir=$(mktemp -d /tmp/thesis-v5.XXXXXX)
chmod 700 "$private_dir"
cleanup() { rm -rf "$private_dir"; }
trap cleanup EXIT
source tests/lib/crapi_common.sh
crapi_preflight
"$PY" tests/collection_runtime.py --out "$OUT/runtime-before.json"
mapfile -t actors < <("$PY" -c 'import json,sys;print("\n".join(json.load(open(sys.argv[1]))["actors"]))' "$PROTOCOL")
export CRAPI_PILOT_PASSWORD="${CRAPI_PILOT_PASSWORD:-Test1234!}"
# The collector logs in and verifies BFF identity before setup, then per pair.
"$PY" - "$private_dir" "$PROTOCOL" "$BFF_URL" "$CRAPI_HOST:$_BFF_TUNNEL_PORT:127.0.0.1" "$CRAPI_CA_CERT" "$CRAPI_CLIENT_CERT" "$CRAPI_CLIENT_KEY" "$BROWSER_UA" "$LOKI_URL" <<'PY'
import json,pathlib,sys
p=pathlib.Path(sys.argv[1]);protocol=json.load(open(sys.argv[2]))
c=dict(base=sys.argv[3],resolve=sys.argv[4],ca=sys.argv[5],cert=sys.argv[6],key=sys.argv[7],
       user_agent=sys.argv[8],loki=sys.argv[9],jars={u:str(p/(u+'.cookies')) for u in protocol['actors']},
       mechanic_api='http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/mechanic/receive_report')
(p/'config.json').write_text(json.dumps(c))
PY
sha256sum -c docs/BOLA-VERIFICATION-V5-2026-11-17.sha256 > "$OUT/release-check.log"
"$PY" tests/thesis_collection_v5.py --protocol "$PROTOCOL" --config "$private_dir/config.json" --out "$OUT/traffic" > "$OUT/collection.log" 2>&1
"$PY" tests/collection_runtime.py --compare "$OUT/runtime-before.json" --out "$OUT/runtime-after.json"
sleep 15
raw="$OUT/raw/c0001-thesis-v5"
"$PY" - "$OUT/traffic/pilot.json" "$raw" "$LOKI_URL" <<'PY'
import json,subprocess,sys
r=json.load(open(sys.argv[1]))
subprocess.run([sys.executable,'ml/loki_export_verified.py','--loki',sys.argv[3],
 '--start',str(r['start']-180),'--end',str(r['end']),'--out',sys.argv[2]],check=True)
PY
"$PY" ml/verified_collection.py build --raw "$raw" --requests "$OUT/traffic/requests.jsonl" --out "$OUT/dataset" > "$OUT/features.log" 2>&1
"$PY" ml/verified_collection.py prepare --dataset "$OUT/dataset" --out "$OUT/experiment-data" > "$OUT/HTTP-controls.log" 2>&1
printf '%s\n' 'V5 DEVELOPMENT DATA PREPARED (verified callback join). Not confirmation; no independence/150h/A+B gain claim.'
