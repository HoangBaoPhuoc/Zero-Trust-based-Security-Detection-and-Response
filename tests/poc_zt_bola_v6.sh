#!/usr/bin/env bash
# PoC (Bước 2): một user đọc object của mình, cùng user đọc object của người khác, cùng endpoint,
# cùng JWT/SPIFFE hợp lệ. Sau đó đọc decision log của OPA và in ra những gì PDP ghi được.
# Không gắn nhãn, không train; chỉ trả lời 4 câu hỏi PoC.
set -uo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/lib/crapi_common.sh"
crapi_preflight
USER_="${POC_USER:-testuser01}"
J="$(crapi_login "$USER_" 'Test1234!')"; trap 'rm -f "$J"' EXIT
declare -a T; mapfile -t T < <(crapi_curl_tls_opts)
get() { curl -s -A "$BROWSER_UA" "${T[@]}" -b "$J" --max-time 20 -o /dev/null -w '%{http_code}' "$BFF_URL$1"; }
UUID_RE='[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
own="$(curl -s -A "$BROWSER_UA" "${T[@]}" -b "$J" --max-time 20 "$BFF_URL/identity/api/v2/vehicle/vehicles" | grep -oE "$UUID_RE" | head -1)"
foreign="$(curl -s -A "$BROWSER_UA" "${T[@]}" -b "$J" --max-time 20 "$BFF_URL/community/api/v2/community/posts/recent?limit=30&offset=0" \
  | python3 -c 'import json,sys
d=json.load(sys.stdin)
for p in d.get("posts",[]):
    a=p.get("author") or {}
    if a.get("vehicleid") and a.get("email")!=sys.argv[1]: print(a["vehicleid"]); break' "$USER_@ztlab.local")"
log "user=$USER_ own=$own foreign=$foreign"
[[ -n "$own" && -n "$foreign" ]] || fail "thiếu object own/foreign"
log "đợi đồng bộ grant sang PDP (INTERVAL 20s + lan truyền ConfigMap)"; sleep "${POC_WAIT:-75}"
T0=$(date +%s)
for i in 1 2 3; do
  log "own     -> $(get /identity/api/v2/vehicle/$own/location)"
  log "foreign -> $(get /identity/api/v2/vehicle/$foreign/location)"
  sleep 2
done
sleep 20
log "decision log (OPA, $((($(date +%s)-T0)/60+2)) phút gần nhất):"
for pod in $(kubectl --context "$KUBE_OS" -n "$NS" get pods -l app=opa -o name); do
  kubectl --context "$KUBE_OS" -n "$NS" logs "$pod" -c opa --since=5m 2>/dev/null
done | OWN="$own" FOREIGN="$foreign" python3 -I -c '
import sys,json,os
for line in sys.stdin:
    try: r=json.loads(line)
    except Exception: continue
    if r.get("type")!="openpolicyagent.org/decision_logger" and "result" not in r: continue
    inp=r.get("input") or {}; a=inp.get("attributes") or {}; h=(a.get("request") or {}).get("http") or {}
    path=h.get("path","")
    tag="own" if os.environ["OWN"] in path else "foreign" if os.environ["FOREIGN"] in path else None
    if not tag or "/location" not in path: continue
    src=(a.get("source") or {}).get("principal"); dst=(a.get("destination") or {}).get("principal")
    res=r.get("result"); res=res if isinstance(res,dict) else {"allowed":res}
    hd=h.get("headers") or {}
    print(tag, "src=",src, "dst=",dst, "verdict=",res.get("object_verdict"), "allowed=",res.get("allowed"), "x_object_authz_v5=",hd.get("x-object-authz"),
          "has_jwt=", any(k in hd for k in ("authorization","x-access-token")), "rid=",bool(hd.get("x-request-id")))
' | sort | uniq -c
