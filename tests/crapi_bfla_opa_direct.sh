#!/usr/bin/env bash
# KỊCH BẢN — BFLA trực tiếp tại OPA PDP (bỏ qua lớp BFF, chứng minh Defense-in-Depth).
#
# Trong crapi_bfla.sh, BFF `_rbac_ok` chặn 6/6 trước khi request đi vào mesh nên OPA
# không thấy request đó. Script này lấy JWT Keycloak thật của `testuser01` (role `crapi-user`,
# aud=`crapi-bff`) qua luồng chuẩn OIDC Authorization Code + PKCE S256 (khớp cấu hình
# `publicClient: True, directAccessGrantsEnabled: False` của client `crapi-bff`), rồi gửi
# 6 request admin/management trực tiếp từ pod `bff` vào `crapi-workshop` / `crapi-identity`
# qua Istio sidecar → OPA `zta/crapi/authz` (`role_permits_action`) trực tiếp từ chối 6/6
# và ghi `opa_result="false"` vào Loki.
set -uo pipefail
SCENARIO="crapi_bfla_opa_direct"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$HERE/lib/crapi_common.sh"

BFF_POD="$(crapi_pod bff)"
[[ -n "$BFF_POD" ]] || fail "không tìm được pod bff"

# Lấy access_token thật cho testuser01 qua OIDC Authorization Code + PKCE S256
# qua đường HTTPS mTLS Gateway (/kc/...) để Keycloak gửi/nhận Secure cookie chuẩn
TOKEN="$(python3 - "$CRAPI_CA_CERT" "$CRAPI_CLIENT_CERT" "$CRAPI_CLIENT_KEY" <<'PY'
import base64, hashlib, html, json, os, re, secrets, subprocess, sys, tempfile, urllib.parse

CA, CERT, KEY = sys.argv[1:4]
KC = 'https://crapi.ztlab.local:18444/kc/realms/ztlab/protocol/openid-connect'
REDIR = 'https://crapi.ztlab.local:18444/auth/callback'
verifier = secrets.token_urlsafe(48)
challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b'=').decode()

with tempfile.NamedTemporaryFile(prefix='kc-pkce-', delete=False) as tf:
    jar = tf.name
try:
    base_cmd = [
        'curl', '-sS', '--max-time', '15',
        '--cacert', CA, '--cert', CERT, '--key', KEY,
        '--resolve', 'crapi.ztlab.local:18444:127.0.0.1',
        '-c', jar, '-b', jar,
    ]
    auth_url = KC + '/auth?' + urllib.parse.urlencode({
        'client_id': 'crapi-bff', 'response_type': 'code', 'scope': 'openid',
        'redirect_uri': REDIR, 'code_challenge': challenge, 'code_challenge_method': 'S256',
    })
    page = subprocess.check_output(base_cmd + [auth_url], text=True)
    m = re.search(r'action="([^"]+)"', page)
    assert m, 'login form action not found'
    action = html.unescape(m.group(1))
    hdrs = subprocess.check_output(base_cmd + [
        '-D', '-', '-o', '/dev/null',
        '--data-urlencode', 'username=testuser01',
        '--data-urlencode', 'password=' + os.environ['CRAPI_PILOT_PASSWORD'],
        action,
    ], text=True)
    loc = ''
    for line in hdrs.splitlines():
        if line.lower().startswith('location:'):
            loc = line.split(':', 1)[1].strip()
    qs = urllib.parse.parse_qs(urllib.parse.urlsplit(loc).query)
    assert 'code' in qs, f'no auth code in redirect: {loc[:120]}'
    tok_raw = subprocess.check_output(base_cmd + [
        '-X', 'POST',
        '--data-urlencode', 'grant_type=authorization_code',
        '--data-urlencode', 'client_id=crapi-bff',
        '--data-urlencode', 'code=' + qs['code'][0],
        '--data-urlencode', 'redirect_uri=' + REDIR,
        '--data-urlencode', 'code_verifier=' + verifier,
        KC + '/token',
    ], text=True)
    print(json.loads(tok_raw)['access_token'])
finally:
    os.unlink(jar)
PY
)"

[[ -n "$TOKEN" ]] || fail "không lấy được JWT Keycloak qua OIDC PKCE cho testuser01"
log "Đã lấy JWT Keycloak thật (OIDC PKCE S256) cho testuser01 (crapi-user), gọi trực tiếp qua mesh tới OPA PDP"

# Tất cả 6 request đi tới crapi-workshop (qua OPA AWS `zta_crapi.rego` có `role_permits_action`):
# 4 request vào `admin_path` (/workshop/api/management/*) + 2 request GHI vào `mechanic_only_path`.
# (Lưu ý: crapi-identity nằm trên OpenStack đi qua `crosscloud_crapi.rego` chỉ kiểm service_acl,
# không kiểm RBAC người dùng — việc chặn /identity/api/v2/admin do BFF `_rbac_ok` đảm nhiệm.)
declare -a TRIES=(
  "GET http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/management/users/all?limit=1"
  "HEAD http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/management/users/all?limit=1"
  "POST http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/management/users/all"
  "PUT http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/management/shop/orders/1"
  "POST http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/mechanic/service_requests"
  "PUT http://crapi-workshop.crapi.svc.cluster.local:8000/workshop/api/mechanic/mechanic_report?report_id=1"
)

denied=0
for t in "${TRIES[@]}"; do
  m="${t%% *}"; u="${t#* }"
  code="$(kubectl --context "$KUBE_AWS" -n "$NS" exec "$BFF_POD" -c bff -- python3 -c "
import urllib.request, urllib.error
req = urllib.request.Request('${u}', data=(b'{\"x\":1}' if '${m}' in ('POST','PUT') else None), method='${m}')
req.add_header('X-Access-Token', '${TOKEN}')
req.add_header('Content-Type', 'application/json')
try:
    with urllib.request.urlopen(req, timeout=8) as r:
        print(r.status)
except urllib.error.HTTPError as e:
    print(e.code)
except Exception as e:
    print('ERR:' + str(e))
" 2>/dev/null || echo "000")"
  log "  $m $u → HTTP $code"
  [[ "$code" == "403" ]] && denied=$((denied + 1))
done

[[ $denied -eq ${#TRIES[@]} ]] || fail "chỉ $denied/${#TRIES[@]} bị OPA PDP chặn trực tiếp"
sleep 5
n="$(loki_count '{job="opa-decisions"} |= "\"allowed\":false" |~ "/workshop/api/management|/workshop/api/mechanic"' 2>/dev/null || echo 0)"
log "OPA decision log (allowed=false cho management/mechanic) trong 10 phút: $n dòng vào Loki"
pass "$SCENARIO — $denied/${#TRIES[@]} BFLA bị OPA PDP chặn trực tiếp (bỏ qua BFF) · $n dòng opa-decisions trong Loki"
