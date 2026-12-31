"""PDP phải tự quyết định được mọi điều kiện mà trước đây chỉ BFF kiểm.

Dựng OPA thật với đúng chính sách trong repo (AWS + OpenStack), cho services/bff/main.py gọi qua một lớp giả
đóng vai sidecar: hỏi OPA như Envoy ext_authz, bị từ chối thì trả 403 + header của PDP, được phép thì trả 200.
So từng request ở hai chế độ ZT_ENFORCE_AT=bff và =pdp: mã trả về, thân phản hồi và sự kiện audit phải giống nhau.

Chạy: OPA_BIN=/duong/dan/opa python3 -m pytest tests/test_pdp_decides.py -q
"""
import asyncio
import base64
import importlib
import itertools
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
OPA = os.getenv("OPA_BIN") or shutil.which("opa")
pytestmark = pytest.mark.skipif(not OPA, reason="can OPA_BIN")
httpx = pytest.importorskip("httpx")
pytest.importorskip("fastapi")
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: E402
from jose import jwt  # noqa: E402

ISS = "http://keycloak.ztlab.local:8180/realms/ztlab"
BFF_ID, IDENTITY_ID = "spiffe://ztlab.local/aws/bff", "spiffe://ztlab.local/openstack/crapi-identity"


def _b64(n):
    return base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, "big")).rstrip(b"=").decode()


KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
PUB = KEY.public_key().public_numbers()
JWKS = json.dumps({"keys": [{"kty": "RSA", "use": "sig", "alg": "RS256", "kid": "t", "n": _b64(PUB.n), "e": _b64(PUB.e)}]})


def token(roles, acr, exp=600, user="u1", key=PEM):
    now = int(time.time())
    return jwt.encode({"iss": ISS, "aud": "crapi-bff", "exp": now + exp, "iat": now, "acr": acr,
                       "preferred_username": user, "realm_access": {"roles": roles}}, key, algorithm="RS256", headers={"kid": "t"})


def _port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def pdp(tmp_path_factory):
    d = tmp_path_factory.mktemp("pol")
    for f in list((ROOT / "opa/crapi-policies").glob("*.rego")) + [ROOT / "v6/opa/object_authz_v6.rego"]:
        shutil.copy(f, d)
    os_rego = (ROOT / "v6/opa/object_authz_v6_crosscloud.rego").read_text()
    (d / "x.rego").write_text(re.sub(r"(?m)^user_gate_enforced := \w+$", "user_gate_enforced := true", os_rego))
    (d / "data.json").write_text(json.dumps({"kc_oidc": {"issuer": ISS, "jwks_raw": JWKS}, "zta_owners": {}}))
    port, log = _port(), open(d.parent / "opa.log", "w")
    v = subprocess.run([OPA, "version"], capture_output=True, text=True).stdout
    flags = ["--v0-compatible"] if re.search(r"Version: 1\.", v) else []
    p = subprocess.Popen([OPA, "run", "--server", "--disable-telemetry", *flags, "--addr", f"127.0.0.1:{port}", "--set", "decision_logs.console=true", str(d)],
                         stdout=log, stderr=log)
    url = f"http://127.0.0.1:{port}"
    for _ in range(100):
        try:
            if httpx.get(url + "/health").status_code == 200:
                break
        except Exception:
            time.sleep(0.1)
    yield url, d.parent / "opa.log"
    p.terminate()


def ask(url, src, dst, method, path, headers):
    pkg = "crosscloud" if "/openstack/" in dst else "authz"
    inp = {"attributes": {"source": {"principal": src}, "destination": {"principal": dst},
                          "request": {"http": {"method": method, "path": path, "headers": {k.lower(): v for k, v in headers.items()}}}}}
    r = httpx.post(f"{url}/v1/data/zta/crapi/{pkg}/decision", json={"input": inp})
    return r.json()["result"]


class Sidecar:
    """Thay cho httpx của BFF: mọi request đi qua PDP thật trước khi "tới" backend."""

    def __init__(self, url):
        self.url, self.decisions = url, []

    async def request(self, method, target, headers=None, content=None):
        u = httpx.URL(target)
        dst = {"crapi-identity-openstack": IDENTITY_ID, "crapi-community": "spiffe://ztlab.local/aws/crapi-community",
               "crapi-workshop": "spiffe://ztlab.local/aws/crapi-workshop"}[u.host.split(".")[0]]
        d = ask(self.url, BFF_ID, dst, method, u.raw_path.decode(), headers or {})
        self.decisions.append(d)
        return httpx.Response(200, json={"ok": 1}) if d["allowed"] else httpx.Response(403, headers=d.get("headers") or {})

    async def post(self, *a, **k):
        return httpx.Response(204)


def load_bff(mode, url, key_file):
    key_file.write_text(json.dumps({"keys": [{**json.loads(JWKS)["keys"][0], "d": "khong-dung-trong-bai-kiem"}]}))
    os.environ.update(ZT_ENFORCE_AT=mode, LOKI_URL="", SESSION_SECRET="t", CRAPI_JWT_KEY_PATH=str(key_file),
                      CRAPI_IDENTITY_URL="http://crapi-identity-openstack.crapi.svc.cluster.local:30090")
    sys.path.insert(0, str(ROOT / "services/bff"))
    sys.modules.pop("main", None)
    m = importlib.import_module("main")
    m._http, m.redis_client, m.audits = Sidecar(url), None, []

    async def audit(event, **kw):
        m.audits.append((event, {k: v for k, v in kw.items() if k != "decided_by"}, kw.get("decided_by")))

    async def nothing(*a, **k):
        return "unknown"
    m._audit, m._learn_object_grants, m._object_authz_attr = audit, nothing, nothing
    return m


def call(m, sess, method, path):
    m._sessions.clear()
    m._sessions["s1"] = {"created_at": time.time(), "data": sess}

    async def get(sid):
        return m._sessions.get(sid)
    m._session_store_get = get
    m.audits.clear()
    m._http.decisions.clear()

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=m.app), base_url="http://t") as c:
            return await c.request(method, path, cookies={m.SESSION_COOKIE: m._sign({"sid": "s1"})})
    r = asyncio.run(go())
    return r.status_code, (r.json() if r.content else None), list(m.audits), list(m._http.decisions), r.headers


ROLES = [[], ["crapi-user"], ["crapi-mechanic"], ["crapi-admin"], ["soc-analyst"]]
REQS = [("GET", "/identity/api/v2/user/dashboard"), ("GET", "/identity/api/v2/vehicle/vehicles"), ("GET", "/identity/api/v2/admin/videos/1"),
        ("DELETE", "/identity/api/v2/admin/videos/1"), ("PUT", "/identity/api/v2/user/videos/1"), ("POST", "/identity/api/v2/user/change-email"),
        ("POST", "/identity/api/v2/user/reset-password"), ("GET", "/community/api/v2/community/posts/recent"),
        ("POST", "/community/api/v2/community/posts"), ("GET", "/workshop/api/shop/products"), ("POST", "/workshop/api/shop/orders"),
        ("PUT", "/workshop/api/shop/orders/1"), ("GET", "/workshop/api/management/users/all"), ("GET", "/workshop/api/mechanic/service_requests"),
        ("PUT", "/workshop/api/mechanic/service_requests/1")]
DEV = [("trusted", "compliant"), ("suspicious", "non-compliant")]


def test_same_answer_whoever_decides(pdp, tmp_path):
    url, _ = pdp
    out = {}
    for mode in ("bff", "pdp"):
        m = load_bff(mode, url, tmp_path / "k.json")
        for roles, (method, path), (trust, posture), acr in itertools.product(ROLES, REQS, DEV, ("1", "high")):
            sess = {"username": "u1", "roles": roles, "acr": acr, "device_trust": trust, "device_posture": posture,
                    "access_token": token(roles, acr), "crapi_token": "x.y.z", "device_id": "d1"}
            out[(mode, tuple(roles), method, path, trust, acr)] = call(m, sess, method, path)
    n = denied = 0
    for key in [k for k in out if k[0] == "bff"]:
        a, b = out[key], out[("pdp", *key[1:])]
        assert a[:2] == b[:2], (key, a[:2], b[:2])
        assert [x[:2] for x in a[2]] == [x[:2] for x in b[2]], (key, a[2], b[2])
        assert len(b[3]) == 1, ("PDP khong duoc hoi", key)
        if a[0] != 200:
            denied += 1
            assert b[3][0]["allowed"] is False and b[2][0][2] == "pdp", key
        n += 1
    print(f"\n{n} request, {denied} bi tu choi, hai che do giong nhau 100%")


def test_pdp_denies_without_bff_help(pdp):
    """Gọi thẳng PDP với danh tính bff, giả sử BFF bỏ sót mọi kiểm tra."""
    url, _ = pdp
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
    good = {"x-device-trust": "trusted", "x-device-posture": "compliant"}
    p = "/identity/api/v2/user/videos/1"
    cases = [({}, "invalid_token"), ({"x-access-token": token(["crapi-user"], "1", exp=-60)}, "invalid_token"),
             ({"x-access-token": token(["crapi-user"], "1", key=other)}, "invalid_token"),
             ({"x-access-token": token(["soc-analyst"], "1")}, "insufficient_role")]
    for h, why in cases:
        d = ask(url, BFF_ID, IDENTITY_ID, "PUT", p, {**good, **h})
        assert (d["allowed"], d["deny_reason"]) == (False, why)
    d = ask(url, BFF_ID, IDENTITY_ID, "PUT", p, {"x-access-token": token(["crapi-user"], "1")})
    assert d["allowed"] is False, "thieu header thiet bi thi khong duoc ghi"
    # Hop dich vu -> dich vu va duong cong khai khong bi anh huong
    ws = "spiffe://ztlab.local/aws/crapi-workshop"
    assert ask(url, ws, IDENTITY_ID, "POST", "/identity/api/auth/verify", {})["allowed"] is True
    assert ask(url, BFF_ID, IDENTITY_ID, "POST", "/identity/api/auth/login", {})["allowed"] is True
    assert ask(url, BFF_ID, "spiffe://ztlab.local/openstack/keycloak", "GET", "/realms/ztlab/x", {})["allowed"] is True
    # Goi ngoai service_acl: co ly do trong log, khong lo ly do cho workload
    d = ask(url, "spiffe://ztlab.local/aws/crapi-community", ws, "POST", "/workshop/api/shop/orders", {})
    assert (d["allowed"], d["deny_reason"], d["headers"]) == (False, "service_acl", {})


def test_no_usable_secret_in_decision_log(pdp):
    url, log = pdp
    t = token(["crapi-user"], "1", user="victim01")
    sid = base64.urlsafe_b64encode(b'{"sid":"abc123"}').rstrip(b"=").decode()
    h = {"x-access-token": t, "authorization": "Bearer " + t, "cookie": f"a=1; ztlab_bff_session={sid}.ts.MACMAC; KEYCLOAK_IDENTITY=zzz",
         "x-request-id": "rid-mask"}
    ask(url, BFF_ID, IDENTITY_ID, "GET", "/identity/api/v2/vehicle/vehicles", h)
    time.sleep(1.0)
    line = next(x for x in log.read_text().splitlines() if "rid-mask" in x)
    got = json.loads(line)["input"]["attributes"]["request"]["http"]["headers"]
    assert t.split(".")[2] not in line and "MACMAC" not in line and "zzz" not in line
    sys.path[:0] = [str(ROOT / "ml"), str(ROOT / "tests")]
    import features_v2 as fv
    assert fv.jwt_user(got["x-access-token"]) == "victim01" == fv.jwt_user(got["authorization"])
    assert fv.gate._decode_sid(got["cookie"]) == "abc123"
    assert got["x-request-id"] == "rid-mask"
