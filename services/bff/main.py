"""
ZTLab BFF — edge Policy Enforcement Point trước OWASP crAPI.

Vai trò (KE-HOACH-CRAPI.md C2b):
  1. Điểm vào DUY NHẤT. User đăng nhập Keycloak OIDC/PKCE tại đây.
  2. Token-exchange: sau khi có phiên Keycloak, MINT một token crAPI-native
     (RS256, ký bằng khoá RSA của chính crAPI — cùng key `default_jwks.json`
     nhúng trong ảnh crapi-identity) với `sub` = email user. Token này đi ở
     header `Authorization` cho hop Đông–Tây (crAPI cần). Token Keycloak đi
     ở `X-Access-Token` cho OPA kiểm (realm role + step-up `acr`).
  3. Device-trust + device-posture (Phần 1.3, remediation 2026-09): Istio
     IngressGateway ở biên yêu cầu client certificate (Device CA,
     k8s/crapi/edge-gateway.yaml, tls.mode: MUTUAL) rồi gắn header
     `x-device-cert-info` (Lua filter, k8s/istio/edge-gateway-cert-header.yaml)
     — bff đọc cert đã verify để suy ra device_id (SAN URI) + posture (Subject
     OU). Header chỉ đáng tin vì waf's inbound (k8s/crapi/waf-strip-forged-
     cert-header.yaml) xoá nó trừ khi mТLS peer đúng là edge-gateway — không
     còn bí mật chia sẻ (X-Edge-Marker cũ đã xoá hoàn toàn) → header
     `X-Device-Trust` / `X-Device-Posture` cho hop đi tiếp.
  4. Reverse-proxy: /identity /community /workshop → backend crAPI (có
     inject header). / , /static , /images ... → crapi-web (React tĩnh).
  5. Step-up: hành động nhạy cảm + `acr != high` → 401 step_up_required
     (OPA cũng chặn độc lập ở Phase 3 — defense in depth).
  6. Audit log → Loki.

crAPI GIỮ ẢNH GỐC, KHÔNG sửa source.
"""
from __future__ import annotations

import base64
import contextvars
import hashlib
import json
import logging
import os
import re
import secrets
import time
import urllib.parse
from typing import Any

import httpx
import redis.asyncio as aioredis
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import JSONResponse, RedirectResponse
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from jose import jwt as jose_jwt

try:
    from shared.posture import DEVICE_POSTURE, DEVICE_POSTURE_REASONS
except Exception:  # pragma: no cover
    DEVICE_POSTURE, DEVICE_POSTURE_REASONS = "compliant", []
import object_authz

logging.basicConfig(level=logging.INFO, format="%(message)s")
logger = logging.getLogger("bff")

SERVICE = "bff"
CLOUD = os.getenv("CLOUD_PROVIDER", "aws")

# ── Keycloak ────────────────────────────────────────────────────────────────
KEYCLOAK_URL = os.getenv("KEYCLOAK_URL", "http://keycloak.identity.svc.cluster.local:8080").rstrip("/")
KEYCLOAK_PUBLIC_URL = os.getenv("KEYCLOAK_PUBLIC_URL", "http://keycloak.ztlab.local:8180").rstrip("/")
KC_EXTERNAL_HOST = os.getenv("KC_EXTERNAL_HOST", "keycloak.ztlab.local")
KEYCLOAK_REALM = os.getenv("KEYCLOAK_REALM", "ztlab")
KEYCLOAK_CLIENT_ID = os.getenv("KEYCLOAK_CLIENT_ID", "crapi-bff")
KEYCLOAK_STEPUP_CLIENT_ID = os.getenv("KEYCLOAK_STEPUP_CLIENT_ID", "crapi-bff-stepup")

# ── crAPI backends ──────────────────────────────────────────────────────────
CRAPI_IDENTITY_URL = os.getenv(
    "CRAPI_IDENTITY_URL", "http://crapi-identity-openstack.crapi.svc.cluster.local:30090").rstrip("/")
CRAPI_COMMUNITY_URL = os.getenv("CRAPI_COMMUNITY_URL", "http://crapi-community.crapi.svc.cluster.local:8087").rstrip("/")
CRAPI_WORKSHOP_URL = os.getenv("CRAPI_WORKSHOP_URL", "http://crapi-workshop.crapi.svc.cluster.local:8000").rstrip("/")
CRAPI_WEB_URL = os.getenv("CRAPI_WEB_URL", "http://crapi-web.crapi.svc.cluster.local:80").rstrip("/")

_BACKENDS = {
    "identity": CRAPI_IDENTITY_URL,
    "community": CRAPI_COMMUNITY_URL,
    "workshop": CRAPI_WORKSHOP_URL,
}

# ── crAPI JWT signing key (mint token cho từng user) ────────────────────────
CRAPI_JWT_KEY_PATH = os.getenv("CRAPI_JWT_KEY_PATH", "/app/crapi-keys/jwks.json")
CRAPI_JWT_TTL = int(os.getenv("CRAPI_JWT_TTL", "3600"))


def _load_crapi_key() -> dict:
    with open(CRAPI_JWT_KEY_PATH) as f:
        doc = json.load(f)
    key = doc["keys"][0] if isinstance(doc, dict) and "keys" in doc else doc
    if "d" not in key:
        raise RuntimeError("crAPI JWK không có private key ('d') — không mint được token")
    return key


_CRAPI_KEY = _load_crapi_key()
_CRAPI_KID = _CRAPI_KEY.get("kid")

# Keycloak realm role → crAPI `role` claim. crapi-identity đặt role = tên Role
# entity; giá trị thực xác nhận Phase 1 khi thấy token thật (mặc định "user").
ROLE_MAP = {
    "crapi-admin": os.getenv("CRAPI_ROLE_ADMIN", "admin"),
    "crapi-mechanic": os.getenv("CRAPI_ROLE_MECHANIC", "mechanic"),
    "crapi-user": os.getenv("CRAPI_ROLE_USER", "user"),
    "soc-analyst": os.getenv("CRAPI_ROLE_USER", "user"),
}
DEFAULT_CRAPI_ROLE = os.getenv("CRAPI_ROLE_USER", "user")

# ── Sensitive actions cần step-up (KET-QUA-CRAPI.md GATE 0 #4) ───────────────
SENSITIVE_ACTIONS = [
    tuple(x.split(" ", 1)) for x in json.loads(os.getenv("SENSITIVE_ACTIONS", json.dumps([
        "POST /workshop/api/shop/orders",
        "POST /workshop/api/shop/orders/return_order",
        "POST /identity/api/v2/user/reset-password",
        "POST /identity/api/v2/user/change-email",
    ])))
]

# ── Nơi ra quyết định (PDP) ──────────────────────────────────────────────────
# "bff": BFF tự chặn token hết hạn/vai trò/thiết bị/step-up trước khi gọi backend (hành vi cũ) nên OPA không thấy
#        các request này và không có decision log cho chúng.
# "pdp": BFF chuyển request kèm tín hiệu cho sidecar, OPA quyết định; BFF chỉ diễn đạt lại lý do từ chối cho
#        trình duyệt. Chỉ bật SAU khi chính sách có deny_reason đã chạy ở cả hai cụm và user_gate_enforced = true.
ZT_ENFORCE_AT = os.getenv("ZT_ENFORCE_AT", "bff").strip().lower()
_PDP_REASON_HEADER = "x-zt-deny-reason"

# ── Session ────────────────────────────────────────────────────────────────
SESSION_SECRET = os.getenv("SESSION_SECRET") or secrets.token_urlsafe(32)
SESSION_COOKIE = "ztlab_bff_session"
PKCE_COOKIE = "ztlab_bff_pkce"
# §B3 mục 5.1 (2026-10-12): 3600s va với hồ sơ "long" của N1 (mặc định 60–120'
# khi LONG_OVER_4H không set) — phiên bị cắt đúng-như-thiết-kế ở mốc 1h, N1 đọc
# thành 401 hàng loạt và tự dừng (STOPFLAG), bị hiểu lầm là bug trong khi là
# xung đột cấu hình. Nâng lên 6h: an toàn trên cả mốc 120' của "long" cơ bản
# VÀ mốc 4h+ của hồ sơ hồi quy H17 (xem LONG_OVER_4H trong crapi_load_n1.sh)
# — hồ sơ H17 vẫn vượt TTL SVID 4h trước khi vượt SESSION_MAX_AGE, nên phép
# thử H17 vẫn đo đúng hành vi hết hạn SVID, không bị trộn với cắt phiên BFF.
SESSION_MAX_AGE = int(os.getenv("SESSION_MAX_AGE", "21600"))
HTTPS_ENABLED = os.getenv("HTTPS_ENABLED", "").lower() == "true"

# ── Phần 1.3 (remediation 2026-09): device cert đã verify ở biên mesh thật
# (Istio IngressGateway, k8s/crapi/edge-gateway.yaml, tls.mode: MUTUAL bằng
# Device CA) ─────────────────────────────────────────────────────────────
# Header dưới đây KHÔNG cần một bí mật chia sẻ (kiểu X-Edge-Marker cũ, đã xoá
# khỏi toàn bộ codebase — xem KIEM-KE-HOP.md nhóm (c)-1) để tin: nó chỉ có
# thể mang giá trị thật vì (1) k8s/istio/edge-gateway-cert-header.yaml (Lua,
# chạy ở Gateway) chỉ gắn nó SAU KHI tự verify client cert bằng Device CA ở
# tầng TLS — không cert hợp lệ thì không có request nào tới được đây để gắn;
# (2) k8s/crapi/waf-strip-forged-cert-header.yaml (Lua, chạy ở waf's inbound)
# xoá sạch header này trừ khi mТLS peer đúng là
# spiffe://ztlab.local/aws/edge-gateway — không pod/bypass port nào khác giả
# được. Đây chính là "OPA/BFF đổi từ kiểm marker sang kiểm source_principal
# đúng là biên" mà kế hoạch remediation yêu cầu.
_DEVICE_URI_PREFIX = "spiffe://ztlab.local/device/"
_DEVICE_CERT_HEADER_V2 = "x-device-cert-info"

# Phần 3.2 (remediation 2026-09-19) — Device CA không có đường thu hồi: cert
# hết hạn thì chặn được, nhưng cert bị lộ TRƯỚC HẠN thì trước đây không có
# cách vô hiệu hoá. TTL ngắn hơn (đổi mặc định issue-device-cert.sh) chỉ giới
# hạn CỬA SỔ rủi ro, không cho thu hồi NGAY — chọn CRL-kiểu-denylist làm cơ
# chế chính vì đáp ứng đúng yêu cầu "thu hồi ngay lập tức", không cần đợi hết
# hạn, và không đụng vào tầng TLS của Istio Gateway (rủi ro cao hơn nhiều nếu
# vá CRL thật ở đó — đây là con đường bắt buộc của TOÀN hệ thống, một cấu
# hình sai làm gãy hoàn toàn lối vào). File JSON mount từ ConfigMap
# `device-revocation-list` (k8s/crapi/bff.yaml) — kubelet tự đồng bộ khi
# ConfigMap đổi (~60-90s, không cần restart bff). Phát hành bởi
# scripts/revoke-device-cert.sh.
DEVICE_REVOCATION_PATH = os.getenv("DEVICE_REVOCATION_PATH", "/app/device-revocation/revoked.json")


def _revoked_device_ids() -> set[str]:
    try:
        with open(DEVICE_REVOCATION_PATH) as f:
            data = json.load(f)
        return set(data.get("revoked_device_ids", []))
    except Exception:
        return set()


REDIS_URL = os.getenv("REDIS_URL", "redis://redis.crapi.svc.cluster.local:6379/0")
LOKI_URL = os.getenv("LOKI_URL", "http://loki.plg-stack.svc.cluster.local:3100").rstrip("/")

OBJECT_GRANT_TTL = int(os.getenv("OBJECT_GRANT_TTL_SECONDS", "0"))

_signer = URLSafeTimedSerializer(SESSION_SECRET)
# Session store: Redis (bff có thể scale + phiên sống qua restart). Fallback
# in-process nếu Redis lỗi. Cookie chỉ mang {sid} đã ký.
_sessions: dict[str, dict[str, Any]] = {}
_SESSION_PREFIX = "bff:session:"
redis_client: aioredis.Redis | None = None
_http: httpx.AsyncClient | None = None


async def _session_store_set(sid: str, data: dict) -> None:
    try:
        await redis_client.setex(_SESSION_PREFIX + sid, SESSION_MAX_AGE,
                                 json.dumps({"data": data, "created_at": time.time()}))
        return
    except Exception:
        pass
    _sessions[sid] = {"data": data, "created_at": time.time()}


async def _session_store_get(sid: str) -> dict | None:
    try:
        raw = await redis_client.get(_SESSION_PREFIX + sid)
        if raw:
            return json.loads(raw)
    except Exception:
        pass
    return _sessions.get(sid)


async def _session_store_del(sid: str) -> None:
    try:
        await redis_client.delete(_SESSION_PREFIX + sid)
    except Exception:
        pass
    _sessions.pop(sid, None)

_KC_PROXY_ALLOWED = ("/realms/", "/resources/", "/js/")
_HOP_BY_HOP = {"connection", "keep-alive", "transfer-encoding", "te", "trailer", "upgrade",
               "proxy-authorization", "proxy-authenticate", "host", "content-length"}

app = FastAPI(title="ZTLab BFF (crAPI edge PEP)")


@app.on_event("startup")
async def _startup() -> None:
    global redis_client, _http
    redis_client = aioredis.from_url(REDIS_URL, decode_responses=True)
    _http = httpx.AsyncClient(timeout=20, follow_redirects=False)
    logger.info(json.dumps({"event": "bff_start", "crapi_kid": _CRAPI_KID,
                            "device_posture": DEVICE_POSTURE, "posture_reasons": DEVICE_POSTURE_REASONS}))


@app.on_event("shutdown")
async def _shutdown() -> None:
    if _http:
        await _http.aclose()


# ── helpers ────────────────────────────────────────────────────────────────
def _pkce_pair() -> tuple[str, str]:
    verifier = secrets.token_urlsafe(64)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def _sign(data: dict) -> str:
    return _signer.dumps(data)


def _load(token: str | None, max_age: int) -> dict | None:
    if not token:
        return None
    try:
        v = _signer.loads(token, max_age=max_age)
        return v if isinstance(v, dict) else None
    except (BadSignature, SignatureExpired):
        return None


async def _get_session(request: Request) -> dict | None:
    env = _load(request.cookies.get(SESSION_COOKIE), SESSION_MAX_AGE)
    sid = env.get("sid") if env else None
    if not sid:
        return None
    rec = await _session_store_get(sid)
    if not rec:
        return None
    if time.time() - rec.get("created_at", 0) > SESSION_MAX_AGE:
        await _session_store_del(sid)
        return None
    return rec["data"]


async def _set_session(response: Response, data: dict) -> str:
    sid = secrets.token_urlsafe(32)
    await _session_store_set(sid, data)
    response.set_cookie(SESSION_COOKIE, _sign({"sid": sid}), max_age=SESSION_MAX_AGE,
                        httponly=True, samesite="lax", secure=HTTPS_ENABLED)
    return sid


async def _clear_session(response: Response, request: Request) -> None:
    env = _load(request.cookies.get(SESSION_COOKIE), SESSION_MAX_AGE)
    if env and env.get("sid"):
        await _session_store_del(env["sid"])
    response.delete_cookie(SESSION_COOKIE)


def _session_sid(request: Request) -> str | None:
    env = _load(request.cookies.get(SESSION_COOKIE), SESSION_MAX_AGE)
    return env.get("sid") if env else None


# ── Giai đoạn B §1.4: khoá ghép phiên trong log ─────────────────────────────
# Đặc trưng theo phiên (độ dài phiên, số hành động) cần ghép các dòng log của
# CÙNG một phiên. Trước đây _audit() KHÔNG in sid → không ghép được, và cũng
# không có khoá ghép sang dòng envoy-access tương ứng. Nay:
#   - sid        : định danh PHIÊN ổn định (gom nhiều request của 1 phiên)
#   - request_id : X-Request-Id do Envoy sinh ở ingress → GHÉP 1-1 với
#                  envoy-access.trace_id (cùng field %REQ(X-REQUEST-ID)%)
# Cả hai nằm trong BODY dòng log (rec), KHÔNG phải nhãn stream Loki — nhãn
# cardinality cao làm Loki sụp (cảnh báo §1.4). Dùng ContextVar để mọi lời gọi
# _audit trong một request tự có khoá, không phải sửa ~10 call site.
_ctx_sid: contextvars.ContextVar[str | None] = contextvars.ContextVar("bff_sid", default=None)
_ctx_request_id: contextvars.ContextVar[str | None] = contextvars.ContextVar("bff_request_id", default=None)


@app.middleware("http")
async def _session_correlation_mw(request: Request, call_next):
    # _load chỉ verify chữ ký cookie (không chạm store) nên rẻ, an toàn cho /health.
    sid = _session_sid(request)
    rid = request.headers.get("x-request-id") or None
    t_sid = _ctx_sid.set(sid)
    t_rid = _ctx_request_id.set(rid)
    try:
        return await call_next(request)
    finally:
        _ctx_sid.reset(t_sid)
        _ctx_request_id.reset(t_rid)


# Vòng 2026-09-29 — phát hiện khi chạy tải nền 10 phút: access token Keycloak sống
# 300 s nhưng BFF chưa từng làm mới nó (refresh_token được lưu mà không dùng). Sau
# 5 phút, MỌI request của phiên tới workshop/community mang X-Access-Token đã hết
# hạn → OPA (keycloak_gate, io.jwt.decode_verify kiểm exp) từ chối ĐÚNG → 403.
# Quan sát: 75/405 request 403 trong một phiên 10 phút. Với Giai đoạn B (phiên
# người dùng tổng hợp kéo dài), đây là nguồn "access denied" GIẢ làm bẩn dataset và
# bắn alert Access Denied Spike. Làm mới bằng refresh_token của CHÍNH client đã cấp
# (crapi-bff hoặc crapi-bff-stepup), cập nhật cả acr theo token mới.
_REFRESH_MARGIN_S = 30


async def _ensure_fresh_access_token(request: Request, session: dict) -> bool:
    """True = session có access token còn hạn (đã làm mới nếu cần). False = hết
    hạn và không làm mới được → caller trả 401 để client đăng nhập lại."""
    exp = _decode_jwt_payload(session.get("access_token", "")).get("exp", 0)
    if exp - time.time() > _REFRESH_MARGIN_S:
        return True
    sid = _session_sid(request)
    if not session.get("refresh_token") or not sid:
        return False
    try:
        r = await _http.post(_kc_token_url(), data={
            "grant_type": "refresh_token", "refresh_token": session["refresh_token"],
            "client_id": session.get("client_id", KEYCLOAK_CLIENT_ID)})
    except Exception as exc:
        await _audit("token_refresh_failed", username=session.get("username"), error=str(exc)[:200])
        return False
    if r.status_code != 200:
        await _audit("token_refresh_failed", username=session.get("username"),
                     status=r.status_code, body=r.text[:200])
        return False
    td = r.json()
    session["access_token"] = td.get("access_token", "")
    session["refresh_token"] = td.get("refresh_token", session["refresh_token"])
    session["acr"] = _decode_jwt_payload(session["access_token"]).get("acr", session.get("acr", ""))
    rec = await _session_store_get(sid)
    if rec:  # giữ created_at gốc — làm mới token KHÔNG kéo dài tuổi phiên (SESSION_MAX_AGE)
        rec["data"] = session
        try:
            ttl = max(1, int(SESSION_MAX_AGE - (time.time() - rec.get("created_at", time.time()))))
            await redis_client.setex(_SESSION_PREFIX + sid, ttl, json.dumps(rec))
        except Exception:
            _sessions[sid] = rec
    await _audit("token_refreshed", username=session.get("username"), acr=session["acr"])
    return True


def _decode_jwt_payload(token: str) -> dict:
    try:
        p = token.split(".")[1]
        return json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
    except Exception:
        return {}


def _client_ip(request: Request) -> str:
    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        return xff.split(",")[0].strip()
    return request.client.host if request.client else "?"


def _external_base(request: Request) -> str:
    """request.base_url chỉ phản ánh Host/scheme của hop bff thấy — KHÔNG phải
    URL bên ngoài client thật sự dùng. WAF (nginx) đứng giữa Gateway và bff
    ghi đè X-Forwarded-Proto về scheme của chính nó (luôn http, vì TLS đã kết
    thúc ở Istio IngressGateway) nên header chuẩn này không tin được ở đây.
    X-Edge-Scheme là header riêng do Lua filter ở Gateway gắn
    (k8s/istio/edge-gateway-cert-header.yaml) — nginx không biết tên này nên
    đi qua nguyên vẹn, giống x-device-cert-info. Thiếu scheme đúng thì OIDC
    redirect_uri sai (http thay vì https), Keycloak/trình duyệt không quay
    lại được BFF."""
    scheme = request.headers.get("x-edge-scheme") or request.headers.get("x-forwarded-proto") or request.url.scheme
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or request.base_url.hostname
    return f"{scheme}://{host}"


def _parse_cert_info(raw: str) -> dict[str, str]:
    """Traefik X-Forwarded-Tls-Client-Cert-Info, URL-encoded (percent-encoded
    `=`/`;`/`"` — must decode before parsing, otherwise every field silently
    fails, no literal `=`/`;` survives). Format is `Field="value";Field2="v2"`
    for the leaf cert, followed by `,Field="value"` (comma, no semicolon) for
    each cert further up the chain — regex-matching `key="value"` pairs and
    keeping only the first occurrence of each key naturally picks the leaf
    cert's fields over the issuer's, regardless of the mixed `;`/`,` separators."""
    raw = urllib.parse.unquote(raw)
    fields: dict[str, str] = {}
    for k, v in re.findall(r'(\w+)="([^"]*)"', raw):
        fields.setdefault(k, v)
    return fields


def _cert_fields_to_device(fields: dict[str, str]) -> dict:
    subject = fields.get("Subject", "")
    san = fields.get("SAN") or fields.get("URI", "")

    m = re.search(r"OU=posture:([A-Za-z0-9_-]+)", subject)
    posture = m.group(1) if m else "unknown"
    device_id = san[len(_DEVICE_URI_PREFIX):] if san.startswith(_DEVICE_URI_PREFIX) else None
    if not device_id:
        return {"device_id": None, "posture": "unknown", "device_trust": "suspicious"}

    device_trust = "trusted" if posture == "compliant" else "suspicious"
    if device_id in _revoked_device_ids():
        # Tái dùng đúng giá trị "suspicious" (không thêm state mới) — mọi nơi
        # gate ghi/OPA rego device_trust_compliant đã kiểm != "suspicious",
        # thêm state riêng "revoked" sẽ vô tình lọt qua các kiểm tra đó
        # (rủi ro hồi quy âm thầm). Log riêng device_revoked để phân biệt lý
        # do khi cần điều tra.
        device_trust = "suspicious"
    return {"device_id": device_id, "posture": posture, "device_trust": device_trust}


def _evaluate_device_cert(request: Request) -> dict:
    """Device posture từ client cert đã verify bằng Device CA ở tầng TLS của
    Istio IngressGateway (k8s/crapi/edge-gateway.yaml). Không cần kiểm gì
    thêm ở đây: giá trị header CHỈ có thể là thật, vì
    k8s/crapi/waf-strip-forged-cert-header.yaml đã xoá nó ở waf's inbound trừ
    khi mТLS peer đúng spiffe://ztlab.local/aws/edge-gateway — không cert
    hợp lệ ở Gateway thì không có request nào tới được BFF để mang header
    giả cả (TLS handshake fail ngay ở Gateway)."""
    cert_info = request.headers.get(_DEVICE_CERT_HEADER_V2, "")
    if not cert_info:
        return {"device_id": None, "posture": "unknown", "device_trust": "suspicious"}
    return _cert_fields_to_device(_parse_cert_info(cert_info))


async def _object_authz_attr(ref: tuple[str, str], username: str) -> str:
    try:
        owners = await redis_client.smembers(object_authz.grant_key(ref))
    except Exception as exc:
        await _audit("object_authz_lookup_error", error=str(exc)[:200])
        return f"{ref[0]}:unknown"
    return object_authz.attribute(ref, owners, username)


async def _learn_object_grants(username: str, method: str, path: str, status: int, content: bytes) -> None:
    if not username or status != 200 or not (
            (method == "GET" and path == object_authz.OWN_LIST_PATH) or
            (method == "POST" and path == object_authz.CREATE_PATH)):
        return
    try:
        refs = object_authz.grants_from_response(method, path, status, json.loads(content))
        for ref in refs:
            key = object_authz.grant_key(ref)
            await redis_client.sadd(key, username)
            if OBJECT_GRANT_TTL > 0:          # 0 = giữ chủ sở hữu vĩnh viễn
                await redis_client.expire(key, OBJECT_GRANT_TTL)
            else:
                await redis_client.persist(key)
    except Exception as exc:
        await _audit("object_grant_learn_error", error=str(exc)[:200])


async def _audit(event: str, **kw: Any) -> None:
    # §1.4: sid + request_id (khoá ghép phiên) vào BODY mọi dòng audit. Lấy từ
    # ContextVar của request hiện tại; call site có thể override bằng kw.
    rec = {"event": event, "service": SERVICE, "cloud": CLOUD, "ts": time.time(),
           "sid": _ctx_sid.get(), "request_id": _ctx_request_id.get(), **kw}
    logger.info(json.dumps(rec))
    if not LOKI_URL:
        return
    try:
        ns = str(int(time.time() * 1e9))
        payload = {"streams": [{"stream": {"job": "bff-audit", "namespace": "crapi", "app": "bff", "cloud": CLOUD},
                                "values": [[ns, json.dumps(rec)]]}]}
        await _http.post(f"{LOKI_URL}/loki/api/v1/push", json=payload, timeout=3)
    except Exception:
        pass


def _mint_crapi_token(email: str, realm_roles: list[str]) -> str:
    crapi_role = DEFAULT_CRAPI_ROLE
    for rr in realm_roles:
        if rr in ROLE_MAP:
            crapi_role = ROLE_MAP[rr]
            if rr == "crapi-admin":
                break
    now = int(time.time())
    claims = {"sub": email, "role": crapi_role, "iat": now, "exp": now + CRAPI_JWT_TTL}
    headers = {"kid": _CRAPI_KID} if _CRAPI_KID else None
    return jose_jwt.encode(claims, _CRAPI_KEY, algorithm="RS256", headers=headers)


def _kc_token_url(realm: str = "") -> str:
    return f"{KEYCLOAK_URL}/realms/{realm or KEYCLOAK_REALM}/protocol/openid-connect/token"


def _is_sensitive(method: str, path: str) -> bool:
    return any(method == m and path.startswith(p) for m, p in SENSITIVE_ACTIONS)


_ADMIN_PREFIXES = ("/identity/api/v2/admin", "/workshop/api/management")
_MECHANIC_PREFIXES = ("/workshop/api/mechanic/service_requests",
                      "/workshop/api/mechanic/mechanic_report")
_WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def _rbac_ok(roles: list[str], method: str, path: str) -> bool:
    """RBAC lớp bff — GƯƠNG của opa/crapi-policies/zta_crapi.rego role_permits_action.
    Cần vì hop bff→crapi-identity (cross-cloud) đi qua OPA OpenStack
    (crosscloud_crapi.rego) chỉ kiểm service_acl, KHÔNG kiểm token người dùng.
    Hop bff→community/workshop (cùng cluster AWS) OPA vẫn kiểm — đây là
    defense-in-depth (giống api-gateway app + OPA của finance app)."""
    rs = set(roles)
    if not rs & {"crapi-user", "crapi-mechanic", "crapi-admin", "soc-analyst"}:
        return False
    # Admin resources require the admin role for reads as well as writes.
    if any(path.startswith(p) for p in _ADMIN_PREFIXES):
        return "crapi-admin" in rs and method in {"GET", "HEAD", "OPTIONS", *_WRITE_METHODS}
    if method in ("GET", "HEAD", "OPTIONS"):
        return True
    if method not in _WRITE_METHODS:
        return False
    if any(path.startswith(p) for p in _MECHANIC_PREFIXES):
        return bool(rs & {"crapi-mechanic", "crapi-admin"})
    # write thường: crapi-user/mechanic/admin (KHÔNG soc-analyst)
    return bool(rs & {"crapi-user", "crapi-mechanic", "crapi-admin"})


# ── health ─────────────────────────────────────────────────────────────────
@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": SERVICE, "device_posture": DEVICE_POSTURE}


# ── OIDC login ─────────────────────────────────────────────────────────────
def _auth_redirect(request: Request, client_id: str, extra: dict | None = None) -> RedirectResponse:
    state = secrets.token_urlsafe(32)
    verifier, challenge = _pkce_pair()
    base = _external_base(request)
    redirect_uri = base + "/auth/callback"
    tok = _sign({"state": state, "code_verifier": verifier, "redirect_uri": redirect_uri, "client_id": client_id})
    params = {
        "client_id": client_id, "response_type": "code", "scope": "openid profile email",
        "redirect_uri": redirect_uri, "state": state,
        "code_challenge": challenge, "code_challenge_method": "S256",
    }
    if extra:
        params.update(extra)
    url = f"{base}/kc/realms/{KEYCLOAK_REALM}/protocol/openid-connect/auth?{urllib.parse.urlencode(params)}"
    resp = RedirectResponse(url, status_code=302)
    resp.set_cookie(PKCE_COOKIE, tok, max_age=300, httponly=True, samesite="lax", secure=HTTPS_ENABLED)
    return resp


@app.get("/login")
async def login(request: Request):
    return _auth_redirect(request, KEYCLOAK_CLIENT_ID)


@app.get("/auth/start")
async def auth_start(request: Request):
    return _auth_redirect(request, KEYCLOAK_CLIENT_ID)


@app.get("/auth/start-stepup")
async def auth_start_stepup(request: Request):
    # client stepup + acr_values=high → Keycloak Conditional-OTP flow
    return _auth_redirect(request, KEYCLOAK_STEPUP_CLIENT_ID, {"acr_values": "high"})


@app.get("/auth/callback")
async def auth_callback(request: Request, code: str = "", state: str = "", error: str = ""):
    if error or not code or not state:
        return RedirectResponse(f"/?login_error={urllib.parse.quote(error or 'missing_params')}", status_code=302)
    pkce = _load(request.cookies.get(PKCE_COOKIE), 300)
    if not pkce or pkce.get("state") != state:
        await _audit("oidc_state_mismatch", ip=_client_ip(request))
        return RedirectResponse("/?login_error=state_mismatch", status_code=302)

    client_id = pkce.get("client_id", KEYCLOAK_CLIENT_ID)
    try:
        r = await _http.post(_kc_token_url(), data={
            "grant_type": "authorization_code", "client_id": client_id, "code": code,
            "redirect_uri": pkce["redirect_uri"], "code_verifier": pkce["code_verifier"],
        })
        if r.status_code != 200:
            await _audit("oidc_token_exchange_failed", status=r.status_code, body=r.text[:200])
            return RedirectResponse("/?login_error=token_exchange", status_code=302)
        td = r.json()
    except Exception as exc:
        await _audit("oidc_token_exchange_error", error=str(exc))
        return RedirectResponse("/?login_error=keycloak_unreachable", status_code=302)

    access_token = td.get("access_token", "")
    claims = _decode_jwt_payload(access_token)
    email = claims.get("email") or claims.get("preferred_username", "")
    username = claims.get("preferred_username", email)
    realm_roles = claims.get("realm_access", {}).get("roles", [])
    acr = claims.get("acr", "")

    device = _evaluate_device_cert(request)
    crapi_token = _mint_crapi_token(email, realm_roles)

    data = {
        "email": email, "username": username, "roles": realm_roles, "acr": acr,
        "access_token": access_token, "refresh_token": td.get("refresh_token", ""),
        "crapi_token": crapi_token, "crapi_token_exp": int(time.time()) + CRAPI_JWT_TTL,
        "client_id": client_id,
        "device_id": device["device_id"], "device_trust": device["device_trust"],
        "device_posture": device["posture"],
        "logged_in_at": time.time(),
    }
    resp = RedirectResponse("/", status_code=302)
    resp.delete_cookie(PKCE_COOKIE)
    sid = await _set_session(resp, data)
    # sid mới tạo phải vào dòng audit: request callback chưa có phiên nên _ctx_sid rỗng, và
    # phiên ngắn (vd lượt BOLA ~40 s, toàn 200) không bao giờ sinh token_refreshed/rbac_denied
    # → không vào bản đồ sid→user của featurizer → lời gọi tấn công mất entity (2026-10-29).
    await _audit("user_login", sid=sid, username=username, email=email, roles=realm_roles, acr=acr,
                 device_id=device["device_id"], device_trust=device["device_trust"],
                 device_posture=device["posture"], stepup=(client_id == KEYCLOAK_STEPUP_CLIENT_ID))
    return resp


@app.get("/auth/logout")
async def logout(request: Request):
    session = await _get_session(request)
    if session and session.get("refresh_token"):
        try:
            await _http.post(f"{KEYCLOAK_URL}/realms/{KEYCLOAK_REALM}/protocol/openid-connect/logout",
                             data={"client_id": KEYCLOAK_CLIENT_ID, "refresh_token": session["refresh_token"]})
        except Exception:
            pass
    resp = RedirectResponse("/", status_code=302)
    await _clear_session(resp, request)
    return resp


@app.api_route("/kc/{path:path}", methods=["GET", "POST"])
async def kc_proxy(path: str, request: Request):
    full = "/" + path
    if not any(full.startswith(p) for p in _KC_PROXY_ALLOWED):
        raise HTTPException(status_code=404)
    target = f"{KEYCLOAK_URL}/{path}"
    if request.url.query:
        target += "?" + request.url.query
    body = await request.body()
    fwd = {k: v for k, v in request.headers.items() if k.lower() not in _HOP_BY_HOP}
    fwd["accept-encoding"] = "identity"
    try:
        kc = await _http.request(request.method, target, headers=fwd, content=body, cookies=dict(request.cookies))
    except Exception as exc:
        await _audit("kc_proxy_error", path=path, error=str(exc))
        raise HTTPException(status_code=502, detail="Keycloak unavailable")

    base = _external_base(request)
    kc_hosts = {h for h in (KC_EXTERNAL_HOST, urllib.parse.urlsplit(KEYCLOAK_PUBLIC_URL).hostname,
                            urllib.parse.urlsplit(KEYCLOAK_URL).hostname) if h}
    kc_re = re.compile(r"https?://(?:" + "|".join(re.escape(h) for h in kc_hosts) + r")(?::\d+)?")
    rewrite = lambda t: kc_re.sub(base + "/kc", t)

    content = kc.content
    ct = kc.headers.get("content-type", "")
    if "html" in ct or "javascript" in ct:
        content = rewrite(content.decode("utf-8", "replace")).encode()
    skip = {"content-encoding", "transfer-encoding", "content-length", "connection"}
    resp = Response(content=content, status_code=kc.status_code, media_type=ct or None)
    for name, val in kc.headers.multi_items():
        n = name.lower()
        if n in skip:
            continue
        if n == "location":
            val = rewrite(val)
        elif n == "set-cookie":
            val = re.sub(r"(?i)(;\s*path=)/realms/", r"\1/kc/realms/", val)
        resp.headers.append(name, val)
    return resp




async def _deny(reason: str, session: dict, method: str, path: str, decided_by: str,
                live_revoked: bool = False) -> JSONResponse:
    """Phản hồi + audit cho một lần từ chối. Dùng chung cho cả hai nơi quyết định nên trình duyệt, luật cảnh báo
    (bff-audit: rbac_denied, step_up_required, device_trust_denied) và bộ trích đặc trưng không thấy khác biệt."""
    user = session.get("username")
    if reason == "invalid_token":
        return JSONResponse({"error": "unauthenticated", "reason": "token_rejected",
                             "login_url": "/auth/start"}, status_code=401)
    if reason == "suspicious_device":
        await _audit("device_trust_denied", username=user, path=path,
                     reason="revoked" if live_revoked else "suspicious", decided_by=decided_by)
        return JSONResponse({"error": "forbidden",
                             "reason": "device_revoked" if live_revoked else "suspicious_device"}, status_code=403)
    if reason == "device_posture":
        await _audit("device_trust_denied", username=user, path=path, reason="posture", decided_by=decided_by)
        return JSONResponse({"error": "forbidden", "reason": "device_posture"}, status_code=403)
    if reason == "insufficient_role":
        await _audit("rbac_denied", username=user, path=path, method=method, roles=session.get("roles"),
                     decided_by=decided_by)
        return JSONResponse({"error": "forbidden", "reason": "insufficient_role"}, status_code=403)
    if reason == "step_up_required":
        await _audit("step_up_required", username=user, path=path, method=method, acr=session.get("acr", ""),
                     decided_by=decided_by)
        return JSONResponse({"error": "step_up_required", "stepup_url": "/auth/start-stepup"}, status_code=401)
    await _audit("pdp_denied", username=user, path=path, method=method, reason=reason, decided_by=decided_by)
    return JSONResponse({"error": "forbidden", "reason": "policy"}, status_code=403)

# ── reverse proxy → crAPI ──────────────────────────────────────────────────
async def _proxy(request: Request, base: str, upstream_path: str,
                 inject: dict[str, str] | None = None) -> Response:
    target = f"{base}{upstream_path}"
    if request.url.query:
        target += "?" + request.url.query
    body = await request.body()
    fwd = {k: v for k, v in request.headers.items() if k.lower() not in _HOP_BY_HOP}
    # client KHÔNG được tự đặt các header tin cậy (x-device-cert-info là tín
    # hiệu nội bộ bff↔Gateway — không được lộ ra hop sau)
    for h in ("authorization", "x-access-token", "x-device-trust", "x-device-posture",
              object_authz.HEADER, _DEVICE_CERT_HEADER_V2):
        fwd.pop(h, None)
        fwd.pop(h.title(), None)
    if inject:
        fwd.update(inject)
    try:
        up = await _http.request(request.method, target, headers=fwd, content=body)
    except Exception as exc:
        await _audit("proxy_error", target=target, error=str(exc))
        raise HTTPException(status_code=502, detail="upstream unavailable")
    skip = {"content-encoding", "transfer-encoding", "content-length", "connection"}
    resp = Response(content=up.content, status_code=up.status_code,
                    media_type=up.headers.get("content-type"))
    for name, val in up.headers.multi_items():
        if name.lower() not in skip:
            resp.headers.append(name, val)
    return resp


# Script chèn vào trang HTML của crAPI: bỏ bước gõ lại email/mật khẩu ở form đăng nhập của SPA.
# SPA chỉ giữ trạng thái đăng nhập trong bộ nhớ (Redux) nên BFF không gán được từ ngoài; script
# dùng chính form của SPA. Chỉ chạy khi cầu nối /identity/api/auth/login trả 200 (đã có phiên BFF);
# mỗi tab chỉ tự gửi form một lần (sessionStorage) để đăng xuất không bị tự đăng nhập lại.
_AUTOLOGIN_JS = """(function () {
  var KEY = 'ztlab_autologin_done';
  function setVal(el, v) {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(el, v);
    el.dispatchEvent(new Event('input', {bubbles: true}));
  }
  fetch('/identity/api/auth/login', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: '{}'})
    .then(function (r) {
      if (!r.ok) { sessionStorage.removeItem(KEY); return; }
      if (sessionStorage.getItem(KEY)) return;
      var t0 = Date.now();
      var iv = setInterval(function () {
        var e = document.getElementById('basic_email'), p = document.getElementById('basic_password');
        if (e && p) {
          clearInterval(iv);
          sessionStorage.setItem(KEY, '1');
          setVal(e, 'sso@ztlab.local');
          setVal(p, 'sso-session');
          var f = e.closest('form');
          setTimeout(function () { if (f.requestSubmit) f.requestSubmit(); }, 150);
        } else if (Date.now() - t0 > 15000) { clearInterval(iv); }
      }, 200);
    }).catch(function () {});
})();
"""
_AUTOLOGIN_TAG = b'<script src="/ztlab-autologin.js"></script>'


def _inject_autologin(resp: Response) -> Response:
    ct = resp.headers.get("content-type", "")
    if resp.status_code != 200 or not ct.startswith("text/html") or b"</body>" not in resp.body:
        return resp
    new = Response(content=resp.body.replace(b"</body>", _AUTOLOGIN_TAG + b"</body>", 1),
                   status_code=200, media_type=ct)
    for k, v in resp.headers.raw:
        if k.lower() not in (b"content-length", b"content-type"):
            new.headers.append(k.decode(), v.decode())
    return new


@app.get("/ztlab-autologin.js")
async def autologin_js():
    return Response(content=_AUTOLOGIN_JS, media_type="application/javascript",
                    headers={"Cache-Control": "no-store"})


@app.post("/identity/api/auth/login")
async def spa_login_bridge(request: Request):
    """Cầu nối cho giao diện crAPI (React SPA).

    SPA chỉ coi là "đã đăng nhập" khi POST /identity/api/auth/login trả về token (lưu trong
    bộ nhớ Redux), còn BFF chặn mọi /identity/* khi chưa có phiên → người dùng đã qua
    Keycloak vẫn quay về trang login. Khi ĐÃ có phiên BFF hợp lệ, trả đúng dạng phản hồi
    đăng nhập của crAPI với token phiên của BFF; mật khẩu người dùng gõ vào form bị bỏ qua
    và KHÔNG được chuyển tiếp tới crAPI. Chưa có phiên → 401 như api_proxy. Mọi lời gọi
    sau đó vẫn đi qua api_proxy (kiểm tra phiên, posture, RBAC, step-up) và Authorization
    do BFF tự gắn, nên không mở thêm quyền nào."""
    session = await _get_session(request)
    if not session or not await _ensure_fresh_access_token(request, session):
        return JSONResponse({"error": "unauthenticated", "login_url": "/auth/start"}, status_code=401)
    await _audit("spa_login_bridge", username=session.get("username"))
    return JSONResponse({"token": session["crapi_token"], "type": "Bearer",
                         "message": "Login successful", "mfaRequired": False})


@app.api_route("/{svc}/{path:path}", methods=["GET", "HEAD", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"])
async def api_proxy(svc: str, path: str, request: Request):
    if svc not in _BACKENDS:
        return await _proxy(request, CRAPI_WEB_URL, request.url.path)  # rơi về static
    full_path = f"/{svc}/{path}"
    session = await _get_session(request)
    if not session:
        return JSONResponse({"error": "unauthenticated", "login_url": "/auth/start"}, status_code=401)
    if not await _ensure_fresh_access_token(request, session):
        return JSONResponse({"error": "unauthenticated", "reason": "token_expired",
                             "login_url": "/auth/start"}, status_code=401)

    # device trust: suspicious → chặn ghi (gương device_trust_compliant của OPA;
    # OPA OpenStack không kiểm cái này cho hop identity)
    #
    # Phần 3.2 (remediation 2026-09-19): device_trust ở session được chốt MỘT
    # LẦN lúc /auth/callback (login) — một phiên đã đăng nhập TRƯỚC KHI cert
    # bị thu hồi sẽ giữ nguyên "trusted" trong session dù cert đã vào
    # revocation list SAU đó, nếu chỉ đọc session. Kiểm LẠI danh sách thu hồi
    # TƯƠI trên MỖI request ghi (không cache theo session) để thu hồi có hiệu
    # lực ngay cho phiên đang hoạt động, không phải chỉ chặn được lần đăng
    # nhập tiếp theo.
    device_id = session.get("device_id")
    live_revoked = bool(device_id) and device_id in _revoked_device_ids()
    device_trust = "suspicious" if live_revoked else session.get("device_trust", "suspicious")
    if ZT_ENFORCE_AT != "pdp":
        reason = ""
        if device_trust == "suspicious" and request.method in _WRITE_METHODS:
            reason = "suspicious_device"
        elif not _rbac_ok(session.get("roles", []), request.method, full_path):
            reason = "insufficient_role"
        elif _is_sensitive(request.method, full_path) and session.get("acr") != "high":
            reason = "step_up_required"
        if reason:
            return await _deny(reason, session, request.method, full_path, "bff", live_revoked)

    inject = {
        "authorization": f"Bearer {session['crapi_token']}",
        "x-access-token": session["access_token"],
        "x-device-trust": device_trust,
        "x-device-posture": session.get("device_posture", "unknown"),
        "x-forwarded-for": _client_ip(request),
    }
    ref = object_authz.object_ref(request.method, full_path + ("?" + request.url.query if request.url.query else ""))
    if ref:
        inject[object_authz.HEADER] = await _object_authz_attr(ref, session.get("username", ""))
    resp = await _proxy(request, _BACKENDS[svc], full_path, inject)
    pdp_reason = resp.headers.get(_PDP_REASON_HEADER, "")
    if pdp_reason:
        if resp.status_code == 403:
            return await _deny(pdp_reason, session, request.method, full_path, "pdp", live_revoked)
        del resp.headers[_PDP_REASON_HEADER]  # tín hiệu nội bộ, không trả ra trình duyệt
    await _learn_object_grants(session.get("username", ""), request.method, full_path, resp.status_code, resp.body)
    if _is_sensitive(request.method, full_path) and resp.status_code < 400:
        await _audit("sensitive_action_ok", username=session.get("username"),
                     path=full_path, method=request.method, status=resp.status_code)
    return resp


# fallthrough: mọi path còn lại → crapi-web (index.html / static / images)
@app.api_route("/{path:path}", methods=["GET", "HEAD"])
async def static_proxy(path: str, request: Request):
    return _inject_autologin(await _proxy(request, CRAPI_WEB_URL, request.url.path))


@app.get("/")
async def root(request: Request):
    return _inject_autologin(await _proxy(request, CRAPI_WEB_URL, "/"))
