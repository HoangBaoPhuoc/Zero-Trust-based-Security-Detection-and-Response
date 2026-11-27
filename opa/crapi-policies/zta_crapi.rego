package zta.crapi.authz

# PDP cho ứng dụng mục tiêu crAPI (cluster AWS). Envoy ext_authz path
# `zta/crapi/authz/allow`. Xem KE-HOACH-CRAPI.md Phase 3 + TARGET-CRAPI.md §5.
#
# Khác opa/policies/zta_policy.rego (finance):
#   - Token Keycloak người dùng đọc từ header `X-Access-Token` (bff đặt); header
#     `Authorization` mang token crAPI-native (crAPI cần) nên KHÔNG dùng để authz.
#   - `aud` = "crapi-bff".
#   - RBAC map sang path crAPI (crapi-user/mechanic/admin/soc-analyst).
#   - GIỮ: device posture + device trust + step-up (theo LOẠI hành động).
#   - BỎ: fraud-gate score, ngưỡng VND, daily_cumulative, /transactions/execute.
#   - `internal_service_request` (chống lateral movement) — GIỮ nguyên cơ chế,
#     dữ liệu từ data.zta.crapi.generated.service_acl.

import future.keywords.if
import future.keywords.in

default allow := false

headers          := input.attributes.request.http.headers
method           := input.attributes.request.http.method
path             := input.attributes.request.http.path
source_principal := object.get(
  object.get(input.attributes, "source", {}), "principal",
  object.get(object.get(input, "source", {}), "principal", ""))

# ── JWT Keycloak (X-Access-Token; fallback Authorization cho client test) ────
bearer_token := t if {
  raw := headers["x-access-token"]
  raw != ""
  t := raw
}

bearer_token := t if {
  not headers["x-access-token"]
  raw := headers["authorization"]
  startswith(raw, "Bearer ")
  t := substring(raw, 7, -1)
}

# Giai đoạn B §1.1: JWKS/discovery nay đọc TỪ DATA DOCUMENT CỤC BỘ, KHÔNG còn
# http.send trên đường quyết định. Lý do: http.send(force_cache 300s) cross-cloud
# làm OPA nạp lại JWKS/discovery qua WAN mỗi 300s → đỉnh p99 100–410ms, một thành
# phần tuần hoàn chu kỳ 300s trong toàn bộ telemetry (nhiễu hệ thống, không liên
# quan tấn công). CronJob k8s/crapi/opa-jwks-cronjob.yaml fetch JWKS + OIDC
# discovery mỗi 5 phút và ghi ConfigMap `opa-jwks-data` (key data.json) →
# mount /policies-data → OPA nạp thành data.zta.crapi.kc (OPA chạy với --watch
# nên đọc tươi khi CronJob ghi đè). Chỉ AWS PDP cần cái này; OpenStack crosscloud
# không verify token nên volume để optional (opa.yaml dùng chung 2 cluster).
#
# HẠN CHẾ (ghi vào baocao-hatang/HAN-CHE-VA-HUONG-PHAT-TRIEN.md): nếu Keycloak xoay khoá ký
# giữa hai lần CronJob (≤5 phút), token ký bằng khoá mới bị từ chối tới khi
# đồng bộ. Chấp nhận được trong lab (Keycloak không tự xoay khoá theo lịch).
# Data document mout ngoài package này (data.kc_oidc.*, do opa-jwks-cronjob.yaml
# ghi). KHÔNG dùng data.zta.crapi.* vì package này LÀ zta.crapi.authz — tham
# chiếu data.zta.crapi kéo cả package vào → OPA báo rego_recursion_error.
default expected_issuer := "http://keycloak.ztlab.local:8180/realms/ztlab"

expected_issuer := iss if {
  iss := data.kc_oidc.issuer
  iss != ""
}

jwt_verify_result := io.jwt.decode_verify(bearer_token, {
  "cert": data.kc_oidc.jwks_raw,
  "iss": expected_issuer,
  "aud": "crapi-bff",
}) if {
  data.kc_oidc.jwks_raw != ""
}

jwt_signature_valid if { jwt_verify_result[0] == true }

jwt_payload := jwt_verify_result[2] if { jwt_signature_valid }

valid_jwt if {
  jwt_signature_valid
  jwt_payload.iss == expected_issuer
  jwt_payload.exp > time.now_ns() / 1000000000
}

realm_roles := jwt_payload.realm_access.roles if { jwt_signature_valid }
default realm_roles := []

# ── RBAC: role Keycloak → (method, path-prefix crAPI) ───────────────────────
# soc-analyst: chỉ đọc. crapi-user: đọc + hành động cơ bản. crapi-mechanic:
# thêm mechanic endpoints. crapi-admin: thêm admin/management.
role_read_ok if {
  some r in realm_roles
  r in {"crapi-user", "crapi-mechanic", "crapi-admin", "soc-analyst"}
  method in ["GET", "OPTIONS", "HEAD"]
  not admin_path
}

role_read_ok if {
  "crapi-admin" in realm_roles
  method in ["GET", "OPTIONS", "HEAD"]
  admin_path
}

role_write_ok if {
  some r in realm_roles
  r in {"crapi-user", "crapi-mechanic", "crapi-admin"}
  method in ["POST", "PUT", "PATCH", "DELETE"]
  not admin_path
  not mechanic_only_path
}

role_write_ok if {
  some r in realm_roles
  r in {"crapi-mechanic", "crapi-admin"}
  method in ["POST", "PUT", "PATCH", "DELETE"]
  mechanic_only_path
}

role_write_ok if {
  "crapi-admin" in realm_roles
  method in ["POST", "PUT", "PATCH", "DELETE"]
}

admin_path if { startswith(path, "/identity/api/v2/admin") }
admin_path if { startswith(path, "/workshop/api/management") }
mechanic_only_path if { startswith(path, "/workshop/api/mechanic/service_requests") }
mechanic_only_path if { startswith(path, "/workshop/api/mechanic/mechanic_report") }

role_permits_action if { role_read_ok }
role_permits_action if { role_write_ok }

# ── Device posture / trust (bff đặt header) ─────────────────────────────────
posture_compliant if { not headers["x-device-posture"] }
posture_compliant if { headers["x-device-posture"] == "compliant" }

device_trust_compliant if { not headers["x-device-trust"] }
device_trust_compliant if { headers["x-device-trust"] != "suspicious" }

# ── Step-up: hành động nhạy cảm cần acr=high (theo LOẠI, không theo số tiền) ─
sensitive_crapi_action if {
  method == "POST"
  some p in [
    "/workshop/api/shop/orders",
    "/workshop/api/shop/orders/return_order",
    "/identity/api/v2/user/reset-password",
    "/identity/api/v2/user/change-email",
  ]
  startswith(path, p)
}

step_up_satisfied if { jwt_payload.acr == "high" }

# ── service_acl (chống lateral movement — GIỮ cơ chế finance) ───────────────
service_acl := data.zta.crapi.generated.service_acl

allowed_by_acl if {
  allowed_paths := service_acl[source_principal][destination_principal][method]
  some p in allowed_paths
  startswith(path, p)
}

destination_principal := object.get(
  object.get(input.attributes, "destination", {}), "principal",
  object.get(object.get(input, "destination", {}), "principal", ""))

valid_svid if { startswith(source_principal, "spiffe://ztlab.local/") }

# ── Quyết định ─────────────────────────────────────────────────────────────
allow if { public_path }
allow if { internal_service_request }

public_path if { path in ["/health", "/ready", "/metrics", "/identity/health_check"] }
public_path if { startswith(path, "/metrics") }
# crAPI public auth endpoints (signup/login/OTP) — không cần Keycloak token
public_path if {
  method == "POST"
  some p in [
    "/identity/api/auth/signup",
    "/identity/api/auth/login",
    "/identity/api/auth/forget-password",
    "/identity/api/auth/v2/check-otp",
    "/identity/api/auth/v3/check-otp",
    "/identity/api/auth/v2.7/user/login-with-token",
    "/identity/api/auth/v4.0/user/login-with-token",
    "/identity/api/auth/verify",
    "/workshop/api/mechanic/signup",
  ]
  startswith(path, p)
}
public_path if { method == "GET"; startswith(path, "/identity/api/auth/jwks.json") }
# BFF OIDC bootstrap (services/bff/main.py) — điểm vào DUY NHẤT của crAPI, phải
# vào được TRƯỚC KHI có session/token. Áp cho cả hop Traefik→waf (A3 — không có
# source_principal vì Traefik không trong mesh) lẫn waf→bff — thiếu rule này thì
# public_path/internal_service_request đều fail (không SVID) và OPA chặn luôn
# bước đăng nhập đầu tiên, trước khi có cơ hội kiểm token/device/RBAC.
public_path if {
  method in ["GET", "POST"]
  some p in ["/auth/start", "/auth/callback", "/auth/logout", "/login", "/kc"]
  startswith(path, p)
}
# Phần 1.3 (remediation 2026-09) — biên Traefik→waf (không SPIFFE, dựa vào
# X-Edge-Marker) đã bị THÁO BỎ. Biên mới là Istio IngressGateway
# (spiffe://ztlab.local/aws/edge-gateway, k8s/crapi/edge-gateway.yaml) →
# waf, hop này có source_principal THẬT và được service_acl (generated)
# cho phép qua edge `aws/edge-gateway -> aws/waf` — internal_service_request
# ở dưới xử lý hop này như mọi hop mТLS khác, không cần rule public_path
# riêng nào nữa. (Không còn X-Edge-Marker/EDGE_MARKER ở đâu trong codebase.)

# crapi-web static — bff → crapi-web GET
public_path if {
  method in ["GET", "HEAD"]
  startswith(source_principal, "spiffe://ztlab.local/aws/bff")
  destination_principal == "spiffe://ztlab.local/aws/crapi-web"
}

internal_service_request if {
  valid_svid
  allowed_by_acl
  keycloak_gate
}

# Với hop bff→backend, Keycloak token của người dùng cuối (X-Access-Token) là
# lớp authz người-dùng thật; hop community/workshop→identity là service-to-
# service (không có token người dùng ở header đó) — cho qua theo service_acl.
keycloak_gate if {
  not startswith(source_principal, "spiffe://ztlab.local/aws/bff")
}

keycloak_gate if {
  startswith(source_principal, "spiffe://ztlab.local/aws/bff")
  valid_jwt
  role_permits_action
  posture_ok
  device_trust_ok
  step_up_ok
}

# Device posture + device trust là tín hiệu "dynamic policy" (tenet 7) — áp cho
# hành động GHI và hành động nhạy cảm, KHỚP với BFF `_rbac_ok` (chỉ chặn
# suspicious device ở POST/PUT/PATCH/DELETE) và KE-HOACH-CRAPI.md §3.2
# ("áp cho sensitive_crapi_action"). Đọc thường (GET/HEAD, không nhạy cảm) vẫn
# đủ mạnh bằng valid_jwt + RBAC + valid_svid + mТLS.
strong_control_required if { method in ["POST", "PUT", "PATCH", "DELETE"] }
strong_control_required if { sensitive_crapi_action }

posture_ok if { not strong_control_required }
posture_ok if { strong_control_required; posture_compliant }

device_trust_ok if { not strong_control_required }
device_trust_ok if { strong_control_required; device_trust_compliant }

step_up_ok if { not sensitive_crapi_action }
step_up_ok if { sensitive_crapi_action; step_up_satisfied }

# ── Audit ──────────────────────────────────────────────────────────────────
audit_log := {
  "timestamp":      time.now_ns(),
  "action":         method,
  "resource":       path,
  "decision":       allow,
  "svid":           source_principal,
  "device_posture": object.get(headers, "x-device-posture", "not_reported"),
  "device_trust":   object.get(headers, "x-device-trust", "not_reported"),
  "step_up":        object.get(jwt_payload, "acr", "none"),
}
