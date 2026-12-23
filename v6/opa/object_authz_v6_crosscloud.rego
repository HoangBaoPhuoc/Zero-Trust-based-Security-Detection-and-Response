package zta.crapi.crosscloud

# v6 cho OPA OpenStack (PDP của crapi-identity, hop bff -> identity). Cùng ý nghĩa với object_authz_v6.rego (AWS) nhưng:
#   - package zta.crapi.crosscloud (file này THÊM vào, không sửa crosscloud_crapi.rego);
#   - token người dùng lấy từ header x-access-token (JWT Keycloak), tự kiểm chữ ký bằng data.kc_oidc.jwks_raw
#     (ConfigMap opa-jwks-data, volume đã có và optional; v6 ghi cả kc_oidc lẫn zta_owners vào data.json);
#   - chỉ request đọc vehicle location và mechanic report, như v5.
# Chế độ SHADOW: `allowed` = `allow` của crosscloud_crapi.rego, không đổi; verdict chỉ để ghi log.

import future.keywords.if
import future.keywords.in

_path_parts := split(path, "?")

_path_only := _path_parts[0]

_query := _path_parts[1] if { count(_path_parts) > 1 }

default _query := ""

object_ref := ["vehicle", lower(m[0][1])] if {
  method == "GET"
  m := regex.find_all_string_submatch_n(`^/identity/api/v2/vehicle/([0-9a-fA-F-]{36})/location$`, _path_only, 1)
  count(m) == 1
}

object_ref := ["report", sprintf("%d", [to_number(ids[0])])] if {
  method == "GET"
  _path_only == "/workshop/api/mechanic/mechanic_report"
  ids := [v |
    some p in split(_query, "&")
    startswith(p, "report_id=")
    v := substring(p, 10, -1)
    regex.match(`^[0-9]{1,18}$`, v)
  ]
  count(ids) == 1
}

# ── Người gọi: JWT Keycloak đã xác thực chữ ký ──────────────────────────────
default _expected_issuer := "http://keycloak.ztlab.local:8180/realms/ztlab"

_expected_issuer := iss if {
  iss := data.kc_oidc.issuer
  iss != ""
}

_kc_token := headers["x-access-token"] if { headers["x-access-token"] != "" }

_kc_verify := io.jwt.decode_verify(_kc_token, {
  "cert": data.kc_oidc.jwks_raw,
  "iss": _expected_issuer,
  "aud": "crapi-bff",
}) if {
  data.kc_oidc.jwks_raw != ""
}

kc_payload := _kc_verify[2] if { _kc_verify[0] == true }

kc_valid if {
  kc_payload.iss == _expected_issuer
  kc_payload.exp > time.now_ns() / 1000000000
}

default object_caller := ""

object_caller := lower(kc_payload.preferred_username) if {
  kc_valid
  is_string(kc_payload.preferred_username)
}

# ── Chủ sở hữu theo dữ liệu của PDP (data.zta_owners, top-level: không đệ quy vào package này) ─
default _owners_doc := {}

_owners_doc := data.zta_owners

object_owners := {u |
  some u in object.get(object.get(_owners_doc, object_ref[0], {}), object_ref[1], [])
}

_verdict := "unknown" if { object_caller == "" }

_verdict := "unknown" if {
  object_caller != ""
  count(object_owners) == 0
}

_verdict := "owner" if {
  object_caller != ""
  object_caller in object_owners
}

_verdict := "foreign" if {
  object_caller != ""
  count(object_owners) > 0
  not object_caller in object_owners
}

object_verdict := _verdict if { object_ref }

default object_shadow_deny := false

object_shadow_deny if { object_verdict == "foreign" }

default _logged_verdict := "none"

_logged_verdict := object_verdict

default _logged_kind := "none"

_logged_kind := object_ref[0]

# ── Cổng người dùng cho hop bff -> crapi-identity ───────────────────────────
# crosscloud_crapi.rego chỉ kiểm SVID, service_acl và posture. Token, vai trò, độ tin cậy thiết bị và step-up
# trước đây chỉ do BFF kiểm, tức PDP phía OpenStack không quyết định các điều kiện đó. Phần dưới dùng cùng
# quy tắc với keycloak_gate của AWS (opa/crapi-policies/zta_crapi.rego).
#
# user_gate_enforced = false: chỉ ghi user_gate vào log, `allowed` không đổi.
# user_gate_enforced = true : PDP từ chối thật. Chỉ bật khi log cho thấy lưu lượng hợp lệ 100 % là "pass".
user_gate_enforced := false

_from_bff if {
  source_principal == "spiffe://ztlab.local/aws/bff"
  destination_principal == "spiffe://ztlab.local/openstack/crapi-identity"
}

user_gate_applies if {
  _from_bff
  not public_path
}

_roles := {r | some r in kc_payload.realm_access.roles} if { kc_valid }

default _roles := set()

_is_read if { method in ["GET", "HEAD", "OPTIONS"] }

_is_write if { method in ["POST", "PUT", "PATCH", "DELETE"] }

_admin_path if { startswith(path, "/identity/api/v2/admin") }

_role_ok if { _is_read; not _admin_path; count(_roles & {"crapi-user", "crapi-mechanic", "crapi-admin", "soc-analyst"}) > 0 }

_role_ok if { _is_write; not _admin_path; count(_roles & {"crapi-user", "crapi-mechanic", "crapi-admin"}) > 0 }

_role_ok if { _admin_path; _is_read; "crapi-admin" in _roles }

_role_ok if { _admin_path; _is_write; "crapi-admin" in _roles }

# Ở hop này header thiết bị PHẢI có mặt khi ghi: BFF luôn đặt, thiếu nghĩa là request không đi đúng đường.
_device_trust_ok if { not _is_write }

_device_trust_ok if { _is_write; headers["x-device-trust"]; headers["x-device-trust"] != "suspicious" }

_posture_ok if { not _is_write }

_posture_ok if { _is_write; headers["x-device-posture"] == "compliant" }

_sensitive if {
  method == "POST"
  some p in ["/identity/api/v2/user/reset-password", "/identity/api/v2/user/change-email"]
  startswith(path, p)
}

_step_up_ok if { not _sensitive }

_step_up_ok if { _sensitive; kc_payload.acr == "high" }

_user_gate_reason := "invalid_token" if {
  not kc_valid
} else := "suspicious_device" if {
  not _device_trust_ok
} else := "insufficient_role" if {
  not _role_ok
} else := "device_posture" if {
  not _posture_ok
} else := "step_up_required" if {
  not _step_up_ok
} else := "none"

default user_gate := "not_applicable"

user_gate := "pass" if { user_gate_applies; _user_gate_reason == "none" }

user_gate := _user_gate_reason if { user_gate_applies; _user_gate_reason != "none" }

_gate_blocks if {
  user_gate_enforced
  user_gate_applies
  _user_gate_reason != "none"
}

default final_allow := false

final_allow if { allow; not _gate_blocks }

default deny_reason := "unspecified"

deny_reason := "none" if {
  final_allow
} else := _user_gate_reason if {
  _gate_blocks
} else := "invalid_svid" if {
  not startswith(source_principal, "spiffe://ztlab.local/")
} else := "service_acl" if {
  not allowed_by_acl
} else := "device_posture" if {
  not posture_compliant
}

default _deny_headers := {}

_deny_headers := {"x-zt-deny-reason": deny_reason} if { not final_allow; _from_bff }

# Người dùng đứng sau yêu cầu BỊ TỪ CHỐI, để luật cảnh báo đếm theo từng chủ thể. Chỉ lấy từ token đã kiểm chữ ký.
# Chỉ thêm khi từ chối: decision log của yêu cầu được phép giữ nguyên từng trường, dữ liệu học máy không đổi.
default _deny_subject := {}

_deny_subject := {"user": lower(kc_payload.preferred_username)} if {
  not final_allow
  kc_valid
  is_string(kc_payload.preferred_username)
}

decision := object.union(_deny_subject, {
  "allowed": final_allow,
  "deny_reason": deny_reason,
  "headers": _deny_headers,
  "user_gate": user_gate,
  "object_kind": _logged_kind,
  "object_verdict": _logged_verdict,
  "object_shadow_deny": object_shadow_deny,
})
