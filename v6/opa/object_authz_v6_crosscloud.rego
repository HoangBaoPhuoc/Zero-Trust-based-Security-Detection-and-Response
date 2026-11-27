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

decision := {
  "allowed": allow,
  "object_kind": _logged_kind,
  "object_verdict": _logged_verdict,
  "object_shadow_deny": object_shadow_deny,
}
