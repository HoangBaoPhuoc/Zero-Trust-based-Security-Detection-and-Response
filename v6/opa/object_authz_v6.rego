package zta.crapi.authz

# v6 — quyền sở hữu object nằm TRONG PDP.
#
# File này THÊM vào package zta.crapi.authz (không sửa zta_crapi.rego). PDP tự quyết định
# "object này của ai" từ:
#   - danh tính người gọi: JWT Keycloak ĐÃ XÁC THỰC CHỮ KÝ (jwt_payload, đã có trong zta_crapi.rego),
#     không phải header do BFF tự khai;
#   - dữ liệu sở hữu: data.zta_owners, do job owners-sync ghi vào ConfigMap (cùng mẫu với JWKS).
#     Định dạng: {"zta_owners": {"vehicle": {"<uuid chữ thường>": ["user"]}, "report": {"<id>": ["user"]}}}
#
# Chế độ SHADOW: quyết định cho phép/từ chối (`allow`) KHÔNG đổi. Kết quả đối tượng chỉ được ghi vào
# decision log (trường result) để phát hiện, không để chặn. Muốn Envoy ghi được các trường này, đổi path
# của ext_authz sang `zta/crapi/authz/decision` (kết quả là object có khóa `allowed`).

import future.keywords.if
import future.keywords.in

# ── Tách path và query ──────────────────────────────────────────────────────
_path_parts := split(path, "?")

_path_only := _path_parts[0]

_query := _path_parts[1] if { count(_path_parts) > 1 }

default _query := ""

# ── Object trong request (chỉ request ĐỌC, cùng phạm vi với B_AUTHZ của v5) ──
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

# ── Người gọi: từ token đã xác thực ─────────────────────────────────────────
default object_caller := ""

object_caller := lower(jwt_payload.preferred_username) if {
  valid_jwt
  is_string(jwt_payload.preferred_username)
}

# ── Chủ sở hữu theo dữ liệu của PDP ─────────────────────────────────────────
# Chỉ tham chiếu data.zta_owners (KHÔNG tham chiếu cả `data`: package này nằm trong data.zta.* nên sẽ đệ quy).
default _owners_doc := {}

_owners_doc := data.zta_owners

object_owners := {u |
  some u in object.get(object.get(_owners_doc, object_ref[0], {}), object_ref[1], [])
}

# ── Kết luận: owner | foreign | unknown (không phải request object thì không có) ─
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

# ── Kết quả trả cho Envoy: `allowed` giữ NGUYÊN `allow`; phần còn lại chỉ để ghi log ─
default _logged_verdict := "none"

_logged_verdict := object_verdict

default _logged_kind := "none"

_logged_kind := object_ref[0]

# ── Lý do từ chối ───────────────────────────────────────────────────────────
# Ghi vào decision log để phân biệt "sai quyền" với "gọi ngoài service_acl", và trả cho BFF qua header
# để BFF chỉ còn việc diễn đạt lại cho trình duyệt (vd. chuyển step_up_required thành luồng OTP).
# Thứ tự giống thứ tự kiểm tra trước đây của BFF nên phản hồi tới người dùng không đổi.
default deny_reason := "unspecified"

deny_reason := "none" if {
  allow
} else := "invalid_svid" if {
  not valid_svid
} else := "service_acl" if {
  not allowed_by_acl
} else := "invalid_token" if {
  not valid_jwt
} else := "suspicious_device" if {
  not device_trust_ok
} else := "insufficient_role" if {
  not role_permits_action
} else := "device_posture" if {
  not posture_ok
} else := "step_up_required" if {
  not step_up_ok
}

# Chỉ trả lý do cho BFF; workload khác bị từ chối thì không được biết vì sao.
default _deny_headers := {}

_deny_headers := {"x-zt-deny-reason": deny_reason} if {
  not allow
  source_principal == "spiffe://ztlab.local/aws/bff"
}

# Người dùng đứng sau yêu cầu BỊ TỪ CHỐI, để luật cảnh báo đếm theo từng chủ thể. Chỉ lấy từ token đã kiểm chữ ký.
# Chỉ thêm khi từ chối: decision log của yêu cầu được phép giữ nguyên từng trường, dữ liệu học máy không đổi.
default _deny_subject := {}

_deny_subject := {"user": lower(jwt_payload.preferred_username)} if {
  not allow
  valid_jwt
  is_string(jwt_payload.preferred_username)
}

decision := object.union(_deny_subject, {
  "allowed": allow,
  "deny_reason": deny_reason,
  "headers": _deny_headers,
  "object_kind": _logged_kind,
  "object_verdict": _logged_verdict,
  "object_shadow_deny": object_shadow_deny,
})
