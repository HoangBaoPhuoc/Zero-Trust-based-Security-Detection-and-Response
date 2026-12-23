package system.log

# Che bí mật trong decision log TRƯỚC khi OPA ghi ra console (Promtail -> Loki).
# Trước bản này, log chứa nguyên token Keycloak, token crAPI (hạn 3600 s) và cookie phiên: ai đọc được
# Loki là dùng lại được phiên của người khác.
#
# Giữ header.payload của JWT và phần định danh phiên trong cookie, chỉ bỏ CHỮ KÝ. Token hoặc cookie mất chữ ký thì không
# dùng lại được, còn bộ trích đặc trưng (ml/features_v2.py::jwt_user, tests/phaseb_gate.py::_decode_sid)
# vẫn đọc được tên người dùng và sid như cũ.
# Tài liệu: https://www.openpolicyagent.org/docs/management-decision-logs (mask, upsert)

import future.keywords.contains
import future.keywords.if
import future.keywords.in

_hdr := object.get(object.get(object.get(object.get(input.input, "attributes", {}), "request", {}), "http", {}), "headers", {})

_base := "/input/attributes/request/http/headers/"

_jwt_headers := {"x-access-token", "authorization"}

# JWT (có hoặc không có tiền tố Bearer): bỏ đoạn chữ ký
mask contains {"op": "upsert", "path": concat("", [_base, h]), "value": v} if {
	some h in _jwt_headers
	raw := _hdr[h]
	regex.match(`^(?i:bearer\s+)?[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`, raw)
	v := regex.replace(raw, `\.[A-Za-z0-9_-]*$`, ".REDACTED")
}

# Giá trị khác (Basic, token mờ, ...): bỏ hẳn
mask contains {"op": "upsert", "path": concat("", [_base, h]), "value": "REDACTED"} if {
	some h in _jwt_headers
	raw := _hdr[h]
	not regex.match(`^(?i:bearer\s+)?[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$`, raw)
}

# Cookie: chỉ giữ phần định danh của phiên BFF, bỏ chữ ký và mọi cookie khác (Keycloak, PKCE)
mask contains {"op": "upsert", "path": concat("", [_base, "cookie"]), "value": v} if {
	raw := _hdr.cookie
	parts := [sprintf("ztlab_bff_session=%s.REDACTED", [m[1]]) |
		some m in regex.find_all_string_submatch_n(`(?:^|;\s*)ztlab_bff_session=([A-Za-z0-9_-]+)`, raw, 1)
	]
	v := concat("; ", array.concat(parts, ["others=REDACTED"]))
}

mask contains sprintf("%s%s", [_base, h]) if {
	some h in {"set-cookie", "proxy-authorization"}
	_hdr[h]
}
