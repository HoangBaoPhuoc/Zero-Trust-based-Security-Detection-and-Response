package zta.crapi.crosscloud

import future.keywords.if

_veh := "081a167d-c682-4068-af23-4c6356449287"

_owners := {"vehicle": {_veh: ["victim12"]}, "report": {"7": ["victim01"]}}

_req(p) := {"attributes": {"request": {"http": {"method": "GET", "path": p, "headers": {}}}}}

test_owner if {
  d := decision with input as _req(sprintf("/identity/api/v2/vehicle/%s/location", [_veh]))
    with kc_payload as {"preferred_username": "victim12"} with kc_valid as true
    with data.zta_owners as _owners with allow as true
  d.object_verdict == "owner"
  d.allowed == true
}

test_foreign if {
  d := decision with input as _req(sprintf("/identity/api/v2/vehicle/%s/location", [_veh]))
    with kc_payload as {"preferred_username": "victim11"} with kc_valid as true
    with data.zta_owners as _owners with allow as true
  d.object_verdict == "foreign"
  d.object_shadow_deny == true
  d.allowed == true   # shadow: allow does not change
}

test_unknown_object_is_unknown_not_foreign if {
  d := decision with input as _req("/identity/api/v2/vehicle/aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa/location")
    with kc_payload as {"preferred_username": "victim11"} with kc_valid as true
    with data.zta_owners as _owners with allow as true
  d.object_verdict == "unknown"
}

test_no_valid_token_is_unknown if {
  d := decision with input as _req(sprintf("/identity/api/v2/vehicle/%s/location", [_veh]))
    with kc_valid as false with data.zta_owners as _owners with allow as true
  d.object_verdict == "unknown"
}

test_report_foreign if {
  d := decision with input as _req("/workshop/api/mechanic/mechanic_report?report_id=7")
    with kc_payload as {"preferred_username": "victim02"} with kc_valid as true
    with data.zta_owners as _owners with allow as true
  d.object_verdict == "foreign"
  d.object_kind == "report"
}

test_non_object_request_has_none if {
  d := decision with input as _req("/identity/health_check") with allow as true
  d.object_verdict == "none"
}

test_forged_token_without_jwks_is_unknown if {
  r := _req(sprintf("/identity/api/v2/vehicle/%s/location", [_veh]))
  inp := json.patch(r, [{"op": "add", "path": "/attributes/request/http/headers", "value": {"x-access-token": "a.b.c"}}])
  d := decision with input as inp with data.kc_oidc as {"jwks_raw": ""} with data.zta_owners as _owners with allow as true
  d.object_verdict == "unknown"
}
