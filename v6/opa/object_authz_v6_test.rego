package zta.crapi.authz

import future.keywords.if
import future.keywords.in

# Chạy: opa test opa/crapi-policies v6/opa   (các file v5 giữ nguyên, v6 chỉ thêm quy tắc)

_veh := "081a167d-c682-4068-af23-4c6356449287"

_owners := {"vehicle": {_veh: ["victim12"]}, "report": {"7": ["victim01"]}}

_req(p) := {"attributes": {"request": {"http": {"method": "GET", "path": p, "headers": {}}}}}

test_owner_reads_own_vehicle if {
  d := decision with input as _req(sprintf("/identity/api/v2/vehicle/%s/location", [_veh]))
    with jwt_payload as {"preferred_username": "victim12"}
    with valid_jwt as true
    with data.zta_owners as _owners
  d.object_verdict == "owner"
  d.object_shadow_deny == false
}

test_other_user_reading_the_vehicle_is_foreign if {
  d := decision with input as _req(sprintf("/identity/api/v2/vehicle/%s/location", [_veh]))
    with jwt_payload as {"preferred_username": "victim11"}
    with valid_jwt as true
    with data.zta_owners as _owners
  d.object_verdict == "foreign"
  d.object_shadow_deny == true
  d.object_kind == "vehicle"
}

test_uppercase_uuid_is_normalised if {
  d := decision with input as _req(sprintf("/identity/api/v2/vehicle/%s/location", [upper(_veh)]))
    with jwt_payload as {"preferred_username": "victim11"}
    with valid_jwt as true
    with data.zta_owners as _owners
  d.object_verdict == "foreign"
}

test_object_without_owner_data_is_unknown_never_foreign if {
  d := decision with input as _req(sprintf("/identity/api/v2/vehicle/%s/location", [_veh]))
    with jwt_payload as {"preferred_username": "victim11"}
    with valid_jwt as true
    with data.zta_owners as {}
  d.object_verdict == "unknown"
  d.object_shadow_deny == false
}

test_missing_owner_data_document_is_unknown if {
  d := decision with input as _req(sprintf("/identity/api/v2/vehicle/%s/location", [_veh]))
    with jwt_payload as {"preferred_username": "victim11"}
    with valid_jwt as true
  d.object_verdict == "unknown"
}

test_unverified_token_gives_no_caller_so_unknown if {
  d := decision with input as _req(sprintf("/identity/api/v2/vehicle/%s/location", [_veh]))
    with valid_jwt as false
    with data.zta_owners as _owners
  d.object_verdict == "unknown"
  d.object_shadow_deny == false
}

test_report_id_is_normalised_and_foreign_detected if {
  d := decision with input as _req("/workshop/api/mechanic/mechanic_report?report_id=007")
    with jwt_payload as {"preferred_username": "victim02"}
    with valid_jwt as true
    with data.zta_owners as _owners
  d.object_kind == "report"
  d.object_verdict == "foreign"
}

test_report_with_extra_query_params if {
  d := decision with input as _req("/workshop/api/mechanic/mechanic_report?limit=5&report_id=7")
    with jwt_payload as {"preferred_username": "victim01"}
    with valid_jwt as true
    with data.zta_owners as _owners
  d.object_verdict == "owner"
}

test_two_report_ids_are_not_an_object_request if {
  d := decision with input as _req("/workshop/api/mechanic/mechanic_report?report_id=7&report_id=8")
    with jwt_payload as {"preferred_username": "victim02"}
    with valid_jwt as true
    with data.zta_owners as _owners
  d.object_verdict == "none"
}

test_non_object_request_has_no_verdict if {
  d := decision with input as _req("/identity/api/v2/user/dashboard")
    with jwt_payload as {"preferred_username": "victim11"}
    with valid_jwt as true
    with data.zta_owners as _owners
  d.object_verdict == "none"
  d.object_shadow_deny == false
}

test_post_is_not_an_object_read if {
  i := {"attributes": {"request": {"http": {"method": "POST", "path": sprintf("/identity/api/v2/vehicle/%s/location", [_veh]), "headers": {}}}}}
  d := decision with input as i
    with jwt_payload as {"preferred_username": "victim11"}
    with valid_jwt as true
    with data.zta_owners as _owners
  d.object_verdict == "none"
}

test_shadow_never_changes_the_allow_decision if {
  base := _req(sprintf("/identity/api/v2/vehicle/%s/location", [_veh]))
  d_allow := decision with input as base
    with allow as true
    with jwt_payload as {"preferred_username": "victim11"}
    with valid_jwt as true
    with data.zta_owners as _owners
  d_deny := decision with input as base
    with allow as false
    with jwt_payload as {"preferred_username": "victim11"}
    with valid_jwt as true
    with data.zta_owners as _owners
  d_allow.allowed == true
  d_deny.allowed == false
  d_allow.object_shadow_deny == true
  d_deny.object_shadow_deny == true
}

test_client_supplied_object_header_is_ignored if {
  i := {"attributes": {"request": {"http": {"method": "GET", "path": sprintf("/identity/api/v2/vehicle/%s/location", [_veh]),
    "headers": {"x-object-authz": "vehicle:owner"}}}}}
  d := decision with input as i
    with jwt_payload as {"preferred_username": "victim11"}
    with valid_jwt as true
    with data.zta_owners as _owners
  d.object_verdict == "foreign"
}
