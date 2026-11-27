"""Object-authorization attribute supplied to the PDP (shadow; never enforced here).

crAPI BOLA is a valid-function call on someone else's object, so function-level policy
cannot see it. The BFF is the PEP that already supplies PDP attributes (device posture,
trust). This adds one more: whether the object in the request is, per runtime grants
observed at the PEP, the caller's own, another principal's, or unknown.

Grants are learned ONLY from authenticated, successful responses of the caller's own
session to owner-scoped calls:
  * own-vehicle list      GET  /identity/api/v2/vehicle/vehicles
  * report creation       POST /workshop/api/merchant/contact_mechanic  (response id)
A successful foreign read never creates a grant. Absence of evidence is `unknown`,
never `foreign`; `foreign` requires that another principal holds a grant and the
caller does not (crAPI has no sharing/delegation on these objects - a deployment that
does must not read `foreign` as `deny`). The attribute is logged by OPA (decision log
input headers); nothing is allowed or denied because of it.
"""
import re
from urllib.parse import parse_qsl, urlsplit

HEADER = 'x-object-authz'
OWN_LIST_PATH = '/identity/api/v2/vehicle/vehicles'
CREATE_PATH = '/workshop/api/merchant/contact_mechanic'
REPORT_PATH = '/workshop/api/mechanic/mechanic_report'
_VEHICLE_LOCATION = re.compile(r'^/identity/api/v2/vehicle/([0-9a-fA-F-]{36})/location$')
_NUMERIC = re.compile(r'^[0-9]{1,18}$')


def object_ref(method, target):
    """(kind, id) for owner-scoped object reads, else None. `target` is path[?query]."""
    if method != 'GET':
        return None
    parts = urlsplit(target)
    match = _VEHICLE_LOCATION.match(parts.path)
    if match:
        return 'vehicle', match.group(1).lower()
    if parts.path == REPORT_PATH:
        values = [v for k, v in parse_qsl(parts.query, keep_blank_values=True) if k == 'report_id']
        if len(values) == 1 and _NUMERIC.match(values[0]):
            return 'report', str(int(values[0]))
    return None


def grants_from_response(method, path, status, body):
    """Objects the CALLER owns, as proven by this successful owner-scoped response."""
    if status != 200:
        return []
    if method == 'GET' and path == OWN_LIST_PATH:
        vehicles = body if isinstance(body, list) else body.get('vehicles') if isinstance(body, dict) else None
        return [('vehicle', str(v['uuid']).lower()) for v in vehicles or []
                if isinstance(v, dict) and isinstance(v.get('uuid'), str) and len(v['uuid']) == 36]
    if method == 'POST' and path == CREATE_PATH and isinstance(body, dict):
        inner = body.get('response_from_mechanic_api')
        rid = inner.get('id') if isinstance(inner, dict) else None
        if isinstance(rid, int) and not isinstance(rid, bool) and rid > 0:
            return [('report', str(rid))]
    return []


def grant_key(ref):
    return 'objgrant:%s:%s' % ref


def verdict(owners, caller):
    """owner | foreign | unknown from the set of principals holding a grant."""
    owners = set(owners or ())
    if caller in owners:
        return 'owner'
    return 'foreign' if owners else 'unknown'


def attribute(ref, owners, caller):
    return '%s:%s' % (ref[0], verdict(owners, caller))
