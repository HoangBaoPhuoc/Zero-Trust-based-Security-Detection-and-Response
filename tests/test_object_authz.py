"""BFF object-authorization attribute: grants from owner-scoped responses only, unknown by default."""
import ast
import asyncio
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT/'services/bff'))
import object_authz as oa

VEHICLE = '11111111-2222-3333-4444-555555555555'


def bff_helpers(redis):
    """Compile the real async helpers out of main.py with a fake redis (main.py needs live deps)."""
    tree = ast.parse((ROOT/'services/bff/main.py').read_text())
    wanted = {'_object_authz_attr', '_learn_object_grants'}
    body = [n for n in tree.body if isinstance(n, ast.AsyncFunctionDef) and n.name in wanted]
    audits = []
    async def audit(event, **kw): audits.append(event)
    env = dict(object_authz=oa, json=json, redis_client=redis, OBJECT_GRANT_TTL=60, _audit=audit)
    exec(compile(ast.Module(body=body, type_ignores=[]), 'main.py', 'exec'), env)
    return env, audits


class FakeRedis:
    def __init__(self): self.sets, self.ttl = {}, {}
    async def smembers(self, key): return set(self.sets.get(key, ()))
    async def sadd(self, key, value): self.sets.setdefault(key, set()).add(value)
    async def expire(self, key, seconds): self.ttl[key] = seconds


class BrokenRedis:
    async def smembers(self, key): raise ConnectionError('down')
    async def sadd(self, key, value): raise ConnectionError('down')


class ModuleTests(unittest.TestCase):
    def test_object_ref_only_for_owner_scoped_reads(self):
        self.assertEqual(oa.object_ref('GET', '/identity/api/v2/vehicle/%s/location' % VEHICLE.upper()), ('vehicle', VEHICLE))
        self.assertEqual(oa.object_ref('GET', '/workshop/api/mechanic/mechanic_report?report_id=007'), ('report', '7'))
        for method, target in [('POST', '/workshop/api/mechanic/mechanic_report?report_id=7'),
                               ('GET', '/workshop/api/mechanic/mechanic_report'),
                               ('GET', '/workshop/api/mechanic/mechanic_report?report_id=1&report_id=2'),
                               ('GET', '/workshop/api/mechanic/mechanic_report?report_id=abc'),
                               ('GET', '/identity/api/v2/vehicle/not-a-uuid/location'),
                               ('GET', '/identity/api/v2/vehicle/%s/location/extra' % VEHICLE),
                               ('GET', '/identity/api/v2/user/dashboard')]:
            self.assertIsNone(oa.object_ref(method, target), (method, target))

    def test_grants_only_from_successful_owner_scoped_responses(self):
        own = [{'uuid': VEHICLE, 'vin': 'V'}, {'uuid': 'short'}, 'junk']
        self.assertEqual(oa.grants_from_response('GET', oa.OWN_LIST_PATH, 200, own), [('vehicle', VEHICLE)])
        self.assertEqual(oa.grants_from_response('GET', oa.OWN_LIST_PATH, 200, {'vehicles': own}), [('vehicle', VEHICLE)])
        self.assertEqual(oa.grants_from_response('POST', oa.CREATE_PATH, 200, {'response_from_mechanic_api': {'id': 9}}), [('report', '9')])
        self.assertEqual(oa.grants_from_response('GET', oa.OWN_LIST_PATH, 403, own), [])
        # A successful foreign read must never mint a grant.
        self.assertEqual(oa.grants_from_response('GET', '/identity/api/v2/vehicle/%s/location' % VEHICLE, 200, {'carId': VEHICLE}), [])
        self.assertEqual(oa.grants_from_response('GET', '/workshop/api/mechanic/mechanic_report?report_id=9', 200, {'id': 9}), [])
        self.assertEqual(oa.grants_from_response('POST', oa.CREATE_PATH, 200, {'response_from_mechanic_api': {'id': True}}), [])
        self.assertEqual(oa.grants_from_response('POST', oa.CREATE_PATH, 200, {'response_from_mechanic_api': 'text'}), [])

    def test_verdict_is_unknown_without_evidence_and_foreign_only_on_conflict(self):
        self.assertEqual(oa.verdict(set(), 'a'), 'unknown')
        self.assertEqual(oa.verdict({'a'}, 'a'), 'owner')
        self.assertEqual(oa.verdict({'b'}, 'a'), 'foreign')
        self.assertEqual(oa.verdict({'a', 'b'}, 'a'), 'owner')
        self.assertEqual(oa.attribute(('report', '3'), {'b'}, 'a'), 'report:foreign')


@unittest.skipUnless('_object_authz_attr' in (ROOT/'services/bff/main.py').read_text(),
                     'B_authz BFF integration is parked as docs/B-AUTHZ-BFF-INTEGRATION.patch (not deployed)')
class BffHelperTests(unittest.TestCase):
    def run_async(self, coro): return asyncio.run(coro)

    def test_learn_then_classify_owner_foreign_unknown_with_ttl(self):
        redis = FakeRedis(); env, _ = bff_helpers(redis)
        body = json.dumps([{'uuid': VEHICLE}]).encode()
        self.run_async(env['_learn_object_grants']('victim01', 'GET', oa.OWN_LIST_PATH, 200, body))
        ref = ('vehicle', VEHICLE)
        self.assertEqual(redis.ttl[oa.grant_key(ref)], 60)
        attr = env['_object_authz_attr']
        self.assertEqual(self.run_async(attr(ref, 'victim01')), 'vehicle:owner')
        self.assertEqual(self.run_async(attr(ref, 'victim02')), 'vehicle:foreign')
        self.assertEqual(self.run_async(attr(('vehicle', '99999999-2222-3333-4444-555555555555'), 'victim02')), 'vehicle:unknown')

    def test_non_owner_scoped_or_failed_responses_do_not_learn(self):
        redis = FakeRedis(); env, _ = bff_helpers(redis)
        learn = env['_learn_object_grants']
        self.run_async(learn('victim02', 'GET', '/identity/api/v2/vehicle/%s/location' % VEHICLE, 200, b'{"carId":"x"}'))
        self.run_async(learn('victim02', 'GET', oa.OWN_LIST_PATH, 500, b'[]'))
        self.run_async(learn('', 'GET', oa.OWN_LIST_PATH, 200, json.dumps([{'uuid': VEHICLE}]).encode()))
        self.run_async(learn('victim02', 'GET', oa.OWN_LIST_PATH, 200, b'not json'))
        self.assertEqual(redis.sets, {})

    def test_redis_failure_degrades_to_unknown_and_is_audited_never_blocks(self):
        env, audits = bff_helpers(BrokenRedis())
        self.assertEqual(self.run_async(env['_object_authz_attr'](('report', '1'), 'a')), 'report:unknown')
        self.run_async(env['_learn_object_grants']('a', 'POST', oa.CREATE_PATH, 200,
                                                   json.dumps({'response_from_mechanic_api': {'id': 4}}).encode()))
        self.assertEqual(audits, ['object_authz_lookup_error', 'object_grant_learn_error'])

    def test_proxy_strips_client_supplied_attribute_and_injects_the_computed_one(self):
        source = (ROOT/'services/bff/main.py').read_text()
        self.assertIn('object_authz.HEADER, _DEVICE_CERT_HEADER_V2', source)       # stripped from client headers
        self.assertIn('inject[object_authz.HEADER] = await _object_authz_attr(ref', source)


if __name__ == '__main__':
    unittest.main()
