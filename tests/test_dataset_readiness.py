import gzip
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'ml'))
import dataset_readiness as rd


def jl(path, rows):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(''.join(json.dumps(r) + '\n' for r in rows))


def make_campaign(root, identity=True, units=120, probes=25, spire=True, keycloak=True):
    root = Path(root)
    raw = root / 'bg' / 'raw' / 'c0001-campaign-v7'
    raw.mkdir(parents=True)
    attack = [dict(request_id='a%d' % i, start=100 + i, verified_label='attack') for i in range(4)]
    jl(root / 'adapter' / 'requests.jsonl', attack)
    jl(root / 'bg' / 'chunks.jsonl', [dict(chunk_id='c0001-campaign-v7', t_start=0, t_end=1000, status='valid')])
    jl(root / 'bg' / 'background.jsonl', [dict(request_id='b%d' % i, start=10 + i, http_code=200) for i in range(5)])
    ids = ['a%d' % i for i in range(4)] + ['b%d' % i for i in range(5)]
    for stream in ('envoy', 'opa', 'bff'):
        with gzip.open(raw / (stream + '.jsonl.gz'), 'wt') as file:
            for rid in ids:
                for hop in range(2):
                    if stream == 'envoy':
                        body = {'trace_id': rid, 'svid': 'spiffe://x', 'response_time': 1, 'upstream_service_time': 1}
                    elif stream == 'opa':
                        headers = {'x-request-id': rid}
                        if identity:
                            headers['x-access-token'] = 'e30.' + __import__('base64').urlsafe_b64encode(b'{"preferred_username":"u"}').decode().rstrip('=') + '.x'
                        body = {'input': {'attributes': {'request': {'http': {'headers': headers}}}}, 'result': True,
                                'object_authz_v6': {'object_verdict': 'owner'}, 'metrics': {'timer_rego_query_eval_ns': 1}}
                    else:
                        if hop:
                            continue
                        body = {'request_id': rid, 'username': 'u'}
                    file.write(json.dumps(dict(ts_ns='1', labels={'job': stream}, line=json.dumps(body))) + '\n')
    (raw / 'extra').mkdir()
    k8s = []
    if spire:
        k8s.append(dict(ts_ns='1', labels=dict(namespace='spire', app='spire-agent'), line='x'))
    if keycloak:
        k8s.append(dict(ts_ns='2', labels=dict(namespace='identity', app='keycloak'), line='type="LOGIN", realmId="ztlab"'))
    with gzip.open(raw / 'extra' / 'k8s_pods.jsonl.gz', 'wt') as file:
        file.write(''.join(json.dumps(r) + '\n' for r in k8s))
    jl(root / 'exec' / 'executor-ledger.jsonl', [dict(event='unit', status='verified', qa_passed=True, unit_id='U%d' % i) for i in range(units)])
    jl(root / 'probes' / 'probes.jsonl', [dict(status='ran', family=f) for f in ('bfla', 'lateral_movement') for _ in range(probes)])


class Readiness(unittest.TestCase):
    def result(self, **kw):
        with tempfile.TemporaryDirectory() as tmp:
            make_campaign(tmp, **kw)
            return rd.evaluate(rd.gather(tmp))

    def test_core_directions_are_ready_on_a_complete_collection(self):
        result = self.result()
        for name in ('bola_ml', 'identity_coverage', 'evidence_chain', 'attack_matrix', 'latency_operational',
                     'workload_identity_spire', 'keycloak_auth_events'):
            self.assertTrue(result[name][0], (name, result[name][1]))

    def test_missing_sources_are_reported_not_hidden(self):
        result = self.result()
        for name in ('db_level_evidence', 'ldap_directory', 'admission_policy', 'k8s_platform_events', 'waf_signature_baseline'):
            self.assertFalse(result[name][0], name)

    def test_identity_loss_blocks_the_ml_direction_with_a_reason(self):
        ready, why = self.result(identity=False)['bola_ml']
        self.assertFalse(ready)
        self.assertTrue(any('OPA identity attribution' in w for w in why))

    def test_too_few_attack_units_or_probes_block_their_directions(self):
        result = self.result(units=40, probes=3)
        self.assertFalse(result['bola_ml'][0])
        self.assertIn('only 40 verified attack units', ' '.join(result['bola_ml'][1]))
        self.assertFalse(result['attack_matrix'][0])

    def test_absent_spire_and_keycloak_events_are_not_ready(self):
        result = self.result(spire=False, keycloak=False)
        self.assertFalse(result['workload_identity_spire'][0])
        self.assertFalse(result['keycloak_auth_events'][0])


if __name__ == '__main__':
    unittest.main()
