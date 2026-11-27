import base64
import gzip
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_chunks_v8 as c8
import dataset_inventory as inv
from campaign_background_v7 import MIX, OWN
from test_campaign_background_v7 import Clock
from test_campaign_chunks_v7 import sent


def jwt(user, **extra):
    enc = lambda o: base64.urlsafe_b64encode(json.dumps(o).encode()).rstrip(b'=').decode()
    return '.'.join((enc({'alg': 'RS256'}), enc(dict(preferred_username=user, **extra)), 'REALSIGNATURE123'))


def write_logs(folder, records, with_identity=True):
    folder.mkdir(parents=True)
    for stream in ('envoy', 'opa', 'bff'):
        with gzip.open(folder / (stream + '.jsonl.gz'), 'wt') as file:
            for r in records:
                if stream == 'envoy':
                    body = {'trace_id': r['request_id'], 'svid': 'spiffe://x'}
                elif stream == 'opa':
                    headers = {'x-request-id': r['request_id']}
                    if with_identity:
                        headers['x-access-token'] = c8.stub_token(r['actor'])
                    body = {'input': {'attributes': {'request': {'http': {'headers': headers}}}},
                            'result': True, 'object_authz_v6': {'object_verdict': 'owner'},
                            'metrics': {'timer_rego_query_eval_ns': 5}}
                elif stream == 'bff' and r['path'] != OWN:
                    continue
                else:
                    body = {'request_id': r['request_id'], 'username': r['actor'], 'event': 'x'}
                file.write(json.dumps(dict(ts_ns='1', labels={'job': stream}, line=json.dumps(body))) + '\n')


class Scrub(unittest.TestCase):
    def test_user_is_kept_credentials_are_not(self):
        real = jwt('victim03')
        body = {'input': {'attributes': {'request': {'http': {'headers': {
            'authorization': 'Bearer ' + real, 'cookie': 'SECRET', 'x-request-id': 'r1'}}}}}, 'sid': 'SECRET'}
        out = c8.scrub_v8(body)
        text = json.dumps(out)
        for forbidden in ('REALSIGNATURE123', 'SECRET', real):
            self.assertNotIn(forbidden, text)
        headers = out['input']['attributes']['request']['http']['headers']
        self.assertNotIn('authorization', headers)
        self.assertEqual(inv.jwt_user(headers['x-access-token']), 'victim03')
        self.assertEqual(headers['x-access-token'].split('.')[2], 'x')               # unsigned stub
        self.assertEqual(json.loads(base64.urlsafe_b64decode(headers['x-access-token'].split('.')[1] + '==')),
                         {'preferred_username': 'victim03'})                         # nothing but the user name

    def test_pdp_result_is_flattened_without_losing_fields(self):
        out = c8.scrub_v8({'result': {'allowed': True, 'object_kind': 'vehicle', 'object_verdict': 'foreign'}})
        self.assertIs(out['result'], True)
        self.assertEqual(out['object_authz_v6'], {'object_kind': 'vehicle', 'object_verdict': 'foreign'})

    def test_record_without_a_token_is_untouched(self):
        self.assertEqual(c8.scrub_v8({'trace_id': 'a', 'path': '/x'}), {'trace_id': 'a', 'path': '/x'})


class Extra(unittest.TestCase):
    def fake_query(self, streams):
        def query(loki, selector, a, b, limit):
            lines = streams[selector]
            if isinstance(lines, Exception):
                raise lines
            return [dict(stream={'job': 'x', 'pod': 'p'}, values=[[str(a + i + 1), l] for i, l in enumerate(lines)])]
        return query

    def test_credentials_are_redacted_and_failures_do_not_raise(self):
        real = jwt('victim03')
        streams = {
            '{job="a"}': ['plain text with Bearer ' + real + ' inside', json.dumps({'msg': 'login password=hunter22 ok', 'cookie': 'S'})],
            '{job="b"}': ValueError('Loki query failed or warned; export completeness is unknown'),
        }
        with tempfile.TemporaryDirectory() as tmp, patch.object(c8.exporter, 'query', self.fake_query(streams)):
            audit = c8.export_extra('loki', 0, 1, Path(tmp), streams={'ok': '{job="a"}', 'bad': '{job="b"}'})
            self.assertEqual(audit['ok']['rows'], 2)
            self.assertEqual(audit['bad']['error'], 'ValueError')
            self.assertFalse((Path(tmp) / 'extra' / 'bad.jsonl.gz.partial').exists())
            text = gzip.open(Path(tmp) / 'extra' / 'ok.jsonl.gz', 'rt').read()
            for secret in (real, 'REALSIGNATURE123', 'hunter22', '"cookie"'):
                self.assertNotIn(secret, text)

    def test_row_cap_is_recorded_as_truncation(self):
        streams = {'{job="a"}': ['l%d' % i for i in range(5)]}
        with tempfile.TemporaryDirectory() as tmp, patch.object(c8.exporter, 'query', self.fake_query(streams)):
            audit = c8.export_extra('loki', 0, 3, Path(tmp), streams={'s': '{job="a"}'}, cap=3, span_seconds=1e-9 + 1)
            self.assertTrue(audit['s']['truncated'])

    def test_opa_pods_are_not_duplicated_into_the_extra_stream(self):
        self.assertIn('app!="opa"', c8.EXTRA_STREAMS['k8s_pods'])


class Inventory(unittest.TestCase):
    def test_identity_share_per_source_and_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / 'raw'
            records = sent(0, 600)
            write_logs(raw, records)
            result = inv.inventory(raw, {r['request_id'] for r in records})
            share = result['identity_share_of_sent_requests']
            self.assertEqual(share['opa'], 1.0)
            self.assertEqual(share['envoy'], 0.0)                 # Envoy carries no user: the identity-coverage finding
            self.assertLess(share['bff'], 1.0)
            self.assertEqual(result['streams']['opa']['evidence']['object_verdict'], len(records))
            self.assertIn('input.attributes.request.http.headers.x-request-id', result['streams']['opa']['fields'])


BCRYPT = '$2a$10$' + 'N9qo8uLOickgx2ZMRZoMye' + 'IjZAgcfl7p92ldGxad68LJZdL17lhWy'[:31]


class PostgresRedaction(unittest.TestCase):
    def lines(self, *items):
        pg, out = c8.PgRedactor(), []
        for item in items:
            out.append(pg.redact(item))
        return out

    def test_object_ids_survive_in_harmless_statements(self):
        out = self.lines('2026-11-19 10:00:00.1 UTC [11] LOG:  execute S_1: SELECT * FROM vehicle_location WHERE vehicle_id = $1',
                         "2026-11-19 10:00:00.1 UTC [11] DETAIL:  parameters: $1 = '3f2b6c1e-aaaa-bbbb-cccc-1234567890ab'")
        self.assertIn('3f2b6c1e-aaaa-bbbb-cccc-1234567890ab', out[1])
        self.assertIn('vehicle_location', out[0])

    def test_sensitive_statement_masks_literals_and_its_parameters(self):
        out = self.lines("2026-11-19 10:00:00.1 UTC [12] LOG:  statement: UPDATE otp SET otp = 'FAKE-9999' WHERE email = 'a@b.c'",
                         "2026-11-19 10:00:00.1 UTC [12] LOG:  execute S_2: INSERT INTO user_login (email, password) VALUES ($1, $2)",
                         "2026-11-19 10:00:00.1 UTC [12] DETAIL:  parameters: $1 = 'a@b.c', $2 = '%s'" % BCRYPT)
        text = ' '.join(out)
        for secret in ('FAKE-9999', 'a@b.c', BCRYPT):
            self.assertNotIn(secret, text)

    def test_parameters_of_an_unseen_statement_fail_closed(self):
        out = self.lines("2026-11-19 10:00:00.1 UTC [99] DETAIL:  parameters: $1 = 'who-knows'")
        self.assertNotIn('who-knows', out[0])

    def test_state_is_per_connection(self):
        out = self.lines("2026-11-19 10:00:00.1 UTC [1] LOG:  statement: SELECT token FROM sessions",
                         '2026-11-19 10:00:00.2 UTC [2] LOG:  execute S_3: SELECT * FROM vehicle WHERE id = $1',
                         "2026-11-19 10:00:00.3 UTC [2] DETAIL:  parameters: $1 = 'car-7'",
                         "2026-11-19 10:00:00.4 UTC [1] DETAIL:  parameters: $1 = 'tok-secret'")
        self.assertIn('car-7', out[2])                 # connection 2 is not affected by connection 1's sensitive statement
        self.assertNotIn('tok-secret', out[3])

    def test_bcrypt_jwt_and_long_values_are_masked_even_in_harmless_statements(self):
        long_value = 'x' * 120
        out = self.lines('2026-11-19 10:00:00.1 UTC [5] LOG:  execute S_4: SELECT * FROM t WHERE a = $1 AND b = $2 AND c = $3',
                         "2026-11-19 10:00:00.1 UTC [5] DETAIL:  parameters: $1 = '%s', $2 = '%s', $3 = '%s'" % (
                             BCRYPT, 'eyJabcdefghij.eyJabcdefghij.sig', long_value))
        for secret in (BCRYPT, 'eyJabcdefghij', long_value):
            self.assertNotIn(secret, out[1])

    def test_continuation_lines_of_a_multiline_statement_have_literals_masked(self):
        out = self.lines("\tWHERE email = 'a@b.c'")
        self.assertNotIn('a@b.c', out[0])

    def test_export_extra_applies_it_only_to_database_pods(self):
        streams = {'{job="a"}': []}
        rows = [("2026-11-19 10:00:00.1 UTC [3] LOG:  statement: SELECT password FROM u WHERE x = 'SECRETVAL'", 'postgresdb-0'),
                ("note: SECRETVAL", 'bff-1')]
        def query(loki, selector, a, b, limit):
            return [dict(stream={'job': 'x', 'pod': pod}, values=[[str(a + i + 1), line]]) for i, (line, pod) in enumerate(rows)]
        with tempfile.TemporaryDirectory() as tmp, patch.object(c8.exporter, 'query', query):
            c8.export_extra('loki', 0, 1, Path(tmp), streams={'s': '{job="a"}'})
            text = gzip.open(Path(tmp) / 'extra' / 's.jsonl.gz', 'rt').read()
        self.assertEqual(text.count('SECRETVAL'), 1)       # only the non-database pod keeps its text


class K8sSources(unittest.TestCase):
    def test_spire_mesh_and_keycloak_events_are_counted(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = Path(tmp) / 'raw'
            write_logs(raw, sent(0, 120))
            (raw / 'extra').mkdir()
            rows = [dict(ts_ns='1', labels=dict(namespace='spire', app='spire-agent'), line='x'),
                    dict(ts_ns='2', labels=dict(namespace='spire', pod='spire-server-abc'), line='y'),
                    dict(ts_ns='3', labels=dict(namespace='istio-system', app='istiod'), line='z'),
                    dict(ts_ns='4', labels=dict(namespace='identity', app='keycloak'),
                         line='INFO [org.keycloak.events] type="LOGIN", realmId="ztlab", clientId="crapi-bff"'),
                    dict(ts_ns='5', labels=dict(namespace='identity', app='keycloak'), line='type=REFRESH_TOKEN, realmId=ztlab'),
                    dict(ts_ns='6', labels=dict(namespace='identity', app='keycloak'), line='plain startup line')]
            with gzip.open(raw / 'extra' / 'k8s_pods.jsonl.gz', 'wt') as file:
                file.write(''.join(json.dumps(r) + '\n' for r in rows))
            summary = inv.inventory(raw, set())['k8s_sources']
        self.assertEqual(summary['spire_rows'], 2)
        self.assertEqual(summary['istio_system_rows'], 1)
        self.assertEqual(summary['keycloak_event_types'], {'LOGIN': 1, 'REFRESH_TOKEN': 1})


class ChunkRun(unittest.TestCase):
    def run_chunk(self, with_identity=True, free_gb=None):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out, clock = Path(tmp.name), Clock()
        start = clock.time()
        records = sent(int(start), int(start + 7200))
        records[0]['path'] = OWN
        (out / 'background.jsonl').write_text(''.join(json.dumps(r) + '\n' for r in records))
        bg = SimpleNamespace(stop=threading.Event(), error=None, actors=[SimpleNamespace(name='victim01')],
                             close=lambda: None, start=lambda: None, lock=threading.Lock())
        calls = []

        def snapshot(target, compare=None):
            target.write_text('{"passed": true}')

        def export(loki, a, b, target):
            calls.append(target)
            write_logs(target, records, with_identity)
            return {'passed': True}
        campaign = c8.Campaign(bg, {'loki': 'unused'}, out, clock, snapshot=snapshot, export=export)
        if free_gb is not None:
            with patch.object(c8.shutil, 'disk_usage', lambda p: SimpleNamespace(free=int(free_gb * 2 ** 30))):
                try:
                    campaign.run(1, 7200)
                except Exception as error:
                    return campaign, out, calls, error
        else:
            campaign.run(1, 7200)
        return campaign, out, calls, None

    def test_valid_chunk_writes_inventory_and_identity_share(self):
        campaign, out, _, _ = self.run_chunk()
        entry = c8.rows(out / 'chunks.jsonl')[0]
        self.assertEqual(entry['status'], 'valid', entry.get('reason'))
        self.assertEqual(entry['identity_share_of_sent_requests']['opa'], 1.0)
        self.assertTrue((out / 'raw' / entry['chunk_id'] / 'inventory.json').exists())

    def test_chunk_without_decision_log_identity_is_invalid(self):
        _, out, _, _ = self.run_chunk(with_identity=False)
        entry = c8.rows(out / 'chunks.jsonl')[0]
        self.assertEqual(entry['status'], 'invalid')
        self.assertIn('opa_identity_attribution_below_80pct', entry['reason'])

    def test_low_disk_never_starts_an_export(self):
        with patch.object(c8, 'MIN_FREE_GB', 5.0):
            _, _, calls, error = self.run_chunk(free_gb=0.5)
        self.assertEqual(calls, [])                      # the exporter was not called while the disk was too full
        self.assertIsNotNone(error)                      # the campaign stops through the outage budget instead of filling the disk


if __name__ == '__main__':
    unittest.main()


class OpaRowsWithoutInput(unittest.TestCase):
    def test_null_input_rows_are_counted_not_dropped(self):
        with tempfile.TemporaryDirectory() as d:
            ok = {'input': {'attributes': {'request': {'http': {'headers': {'x-request-id': 'r1'}}}}}, 'result': True}
            bad = {'error': 'invalid semicolon separator in query', 'input': None}
            for name, rows in (('envoy', [{'trace_id': 'r1'}]), ('opa', [ok, bad]), ('bff', [{'request_id': 'r1'}])):
                with gzip.open(Path(d) / (name + '.jsonl.gz'), 'wt') as f:
                    for r in rows:
                        f.write(json.dumps({'ts_ns': '1', 'line': json.dumps(r)}) + '\n')
            out = inv.inventory(d, {'r1'})
            self.assertEqual(out['streams']['opa']['rows'], 2)
            self.assertEqual(out['streams']['opa']['opa_rows_without_input'], 1)
            self.assertEqual(out['streams']['opa']['opa_error_kinds_without_input'],
                             {'invalid semicolon separator in query': 1})
            self.assertEqual(out['streams']['opa']['share_seen'], 1.0)
