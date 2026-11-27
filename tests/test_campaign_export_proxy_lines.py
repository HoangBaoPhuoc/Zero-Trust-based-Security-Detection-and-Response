import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import campaign_chunks_v5 as ch

XDS = '2026-11-17T08:30:29.266762Z\tinfo\txdsproxy\tconnected to delta upstream foo'
REQ = json.dumps(dict(trace_id='r1', method='GET', path='/x', cookie='secret'))


class FakeLoki:
    """Minimal Loki: entries (ts, labels, line); query returns the first `limit` entries in [a, b), grouped by label set."""

    def __init__(self, entries):
        self.entries = sorted(entries, key=lambda e: e[0])
        self.calls = 0

    def query(self, selector, a, b, limit):
        self.calls += 1
        picked = [e for e in self.entries if a <= e[0] < b][:limit]
        groups = {}
        for ts, labels, line in picked:
            groups.setdefault(json.dumps(labels, sort_keys=True), dict(stream=dict(labels), values=[])).setdefault('values', []).append([str(ts), line])
        return list(groups.values())


def run(entries, limit=400):
    """Run safe_export against a fake Loki; `exporter.export` walks one interval through the (patched) interval/query chain."""
    loki, seen = FakeLoki(entries), {}

    def fake_export(url, start, end, out):
        fetch = lambda a, b, page: ch.exporter.query('sel', a, b, page)
        seen['rows'] = list(ch.exporter.interval(fetch, 0, 10 ** 12, limit))
        return dict(passed=True)

    out = Path(tempfile.mkdtemp())
    with patch.object(ch.exporter, 'query', lambda sel, a, b, page: loki.query(sel, a, b, page)), patch.object(ch.exporter, 'export', fake_export):
        audit = ch.safe_export('http://loki', 0, 1, out)
    return audit, seen['rows'], out, loki


def ent(ts, line, job='envoy-access', pod=None):
    return (ts, dict(job=job, **({'pod': pod} if pod else {})), line)


class ProxyLines(unittest.TestCase):
    def test_xds_line_is_dropped_counted_and_not_stored(self):
        audit, rows, out, _ = run([ent(1, REQ), ent(2, XDS), ent(3, XDS)])
        self.assertEqual(len(rows), 1)                                        # only the request survives
        self.assertEqual(audit['dropped_proxy_operational_lines'], {'envoy-access': 2})
        text = (out / 'proxy-lines-dropped.json').read_text()
        self.assertNotIn('xdsproxy', text)                                    # hash + count only, never the line
        self.assertNotIn('secret', json.dumps(rows))                          # credential fields still scrubbed

    def test_unknown_non_json_line_in_envoy_stream_still_fails(self):
        with self.assertRaises(ValueError):
            run([ent(1, REQ), ent(2, 'some other opaque text')])

    def test_non_json_in_other_streams_still_fails_even_if_it_looks_like_proxy_output(self):
        for job in ('opa-decisions', 'bff-audit'):
            with self.assertRaises(ValueError):
                run([ent(1, XDS, job=job)])

    def test_cron_pod_sidecar_startup_dump_is_dropped_by_source_pod(self):
        dump = ['', 'concurrency: 2', 'configPath: ./etc/istio/proxy', 'discoveryAddress: istiod.istio-system.svc:15012']
        audit, rows, _, _ = run([ent(1, REQ)] + [ent(2 + i, l, pod='posture-agent-29915114-hm8hw') for i, l in enumerate(dump)])
        self.assertEqual(len(rows), 1)
        self.assertEqual(audit['dropped_proxy_operational_lines'], {'envoy-access': 4})

    def test_same_dump_from_a_non_cron_pod_still_fails(self):
        with self.assertRaises(ValueError):
            run([ent(1, REQ), ent(2, 'concurrency: 2', pod='bff-bffd67488-vpqk6')])
        with self.assertRaises(ValueError):                    # cron prefix only counts inside the envoy-access stream
            run([ent(1, 'concurrency: 2', job='opa-decisions', pod='posture-agent-1')])

    def test_pattern_is_exact(self):
        self.assertIsNone(ch.PROXY_OPERATIONAL.match('info\txdsproxy\tx'))
        self.assertIsNone(ch.PROXY_OPERATIONAL.match('2026-11-17T08:30:29Z\tfatalx\txdsproxy\tx'))
        self.assertIsNone(ch.PROXY_OPERATIONAL.match('2026-11-17T08:30:29Z info xdsproxy x'))
        self.assertIsNotNone(ch.PROXY_OPERATIONAL.match('2026-11-17T08:35:01.734736Z\tinfo\tFLAG: --concurrency="0"'))

    def test_all_json_stream_is_unchanged_and_counts_zero(self):
        audit, rows, _, _ = run([ent(1, REQ), ent(2, REQ)])
        self.assertEqual(len(rows), 2)
        self.assertEqual(audit['dropped_proxy_operational_lines'], {'envoy-access': 0})

    def test_dropping_noise_must_not_hide_a_saturated_page(self):
        """Regression for the live 85% coverage bug: a page that is full ONLY because of droppable noise must still be split."""
        noise = [ent(i, 'concurrency: 2', pod='posture-agent-1') for i in range(1, 101)]          # 100 droppable lines first
        real = [ent(1000 + i, json.dumps(dict(trace_id='t%d' % i, method='GET', path='/p'))) for i in range(900)]
        audit, rows, _, loki = run(noise + real, limit=400)
        self.assertEqual(len(rows), 900)                                      # no request lost behind the noise
        self.assertEqual(audit['dropped_proxy_operational_lines'], {'envoy-access': 100})
        self.assertGreater(loki.calls, 1)                                     # it had to bisect the saturated page


if __name__ == '__main__':
    unittest.main()
