"""B_authz extraction: trusted bff hop only, one attribute per request, labels never enter features."""
import base64
import gzip
import json
from pathlib import Path
import sys
import tempfile
import unittest

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT/'tests'), str(ROOT/'ml')]
import object_authz_features as oaf

BFF = 'spiffe://ztlab.local/aws/bff'
WAF = 'spiffe://ztlab.local/aws/waf'


def jwt(user):
    part = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b'=').decode()
    return 'Bearer %s.%s.sig' % (part({'alg': 'none'}), part({'sub': user + '@ztlab.local', 'preferred_username': user}))


def record(ts, rid, user, src, attribute=None):
    headers = {'x-request-id': rid, 'authorization': jwt(user)}
    if attribute is not None:
        headers['x-object-authz'] = attribute
    body = dict(input=dict(attributes=dict(source=dict(principal=src),
                request=dict(http=dict(headers=headers, method='GET', path='/p')))), result=True)
    return json.dumps(dict(ts_ns=str(int(ts*1e9)), labels={}, line=json.dumps(body)))


def raw_dir(root, lines):
    folder = Path(root)/'raw'; folder.mkdir()
    with gzip.open(folder/'opa.jsonl.gz', 'wt') as f:
        f.write('\n'.join(lines)+'\n')
    return folder


class ExtractionTests(unittest.TestCase):
    def test_only_trusted_bff_hop_counts_and_duplicates_collapse(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = raw_dir(tmp, [
                record(100, 'r1', 'a', WAF, 'vehicle:owner'),            # client-forgeable hop: ignored
                record(101, 'r1', 'a', BFF, 'vehicle:foreign'),
                record(102, 'r1', 'a', BFF, 'vehicle:foreign'),          # same request again: one event
                record(103, 'r2', 'a', BFF, 'garbage'),                  # malformed
                record(104, 'r3', 'a', BFF, 'report:unknown'),
                record(105, 'r4', 'a', BFF),                             # no attribute: not an object request
            ])
            events, stats = oaf.attribute_events(raw)
        self.assertEqual([(u, k, v) for u, _, k, v in events], [('a', 'vehicle', 'foreign'), ('a', 'report', 'unknown')])
        self.assertEqual((stats['untrusted_source_ignored'], stats['malformed_attribute']), (1, 1))

    def test_missing_instrumentation_fails_loudly(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaisesRegex(ValueError, 'not instrumented'):
                oaf.attribute_events(raw_dir(tmp, [record(1, 'r', 'a', BFF)]))


class WindowTests(unittest.TestCase):
    def table(self):
        return pd.DataFrame(dict(entity=['a', 'a', 'b'], window_start=[0., 60., 0.], window_end=[300., 360., 300.],
                                 label=['attack', 'benign', 'benign']))

    def test_half_open_windows_and_rates(self):
        events = [('a', 10., 'vehicle', 'foreign'), ('a', 20., 'vehicle', 'foreign'), ('a', 30., 'report', 'unknown'),
                  ('a', 300., 'vehicle', 'owner'), ('b', 5., 'vehicle', 'owner')]
        w = oaf.windows(self.table(), events)
        self.assertEqual(list(w.oa_n_object), [3, 1, 1])               # [60,360) holds only ts=300; [0,300) excludes ts=300
        first = w.iloc[0]
        self.assertEqual((first.oa_n_foreign, first.oa_n_unknown), (2, 1))
        self.assertAlmostEqual(first.oa_foreign_rate, 2/3)
        self.assertEqual(list(w.oa_n_owner), [0, 1, 1])
        self.assertEqual(w.iloc[1].oa_foreign_rate, 0.)

    def test_empty_window_is_zero_not_missing(self):
        w = oaf.windows(self.table(), [])
        self.assertTrue((w.oa_n_object == 0).all() and (w.oa_foreign_rate == 0).all())

    def test_build_keeps_labels_out_of_feature_columns_and_audits_by_label(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = raw_dir(tmp, [record(10, 'r1', 'a', BFF, 'vehicle:foreign'), record(70, 'r2', 'b', BFF, 'vehicle:owner')])
            csv = Path(tmp)/'features.csv'; self.table().to_csv(csv, index=False)
            audit = oaf.build(raw, csv, Path(tmp)/'out')
            result = pd.read_csv(Path(tmp)/'out/features_authz.csv.gz')
        self.assertEqual(audit['by_label']['attack']['windows_with_foreign'], 1)
        self.assertEqual(audit['by_label']['benign']['windows_with_foreign'], 0)
        self.assertEqual(oaf.COLUMNS, [c for c in result.columns if c.startswith('oa_')])
        self.assertIn('limits', audit)


class TrustedSourceTests(unittest.TestCase):
    def test_only_exact_lab_bff_principal_is_trusted(self):
        self.assertTrue(oaf.trusted_hop('spiffe://ztlab.local/aws/bff'))
        self.assertFalse(oaf.trusted_hop('spiffe://untrusted.example/other/bff'))
        self.assertFalse(oaf.trusted_hop('spiffe://ztlab.local/aws/bff-evil'))
        self.assertFalse(oaf.trusted_hop(''))


if __name__ == '__main__':
    unittest.main()
