#!/usr/bin/env python3
"""B_authz: object-authorization attribute from the PDP decision log, per entity window.

EXTENSION to the original B (workload/PDP/cross-cloud) - separately named, never merged
into B_CORE. Source: header `x-object-authz` that the BFF (PEP) supplies as a PDP input
attribute and that OPA records in its decision log (see services/bff/object_authz.py).
Only the bff -> backend hop is trusted: a client-supplied copy seen at the edge/WAF hops,
or from any other source principal, is ignored.

Columns (same 300 s window / 60 s grid as the main table, half-open [start, end)):
  oa_n_object      object-bearing requests with an attribute
  oa_n_owner / oa_n_foreign / oa_n_unknown
  oa_foreign_rate  foreign / n_object         oa_unknown_rate  unknown / n_object
`unknown` means no grant evidence, never deny. Labels never enter this file; the audit
joins them only to report coverage and the rule-only baseline per label.
"""
import argparse
from bisect import bisect_left
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import pandas as pd

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'services/bff'))
import ab_features as ab
import features_v2 as fv
import object_authz

COLUMNS = ['oa_n_object', 'oa_n_owner', 'oa_n_foreign', 'oa_n_unknown', 'oa_foreign_rate', 'oa_unknown_rate']
KINDS = {'vehicle', 'report'}
VERDICTS = ('owner', 'foreign', 'unknown')
BACKENDS = ('identity', 'workshop')


def parse_attribute(value):
    kind, _, verdict = (value or '').partition(':')
    return (kind, verdict) if kind in KINDS and verdict in VERDICTS else None


TRUSTED_SOURCE = 'spiffe://ztlab.local/aws/bff'


def trusted_hop(src):
    """Only the exact BFF SPIFFE ID of this lab may supply the attribute (no suffix match)."""
    return src == TRUSTED_SOURCE


def attribute_events(raw):
    """One (entity, ts, kind, verdict) per request, from the earliest trusted bff hop."""
    raw = Path(raw)
    sid_map = fv.gate.build_sid_map([str(raw)])
    trace_user, _ = ab.identity_map(raw, sid_map)
    path = fv.gate._stream_path(str(raw), 'opa')
    if not path:
        raise ValueError('Missing raw OPA stream')
    seen, stats, found = {}, Counter(), False
    with fv.gate._open_any(path) as file:
        for line in file:
            record = json.loads(line)
            body = fv.gate._body(record)
            attrs = (body.get('input') or {}).get('attributes') or {}
            headers = ((attrs.get('request') or {}).get('http') or {}).get('headers') or {}
            if object_authz.HEADER not in headers:
                continue
            found = True
            src = (attrs.get('source') or {}).get('principal') or ''
            parsed = parse_attribute(headers[object_authz.HEADER])
            rid = headers.get('x-request-id', '')
            user, _ = fv._user_from_headers(headers, sid_map)
            user = user or trace_user.get(rid, '')
            if not trusted_hop(src):
                stats['untrusted_source_ignored'] += 1
            elif parsed is None:
                stats['malformed_attribute'] += 1
            elif not (rid and user):
                stats['unattributed_request'] += 1
            else:
                ts, key = int(record['ts_ns'])/1e9, (user, rid)
                if key not in seen or ts < seen[key][0]:
                    seen[key] = (ts, parsed)
    if not found:
        raise ValueError('No x-object-authz attribute in the export: BFF not instrumented')
    events = sorted((user, ts, *parsed) for (user, _), (ts, parsed) in seen.items())
    stats['requests'] = len(events)
    return events, dict(stats)


def windows(table, events):
    by_entity = defaultdict(list)
    for user, ts, kind, verdict in events:
        by_entity[user].append((ts, verdict))
    times = {u: [t for t, _ in v] for u, v in by_entity.items()}
    rows = []
    for entity, start, end in zip(table.entity, table.window_start, table.window_end):
        values = by_entity.get(entity, [])
        lo, hi = bisect_left(times.get(entity, []), start), bisect_left(times.get(entity, []), end)
        counts = Counter(v for _, v in values[lo:hi])
        n = sum(counts.values())
        rows.append(dict(oa_n_object=n, oa_n_owner=counts['owner'], oa_n_foreign=counts['foreign'],
                         oa_n_unknown=counts['unknown'], oa_foreign_rate=counts['foreign']/n if n else 0.,
                         oa_unknown_rate=counts['unknown']/n if n else 0.))
    return pd.DataFrame(rows, index=table.index)


def label_audit(table):
    """Coverage and rule-only behaviour by label. Diagnostic only; not a model input."""
    out = {}
    for label, group in table.groupby('label'):
        objects = group[group.oa_n_object > 0]
        out[label] = dict(windows=len(group), windows_with_object_attribute=len(objects),
                          windows_with_foreign=int((group.oa_n_foreign > 0).sum()),
                          windows_with_owner_only=int(((group.oa_n_owner > 0) & (group.oa_n_foreign == 0)).sum()),
                          windows_with_unknown=int((group.oa_n_unknown > 0).sum()))
    return out


def build(raw, features_csv, out):
    out = Path(out)
    if out.exists():
        raise ValueError('Use a new output directory')
    table = pd.read_csv(features_csv)
    events, stats = attribute_events(raw)
    added = windows(table, events)
    result = pd.concat([table, added], axis=1)
    out.mkdir(parents=True)
    result.to_csv(out/'features_authz.csv.gz', index=False)
    audit = dict(role='B_authz_extension_not_original_B', columns=COLUMNS, parse=stats,
                 by_label=label_audit(result), source_sha256=dict(
                     features=ab.sha256(features_csv), module=ab.sha256(__file__)),
                 semantics='unknown = no grant evidence (never deny); foreign = another principal holds a grant',
                 limits='Attribute is a PEP-supplied PDP input logged by OPA; ownership evidence comes from '
                        'authenticated own-resource responses seen by the BFF. Not a complete rights source.')
    (out/'object-authz-audit.json').write_text(json.dumps(audit, indent=2))
    return audit


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw', type=Path, required=True); p.add_argument('--features', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    a = p.parse_args()
    print(json.dumps(build(a.raw, a.features, a.out), indent=2))
