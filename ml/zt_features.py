#!/usr/bin/env python3
"""ZT feature group for Model B (proposal 18/11): history-based, label-free, causal.

Design rules (fixed BEFORE looking at any test window):
  * Only information available at prediction time: a request's own fields plus the user's
    history strictly BEFORE that request. Labels never enter this file.
  * The current request's PDP verdict (owner/foreign) is NOT a column. It is only used as
    *earlier* evidence: an object becomes "known scope" for a user once an earlier request
    of that user was verdict=owner. Deviation is measured against that known scope, so the
    feature is a behavioural deviation, not a copy of the oa_foreign rule.
  * SPIFFE-only columns are kept for provenance and are expected to be near constant on BOLA.

Columns (300 s window / 60 s grid, half-open [start, end), same keys as the main table):
  zt_n_req                   requests with an object reference in the window
  zt_verified_caller_rate    share whose source principal is the trusted BFF SPIFFE ID
  zt_workload_edge_novelty   share whose (src, dst) SPIFFE edge was never seen for the user before
  zt_ctx_consistency         share with a verified caller, a user identity and a known destination
  zt_relation_novelty        share whose (user, kind, object) relation was never seen before
  zt_scope_deviation_rate    share of requests to objects outside the user's known scope
  zt_scope_deviation_new     count of distinct out-of-scope objects touched in the window
"""
import re

import pandas as pd

TRUSTED_CALLER = 'spiffe://ztlab.local/aws/bff'
KNOWN_DST = {'spiffe://ztlab.local/openstack/crapi-identity', 'spiffe://ztlab.local/openstack/crapi-workshop'}
OBJECT_RE = re.compile(r'/(vehicle|mechanic/mechanic_report|report)[^/]*/?([0-9a-fA-F-]{8,})?')
PATH_OBJECT = re.compile(r'/vehicle/([0-9a-fA-F-]{16,})/|/mechanic_report\?report_id=([0-9a-zA-Z-]+)|/report/([0-9a-zA-Z-]+)')
COLUMNS = ['zt_n_req', 'zt_verified_caller_rate', 'zt_workload_edge_novelty', 'zt_ctx_consistency',
           'zt_relation_novelty', 'zt_scope_deviation_rate', 'zt_scope_deviation_new']


def object_from_path(path):
    """(kind, object id) or None."""
    m = PATH_OBJECT.search(path or '')
    if not m:
        return None
    if m.group(1):
        return 'vehicle', m.group(1)
    return 'report', m.group(2) or m.group(3)


def windows(table, events):
    """events: iterable of dict(user, ts, kind, obj, verdict, src, dst), any order.

    Per user, requests are replayed in time order; every request is evaluated against the state
    BEFORE it, then the state is updated (own verdict=owner adds the object to the known scope).
    Window features aggregate the per-request flags of requests with start <= ts < end.
    """
    per_user = {}
    for e in sorted(events, key=lambda e: (e['user'], e['ts'])):
        per_user.setdefault(e['user'], []).append(e)
    flags = {}
    for user, items in per_user.items():
        seen_rel, seen_edge, scope, out = set(), set(), set(), []
        for e in items:
            rel, edge = (e['kind'], e['obj']), (e['src'], e['dst'])
            out.append(dict(
                ts=e['ts'], obj=rel,
                verified=e['src'] == TRUSTED_CALLER,
                edge_new=edge not in seen_edge,
                consistent=e['src'] == TRUSTED_CALLER and bool(e['user']) and e['dst'] in KNOWN_DST,
                rel_new=rel not in seen_rel,
                deviates=rel not in scope))
            seen_rel.add(rel); seen_edge.add(edge)
            if e['verdict'] == 'owner':
                scope.add(rel)
        flags[user] = out
    rows = []
    for entity, start, end in zip(table.entity, table.window_start, table.window_end):
        sel = [f for f in flags.get(entity, []) if start <= f['ts'] < end]
        n = len(sel)
        rate = lambda key: sum(f[key] for f in sel)/n if n else 0.
        rows.append(dict(zt_n_req=n, zt_verified_caller_rate=rate('verified'),
                         zt_workload_edge_novelty=rate('edge_new'), zt_ctx_consistency=rate('consistent'),
                         zt_relation_novelty=rate('rel_new'), zt_scope_deviation_rate=rate('deviates'),
                         zt_scope_deviation_new=len({f['obj'] for f in sel if f['deviates']})))
    return pd.DataFrame(rows, index=table.index, columns=COLUMNS)
