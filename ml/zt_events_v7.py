"""Per-request events for ml/zt_features.windows(), read from the identity-preserving OPA stream of one chunk.

One event per (user, x-request-id): the hop that knows the most (foreign > owner > unknown) wins, as in object_authz_features_v6.
Event = dict(user, ts, kind, obj, verdict, src, dst). Only object requests (vehicle location, mechanic report) are emitted.
The verdict is read from the PDP decision result ONLY (v6). Labels and unit ids never enter this file.
"""
import json
from collections import Counter
from pathlib import Path

import ab_features as ab
import features_v2 as fv
import object_authz_features_v6 as v6
import zt_features as zt

PRIORITY = v6.VERDICT_PRIORITY


def events_from_records(records, sid_map, trace_user):
    """records: iterable of (ts_seconds, decoded OPA body). Pure function so it can be tested without Loki exports."""
    best, stats = {}, Counter()
    for ts, body in records:
        parsed = v6.parse_object_result(body.get(v6.FIELD)) or v6.parse_object_result(
            body.get('result') if isinstance(body.get('result'), dict) else None)
        if parsed is None:
            continue
        attrs = (body.get('input') or {}).get('attributes') or {}
        http = (attrs.get('request') or {}).get('http') or {}
        headers = http.get('headers') or {}
        rid = headers.get('x-request-id', '')
        user, _ = fv._user_from_headers(headers, sid_map)
        user = user or trace_user.get(rid, '')
        obj = zt.object_from_path(http.get('path', ''))
        if not (rid and user and obj):
            stats['unattributed_or_no_object'] += 1
            continue
        key, rank = (user, rid), (PRIORITY[parsed[1]], -ts)
        if key not in best or rank > best[key][0]:
            best[key] = (rank, dict(user=user, ts=ts, kind=obj[0], obj=obj[1], verdict=parsed[1],
                                    src=(attrs.get('source') or {}).get('principal') or '',
                                    dst=(attrs.get('destination') or {}).get('principal') or ''))
    stats['requests'] = len(best)
    return [event for _, event in best.values()], dict(stats)


def read_chunk(raw):
    raw = Path(raw)
    sid_map = fv.gate.build_sid_map([str(raw)])
    trace_user, _ = ab.identity_map(raw, sid_map)
    path = fv.gate._stream_path(str(raw), 'opa')
    if not path:
        raise ValueError('Missing raw OPA stream')

    def records():
        with fv.gate._open_any(path) as file:
            for line in file:
                record = json.loads(line)
                yield int(record['ts_ns']) / 1e9, fv.gate._body(record)

    return events_from_records(records(), sid_map, trace_user)
