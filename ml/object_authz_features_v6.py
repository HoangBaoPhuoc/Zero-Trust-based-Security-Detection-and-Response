"""B_authz v6: the object verdict is computed by the PDP (OPA) and read from the DECISION LOG RESULT.

v5 read a header the BFF attached (`x-object-authz`). In v6 the PDP compares the verified token's user with its own
ownership data (`v6/opa/object_authz_v6.rego`) and logs `object_verdict` in the decision result. Nothing here trusts a
client or BFF header; a client-supplied `x-object-authz` is ignored by construction.

Envoy's ext_authz plugin needs a boolean-ish result, so v6 returns an object `{"allowed": ..., "object_*": ...}`. Older parsers
(`features_v2`, `ab_features`) expect `result` to be a boolean, so `flatten_decision` rewrites a v6 record to
`result = allowed` and moves the rest to `object_authz_v6`, before anything else reads it.

The window columns are the same six `oa_*` columns as v5 (`object_authz_features.COLUMNS` / `windows`), so every
downstream recipe is unchanged.
"""
import json
from collections import Counter
from pathlib import Path

import ab_features as ab
import features_v2 as fv
import object_authz_features as v5

VERDICT_PRIORITY = {'foreign': 3, 'owner': 2, 'unknown': 1}
KINDS = ('vehicle', 'report')
FIELD = 'object_authz_v6'


def flatten_decision(body):
    """In place: {"result": {"allowed": b, ...}} -> {"result": b, "object_authz_v6": {...}}. Other records are untouched."""
    result = body.get('result') if isinstance(body, dict) else None
    if isinstance(result, dict) and isinstance(result.get('allowed'), bool):
        body[FIELD] = {k: v for k, v in result.items() if k != 'allowed'}
        body['result'] = result['allowed']
    return body


def parse_object_result(extra):
    """(kind, verdict) from the PDP result, or None if this decision was not an object request or is malformed."""
    if not isinstance(extra, dict):
        return None
    kind, verdict = extra.get('object_kind'), extra.get('object_verdict')
    if kind in KINDS and verdict in VERDICT_PRIORITY:
        return kind, verdict
    return None


def attribute_events(raw):
    """One (user, ts, kind, verdict) per request. Same request seen at several hops: the most informative verdict wins
    (foreign > owner > unknown); hops without a verified caller report `unknown` and are outranked by a hop that knows."""
    raw = Path(raw)
    sid_map = fv.gate.build_sid_map([str(raw)])
    trace_user, _ = ab.identity_map(raw, sid_map)
    path = fv.gate._stream_path(str(raw), 'opa')
    if not path:
        raise ValueError('Missing raw OPA stream')
    best, stats, found = {}, Counter(), False
    with fv.gate._open_any(path) as file:
        for line in file:
            record = json.loads(line)
            body = fv.gate._body(record)
            parsed = parse_object_result(body.get(FIELD)) or parse_object_result(
                body.get('result') if isinstance(body.get('result'), dict) else None)
            if parsed is None:
                continue
            found = True
            headers = ((((body.get('input') or {}).get('attributes') or {}).get('request') or {}).get('http') or {}).get('headers') or {}
            rid = headers.get('x-request-id', '')
            user, _ = fv._user_from_headers(headers, sid_map)
            user = user or trace_user.get(rid, '')
            if not (rid and user):
                stats['unattributed_request'] += 1
                continue
            ts, key = int(record['ts_ns']) / 1e9, (user, rid)
            rank = (VERDICT_PRIORITY[parsed[1]], -ts)
            if key not in best or rank > best[key][0]:
                best[key] = (rank, ts, parsed)
    if not found:
        raise ValueError('No object_verdict in the decision log: PDP v6 policy not deployed or ext_authz path not changed')
    events = sorted((user, ts, *parsed) for (user, _), (_, ts, parsed) in best.items())
    stats['requests'] = len(events)
    return events, dict(stats)


def windows(table, events):
    """Same six oa_* columns as v5."""
    return v5.windows(table, events)
