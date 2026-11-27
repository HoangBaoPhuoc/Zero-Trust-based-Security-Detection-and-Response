#!/usr/bin/env python3
"""Field inventory and attribution measurements for one raw export directory (core streams + extra/ streams).

Why: a collection is only reusable for a new research direction if the fields that direction needs were actually logged.
This module answers, per chunk and from the raw files themselves (no model, no labels):

  * which fields each stream carries and how often (the data dictionary),
  * identity attribution per source: of the requests the campaign SENT, how many can be tied to a user from this source alone
    (Envoy / OPA decision log / BFF audit). This is the identity-coverage number of the thesis, measured at collection time,
  * request-id join coverage and hops per request (needed to rebuild the user -> workload -> object -> verdict chain),
  * PDP evidence fields: boolean decision, object verdict, decision timers (latency).

  python3 ml/dataset_inventory.py --raw <chunk raw dir> [--sent requests.jsonl]
"""
import argparse
import base64
import gzip
import json
import re
from collections import Counter
from pathlib import Path

CORE = ('envoy', 'opa', 'bff')
TOKEN_KEYS = ('x-access-token', 'authorization')
MAX_DEPTH, TOP_FIELDS = 6, 600


def jwt_user(token):
    """Username from the JWT payload (unsigned stubs included). Offline labelling only; nothing is authenticated here."""
    if not isinstance(token, str) or not token:
        return ''
    token = token.strip()
    if token.lower().startswith('bearer '):
        token = token[7:].strip()
    parts = token.split('.')
    if len(parts) < 2:
        return ''
    try:
        raw = parts[1] + '=' * (-len(parts[1]) % 4)
        claims = json.loads(base64.urlsafe_b64decode(raw))
    except Exception:
        return ''
    if not isinstance(claims, dict):
        return ''
    name = claims.get('preferred_username')
    if not name:
        for key in ('email', 'sub'):
            if isinstance(claims.get(key), str) and '@' in claims[key]:
                name = claims[key].split('@')[0]
                break
    return name or ''


def paths(value, prefix='', depth=0, out=None):
    out = set() if out is None else out
    if isinstance(value, dict):
        for key, item in value.items():
            here = prefix + key
            out.add(here)
            if depth < MAX_DEPTH:
                paths(item, here + '.', depth + 1, out)
    return out


def rows_of(path):
    with gzip.open(path, 'rt') as file:
        for line in file:
            if line.strip():
                yield json.loads(line)


def opa_headers(body):
    node = body
    for key in ('input', 'attributes', 'request', 'http', 'headers'):
        node = node.get(key, {}) if isinstance(node, dict) else {}
    return node if isinstance(node, dict) else {}


def request_id(stream, body):
    if stream == 'envoy':
        return body.get('trace_id') or ''
    if stream == 'opa':
        return opa_headers(body).get('x-request-id', '')
    return body.get('request_id') or ''


def user_of(stream, body):
    if stream == 'opa':
        headers = opa_headers(body)
        for key in TOKEN_KEYS:
            name = jwt_user(headers.get(key, ''))
            if name:
                return name
        return ''
    if stream == 'bff':
        return body.get('username') or ''
    for key in ('user', 'username'):               # Envoy access log: no identity field is expected here
        if body.get(key):
            return body[key]
    return ''


def one_stream(name, path, expected):
    stats = dict(rows=0, json_rows=0, text_rows=0, first_ts_ns=None, last_ts_ns=None)
    labels, fields, error_kinds = Counter(), Counter(), Counter()
    seen, attributed, hops = set(), set(), Counter()
    evidence = Counter()
    for wrapper in rows_of(path):
        stats['rows'] += 1
        labels.update((wrapper.get('labels') or {}).keys())
        ts = int(wrapper['ts_ns']) if str(wrapper.get('ts_ns', '')).isdigit() else None
        if ts is not None:
            stats['first_ts_ns'] = ts if stats['first_ts_ns'] is None else min(stats['first_ts_ns'], ts)
            stats['last_ts_ns'] = ts if stats['last_ts_ns'] is None else max(stats['last_ts_ns'], ts)
        try:
            body = json.loads(wrapper['line'])
        except ValueError:
            stats['text_rows'] += 1
            continue
        if not isinstance(body, dict):
            stats['text_rows'] += 1
            continue
        stats['json_rows'] += 1
        fields.update(paths(body))
        if name == 'opa' and body.get('input') is None:
            # OPA could not build an input (e.g. "invalid semicolon separator in query" on an SQLi probe): the row is kept but has
            # no request-id, so it cannot be joined by id. Counted here so the gap is measured, not silent; join by timestamp.
            stats['opa_rows_without_input'] = stats.get('opa_rows_without_input', 0) + 1
            error_kinds[str(body.get('error') or 'no_error_field')[:80]] += 1
        if name in CORE and expected:
            rid = request_id(name, body)
            if rid in expected:
                seen.add(rid)
                hops[rid] += 1
                if user_of(name, body):
                    attributed.add(rid)
                if name == 'opa':
                    evidence['decision_rows'] += 1
                    evidence['boolean_result'] += isinstance(body.get('result'), bool)
                    evidence['object_verdict'] += isinstance(body.get('object_authz_v6'), dict)
                    evidence['timer_eval'] += 'timer_rego_query_eval_ns' in (body.get('metrics') or {})
    out = dict(stats, labels=dict(labels.most_common()), fields=dict(fields.most_common(TOP_FIELDS)))
    if error_kinds:
        out['opa_error_kinds_without_input'] = dict(error_kinds.most_common(10))
    if name in CORE and expected:
        n = len(expected)
        out.update(requests_seen=len(seen), requests_with_user=len(attributed), share_seen=len(seen) / n,
                   share_with_user=len(attributed) / n,
                   rows_per_request_mean=(sum(hops.values()) / len(hops)) if hops else 0.0,
                   rows_per_request_max=max(hops.values(), default=0), evidence=dict(evidence))
    return out


KEYCLOAK_EVENT = re.compile(r'type="?([A-Z_]+)')


def k8s_sources(path):
    """What the pod-log stream really contains: rows per (namespace, app) and Keycloak/SPIRE evidence. Added when SPIRE and
    istio-system were missing from the export and Keycloak success events were invisible (logged at debug)."""
    per_source, events = Counter(), Counter()
    for wrapper in rows_of(path):
        labels = wrapper.get('labels') or {}
        per_source[(labels.get('namespace') or '', labels.get('app') or labels.get('pod', '')[:24])] += 1
        if labels.get('app') == 'keycloak' and 'type=' in wrapper.get('line', ''):
            match = KEYCLOAK_EVENT.search(wrapper['line'])
            if match:
                events[match.group(1)] += 1
    spire = sum(n for (ns, _), n in per_source.items() if ns == 'spire')
    mesh = sum(n for (ns, _), n in per_source.items() if ns == 'istio-system')
    return dict(rows_by_namespace_app={'%s/%s' % k: n for k, n in per_source.most_common(40)},
                spire_rows=spire, istio_system_rows=mesh, keycloak_event_types=dict(events))


def inventory(raw, expected_ids=()):
    raw, expected = Path(raw), set(expected_ids)
    result = dict(format='dataset-inventory-v1', expected_requests=len(expected), streams={})
    targets = {name: raw / (name + '.jsonl.gz') for name in CORE}
    extra = raw / 'extra'
    if extra.is_dir():
        targets.update({'extra/' + p.name[:-len('.jsonl.gz')]: p for p in sorted(extra.glob('*.jsonl.gz'))})
    for name, path in targets.items():
        if path.exists():
            result['streams'][name] = one_stream(name, path, expected)
    result['identity_share_of_sent_requests'] = {name: result['streams'][name].get('share_with_user')
                                                 for name in CORE if name in result['streams']}
    if 'extra/k8s_pods' in targets and targets['extra/k8s_pods'].exists():
        result['k8s_sources'] = k8s_sources(targets['extra/k8s_pods'])
    return result


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--raw', type=Path, required=True)
    p.add_argument('--sent', type=Path, help='requests.jsonl / background.jsonl with a request_id per row')
    a = p.parse_args()
    ids = set()
    if a.sent:
        with a.sent.open() as file:
            ids = {json.loads(line)['request_id'] for line in file if line.strip() and 'request_id' in json.loads(line)}
    print(json.dumps(inventory(a.raw, ids), indent=2))


if __name__ == '__main__':
    main()
