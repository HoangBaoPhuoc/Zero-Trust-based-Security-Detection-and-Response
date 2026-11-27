#!/usr/bin/env python3
"""Which research directions can a collected campaign directory actually support? (read-only, no cluster access)

For every direction below, the check lists the fields/evidence it needs and says READY or NOT READY with the reason. It reads what
the collection really wrote (chunk inventory.json, executor ledger, adapter requests, probe ledger, k8s events), never what was planned.

  python3 ml/dataset_readiness.py --campaign results/campaign-v8-<stamp> [--require bola_ml,identity_coverage] [--json]

A chunk without inventory.json (v7 and earlier) gets one computed on the fly from its raw files and the background request ledger.
Counts are totals over all chunks; shares are the MINIMUM over chunks (the weakest chunk decides).
"""
import argparse
import gzip
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dataset_inventory as di

MIN_ATTACK_UNITS = 100          # proposal Muc 7: at least 100 independent BOLA runs
MIN_PROBES = 20                 # per probe family
MIN_SHARE = 0.80                # identity attribution, same bar as the chunk QA
MIN_JOIN = 0.95                 # attack ledger rows found in the logs by request_id


def read_jsonl(path):
    path = Path(path)
    if not path.exists():
        return []
    return [json.loads(l) for l in path.read_text().splitlines() if l.strip()]


def chunk_inventories(campaign):
    campaign = Path(campaign)
    chunks = {c['chunk_id']: c for c in read_jsonl(campaign / 'bg' / 'chunks.jsonl')}
    background = read_jsonl(campaign / 'bg' / 'background.jsonl')
    out = []
    for raw in sorted((campaign / 'bg' / 'raw').glob('c*')):
        cached = raw / 'inventory.json'
        if cached.exists():
            out.append((raw, json.loads(cached.read_text()), chunks.get(raw.name, {})))
            continue
        meta = chunks.get(raw.name, {})
        ids = {r['request_id'] for r in background
               if meta and meta.get('t_start', 0) <= r['start'] < meta.get('t_end', 0) and r.get('http_code')}
        out.append((raw, di.inventory(raw, ids), meta))
    return out


def attack_join(campaign, chunk_dirs):
    """Share of verified attack rows (inside some chunk window) whose request_id appears in the exported OPA and Envoy logs."""
    campaign = Path(campaign)
    rows = [r for r in read_jsonl(campaign / 'adapter' / 'requests.jsonl') if r.get('verified_label') == 'attack']
    wanted = {}
    for raw, _, meta in chunk_dirs:
        for r in rows:
            if meta and meta.get('t_start', 0) <= r['start'] < meta.get('t_end', 0):
                wanted.setdefault(raw, set()).add(r['request_id'])
    expected = sum(len(v) for v in wanted.values())
    found = 0
    for raw, ids in wanted.items():
        seen = set()
        for stream in ('opa', 'envoy'):
            path = raw / (stream + '.jsonl.gz')
            if not path.exists():
                continue
            with gzip.open(path, 'rt') as file:
                for line in file:
                    if not any(i in line for i in ids):
                        continue
                    rid = di.request_id(stream, json.loads(json.loads(line)['line']))
                    if rid in ids:
                        seen.add((stream, rid))
        found += len({rid for _, rid in seen if ('opa', rid) in seen and ('envoy', rid) in seen})
    return dict(attack_rows=len(rows), in_chunk_windows=expected, joined=found, share=(found / expected) if expected else None)


def gather(campaign):
    campaign = Path(campaign)
    chunks = chunk_inventories(campaign)
    agg = dict(chunks=len(chunks), valid_chunks=sum(1 for _, _, m in chunks if m.get('status') == 'valid'), min_share={}, rows_per_request={},
               fields={}, evidence=dict(decision_rows=0, boolean_result=0, object_verdict=0, timer_eval=0), spire=0, mesh=0, keycloak={},
               namespaces={}, extra_rows={}, request_seen_min={})
    for _, inv, _ in chunks:
        for name, share in (inv.get('identity_share_of_sent_requests') or {}).items():
            if share is not None:
                agg['min_share'][name] = min(agg['min_share'].get(name, 1.0), share)
        for name, stream in inv['streams'].items():
            if name in di.CORE:
                agg['fields'].setdefault(name, set()).update(stream.get('fields', {}))
                if 'rows_per_request_mean' in stream:
                    agg['rows_per_request'][name] = min(agg['rows_per_request'].get(name, 99.0), stream['rows_per_request_mean'])
                    agg['request_seen_min'][name] = min(agg['request_seen_min'].get(name, 1.0), stream['share_seen'])
                for key, value in (stream.get('evidence') or {}).items():
                    agg['evidence'][key] += value
            else:
                agg['extra_rows'][name] = agg['extra_rows'].get(name, 0) + stream['rows']
        k8s = inv.get('k8s_sources') or {}
        agg['spire'] += k8s.get('spire_rows', 0)
        agg['mesh'] += k8s.get('istio_system_rows', 0)
        for kind, n in (k8s.get('keycloak_event_types') or {}).items():
            agg['keycloak'][kind] = agg['keycloak'].get(kind, 0) + n
        for key, n in (k8s.get('rows_by_namespace_app') or {}).items():
            agg['namespaces'][key] = agg['namespaces'].get(key, 0) + n
    ledger = read_jsonl(campaign / 'exec' / 'executor-ledger.jsonl')
    agg['attack_units_verified'] = sum(1 for r in ledger if r.get('event') == 'unit' and r.get('status') == 'verified' and r.get('qa_passed'))
    probes = [p for p in read_jsonl(campaign / 'probes' / 'probes.jsonl') if p.get('status') == 'ran']
    agg['probes'] = {}
    for p in probes:
        agg['probes'][p['family']] = agg['probes'].get(p['family'], 0) + 1
    agg['k8s_events'] = len(read_jsonl(campaign / 'k8s-events' / 'events.jsonl'))
    agg['join'] = attack_join(campaign, chunks)
    return agg


def ns_rows(agg, prefix):
    return sum(n for key, n in agg['namespaces'].items() if key.startswith(prefix))


def evaluate(agg):
    """direction -> (ready, [reasons it is not])."""
    def check(*conditions):
        reasons = [msg for ok, msg in conditions if not ok]
        return (not reasons, reasons)
    share = agg['min_share']
    opa_fields, envoy_fields = agg['fields'].get('opa', set()), agg['fields'].get('envoy', set())
    j = agg['join']
    return {
        'bola_ml': check(
            (agg['chunks'] > 0, 'no chunk exported'),
            (share.get('opa', 0) >= MIN_SHARE, 'OPA identity attribution %.0f%% < %d%% in the weakest chunk' % (100 * share.get('opa', 0), 100 * MIN_SHARE)),
            (agg['evidence']['object_verdict'] > 0, 'no PDP object verdict in the decision log (object_authz_v6 missing)'),
            (agg['attack_units_verified'] >= MIN_ATTACK_UNITS, 'only %d verified attack units (< %d)' % (agg['attack_units_verified'], MIN_ATTACK_UNITS)),
            ((j['share'] or 0) >= MIN_JOIN, 'attack ledger rows found in logs: %s (< %d%%)' % ('n/a' if j['share'] is None else '%.0f%%' % (100 * j['share']), 100 * MIN_JOIN))),
        'identity_coverage': check(
            (all(name in share for name in di.CORE), 'identity share not measured for: ' + ','.join(n for n in di.CORE if n not in share))),
        'evidence_chain': check(
            (agg['rows_per_request'].get('opa', 0) >= 2, 'fewer than 2 OPA decision rows per request (no multi-hop chain)'),
            (agg['rows_per_request'].get('envoy', 0) >= 2, 'fewer than 2 Envoy rows per request'),
            ('svid' in envoy_fields, 'Envoy log has no svid (caller workload identity)'),
            (agg['request_seen_min'].get('opa', 0) >= MIN_JOIN and agg['request_seen_min'].get('envoy', 0) >= MIN_JOIN, 'request-id coverage below 95%')),
        'attack_matrix': check(
            (agg['probes'].get('bfla', 0) >= MIN_PROBES, 'BFLA probes run: %d (< %d)' % (agg['probes'].get('bfla', 0), MIN_PROBES)),
            (agg['probes'].get('lateral_movement', 0) >= MIN_PROBES, 'lateral-movement probes run: %d (< %d)' % (agg['probes'].get('lateral_movement', 0), MIN_PROBES)),
            (agg['attack_units_verified'] > 0, 'no verified BOLA units')),
        'latency_operational': check(
            ('response_time' in envoy_fields and 'upstream_service_time' in envoy_fields, 'Envoy response_time/upstream_service_time missing'),
            (agg['evidence']['timer_eval'] > 0, 'OPA decision timers (metrics.timer_*) missing')),
        'waf_signature_baseline': check(
            (agg['extra_rows'].get('extra/waf', 0) > 0, 'no WAF audit rows (SQLi probe not run or waf-audit empty)'),
            (agg['probes'].get('sqli_waf', 0) > 0, 'no SQLi-through-WAF probe ran')),
        'step_up_policy': check((agg['probes'].get('step_up', 0) > 0, 'no step-up probe ran')),
        'keycloak_auth_events': check(
            (agg['keycloak'].get('LOGIN', 0) > 0, 'no Keycloak LOGIN event in the pod logs (success-level still debug, or no login)')),
        'workload_identity_spire': check(
            (agg['spire'] > 0, 'no SPIRE log rows (spire namespace not shipped)')),
        'mesh_control_plane': check(
            (agg['mesh'] > 0, 'no istiod / ingress-gateway rows (istio-system not shipped)')),
        'db_level_evidence': check(
            (ns_rows(agg, 'crapi/postgresdb') > 50, 'no Postgres statement rows for crAPI (log_statement off)'),
            (ns_rows(agg, 'crapi/mongodb') > 50, 'no MongoDB rows')),
        'ldap_directory': check(
            (ns_rows(agg, 'identity-directory/') > 0, 'no OpenLDAP rows (identity-directory not shipped)')),
        'admission_policy': check(
            (ns_rows(agg, 'gatekeeper-system/') > 0, 'no Gatekeeper rows (gatekeeper-system not shipped)')),
        'k8s_platform_events': check(
            (agg['k8s_events'] > 0, 'no Kubernetes events collected (collector not run)')),
    }


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--campaign', type=Path, required=True)
    p.add_argument('--require', default='', help='comma-separated directions that must be READY (exit 1 otherwise)')
    p.add_argument('--json', action='store_true')
    a = p.parse_args()
    agg = gather(a.campaign)
    result = evaluate(agg)
    if a.json:
        print(json.dumps({k: dict(ready=r, reasons=why) for k, (r, why) in result.items()}, indent=2))
    else:
        print('campaign %s: %d chunks (%d valid), %d verified attack units, probes run: %s' % (
            a.campaign, agg['chunks'], agg['valid_chunks'], agg['attack_units_verified'], agg['probes'] or 'none'))
        for name, (ready, why) in result.items():
            print('  %-26s %s' % (name, 'READY' if ready else 'NOT READY'))
            for reason in why:
                print('      - ' + reason)
    needed = [x for x in a.require.split(',') if x]
    unknown = [x for x in needed if x not in result]
    if unknown:
        p.error('unknown direction(s): ' + ','.join(unknown))
    sys.exit(0 if all(result[x][0] for x in needed) else 1)


if __name__ == '__main__':
    main()
