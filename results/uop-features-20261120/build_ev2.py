#!/usr/bin/env python3
"""Cache per-request user-object events joined OPA (user, object, decision) + Envoy (bytes, code, latency) by request id.
Usage: build_ev2.py <chunk_name>...   (reads results/final/chunks/<chunk>)"""
import sys, gzip, json, pickle, os
from pathlib import Path
REPO = Path('/home/usr_23520414_gm_uit_edu_vn/KLTN/Zero-Trust-based-Security-Detection-and-Response')
sys.path.insert(0, str(REPO/'ml')); sys.path.insert(0, str(REPO/'services/bff')); sys.path.insert(0, str(REPO/'tests'))
import features_v2 as fv, zt_features as ztf, ab_features as ab
OUT = Path(__file__).parent/'ev2'
os.nice(10)
for name in sys.argv[1:]:
    if (OUT/(name+'.pkl.gz')).exists(): continue
    chunk = REPO/'results/final/chunks'/name
    sid_map = fv.gate.build_sid_map([str(chunk)])
    trace_user, _ = ab.identity_map(chunk, sid_map)
    parse = fv._make_opa_parser(sid_map, trace_user)
    best = {}
    with fv.gate._open_any(fv.gate._stream_path(str(chunk), 'opa')) as f:
        for line in f:
            e = parse(line)
            if e['entity_type'] != 'user' or not e['req_id']: continue
            o = ztf.object_from_path(e['path'])
            if not o: continue
            k = (e['entity'], e['req_id'])
            if k not in best or e['ts'] < best[k]['ts']:
                best[k] = dict(user=e['entity'], ts=e['ts'], kind=o[0], obj=o[1], rid=e['req_id'], dst=e['dst'], dec=e['decision'],
                               method=e['method'], bytes=None, code=None, rt=None)
    rids = {v['rid'] for v in best.values()}
    env = {}
    ep = parse_e = fv._make_envoy_parser(trace_user)
    with fv.gate._open_any(fv.gate._stream_path(str(chunk), 'envoy')) as f:
        for line in f:
            # cheap prefilter on rid before full parse
            e = ep(line)
            if e['req_id'] not in rids: continue
            b = e['bytes'] or 0
            if e['req_id'] not in env or b >= env[e['req_id']][0]:
                env[e['req_id']] = (b, e['code'], e['rt'])
    for v in best.values():
        x = env.get(v['rid'])
        if x: v['bytes'], v['code'], v['rt'] = x
    ev = sorted(best.values(), key=lambda x: x['ts'])
    with gzip.open(OUT/(name+'.pkl.gz'), 'wb') as f: pickle.dump(ev, f)
    print(name, len(ev), 'with_envoy', sum(v['bytes'] is not None for v in ev), flush=True)
