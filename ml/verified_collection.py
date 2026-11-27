#!/usr/bin/env python3
"""Enforce export and response-evidence integrity before corrected feature building."""
import argparse
from decimal import Decimal
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tests'))
import verified_bola_collector as collector
import features
import http_experiment_data as controls
import ab_features as ab


def evidence(traffic):
    protocol=json.loads((traffic/'protocol.json').read_text())
    if protocol.get('version') == 4:
        import thesis_collection_v4
        audit=thesis_collection_v4.replay(traffic)
    else:
        audit=collector.replay(traffic)
    saved=json.loads((traffic/'response-evidence-audit.json').read_text())
    if saved!=audit: raise ValueError('Response evidence audit changed or does not replay')
    hashes=dict(audit['input_sha256'])
    hashes[str((traffic/'response-evidence-audit.json').resolve())]=ab.sha256(traffic/'response-evidence-audit.json')
    return hashes


def check_export(raw,traffic):
    audit=json.loads((raw/'export-audit.json').read_text())
    if audit.get('passed') is not True: raise ValueError('Export completeness did not pass')
    pilot=json.loads((traffic/'pilot.json').read_text())
    if audit['start_ns']>int(Decimal(str(pilot['start']))*10**9) or audit['end_ns']<int(Decimal(str(pilot['end']))*10**9):
        raise ValueError('Export does not cover complete pilot')
    hashes={str((raw/'export-audit.json').resolve()):ab.sha256(raw/'export-audit.json')}
    for name,record in audit['streams'].items():
        path=raw/(name+'.jsonl.gz')
        if ab.sha256(path)!=record['sha256']: raise ValueError('Raw export digest mismatch')
        hashes[str(path.resolve())]=record['sha256']
    if not all(audit['streams'].get(k,{}).get('rows',0)>0 for k in ('envoy','opa')):
        raise ValueError('Required exported streams absent')
    return hashes


def build(raw,requests,out):
    hashes=evidence(requests.parent);hashes.update(check_export(raw,requests.parent))
    protocol=json.loads((requests.parent/'protocol.json').read_text())
    if protocol.get('require_actor_sessions'):
        from thesis_collection_v5 import audit_exported_sessions
        audit_exported_sessions(raw, requests.parent)
    snapshots=[]
    for name in ('runtime-before.json','runtime-after.json'):
        path=requests.parent.parent/name;record=json.loads(path.read_text())
        if record.get('passed') is not True: raise ValueError('Runtime snapshot did not pass')
        snapshots.append(record['snapshot']);hashes[str(path.resolve())]=ab.sha256(path)
    if snapshots[0]!=snapshots[1]:raise ValueError('Runtime policy/image changed during collection')
    result=features.build(raw,requests,out)
    verification=dict(format='verified-collection-evidence-v1',passed=True,input_sha256=hashes)
    (out/'verified-collection.json').write_text(json.dumps(verification,indent=2))
    return dict(result,verified_collection=verification)


def prepare(dataset,out):
    verification=json.loads((dataset/'verified-collection.json').read_text())
    if verification.get('passed') is not True: raise ValueError('Collection verification absent')
    for path,digest in verification['input_sha256'].items():
        if ab.sha256(path)!=digest: raise ValueError('Collection evidence changed: '+path)
    evidence(dataset.parent/'traffic')
    result=controls.prepare(dataset,out)
    result['input_sha256'].update(verification['input_sha256'])
    for path in [Path(__file__),Path(collector.__file__),dataset/'verified-collection.json']:
        result['input_sha256'][str(path.resolve())]=ab.sha256(path)
    result['collection_evidence_verified']=True
    (out/'schema.json').write_text(json.dumps(result,indent=2))
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='command',required=True)
    b=sub.add_parser('build');b.add_argument('--raw',type=Path,required=True);b.add_argument('--requests',type=Path,required=True);b.add_argument('--out',type=Path,required=True)
    b=sub.add_parser('prepare');b.add_argument('--dataset',type=Path,required=True);b.add_argument('--out',type=Path,required=True)
    a=p.parse_args()
    print(json.dumps(build(a.raw,a.requests,a.out) if a.command=='build' else prepare(a.dataset,a.out),indent=2))
