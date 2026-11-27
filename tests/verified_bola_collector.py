#!/usr/bin/env python3
"""Same frozen v3 experiment, retaining response JSON for independent label replay.

These private offline evidence files never become model features or request markers.
"""
import argparse
import hashlib
import json
import math
from pathlib import Path
from unittest.mock import patch

import matched_bola_v3 as design
import matched_bola_v2 as transport


_CLASSIFY=transport.classify_response


def classify_response(workflow,actor,owner,fixture,code,body):
    if workflow=='vehicle_location':
        if not isinstance(body,dict) or str(body.get('carId',''))!=fixture['vehicle_id']:
            return 'unverified'
        location=body.get('vehicleLocation')
        if not isinstance(location,dict):return 'unverified'
        for key,bound in [('latitude',90),('longitude',180)]:
            value=location.get(key)
            try:
                if isinstance(value,bool) or not math.isfinite(float(value)) or abs(float(value))>bound:
                    return 'unverified'
            except (ValueError,TypeError):return 'unverified'
    return _CLASSIFY(workflow,actor,owner,fixture,code,body)


class EvidenceClient(transport.Client):
    def request(self,*args,**kwargs):
        code,body,row=super().request(*args,**kwargs)
        if row['phase']=='measurement' or row['path']=='/identity/api/v2/vehicle/vehicles':
            folder=self.out/'response-evidence';folder.mkdir(mode=0o700,exist_ok=True)
            encoded=json.dumps(body,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
            name=row['request_id']+'.json';path=folder/name
            if path.exists(): raise ValueError('Duplicate response evidence')
            path.write_bytes(encoded);path.chmod(0o600)
            row['response_evidence_file']='response-evidence/'+name
            row['response_evidence_sha256']=hashlib.sha256(encoded).hexdigest()
            row['response_evidence_format']='canonical_parsed_JSON_not_raw_response'
        return code,body,row


def replay(folder):
    folder=Path(folder)
    rows=[json.loads(line) for line in (folder/'requests.jsonl').read_text().splitlines()]
    fixtures=json.loads((folder/'fixtures-offline.json').read_text())['owners']
    evidence={};digests={}
    for row in rows:
        if row['phase']!='measurement' and row['path']!='/identity/api/v2/vehicle/vehicles':continue
        path=folder/row['response_evidence_file']
        if path.resolve().parent!=(folder/'response-evidence').resolve(): raise ValueError('Invalid evidence path')
        digest=hashlib.sha256(path.read_bytes()).hexdigest()
        if digest!=row['response_evidence_sha256']: raise ValueError('Response evidence digest mismatch')
        evidence[row['request_id']]=json.loads(path.read_text());digests[str(path.resolve())]=digest
    for actor,fixture in fixtures.items():
        own=[r for r in rows if r['entity']==actor and r['path']=='/identity/api/v2/vehicle/vehicles'
             and r['http_code']==200 and r['response_sha256']==fixture['owner_source_sha256']]
        if len(own)!=1: raise ValueError('Missing unique original ownership observation')
        body=evidence[own[0]['request_id']]
        vehicles=body if isinstance(body,list) else body.get('vehicles',[]) if isinstance(body,dict) else []
        if not any(v.get('uuid')==fixture['vehicle_id'] and v.get('vin')==fixture['vin'] for v in vehicles):
            raise ValueError('Fixture does not match observed ownership response')
    measured=[r for r in rows if r['phase']=='measurement']
    if not measured: raise ValueError('No measured response evidence')
    for row in measured:
        fixture=fixtures[row['owner']]
        if row['workflow']!='vehicle_location': raise ValueError('Verified collector currently supports vehicle workflow only')
        if row['object_id']!=fixture['vehicle_id'] or row['path']!='/identity/api/v2/vehicle/'+fixture['vehicle_id']+'/location':
            raise ValueError('Requested object does not match verified owner fixture')
        body=evidence[row['request_id']]
        if isinstance(body,dict) and 'carId' in body and str(body['carId'])!=row['object_id']:
            raise ValueError('Response references a different vehicle')
        label=classify_response(row['workflow'],row['entity'],row['owner'],fixture,row['http_code'],body)
        if label!=row['verified_label'] or label=='unverified': raise ValueError('Response label replay failed')
    for name in ('requests.jsonl','fixtures-offline.json','plan.json','protocol.json'):
        path=folder/name;digests[str(path.resolve())]=hashlib.sha256(path.read_bytes()).hexdigest()
    return dict(passed=True,measured_requests=len(measured),input_sha256=digests,
        limits='Replays captured parsed JSON and exact collector ownership semantics; not a complete authorization oracle for apps with delegation. Raw response hash and canonical JSON hash are different by design.')


def run(protocol,config,out):
    with patch.object(transport,'Client',EvidenceClient), patch.object(transport,'classify_response',classify_response):
        result=design.run(protocol,config,out)
    audit=replay(out)
    (out/'response-evidence-audit.json').write_text(json.dumps(audit,indent=2))
    result['response_evidence']=audit
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--config',type=Path,required=True)
    p.add_argument('--out',type=Path,required=True);p.add_argument('--protocol',type=Path,default=Path('docs/MATCHED-BOLA-V3-2026-11-15.json'))
    a=p.parse_args()
    try:
        result=run(json.loads(a.protocol.read_text()),json.loads(a.config.read_text()),a.out)
        (a.out/'pilot.json').write_text(json.dumps(result,indent=2))
    except Exception as error:
        a.out.mkdir(parents=True,exist_ok=True)
        (a.out/'failure.json').write_text(json.dumps(dict(status='FAILED_OR_BLOCKED',failure_type=type(error).__name__)))
        raise
