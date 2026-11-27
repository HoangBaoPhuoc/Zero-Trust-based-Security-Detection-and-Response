#!/usr/bin/env python3
"""Short live functional probe. Never emits a training dataset or campaign PASS."""
import argparse
import json
from pathlib import Path
import thesis_collection_v5 as v5
import thesis_collection_v4 as v4
import matched_bola_v2 as transport


def run(protocol,config,out):
    out.mkdir(mode=0o700)
    (out/'protocol.json').write_text(json.dumps(protocol))
    (out/'plan.json').write_text(json.dumps(v4.make_plan(protocol)))
    c=v5.Client(config,out);actors=protocol['actors'][:2];owners={};reports={}
    for actor in actors:
        code,body,row=c.request(actor,'GET','/identity/api/v2/vehicle/vehicles',phase='verification')
        c.record(row)
        vehicles=body if isinstance(body,list) else body.get('vehicles',[]) if isinstance(body,dict) else []
        if code!=200 or not vehicles:raise ValueError('Missing authenticated owned vehicle')
        owners[actor]=dict(vehicle_id=vehicles[0]['uuid'],vin=vehicles[0]['vin'],email=protocol['actor_emails'][actor])
    if len({f['vehicle_id'] for f in owners.values()})!=2:raise ValueError('Owned vehicles must differ')
    for actor in actors:
        code,body,row=c.request(actor,'GET','/workshop/api/mechanic/',phase='verification');c.record(row)
        if code!=200:raise ValueError('Mechanic discovery failed')
        code,body,row=c.request(actor,'POST',v4.CREATE_PATH,
            dict(mechanic_code=body['mechanics'][0]['mechanic_code'],vin=owners[actor]['vin'],
                 problem_details='Kiem tra bao duong dinh ky',mechanic_api=config['mechanic_api'],
                 repeat_request_if_failed=False,number_of_repeats=1),phase='verification');c.record(row)
        if code!=200:raise ValueError('Report creation failed')
        reports[actor]=str(transport.report_id(body))
    checks=[]
    for actor in actors:
        for owner in actors:
            for workflow in ('vehicle_location','mechanic_report'):
                obj=owners[owner]['vehicle_id'] if workflow=='vehicle_location' else reports[owner]
                path=('/identity/api/v2/vehicle/'+obj+'/location' if workflow=='vehicle_location' else
                      '/workshop/api/mechanic/mechanic_report?report_id='+obj)
                code,body,row=c.request(actor,'GET',path,phase='verification');c.record(row)
                outcome=v4.outcome(workflow,actor,owner,owners[owner],code,body,obj)
                allowed={'own_read_verified'} if actor==owner else {'unauthorized_read_verified','denied_or_unavailable'}
                checks.append(dict(request_id=row['request_id'],workflow=workflow,relation='own' if actor==owner else 'foreign',
                                   actual_outcome=outcome,passed=outcome in allowed))
                if outcome not in allowed:raise ValueError('Live response did not verify')
    result=dict(passed=all(x['passed'] for x in checks),checks=checks,
                role='short_functional_probe_not_training_or_confirmation',ordinary_user_sessions=len(c.session))
    (out/'result.json').write_text(json.dumps(result,indent=2));return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--protocol',type=Path,required=True)
    p.add_argument('--config',type=Path,required=True);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    result=run(json.loads(a.protocol.read_text()),json.loads(a.config.read_text()),a.out)
    print(json.dumps(result,indent=2))
