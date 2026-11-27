#!/usr/bin/env python3
"""crAPI owner-only collection: fresh ordinary-user session per matched pair.

Role evidence comes from the trusted BFF login audit, not an unverified JWT.
The cookie is used only to correlate to that audit, never as proof of identity.
"""
import argparse
import hashlib
import http.cookiejar
import gzip
import json
import math
import sys
import time
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode
from urllib.request import urlopen

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'ml'))
import features_v2 as fv
import matched_bola_v2 as transport
import pair_session_collector as sessions
import thesis_collection_v4 as v4

BASE_CLIENT = v4.Client


def ordinary_login(body, actor, email, sid):
    roles = body.get('roles')
    return (body.get('event') == 'user_login' and body.get('sid') == sid
            and body.get('username') == actor and body.get('email') == email
            and isinstance(roles, list) and 'crapi-user' in roles
            and not set(roles).intersection({'crapi-admin','crapi-mechanic','soc-analyst'}))


def verify_login(config, actor, email, started):
    jar = http.cookiejar.MozillaCookieJar(config['jars'][actor])
    jar.load(ignore_discard=True, ignore_expires=True)
    values = [c.value for c in jar if c.name == 'ztlab_bff_session']
    if len(values) != 1:
        raise ValueError('Missing unique BFF session cookie')
    sid = fv.gate._decode_sid('ztlab_bff_session='+values[0])
    if not sid:
        raise ValueError('Cannot correlate session to BFF audit')
    deadline = time.monotonic()+45
    while time.monotonic() < deadline:
        params = urlencode(dict(query='{job="bff-audit"} |= '+json.dumps(sid),
            start=str(int((started-2)*1e9)), end=str(int(time.time()*1e9)), limit=1000, direction='forward'))
        with urlopen(config['loki']+'/loki/api/v1/query_range?'+params, timeout=8) as response:
            result = json.load(response)
        if result.get('status') != 'success' or result.get('warnings'):
            raise ValueError('BFF audit query incomplete')
        observations = [json.loads(line) for stream in result['data']['result']
                        for _, line in stream.get('values', [])]
        matches = [b for b in observations if b.get('event') == 'user_login' and b.get('sid') == sid]
        if matches:
            if not all(ordinary_login(b,actor,email,sid) for b in matches):
                raise ValueError('Session is not the expected ordinary crAPI user')
            # No cookie, token or raw session ID is written to this evidence file.
            return dict(actor=actor,email=email,roles=sorted(matches[0]['roles']),
                        session_id=hashlib.sha256(sid.encode()).hexdigest(),
                        evidence_source='trusted_bff_user_login_audit',verified_at=time.time())
        time.sleep(1)
    raise ValueError('No authenticated BFF login audit for this session')


class Client(BASE_CLIENT):
    def __init__(self, config, out):
        super().__init__(config,out)
        self.protocol=json.loads((out/'protocol.json').read_text())
        if self.protocol.get('window_seconds')!=300 or self.protocol.get('step_seconds')!=60:
            raise ValueError('Collector must use the released 300-second/60-second feature windows')
        self.plan=json.loads((out/'plan.json').read_text())
        self.active_pair=None;self.completed=set();self.session={};self.login_age={}
        self.budget=float(config.get('pair_session_budget_seconds',1500))
        if not math.isfinite(self.budget) or not 0 < self.budget <= 1500:
            raise ValueError('Session budget must be positive and at most 25 minutes')
        for pid in {e['pair_id'] for e in self.plan}:
            arms=[e for e in self.plan if e['pair_id']==pid]
            bound=2*self.protocol['gap_seconds']+35+sum(sum(e['intervals'])+35*e['request_count'] for e in arms)
            if len(arms)!=2 or len({e['actor'] for e in arms})!=1 or bound>=self.budget:
                raise ValueError('Matched pair cannot fit the ordinary-user session budget')

    def login(self,actor):
        started=time.time()
        sessions.PairSessionClient.login(self,actor)
        proof=verify_login(self.config,actor,self.protocol['actor_emails'][actor],started)
        self.session[actor]=proof['session_id'];self.login_age[actor]=time.monotonic()
        with (self.out/'actor-sessions.jsonl').open('a') as file:
            file.write(json.dumps(proof)+'\n')
        (self.out/'actor-sessions.jsonl').chmod(0o600)

    def request(self,user,method,path,payload=None,phase='setup',**metadata):
        if phase=='measurement':
            pair=metadata['pair_id']
            if pair!=self.active_pair:
                if pair in self.completed:raise RuntimeError('Matched pair is not contiguous')
                transport.ensure_isolation();self.login(user)
                self.deadline=time.monotonic()+self.budget
                code,_,row=super().request(user,'GET','/identity/api/v2/user/dashboard',
                                         phase='setup',actor_session_id=self.session[user])
                self.record(dict(row,verified_label='excluded_setup'))
                if code!=200:raise RuntimeError('Pair session validation failed')
                time.sleep(self.protocol['gap_seconds'])
                self.active_pair=pair;self.completed.add(pair)
            if time.monotonic()+35>=self.deadline:
                raise RuntimeError('Session budget exhausted; no mid-pair login or retry')
        elif user not in self.session or time.monotonic()-self.login_age[user]>=900:
            # Setup/background only: never renew between measured arms.
            self.login(user)
        metadata['actor_session_id']=self.session[user]
        return super().request(user,method,path,payload,phase=phase,**metadata)


def audit_sessions(folder,rows):
    proofs=[json.loads(x) for x in (folder/'actor-sessions.jsonl').read_text().splitlines()]
    protocol=json.loads((folder/'protocol.json').read_text())
    index={}
    for p in proofs:
        sid=p['session_id']
        if sid in index or len(sid)!=64:raise ValueError('Duplicate/invalid session evidence')
        body=dict(p,event='user_login',sid=sid,username=p['actor'])
        if p.get('evidence_source')!='trusted_bff_user_login_audit' or not ordinary_login(
                body,p['actor'],protocol['actor_emails'][p['actor']],sid):
            raise ValueError('Invalid ordinary-user evidence')
        index[sid]=p
    pairs={};used={}
    for r in rows:
        p=index.get(r.get('actor_session_id'))
        if not p or p['actor']!=r['entity']:raise ValueError('Missing/mismatched actor session')
        if r['phase']!='measurement':continue
        pid=r['pair_id'];sid=r['actor_session_id']
        if pairs.setdefault(pid,sid)!=sid:raise ValueError('Matched arms use different sessions')
        if used.setdefault(sid,pid)!=pid:raise ValueError('Session reused across matched pairs')
        setup=[s for s in rows if s.get('actor_session_id')==sid and s.get('phase')=='setup'
               and s.get('path')=='/identity/api/v2/user/dashboard' and s.get('http_code')==200
               and s.get('curl_exit')==0]
        if len(setup)!=1 or r['start']-setup[0]['end']<protocol['gap_seconds']:
            raise ValueError('Session setup was not washed out of measured windows')
        if r['end']-p['verified_at']>=1500 or r['start']<p['verified_at']:
            raise ValueError('Measured session outside verified budget')
    return dict(passed=True,pairs=len(pairs),sessions=len(proofs),trust='BFF audit collection boundary; not a JWT signature verifier')


def audit_exported_sessions(raw, traffic):
    """Re-establish role evidence from the immutable exported BFF log, not its summary."""
    proofs=[json.loads(x) for x in (traffic/'actor-sessions.jsonl').read_text().splitlines()]
    expected={p['session_id']:p for p in proofs};found=set()
    path=raw/'bff.jsonl.gz'
    with gzip.open(path,'rt') as file:
        for line in file:
            record=json.loads(line)
            body=json.loads(record['line'])
            if body.get('event')!='user_login' or not isinstance(body.get('sid'),str):continue
            sid=body['sid'];key=hashlib.sha256(sid.encode()).hexdigest()
            if key not in expected:continue
            p=expected[key]
            if not ordinary_login(body,p['actor'],p['email'],sid) or sorted(body['roles'])!=p['roles']:
                raise ValueError('Exported BFF login contradicts actor evidence')
            found.add(key)
    if found!=set(expected):raise ValueError('Export missing verified actor login evidence')
    return dict(passed=True,sessions=len(found))


def run(protocol,config,out):
    if protocol.get('require_actor_sessions') is not True:
        raise ValueError('Explicit actor-session protocol required')
    with patch.object(v4,'Client',Client),patch.object(transport,'keepalive',lambda *args,**kwargs:None):
        return v4.run(protocol,config,out)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--protocol',type=Path,required=True);parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--out',type=Path,required=True);a=parser.parse_args()
    try:
        result=run(json.loads(a.protocol.read_text()),json.loads(a.config.read_text()),a.out)
        (a.out/'pilot.json').write_text(json.dumps(result,indent=2))
    except Exception as error:
        a.out.mkdir(parents=True,exist_ok=True)
        (a.out/'failure.json').write_text(json.dumps(dict(status='FAILED_OR_BLOCKED',failure_type=type(error).__name__)))
        raise
