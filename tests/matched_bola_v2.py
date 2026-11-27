#!/usr/bin/env python3
"""Paired, owner-verified crAPI pilot. Never trains a model or changes policy."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import tempfile
import time
import uuid

from b_directions_pilot import report_id, report_matches


def make_plan(protocol):
    actors = protocol['actors']
    if len(actors) < 2 or len(set(actors)) != len(actors):
        raise ValueError('Need at least two distinct actors with owned vehicles')
    if protocol['gap_seconds'] < protocol['window_seconds'] + protocol['observation_delay_seconds']:
        raise ValueError('Gap must separate complete feature windows')
    if protocol['warmup_seconds'] < protocol['minimum_history_seconds']:
        raise ValueError('Warmup shorter than model history')
    if (set(protocol['actor_emails']) != set(actors)
        or len(set(protocol['actor_emails'].values())) != len(actors)):
        raise ValueError('Distinct actor emails must match actors')
    if not protocol['patterns'] or not protocol['workflows']:
        raise ValueError('Need declared patterns and workflows')
    if (protocol['requests_per_episode'] < 1 or protocol['reports_per_episode'] < 1
        or protocol['requests_per_episode'] % protocol['reports_per_episode']):
        raise ValueError('Each report must have an equal positive request budget')
    rng = random.Random(protocol['seed'])
    pairs = []
    for workflow in protocol['workflows']:
        if workflow not in ('vehicle_location', 'mechanic_report'):
            raise ValueError('Unsupported workflow')
        for pattern_index, (pattern, intervals) in enumerate(protocol['patterns'].items()):
            if len(intervals) != protocol['requests_per_episode'] - 1 or any(x < 0 for x in intervals):
                raise ValueError('Interval schedule does not match request budget')
            for i, actor in enumerate(actors):
                foreign = actors[(i + 1) % len(actors)]
                arms = ['benign', 'attack']
                rng.shuffle(arms)
                pair_id = f'{workflow}:{pattern}:{actor}'
                pairs.append([dict(pair_id=pair_id, episode_id=pair_id+':'+arm,
                    actor=actor, owner=actor if arm=='benign' else foreign,
                    label=arm, workflow=workflow, pattern=pattern,
                    variant_group=('holdout:' if pattern in protocol['holdout_patterns'] else 'train:')+pattern,
                    intervals=intervals, request_count=protocol['requests_per_episode'],
                    distinct_objects=1 if workflow=='vehicle_location' else protocol['reports_per_episode'],
                    familiarity='first_direct_read' if workflow=='mechanic_report' or pattern_index==0 else 'previously_read',
                    expected_new_objects=(1 if pattern_index==0 else 0) if workflow=='vehicle_location' else protocol['reports_per_episode']) for arm in arms])
    plan=[]
    # Keep first-read and previously-read stages ordered; randomize actors/pair arm order within each stage.
    for workflow in protocol['workflows']:
        for pattern in protocol['patterns']:
            block=[pair for pair in pairs if pair[0]['workflow']==workflow and pair[0]['pattern']==pattern]
            rng.shuffle(block)
            plan.extend(episode for pair in block for episode in pair)
    return plan


def classify_response(workflow, actor, owner, fixture, code, body):
    if code != 200:
        return 'unverified'
    if workflow == 'vehicle_location':
        matches = isinstance(body, dict) and body.get('email') == fixture['email']
    else:
        matches = report_matches(body, fixture['vin'])
    if not matches:
        return 'unverified'
    return 'benign' if actor == owner else 'attack'


def ensure_isolation():
    traffic={'crapi_load_n1.sh','crapi_noise_n2.sh','crapi_campaign_phaseb.sh','crapi_run_campaign.sh',
             'bola_confirmation2_workload.sh','candidate_confirmation_workload.sh','b_directions_pilot.py',
             'thesis_collection_v4.py','thesis_collection_v5.py','pair_session_collector.py',
             'matched_bola_v2.py','matched_bola_v3.py','verified_bola_collector.py','probe_thesis_v5.py'}
    for proc in Path('/proc').glob('[0-9]*/cmdline'):
        if str(proc) == '/proc/%s/cmdline' % os.getpid():continue
        try:args=proc.read_bytes().decode(errors='replace').split('\0')
        except OSError:continue
        if any(Path(arg).name in traffic for arg in args):
            raise RuntimeError('Another traffic generator is active; stop the matched pilot before issuing a request')


class Client:
    def __init__(self, config, out):
        self.config, self.out = config, out
        self.sequence = 0
        self.last_seen = {}

    def request(self, user, method, path, payload=None, phase='setup', **metadata):
        ensure_isolation()
        self.sequence += 1
        c = self.config
        rid = str(uuid.uuid4())  # identical random ID mechanism in every class; no attack marker
        cmd = ['curl', '--silent', '--show-error', '--max-time', '30',
            '--cacert', c['ca'], '--cert', c['cert'], '--key', c['key'],
            '--resolve', c['resolve'], '--cookie', c['jars'][user],
            '--user-agent', c['user_agent'], '--header', 'x-request-id: '+rid,
            '--header', 'x-correlation-id: '+rid,
            '--request', method, '--write-out', '\n%{http_code}', c['base']+path]
        if payload is not None:
            cmd += ['--header', 'Content-Type: application/json', '--data-binary', '@-']
        start = time.time()
        r = subprocess.run(cmd, input=json.dumps(payload) if payload is not None else None,
                           text=True, capture_output=True, timeout=35)
        self.last_seen[user] = time.time()
        raw, _, status = r.stdout.rpartition('\n')
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            body = None
        code = int(status) if status.isdigit() else 0
        row = dict(sequence=self.sequence, request_id=rid, entity=user, method=method, path=path,
            start=start, end=time.time(), http_code=code, curl_exit=r.returncode, phase=phase,
            response_sha256=hashlib.sha256(raw.encode()).hexdigest(), **metadata)
        if r.returncode or not code:
            self.failed_response = body
            row['verification']='transport_failed'
            self.record(row)
            raise RuntimeError('Transport failed; preserve evidence and stop without retry')
        return code, body, row

    def record(self, row):
        with (self.out/'requests.jsonl').open('a') as file:
            file.write(json.dumps(row)+'\n')


KEEPALIVE_IDLE_SECONDS = 900  # Keycloak default SSO idle is 30 min; refresh fails after it (2026-11-15 pilot 401)


def keepalive(client, actors, skip=()):
    """Benign dashboard read for actors idle >15 min so their SSO session stays valid.
    Same call for every actor/label; skipped for the actor that just ran an episode."""
    now = time.time()
    for actor in actors:
        if actor in skip or now - client.last_seen.get(actor, 0) <= KEEPALIVE_IDLE_SECONDS:
            continue
        code, body, row = client.request(actor, 'GET', '/identity/api/v2/user/dashboard', phase='keepalive')
        client.record(dict(row, verified_label='benign' if code == 200 else 'unverified'))
        if code != 200:
            raise RuntimeError('Keepalive failed (HTTP %s); session lost' % code)


def warm_community(client, actors, attempts=3, pause=5):
    """Warm the community->Postgres connection before warmup/measurement.

    crapi-community keeps a pooled connection to the OpenStack Postgres. After ~20+ min with
    no community traffic the first write fails ('broken pipe') and the service answers 401
    for that first call (seen 16/11 02:11, 16/11 10:04, 17/11 02:10 in its log). Done in setup,
    labelled excluded_setup, same for every actor; measured arms never retry. A persistent 401
    still stops the run, so a real session/identity loss is not masked."""
    for actor in actors:
        for attempt in range(attempts):
            code, body, row = client.request(actor, 'GET', '/community/api/v2/community/posts/recent?limit=10')
            client.record(dict(row, verified_label='excluded_setup'))
            if code == 200 and isinstance(body, dict) and body.get('posts'):
                break
            time.sleep(pause)
        else:
            raise RuntimeError('Community backend unavailable for %s after %d setup attempts' % (actor, attempts))


def validate_balance(rows, plan):
    measured = [r for r in rows if r.get('phase')=='measurement']
    by = defaultdict(list)
    for row in measured:
        by[row['episode_id']].append(row)
    problems=[]
    for episode in plan:
        data=by[episode['episode_id']]
        if len(data)!=episode['request_count']:
            problems.append('incomplete episode: '+episode['episode_id'])
        if any(r.get('entity')!=episode['actor'] or r.get('owner')!=episode['owner']
               or any(r.get(k)!=episode[k] for k in ('workflow','pattern','variant_group','familiarity')) for r in data):
            problems.append('actor/owner/episode metadata mismatch: '+episode['episode_id'])
        if any(r.get('verified_label')!=episode['label'] for r in data):
            problems.append('unverified outcome: '+episode['episode_id'])
        new_objects={r['object_id'] for r in data if r.get('object_first_direct_read')}
        if len(new_objects)!=episode['expected_new_objects']:
            problems.append('object familiarity mismatch: '+episode['episode_id'])
        if len({r['object_id'] for r in data})!=episode['distinct_objects']:
            problems.append('object count mismatch: '+episode['episode_id'])
    expected={p['episode_id'] for p in plan}
    if set(by)-expected:problems.append('unexpected episode')
    per_actor={actor:dict(Counter(r.get('verified_label') for r in measured if r['entity']==actor))
               for actor in {p['actor'] for p in plan}}
    ids=[r['request_id'] for r in rows]
    if len(ids)!=len(set(ids)):problems.append('duplicate request ID')
    if not measured:problems.append('no measured traffic')
    return dict(passed=not problems,problems=problems,per_actor=per_actor,
                measured_requests=len(measured),episodes=len(by))


def verify_trace_probe(config, rows, out):
    """Check deterministic correlation before spending hours on the pilot."""
    import urllib.parse
    import urllib.request
    def query(expression,start):
        params=urllib.parse.urlencode(dict(query=expression,start=str(int((start-3)*1e9)),
            end=str(int(time.time()*1e9)),limit=1000,direction='forward'))
        with urllib.request.urlopen(config['loki']+'/loki/api/v1/query_range?'+params,timeout=5) as f:
            data=json.load(f)
        return [value[1] for stream in data.get('data',{}).get('result',[]) for value in stream.get('values',[])]
    deadline=time.monotonic()+45
    found={}
    while time.monotonic()<deadline:
        for row in rows:
            cid=row['request_id']
            if cid in found:continue
            ids=set()
            for line in query('{job="opa-decisions"} |= "'+cid+'"',row['start']):
                body=json.loads(line)
                h=(((body.get('input') or {}).get('attributes') or {}).get('request') or {}).get('http',{}).get('headers',{})
                if h.get('x-correlation-id')==cid and h.get('x-request-id'):ids.add(h['x-request-id'])
            if len(ids)==1:
                rid=next(iter(ids))
                if query('{job="envoy-access"} |= "'+rid+'"',row['start']):found[cid]=rid
        if len(found)==len(rows):break
        time.sleep(3)
    result=dict(passed=len(found)==len(rows),probes=len(rows),matched=len(found),mapping=found,
                method='Uniform random x-correlation-id to OPA x-request-id to Envoy; no time-proximity guess')
    (out/'trace-probe.json').write_text(json.dumps(result,indent=2))
    if not result['passed']:raise RuntimeError('Trace correlation probe failed before measurement; no collection without ground truth join')


def run(protocol, config, out):
    if out.exists():raise ValueError('Preserve previous pilot; use a new output directory')
    out.mkdir(parents=True)
    plan=make_plan(protocol)
    (out/'protocol.json').write_text(json.dumps(protocol,indent=2))
    (out/'plan.json').write_text(json.dumps(plan,indent=2))
    client=Client(config,out)
    fixtures={}
    probes=[]
    # Each actor is also a resource owner, verified via their authenticated own-resource API.
    for actor in protocol['actors']:
        code,body,row=client.request(actor,'GET','/identity/api/v2/vehicle/vehicles')
        client.record(dict(row,verified_label='excluded_setup'))
        probes.append(row)
        vehicles=body if isinstance(body,list) else body.get('vehicles',[]) if isinstance(body,dict) else []
        if code!=200 or not vehicles or not vehicles[0].get('uuid') or not vehicles[0].get('vin'):
            raise RuntimeError('Actor has no verified own vehicle: '+actor)
        fixtures[actor]=dict(vehicle_id=vehicles[0]['uuid'],vin=vehicles[0]['vin'],
                             email=protocol['actor_emails'][actor],owner_source_sha256=row['response_sha256'])
    if (len({v['vehicle_id'] for v in fixtures.values()})!=len(fixtures)
        or len({v['vin'] for v in fixtures.values()})!=len(fixtures)):
        raise RuntimeError('Different actors must have distinct verified owned vehicles')
    verify_trace_probe(config,probes,out)
    # Allocate new reports but do not GET them: first legitimate and foreign reads both stay new.
    report_fixtures={}
    for episode in plan:
        if episode['workflow']!='mechanic_report':continue
        owner=episode['owner']
        code,mechanics,row=client.request(owner,'GET','/workshop/api/mechanic/')
        client.record(dict(row,verified_label='excluded_setup'))
        choices=mechanics.get('mechanics',[]) if isinstance(mechanics,dict) else []
        if code!=200 or not choices or not choices[0].get('mechanic_code'):
            raise RuntimeError('Mechanic discovery unavailable under current policy')
        ids=[]
        for _ in range(episode['distinct_objects']):
            payload=dict(mechanic_code=choices[0]['mechanic_code'],vin=fixtures[owner]['vin'],
                problem_details='Kiem tra bao duong dinh ky',mechanic_api=config['mechanic_api'],
                repeat_request_if_failed=False,number_of_repeats=1)
            code,body,row=client.request(owner,'POST','/workshop/api/merchant/contact_mechanic',payload)
            client.record(dict(row,verified_label='excluded_setup'))
            if code!=200:raise RuntimeError('Report creation failed; no policy changes or bypass')
            ids.append(str(report_id(body)))
        report_fixtures[episode['episode_id']]=ids
    all_report_ids=[rid for values in report_fixtures.values() for rid in values]
    if len(all_report_ids)!=len(set(all_report_ids)):
        raise RuntimeError('Report IDs reused across episodes; freshness control is invalid')
    (out/'fixtures-offline.json').write_text(json.dumps(dict(owners=fixtures,reports=report_fixtures),indent=2))
    # No direct location reads during setup: both own and foreign UUIDs are new
    # to the actor's path history in the first stage. Both become known before stage two.
    # Generic background uses the same mechanism and includes public object discovery for every actor.
    warm_community(client,protocol['actors'])
    deadline=time.monotonic()+protocol['warmup_seconds']
    cycle=0
    while time.monotonic()<deadline:
        cycle+=1
        for actor in protocol['actors']:
            code,body,row=client.request(actor,'GET','/identity/api/v2/user/dashboard',phase='warmup')
            client.record(dict(row,verified_label='benign' if code==200 else 'unverified'))
            if code!=200:raise RuntimeError('Warmup background failed')
            code,body,row=client.request(actor,'GET','/community/api/v2/community/posts/recent?limit=10',phase='warmup')
            client.record(dict(row,verified_label='benign' if code==200 else 'unverified'))
            posts=body.get('posts',[]) if isinstance(body,dict) else []
            if code!=200 or not posts:raise RuntimeError('No public-object background available; pilot quality blocked')
            pid=posts[cycle%len(posts)].get('id')
            if not isinstance(pid,str) or not pid.isalnum():raise RuntimeError('Invalid public post resource ID')
            code,body,row=client.request(actor,'GET','/community/api/v2/community/posts/'+pid,phase='warmup')
            client.record(dict(row,verified_label='benign' if code==200 and body is not None else 'unverified'))
            if code!=200 or body is None:raise RuntimeError('Public-object benign read failed')
        time.sleep(protocol['background_gap_seconds'])
    # Clear warmup traffic from the first scored 5-minute window.
    time.sleep(protocol['gap_seconds'])
    keepalive(client, protocol['actors'])
    # Only the relation to the verified owner changes across a pair; budgets and timing are fixed.
    seen_direct=defaultdict(set)
    for index,episode in enumerate(plan):
        owner=episode['owner']; f=fixtures[owner]
        ids=[f['vehicle_id']] if episode['workflow']=='vehicle_location' else report_fixtures[episode['episode_id']]
        start=time.time()
        for i in range(episode['request_count']):
            if i:time.sleep(episode['intervals'][i-1])
            obj=ids[i%len(ids)]
            path=(f'/identity/api/v2/vehicle/{obj}/location' if episode['workflow']=='vehicle_location'
                  else f'/workshop/api/mechanic/mechanic_report?report_id={obj}')
            metadata={k:episode[k] for k in ['pair_id','episode_id','workflow','pattern','variant_group','familiarity']}
            code,body,row=client.request(episode['actor'],'GET',path,phase='measurement',owner=owner,
                                        object_id=obj,**metadata)
            label=classify_response(episode['workflow'],episode['actor'],owner,f,code,body)
            object_key=(episode['workflow'],obj)
            first_read=object_key not in seen_direct[episode['actor']]
            client.record(dict(row,verified_label=label,object_first_direct_read=first_read))
            seen_direct[episode['actor']].add(object_key)
            if label!=episode['label']:
                raise RuntimeError('Outcome unverified/blocked; pilot does not qualify as a matched BOLA dataset')
        with (out/'episodes.jsonl').open('a') as file:
            file.write(json.dumps(dict(episode,start=start,end=time.time(),status='verified'))+'\n')
        # Keep idle actors' sessions alive at the start of washout; the next episode starts >300 s later,
        # so these requests never share a 5-minute window with it.
        keepalive(client, protocol['actors'], skip=(episode['actor'],))
        # Includes tail washout for the last episode, so all 5-minute windows can be exported.
        time.sleep(protocol['gap_seconds'])
    rows=[json.loads(line) for line in (out/'requests.jsonl').read_text().splitlines()]
    quality=validate_balance(rows,plan)
    (out/'quality.json').write_text(json.dumps(quality,indent=2))
    if not quality['passed']:raise RuntimeError('Matched design quality failed')
    return dict(role='matched_workflow_feasibility_pilot_not_model_confirmation',quality=quality,
                start=min(r['start'] for r in rows),end=time.time(),
                permission_basis=protocol['permission_basis'],no_automatic_model_promotion=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--protocol',type=Path,default=Path('docs/MATCHED-BOLA-V2-2026-11-15.json'))
    parser.add_argument('--config',type=Path)
    parser.add_argument('--out',type=Path,required=True)
    parser.add_argument('--plan-only',action='store_true')
    args=parser.parse_args()
    protocol=json.loads(args.protocol.read_text())
    if args.plan_only:
        if args.out.exists():raise SystemExit('Preserve previous plan')
        args.out.mkdir(parents=True)
        (args.out/'plan.json').write_text(json.dumps(make_plan(protocol),indent=2))
        print('PLAN_ONLY; no traffic generated')
    else:
        if not args.config:parser.error('--config required for live pilot')
        if args.out.exists():parser.error('Preserve previous pilot; use a new output directory')
        try:
            result=run(protocol,json.loads(args.config.read_text()),args.out)
            (args.out/'pilot.json').write_text(json.dumps(result,indent=2))
            print(json.dumps(result,indent=2))
        except Exception as error:
            args.out.mkdir(parents=True,exist_ok=True)
            (args.out/'failure.json').write_text(json.dumps(dict(status='FAILED_OR_BLOCKED',reason=str(error)),indent=2))
            raise
