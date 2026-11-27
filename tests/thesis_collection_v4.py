#!/usr/bin/env python3
"""Version 4 collection: vehicle + reports, request origin separate from outcome.

Use a new protocol/output directory. Historical success-only v3 remains reproducible.
The transport still verifies ownership via authenticated own-resource APIs. No labels
or owner identities are sent as traffic markers or included in model features.
"""
import argparse
from collections import Counter
import hashlib
import json
from pathlib import Path
import uuid
from urllib.parse import parse_qs, urlsplit
from unittest.mock import patch

import matched_bola_v2 as transport
import matched_bola_v3 as vehicle
import verified_bola_collector as evidence
import collection_quality

_PLAN = transport.make_plan


def make_plan(protocol):
    _PLAN(protocol)
    if protocol.get('version') != 4:
        raise ValueError('Explicit version 4 protocol required')
    plans = []
    for workflow in protocol['workflows']:
        subset = dict(protocol, workflows=[workflow])
        plans.extend(vehicle.make_plan(subset) if workflow == 'vehicle_location' else _PLAN(subset))
    return plans


def outcome(workflow, actor, owner, fixture, code, body, object_id=None):
    if code in (403, 404): return 'denied_or_unavailable'
    if code == 401: return 'authentication_failed'
    if code >= 500: return 'application_error'
    if workflow not in ('vehicle_location', 'mechanic_report'):
        return 'unverified_response'
    if workflow == 'mechanic_report':
        # VIN alone cannot distinguish two reports of the same vehicle.
        if not isinstance(body, dict) or object_id is None:
            return 'unverified_response'
        report_id = body.get('id')
        if (isinstance(report_id, bool) or not isinstance(report_id, (str, int))
                or not str(report_id).isdigit() or int(report_id) <= 0
                or str(report_id) != str(object_id)):
            return 'unverified_response'
        vehicle_body = body.get('vehicle')
        report_owner = vehicle_body.get('owner') if isinstance(vehicle_body, dict) else None
        if not isinstance(report_owner, dict) or report_owner.get('email') != fixture['email']:
            return 'unverified_response'
    verified = evidence.classify_response(workflow, actor, owner, fixture, code, body)
    return 'own_read_verified' if verified == 'benign' else 'unauthorized_read_verified' if verified == 'attack' else 'unverified_response'


def validate(rows, plan):
    result = collection_quality.validate(rows, plan)
    for row in rows:
        if row.get('phase') != 'measurement': continue
        origin = 'attack' if row['entity'] != row['owner'] else 'benign'
        if row.get('origin_label') != origin or row.get('verified_label') != origin:
            result['problems'].append('origin/owner mismatch')
        if row.get('curl_exit') != 0:
            result['problems'].append('transport failed')
        if origin == 'benign' and row.get('actual_outcome') != 'own_read_verified':
            result['problems'].append('legitimate workflow failed')
        if row.get('actual_outcome') in ('authentication_failed', 'unverified_response', 'application_error'):
            result['problems'].append('request validity/response requires review')
    result['passed'] = not result['problems']
    result['outcomes'] = dict(Counter(r.get('actual_outcome') for r in rows if r.get('phase') == 'measurement'))
    result['label_semantics'] = 'origin of every measured request, independent of successful exploitation'
    return result


CREATE_PATH = '/workshop/api/merchant/contact_mechanic'


class Client(transport.Client):
    def request(self, user, method, path, payload=None, *args, **kwargs):
        if method == 'POST' and path == CREATE_PATH and isinstance(payload, dict):
            # Inert free-text token, identical mechanism for every creation and arm, sent only in setup.
            # It makes (entity, payload) unique so the workshop callback joins to exactly one parent.
            payload = dict(payload, problem_details='%s #%s' % (payload.get('problem_details', ''), uuid.uuid4().hex[:12]))
        code, body, row = super().request(user, method, path, payload, *args, **kwargs)
        self.capture_response(body, row)
        if row['path'] == CREATE_PATH:
            row['creation_payload'] = payload
        return code, body, row

    def capture_response(self, body, row):
        folder = self.out/'response-evidence'; folder.mkdir(mode=0o700, exist_ok=True)
        encoded = json.dumps(body, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()
        target = folder/(row['request_id']+'.json')
        if target.exists(): raise ValueError('Duplicate response evidence')
        target.write_bytes(encoded); target.chmod(0o600)
        row.update(response_evidence_file='response-evidence/'+target.name,
                   response_evidence_sha256=hashlib.sha256(encoded).hexdigest())
        self.pending = body

    def record(self, row):
        if row.get('verification') == 'transport_failed':
            self.capture_response(self.failed_response, row)
        if row.get('phase') == 'measurement':
            fixtures = json.loads((self.out/'fixtures-offline.json').read_text())['owners']
            row = dict(row, origin_label='attack' if row['entity'] != row['owner'] else 'benign',
                       actual_outcome=outcome(row['workflow'], row['entity'], row['owner'],
                                              fixtures[row['owner']], row['http_code'], self.pending, row['object_id']),
                       label_contract='request-origin-v4')
        super().record(row)
        if row.get('phase') == 'measurement' and (row.get('curl_exit') != 0 or
                row['actual_outcome'] not in ({'own_read_verified'} if row['origin_label'] == 'benign'
                    else {'unauthorized_read_verified', 'denied_or_unavailable'})):
            raise RuntimeError('Measured response failed verification; evidence retained, collection stopped')


def replay(folder):
    folder = Path(folder)
    rows = [json.loads(line) for line in (folder/'requests.jsonl').read_text().splitlines()]
    fixtures = json.loads((folder/'fixtures-offline.json').read_text())
    bodies = {}; digests = {}
    for row in rows:
        file = folder/row['response_evidence_file']
        if file.resolve().parent != (folder/'response-evidence').resolve(): raise ValueError('Invalid evidence path')
        if hashlib.sha256(file.read_bytes()).hexdigest() != row['response_evidence_sha256']:
            raise ValueError('Evidence digest mismatch')
        bodies[row['request_id']] = json.loads(file.read_text())
        digests[str(file.resolve())] = hashlib.sha256(file.read_bytes()).hexdigest()
    for actor, fixture in fixtures['owners'].items():
        matches = [r for r in rows if r['entity'] == actor and r['path'] == '/identity/api/v2/vehicle/vehicles'
                   and r.get('method') == 'GET' and r.get('curl_exit') == 0
                   and r['http_code'] == 200 and r['response_sha256'] == fixture['owner_source_sha256']]
        if len(matches) != 1: raise ValueError('Missing unique owner observation')
        body = bodies[matches[0]['request_id']]
        vehicles = body if isinstance(body, list) else body.get('vehicles', [])
        if not any(v.get('uuid') == fixture['vehicle_id'] and v.get('vin') == fixture['vin'] for v in vehicles):
            raise ValueError('Ownership fixture mismatch')
    tokens = Counter((r['entity'], r['creation_payload']['problem_details']) for r in rows
                     if isinstance(r.get('creation_payload'), dict) and 'problem_details' in r['creation_payload'])
    if any(count > 1 for count in tokens.values()):
        raise ValueError('Creation payload not unique per entity; callback attribution would be ambiguous')
    for row in rows:
        if row.get('phase') != 'measurement': continue
        fixture = fixtures['owners'][row['owner']]
        if row['workflow'] == 'vehicle_location':
            correct = (row['object_id'] == fixture['vehicle_id'] and
                       row['path'] == '/identity/api/v2/vehicle/'+fixture['vehicle_id']+'/location')
        elif row['workflow'] == 'mechanic_report':
            parts = urlsplit(row['path'])
            correct = (str(row['object_id']) in fixtures['reports'][row['episode_id']] and
                       parts.path == '/workshop/api/mechanic/mechanic_report' and
                       not parts.scheme and not parts.netloc and not parts.fragment and
                       parse_qs(parts.query, keep_blank_values=True) == {'report_id':[str(row['object_id'])]})
            creations = [r for r in rows if r['entity'] == row['owner'] and r['http_code'] == 200
                         and r.get('method') == 'POST' and r.get('curl_exit') == 0
                         and r['path'] == '/workshop/api/merchant/contact_mechanic'
                         and r.get('creation_payload', {}).get('vin') == fixture['vin']
                         and str(transport.report_id(bodies[r['request_id']])) == str(row['object_id'])]
            correct = correct and len(creations) == 1
        else: raise ValueError('Unknown workflow')
        if not correct: raise ValueError('Requested resource does not match creation/owner fixture')
        observed = outcome(row['workflow'], row['entity'], row['owner'], fixture,
                           row['http_code'], bodies[row['request_id']], row['object_id'])
        if observed != row['actual_outcome']: raise ValueError('Outcome replay mismatch')
        if row['origin_label'] != ('benign' if row['entity'] == row['owner'] else 'attack'):
            raise ValueError('Origin replay mismatch')
    quality = validate(rows, json.loads((folder/'plan.json').read_text()))
    if not quality['passed']: raise ValueError('Replay collection quality failed')
    for name in ('requests.jsonl','fixtures-offline.json','plan.json','protocol.json'):
        file=folder/name;digests[str(file.resolve())]=hashlib.sha256(file.read_bytes()).hexdigest()
    if json.loads((folder/'protocol.json').read_text()).get('require_actor_sessions'):
        from thesis_collection_v5 import audit_sessions
        audit_sessions(folder, rows)
        file=folder/'actor-sessions.jsonl'
        digests[str(file.resolve())]=hashlib.sha256(file.read_bytes()).hexdigest()
    return dict(passed=True, quality=quality, input_sha256=digests,
                role='offline_owner_only_crapi_truth_not_general_delegation_oracle')


def run(protocol, config, out):
    def origin(workflow, actor, owner, fixture, code, body):
        return 'benign' if actor == owner else 'attack'
    with patch.object(transport, 'make_plan', make_plan), patch.object(transport, 'Client', Client), \
         patch.object(transport, 'classify_response', origin), patch.object(transport, 'validate_balance', validate):
        result = transport.run(protocol, config, out)
    audit = replay(out)
    (out/'response-evidence-audit.json').write_text(json.dumps(audit, indent=2))
    return dict(result, role='request_origin_v4_collection_not_model_confirmation', response_evidence=audit)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--protocol', type=Path, required=True)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--plan-only', action='store_true')
    args = parser.parse_args(); protocol = json.loads(args.protocol.read_text())
    if args.plan_only:
        if args.out.exists(): raise ValueError('Preserve previous output')
        plan = make_plan(protocol); args.out.mkdir(parents=True)
        (args.out/'plan.json').write_text(json.dumps(plan, indent=2))
    else:
        if not args.config: parser.error('--config required')
        result = run(protocol, json.loads(args.config.read_text()), args.out)
        (args.out/'pilot.json').write_text(json.dumps(result, indent=2))
