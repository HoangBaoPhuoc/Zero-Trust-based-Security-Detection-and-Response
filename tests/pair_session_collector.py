#!/usr/bin/env python3
"""Versioned pilot transport: one fresh login per matched pair, outside windows.

Retains the old collectors and evidence. Never retries an invalid measurement.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time
from unittest.mock import patch

import verified_bola_collector as verified
import matched_bola_v2 as transport

ROOT = Path(__file__).resolve().parents[1]


class PairSessionClient(verified.EvidenceClient):
    def __init__(self, config, out):
        super().__init__(config, out)
        self.protocol = json.loads((out / 'protocol.json').read_text())
        self.plan = json.loads((out / 'plan.json').read_text())
        self.active_pair = None
        self.completed_pairs = set()
        self.pair_deadline = None
        # 25 minutes, checked against the lab's live 30-minute SSO idle timeout.
        self.budget = float(config['pair_session_budget_seconds'])
        for pid in {e['pair_id'] for e in self.plan}:
            arms = [e for e in self.plan if e['pair_id'] == pid]
            if len(arms) != 2 or len({e['actor'] for e in arms}) != 1:
                raise ValueError('Session requires a matched pair with one actor')
            # Includes login check, premeasurement washout, both arms, inter-arm
            # washout and the full subprocess timeout of every measured request.
            bound = (2 * self.protocol['gap_seconds'] + 35 +
                     sum(sum(e['intervals']) + 35 * e['request_count'] for e in arms))
            if bound >= self.budget:
                raise ValueError('Matched pair cannot finish within session budget')
        if self.protocol['gap_seconds'] < self.protocol['window_seconds'] + self.protocol['observation_delay_seconds']:
            raise ValueError('Session setup must wash out of scored windows')

    def login(self, actor):
        c = self.config
        env = dict(os.environ, BFF_URL=c['base'], CRAPI_HOST=c['resolve'].split(':')[0],
                   CRAPI_CA_CERT=c['ca'], CRAPI_CLIENT_CERT=c['cert'],
                   CRAPI_CLIENT_KEY=c['key'], BROWSER_UA=c['user_agent'])
        password = os.environ[c.get('login_password_env', 'CRAPI_PILOT_PASSWORD')]
        command = 'source tests/lib/crapi_common.sh; IFS= read -r password; crapi_login "$1" "$password" "$BROWSER_UA"'
        result = subprocess.run(['bash', '-c', command, 'pair-session', actor],
                                cwd=ROOT, env=env, input=password + '\n', text=True,
                                capture_output=True, timeout=120)
        if result.returncode:
            raise RuntimeError('Pair setup login failed; no measurement issued')
        jar = Path(result.stdout.strip())
        if jar.parent != Path('/tmp') or not jar.name.startswith('crapi_cj.') or not jar.is_file():
            raise RuntimeError('Pair setup did not return a private cookie jar')
        jar.chmod(0o600)
        jar.replace(c['jars'][actor])

    def request(self, user, method, path, payload=None, phase='setup', **metadata):
        if phase == 'measurement':
            pair = metadata['pair_id']
            if pair != self.active_pair:
                if pair in self.completed_pairs:
                    raise RuntimeError('Matched pair is not contiguous')
                transport.ensure_isolation()
                self.login(user)
                started = time.time()
                self.pair_deadline = time.monotonic() + self.budget
                code, _, row = super().request(user, 'GET', '/identity/api/v2/user/dashboard', phase='setup')
                self.record(dict(row, verified_label='excluded_setup'))
                if code != 200:
                    raise RuntimeError('New pair session failed validation')
                time.sleep(self.protocol['gap_seconds'])
                with (self.out / 'session-events.jsonl').open('a') as file:
                    file.write(json.dumps(dict(pair_id=pair, actor=user, setup_started=started,
                                               measurement_ready=time.time(), budget_seconds=self.budget)) + '\n')
                self.completed_pairs.add(pair)
                self.active_pair = pair
            if time.monotonic() + 35 >= self.pair_deadline:
                raise RuntimeError('Pair session budget exhausted; no retry or relogin during measurement')
        return super().request(user, method, path, payload, phase, **metadata)


def run(protocol, config, out):
    # Idle actors need no background keepalive: they get a new session before
    # their next pair. Both arms share that session and its acquisition method.
    with patch.object(verified, 'EvidenceClient', PairSessionClient), \
         patch.object(transport, 'keepalive', lambda *args, **kwargs: None):
        return verified.run(protocol, config, out)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--protocol', type=Path, default=ROOT/'docs/MATCHED-BOLA-V3-2026-11-15.json')
    args = parser.parse_args()
    try:
        result = run(json.loads(args.protocol.read_text()), json.loads(args.config.read_text()), args.out)
        result['session_design'] = 'fresh_login_per_pair_setup_washout_no_keepalive'
        (args.out/'pilot.json').write_text(json.dumps(result, indent=2))
    except Exception as error:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out/'failure.json').write_text(json.dumps(dict(status='FAILED_OR_BLOCKED', failure_type=type(error).__name__)))
        raise
