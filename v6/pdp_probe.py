#!/usr/bin/env python3
"""Ask ONE OPA pod (through kubectl port-forward, which bypasses the mesh) for the v6 `decision` of a harmless request.

Exit 0 when the pod returns {"allowed": <bool>, "object_verdict": "none", ...}: the v6 rules are loaded and compile.
Usage: pdp_probe.py <pod> [--context ctx-aws] [--namespace crapi]
"""
import argparse
import json
import socket
import subprocess
import sys
import time
import urllib.request


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


def main():
    p = argparse.ArgumentParser()
    p.add_argument('pod')
    p.add_argument('--context', default='ctx-aws')
    p.add_argument('--namespace', default='crapi')
    p.add_argument('--path', default='zta/crapi/authz/decision', help='OPA data path of the decision document')
    p.add_argument('--require-data', default='', help='also require this data path (e.g. kc_oidc/issuer) to be non-empty on the pod')
    a = p.parse_args()
    port = free_port()
    pf = subprocess.Popen(['kubectl', '--context', a.context, '-n', a.namespace, 'port-forward', f'pod/{a.pod}', f'{port}:8181'],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        base = f'http://127.0.0.1:{port}'
        for _ in range(30):
            try:
                urllib.request.urlopen(base + '/health', timeout=2).read()
                break
            except Exception:
                time.sleep(1)
        else:
            print(json.dumps({'pod': a.pod, 'ok': False, 'why': 'port-forward or /health unreachable'}))
            return 2
        body = json.dumps({'input': {'attributes': {'request': {'http': {'method': 'GET', 'path': '/health', 'headers': {}}}}}}).encode()
        req = urllib.request.Request(base + '/v1/data/' + a.path, data=body, headers={'Content-Type': 'application/json'})
        result = json.load(urllib.request.urlopen(req, timeout=5)).get('result')
        ok = isinstance(result, dict) and isinstance(result.get('allowed'), bool) and result.get('object_verdict') == 'none'
        if ok and a.require_data:
            got = json.load(urllib.request.urlopen(base + '/v1/data/' + a.require_data, timeout=5)).get('result')
            ok = bool(got)
            result = dict(result, required_data=a.require_data, present=ok)
        print(json.dumps({'pod': a.pod, 'ok': ok, 'decision': result}))
        return 0 if ok else 1
    except Exception as error:
        print(json.dumps({'pod': a.pod, 'ok': False, 'why': str(error)[:200]}))
        return 3
    finally:
        pf.terminate()


if __name__ == '__main__':
    sys.exit(main())
