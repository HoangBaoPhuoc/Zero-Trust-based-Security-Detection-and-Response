#!/usr/bin/env python3
"""Dump the BFF's learned object grants (Redis) as an OPA data document for the PDP.

The BFF already records grants in Redis (`objgrant:<kind>:<id>` -> set of usernames) from the caller's own responses.
v6 moves the DECISION to the PDP: this job publishes those grants as `data.zta_owners` (same pattern as the JWKS CronJob:
write a ConfigMap, OPA reloads it with --watch), and the Rego in `v6/opa/object_authz_v6.rego` compares the verified caller
with it. OPA runs 3 replicas and its REST port only allows /health, so data is NOT pushed per replica.

Output: {"zta_owners": {"vehicle": {"<uuid lower>": ["user", ...]}, "report": {"<id>": ["user", ...]}}}
Eventual consistency: a grant becomes visible to the PDP after the next sync + ConfigMap propagation, so a request made
before that is `unknown`, never `foreign`.
"""
import argparse
import json
import os
import tempfile

KINDS = ('vehicle', 'report')
PREFIX = 'objgrant:'


def build_owners(grants):
    """grants: iterable of (redis_key, members). Malformed keys and unknown kinds are skipped, never guessed."""
    owners = {}
    for key, members in grants:
        if not key.startswith(PREFIX):
            continue
        parts = key[len(PREFIX):].split(':', 1)
        if len(parts) != 2 or parts[0] not in KINDS or not parts[1]:
            continue
        kind, ident = parts
        names = sorted({str(m).lower() for m in members if m})
        if names:
            owners.setdefault(kind, {})[ident.lower() if kind == 'vehicle' else ident] = names
    return {'zta_owners': owners}


def write_atomic(path, document):
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(dir=directory, prefix='.owners-', suffix='.tmp')
    with os.fdopen(fd, 'w') as handle:
        json.dump(document, handle, sort_keys=True)
    os.replace(tmp, path)


def main():
    import redis  # imported here so the pure function above is testable without the package
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--redis-url', default=os.getenv('REDIS_URL', 'redis://redis.crapi.svc.cluster.local:6379/0'))
    p.add_argument('--out', required=True, help="file path, or '-' to print the JSON on stdout")
    a = p.parse_args()
    client = redis.Redis.from_url(a.redis_url, decode_responses=True)
    grants = [(key, client.smembers(key)) for key in client.scan_iter(match=PREFIX + '*', count=500)]
    document = build_owners(grants)
    if a.out == '-':
        print(json.dumps(document, sort_keys=True))
        return
    write_atomic(a.out, document)
    print(json.dumps({k: len(v) for k, v in document['zta_owners'].items()}))


if __name__ == '__main__':
    main()
