#!/usr/bin/env python3
"""Merge the AWS JWKS/OIDC document and the BFF owners document into ONE data.json for the OpenStack PDP.

OpenStack already mounts ConfigMap `opa-jwks-data` (optional) at /policies-data, so v6 data rides there:
  {"kc_oidc": {...from AWS opa-jwks-data...}, "zta_owners": {...from owners_sync.py...}}
Usage: merge_os_data.py <aws-jwks-data.json> <owners.json>   -> merged JSON on stdout. Fails (exit 1) on malformed input.
"""
import json
import sys


def merge(jwks_doc, owners_doc):
    if not isinstance(jwks_doc.get('kc_oidc'), dict) or not jwks_doc['kc_oidc'].get('jwks_raw'):
        raise ValueError('AWS opa-jwks-data has no kc_oidc.jwks_raw')
    if not isinstance(owners_doc.get('zta_owners'), dict):
        raise ValueError('owners document has no zta_owners object')
    return {'kc_oidc': jwks_doc['kc_oidc'], 'zta_owners': owners_doc['zta_owners']}


if __name__ == '__main__':
    try:
        merged = merge(json.load(open(sys.argv[1])), json.load(open(sys.argv[2])))
    except Exception as error:
        print(f'merge failed: {error}', file=sys.stderr)
        sys.exit(1)
    print(json.dumps(merged, sort_keys=True))
