#!/usr/bin/env python3
"""Read session settings; fail if a 25-minute pair budget lacks idle margin."""
import argparse
import json
from pathlib import Path
import subprocess


def snapshot():
    command = '''set -eu
cfg=$(mktemp)
trap 'rm -f "$cfg"' EXIT
/opt/keycloak/bin/kcadm.sh config credentials --config "$cfg" --server http://localhost:8080 --realm master --user "$KEYCLOAK_ADMIN" --password "$KEYCLOAK_ADMIN_PASSWORD" >/dev/null 2>&1
realm=$(/opt/keycloak/bin/kcadm.sh get realms/ztlab --config "$cfg" --fields realm,accessTokenLifespan,ssoSessionIdleTimeout,ssoSessionMaxLifespan,clientSessionIdleTimeout,clientSessionMaxLifespan)
clients=$(/opt/keycloak/bin/kcadm.sh get clients -r ztlab -q clientId=crapi-bff --config "$cfg" --fields clientId,attributes)
printf '{"realm":%s,"clients":%s}' "$realm" "$clients"
'''
    r=subprocess.run(['kubectl','--context','ctx-openstack','--request-timeout=10s',
                      '-n','identity','exec','deploy/keycloak','-c','keycloak','--','sh','-c',command],
                     capture_output=True,text=True,check=True,timeout=60)
    data=json.loads(r.stdout);realm=data['realm'];clients=data['clients']
    if len(clients)!=1 or clients[0]['clientId']!='crapi-bff':
        raise ValueError('Expected exactly one BFF client')
    attrs=clients[0].get('attributes',{})
    values=[int(realm[k]) for k in ('ssoSessionIdleTimeout','ssoSessionMaxLifespan')]
    if any(v<=0 for v in values):raise ValueError('Cannot establish bounded SSO lifetime')
    values += [int(realm.get(k,0)) for k in ('clientSessionIdleTimeout','clientSessionMaxLifespan')]
    values += [int(attrs.get(k,0)) for k in ('client.session.idle.timeout','client.session.max.lifespan')]
    minimum=min(v for v in values if v>0)
    if minimum < 1800:raise ValueError('Live session timeout below required 30-minute bound')
    return dict(passed=True,pair_budget_seconds=1500,minimum_live_timeout_seconds=minimum,
                realm=realm,client_timeout_overrides={k:attrs.get(k) for k in
                    ('client.session.idle.timeout','client.session.max.lifespan')})


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,required=True);a=p.parse_args()
    if a.out.exists():p.error('Preserve previous session snapshot')
    a.out.write_text(json.dumps(snapshot(),indent=2))
