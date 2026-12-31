"""prints the eval-bench manifests of E1. (0) svc0+client0 without sidecar, (1) svc1 sidecar + STRICT mTLS, (2) svc2 = svc1 + OPA ext_authz (copy of the live policy set + 1 edge)."""
import json, subprocess, sys, yaml
NS, L = 'eval-bench', {'eval': 'true'}; SRV, CLI = 'ip-10-10-1-12', 'ip-10-10-1-11'
OPA = 'openpolicyagent/opa@sha256:1792991ca9646526b8c95c59cbb525ce33bf78458800182d78f6fa884d5ec517'
j = lambda *a: json.loads(subprocess.check_output(['kubectl','--context','ctx-aws',*a,'-o','json']))
sec = dict(allowPrivilegeEscalation=False, runAsNonRoot=True, runAsUser=65532, capabilities=dict(drop=['ALL']))
# same SPIRE socket mount as every crapi pod, so the bench sidecars get their SVID from SPIRE, not from istiod
SPIRE = {'sidecar.istio.io/userVolume': '[{"name":"spire-workload-socket","hostPath":{"path":"/run/spire/sockets/agent.sock","type":"Socket"}}]', 'sidecar.istio.io/userVolumeMount': '[{"name":"spire-workload-socket","mountPath":"/var/run/secrets/workload-spiffe-uds/socket"}]'}
def m(name, ns=NS, **k): return dict(name=name, namespace=ns, labels=dict(L, **k))
def dep(name, sa, side, c, node=None, rep=1, vols=(), spread=False):
    lab = dict(app=name, eval='true', **{'sidecar.istio.io/inject': 'true' if side else 'false', 'ztlab.io/nonroot-enforced': 'true'})
    s = dict(serviceAccountName=sa, containers=[c], volumes=list(vols), terminationGracePeriodSeconds=5)
    if node: s['nodeName'] = node
    if spread: s['topologySpreadConstraints'] = [dict(maxSkew=1, topologyKey='kubernetes.io/hostname', whenUnsatisfiable='DoNotSchedule', labelSelector=dict(matchLabels=dict(app=name)))]; s['tolerations'] = [dict(operator='Exists')]
    return dict(apiVersion='apps/v1', kind='Deployment', metadata=m(name), spec=dict(replicas=rep, selector=dict(matchLabels=dict(app=name)), template=dict(metadata=dict(labels=lab, annotations=SPIRE if side else {}), spec=s)))
svc = lambda n, port, t, name='http': dict(apiVersion='v1', kind='Service', metadata=m(n), spec=dict(selector=dict(app=n), ports=[dict(name=name, port=port, targetPort=t)]))
D = [dict(apiVersion='v1', kind='ServiceAccount', metadata=m(s)) for s in ('bench-svc','bench-client','bench-opa')]
echo = dict(name='svc', image='hashicorp/http-echo:1.0', args=['-text=ok','-listen=:5678'], ports=[dict(containerPort=5678)], securityContext=sec, resources=dict(requests=dict(cpu='50m', memory='16Mi'), limits=dict(cpu='1', memory='128Mi')))
k6 = dict(name='k6', image='grafana/k6:0.54.0', command=['sleep','86400'], securityContext=dict(sec, runAsUser=12345), resources=dict(requests=dict(cpu='100m', memory='64Mi'), limits=dict(cpu='1', memory='512Mi')))
for n, side in (('svc0', False), ('svc1', True), ('svc2', True)): D += [dep(n, 'bench-svc', side, dict(echo), SRV), svc(n, 80, 5678)]
D += [dep('client0', 'bench-client', False, dict(k6), CLI), dep('client1', 'bench-client', True, dict(k6), CLI)]
live = j('-n','crapi','get','deploy','opa-server')['spec']['template']['spec']['containers'][0]
pol = dict(j('-n','crapi','get','cm','opa-policies-crapi')['data']); a = 'service_acl := {'; assert a in pol['service_acl.rego']
pol['service_acl.rego'] = pol['service_acl.rego'].replace(a, a + '\n  "spiffe://ztlab.local/eval/client": {"spiffe://ztlab.local/eval/svc": {"GET": ["/"]}},', 1)
D += [dict(apiVersion='v1', kind='ConfigMap', metadata=m('opa-policies'), data=pol)]
for n in ('opa-config','opa-jwks-data','opa-owners-data'): D += [dict(apiVersion='v1', kind='ConfigMap', metadata=m(n), data=j('-n','crapi','get','cm',n)['data'])]
D += [dep('opa', 'bench-opa', True, dict(name='opa', image=OPA, args=live['args'], ports=[dict(containerPort=9191), dict(containerPort=8181)], resources=live.get('resources', {}), securityContext=live.get('securityContext', {}),
        volumeMounts=[dict(name='c', mountPath='/etc/opa'), dict(name='p', mountPath='/policies'), dict(name='d', mountPath='/policies-data'), dict(name='o', mountPath='/owners-data')]), rep=3, spread=True,
        vols=[dict(name='c', configMap=dict(name='opa-config')), dict(name='p', configMap=dict(name='opa-policies')), dict(name='d', configMap=dict(name='opa-jwks-data')), dict(name='o', configMap=dict(name='opa-owners-data'))]), svc('opa', 9191, 9191, 'grpc-authz')]
for n in ('svc1','svc2','opa'): D += [dict(apiVersion='security.istio.io/v1', kind='PeerAuthentication', metadata=m(n+'-strict'), spec=dict(selector=dict(matchLabels=dict(app=n)), mtls=dict(mode='STRICT')))]
for n, who in (('svc1','svc'),('svc2','svc'),('opa','opa')): D += [dict(apiVersion='networking.istio.io/v1', kind='DestinationRule', metadata=m(n+'-san'), spec=dict(host=f'{n}.{NS}.svc.cluster.local', trafficPolicy=dict(tls=dict(mode='ISTIO_MUTUAL', subjectAltNames=[f'spiffe://ztlab.local/eval/{who}']))))]
D += [dict(apiVersion='networking.istio.io/v1alpha3', kind='EnvoyFilter', metadata=m('svc2-opa'), spec=dict(workloadSelector=dict(labels=dict(app='svc2')), configPatches=[dict(applyTo='HTTP_FILTER',
        match=dict(context='SIDECAR_INBOUND', listener=dict(filterChain=dict(filter=dict(name='envoy.filters.network.http_connection_manager', subFilter=dict(name='envoy.filters.http.router'))))),
        patch=dict(operation='INSERT_BEFORE', value=dict(name='envoy.filters.http.ext_authz', typed_config={'@type': 'type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz', 'transport_api_version': 'V3', 'failure_mode_allow': False,
            'grpc_service': dict(envoy_grpc=dict(cluster_name=f'outbound|9191||opa.{NS}.svc.cluster.local', authority=f'opa.{NS}.svc.cluster.local'), timeout='1s'), 'include_peer_certificate': True})))]))]
print(yaml.safe_dump_all(D, sort_keys=False, allow_unicode=True))
