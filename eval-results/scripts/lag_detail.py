import sys; sys.path.insert(0,'eval-results/scripts'); from evallib import *
now=time.time()
for q in ('{job="opa-decisions",cloud="aws"}','{job="opa-decisions",cloud="openstack"}','{job="envoy-access",service_name="crapi-workshop"}','{job="envoy-access",service_name="crapi-community"}','{job="envoy-access",service_name="bff"}','{job="bff-audit"}'):
    u=LOKI+'/loki/api/v1/query_range?'+urllib.parse.urlencode(dict(query=q,start=int((now-900)*1e9),end=int(now*1e9),limit=1,direction='backward')); d=json.load(urllib.request.urlopen(u,timeout=60))['data']['result']
    print(q, round(now-max([int(v[0]) for x in d for v in x['values']]or[0])/1e9,1),'s ago')
