"""Evaluate a proposed ACL with an ephemeral OPA CLI process; no server update."""
import difflib,hashlib,importlib.util,json,subprocess
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];OUT=Path(__file__).resolve().parent
SRC='spiffe://ztlab.local/aws/crapi-workshop';DST=SRC
PATH='/workshop/api/mechanic/receive_report'
# Require the query delimiter because the existing ACL matcher uses startswith.
# ReceiveReportView requires query parameters; this avoids authorizing path suffixes.
PREFIX=PATH+'?'
base_query='{"allow": data.zta.crapi.authz.allow}'
replacement={DST:{'GET':[PREFIX]}}
query='acl := data.zta.crapi.generated.service_acl; patched := object.union(acl, {'+json.dumps(SRC)+': object.union(acl['+json.dumps(SRC)+'], '+json.dumps(replacement)+')}); result := data.zta.crapi.authz.allow with data.zta.crapi.generated.service_acl as patched; {"allow": result}'
cases=[('legitimate_callback',SRC,DST,'GET',PATH+'?mechanic_code=x&vin=y',False,True),
 ('other_path_same_workload',SRC,DST,'GET','/workshop/api/mechanic/mechanic_report?report_id=1',False,False),
 ('wrong_method',SRC,DST,'POST',PATH+'?vin=y',False,False),
 ('suffix_route',SRC,DST,'GET',PATH+'_extra?vin=y',False,False),
 ('other_source','spiffe://ztlab.local/aws/crapi-community',DST,'GET',PATH+'?vin=y',False,False),
 ('missing_source','',DST,'GET',PATH+'?vin=y',False,False)]
records=[]
for name,src,dst,method,path,old_expected,new_expected in cases:
 inp=dict(attributes=dict(source=dict(principal=src),destination=dict(principal=dst),request=dict(http=dict(method=method,path=path,headers={}))))
 values=[]
 for q in [base_query,query]:
  r=subprocess.run(['kubectl','--context','ctx-aws','--request-timeout=10s','-n','crapi','exec','-i','deploy/opa-server','-c','opa','--','/opa','eval','--format=json','--stdin-input','--ignore=.*','--data=/policies',q],input=json.dumps(inp),text=True,capture_output=True,check=True,timeout=30)
  data=json.loads(r.stdout);expressions=data['result'][0]['expressions'];values.append(expressions[-1]['value']['allow'])
 records.append(dict(case=name,current=values[0],candidate=values[1],expected_current=old_expected,expected_candidate=new_expected,passed=values==[old_expected,new_expected]))
result=dict(role='offline_policy_candidate_not_deployed',passed=all(r['passed'] for r in records),cases=records,
 limits='Evaluates mounted Rego in an independent CLI process. No live data/policy writes. Does not prove network policy, application behavior or BOLA ML gain.',candidate_prefix=PREFIX)
(OUT/'callback-acl-evaluation.json').write_text(json.dumps(result,indent=2));print(json.dumps(result,indent=2))
assert result['passed']
source=ROOT/'policy/service-graph-crapi.yaml';text=source.read_text()
marker='  # ── Hạ tầng (L4 thuần, không qua OPA service_acl)'
assert text.count(marker)==1
addition='''  # Candidate only: documented contact_mechanic callback, verified in deployed source.
  # Query delimiter preserves exact route boundary under the current prefix matcher.
  - from: aws/crapi-workshop
    to: aws/crapi-workshop
    rules:
      - { method: GET, paths: ["/workshop/api/mechanic/receive_report?"] }
    l4_ports: [8000, 15006]

'''
candidate=text.replace(marker,addition+marker)
file=OUT/'service-graph-crapi.candidate.yaml';file.write_text(candidate)
(OUT/'callback-service-graph.patch').write_text(''.join(difflib.unified_diff(text.splitlines(True),candidate.splitlines(True),fromfile='a/policy/service-graph-crapi.yaml',tofile='b/policy/service-graph-crapi.yaml')))
spec=importlib.util.spec_from_file_location('acl_generator',ROOT/'scripts/gen-rego-acl.py');module=importlib.util.module_from_spec(spec);spec.loader.exec_module(module)
module.GRAPH_FILE=file;module.OUT_FILE=OUT/'service_acl.candidate.rego';module.main()
