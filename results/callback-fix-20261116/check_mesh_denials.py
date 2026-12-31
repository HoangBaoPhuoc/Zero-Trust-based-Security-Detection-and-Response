"""Real mesh requests with non-mutating/unsupported targets to verify ACL boundaries."""
import json,re,subprocess,time
from pathlib import Path
OUT=Path(__file__).resolve().parent
cases=[('wrong_source','crapi-community','GET','/workshop/api/mechanic/receive_report?vin=invalid'),
       ('wrong_method','crapi-workshop','POST','/workshop/api/mechanic/receive_report?vin=invalid'),
       ('other_route','crapi-workshop','GET','/workshop/api/mechanic/mechanic_report?report_id=1'),
       ('suffix_route','crapi-workshop','GET','/workshop/api/mechanic/receive_report_extra?vin=invalid')]
rows=[];start=time.time()
for name,source,method,path in cases:
 base=['kubectl','--context','ctx-aws','--request-timeout=10s','-n','crapi','exec','deploy/'+source,'-c',source,'--']
 url='http://crapi-workshop.crapi.svc.cluster.local:8000'+path
 if source=='crapi-workshop':
  cmd=base+['python3','-c','import requests,sys; print(requests.request(sys.argv[1],sys.argv[2],timeout=10).status_code)',method,url]
  r=subprocess.run(cmd,capture_output=True,text=True,timeout=25);code=int(r.stdout.strip()) if r.returncode==0 and r.stdout.strip().isdigit() else None
 else:
  r=subprocess.run(base+['wget','-S','-O','/dev/null','-T','10',url],capture_output=True,text=True,timeout=25)
  codes=re.findall(r'HTTP/\S+\s+(\d{3})',r.stdout+'\n'+r.stderr);code=int(codes[-1]) if codes else None
 rows.append(dict(case=name,source=source,method=method,path=path.partition('?')[0],http_code=code,passed=code==403))
 print(json.dumps(rows[-1]),flush=True)
result=dict(role='actual_mesh_enforcement_regression_not_ML',passed=all(r['passed'] for r in rows),start=start,end=time.time(),checks=rows)
(OUT/'mesh-denials.json').write_text(json.dumps(result,indent=2))
assert result['passed']
