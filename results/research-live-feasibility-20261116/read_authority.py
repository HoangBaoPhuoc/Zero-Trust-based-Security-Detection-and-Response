"""Read-only lab authority inventory; excludes tokens, passwords and personal fields."""
import json,subprocess,hashlib,time
from pathlib import Path
ROOT=Path(__file__).resolve().parent
SQL="""
SELECT json_build_object(
 'actor',split_part(u.email,'@',1), 'user_id',u.id,
 'vehicle_id',v.uuid,'vehicle_db_id',v.id,
 'report_id',(SELECT min(s.id) FROM service_request s WHERE s.vehicle_id=v.id),
 'report_count',(SELECT count(*) FROM service_request s WHERE s.vehicle_id=v.id),
 'assigned_mechanic_user_id',(SELECT m.user_id FROM service_request s JOIN mechanic m ON m.id=s.mechanic_id WHERE s.vehicle_id=v.id ORDER BY s.id LIMIT 1)
 )::text
FROM user_login u JOIN vehicle_details v ON v.owner_id=u.id
WHERE u.email IN ('victim01@ztlab.local','victim02@ztlab.local','victim03@ztlab.local','victim04@ztlab.local')
ORDER BY u.email,v.id;
"""
start=time.time()
r=subprocess.run(['kubectl','--context','ctx-openstack','--request-timeout=10s','-n','crapi','exec','-i','postgresdb-0','-c','postgres','--','sh','-c','psql -X -q -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d crapi -At'],input='BEGIN TRANSACTION READ ONLY;\n'+SQL+'\nROLLBACK;\n',text=True,capture_output=True,check=True,timeout=40)
rows=[json.loads(line) for line in r.stdout.splitlines() if line.startswith('{')]
result=dict(role='prospective_feasibility_snapshot_not_historical_features_or_complete_authorization',observation_started_at=start,available_at=time.time(),query_sha256=hashlib.sha256(SQL.encode()).hexdigest(),rows=rows)
path=ROOT/'authority-inventory.json';path.write_text(json.dumps(result,indent=2));path.chmod(0o600)
print(json.dumps({'actors':len({r['actor'] for r in rows}),'vehicles':len(rows),'actors_with_reports':sorted({r['actor'] for r in rows if r['report_id'] is not None}),'report_count':sum(r['report_count'] for r in rows)},indent=2))
