#!/usr/bin/env python3
"""Read-only V9 historical, receipt, artifact and export integrity checks around restart."""
import hashlib,json,subprocess,time
from pathlib import Path
from accept_phase58 import session,request,BASE
from verify_phase80_restart import sql
DEST=Path(__file__).resolve().parents[3]/'docs/phase90-evidence'
def main():
 records=[]
 for name in ['pipeline.json','native-juice.json','native-vendors.json','native-dvwa-high-observed.json','recovery.json']:
  d=json.loads((DEST/name).read_text());records+=d.get('assessments',[d])
 baseline=json.loads((Path.home()/'.local/share/hexbounty/kali-mcp/evidence/phase90-baseline.json').read_text());receipt={}
 for key,table in [('reports','hex_workspace_reports'),('runs','hex_workspace_runs')]:
  rows=sql("SELECT coalesce(json_agg(t ORDER BY id),'[]'::json) FROM "+table+' t');current={r['id']:r for r in rows};old=baseline[key]
  assert all(current.get(r['id'])==r for r in old),(key,'historical record changed')
  receipt[key]={'baselineRowsUnchanged':len(old),'currentRows':len(rows)}
 original=json.loads((Path.home()/'.local/share/hexbounty/kali-mcp/evidence/phase80-baseline.json').read_text())
 for key,table in [('reports','hex_workspace_reports'),('runs','hex_workspace_runs')]:
  current={r['id']:r for r in sql("SELECT coalesce(json_agg(t ORDER BY id),'[]'::json) FROM "+table+' t')}
  assert all(current.get(r['id'])==r for r in original[key])
  receipt[key]['originalV8RowsUnchanged']=len(original[key])
 c=session()
 def login():assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path);assert code==200,(path,code);return json.loads(raw)['data']
 login()
 # Complete exports for the extra actually vulnerable DVWA High observation.
 high=records[-2]
 if not high.get('exports'):
  high['exports']={};out=DEST/high['runId'];out.mkdir(exist_ok=True)
  for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
   code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+high['reportId']+'/export/'+fmt);assert code==200
   (out/('report.'+ext)).write_bytes(raw);high['exports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
  (DEST/'native-dvwa-high-observed.json').write_text(json.dumps(high,indent=2)+'\n')
 before={r['runId']:call('/runs/'+r['runId']+'/lab') for r in records}
 subprocess.run(['systemctl','--user','restart','hexbounty-kali-host-agent'],check=True)
 subprocess.run(['docker','--context','rootless','compose','--env-file','deploy/hexbounty/.env','-f','deploy/hexbounty/compose.phase47.yml','-f','deploy/hexbounty/compose.phase90.yml','restart','app'],check=True,capture_output=True)
 deadline=time.monotonic()+60
 while request(c,'/api/v1/info')[0]!=200:
  assert time.monotonic()<deadline;time.sleep(.5)
 login();ops=exports=images=har=0
 for r in records:
  rid=r['runId'];after=call('/runs/'+rid+'/lab')
  signature=lambda s:{o['id']:(o['status'],o.get('result',{}).get('evidenceChecksum'))for o in s['operations']}
  assert signature(before[rid])==signature(after);ops+=len(after['operations'])
  for op in r['operations']:
   full=call('/runs/'+rid+'/lab/operations/'+op['id']);assert full['status']==op['status'];assert full['result']['evidenceChecksum']==op['result']['evidenceChecksum']
  for item in after.get('web',{}).get('artifacts',[]):
   if item.get('contentType') != 'image/png':continue
   code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+rid+'/web/artifacts/'+item['id']);assert code==200 and hashlib.sha256(raw).hexdigest()==item['sha256'];images+=1
  if r.get('harExportSha256'):
   code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+rid+'/web/har');assert code==200 and hashlib.sha256(raw).hexdigest()==r['harExportSha256'];har+=1
  for fmt,info in r.get('exports',{}).items():
   code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+r['reportId']+'/export/'+fmt);assert code==200 and hashlib.sha256(raw).hexdigest()==info['sha256'];exports+=1
 review=json.loads((DEST/'finding-review.json').read_text())
 for fmt,info in review['exports'].items():
  code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+review['reportId']+'/export/'+fmt);assert code==200 and hashlib.sha256(raw).hexdigest()==info['sha256'];exports+=1
 receipt['reviewedReportPreserved']=review['reportId']
 audit=[json.loads(l)for l in (Path.home()/'.config/hexbounty/kali-host-agent/audit.jsonl').read_text().splitlines()]
 ids=[o['id']for r in records for o in r['operations']];counts={oid:sum(e.get('action')=='lab.started'and e.get('operationId')==oid for e in audit)for oid in ids};assert all(v==1 for v in counts.values()),counts
 assert images > 0
 receipt.update(assessments=len(records),operationsPreserved=ops,reportExportsByteIdentical=exports,privatePNGsVerified=images,HARsByteIdentical=har,dispatchCounts=counts,duplicateDispatches=0,remote='NOT RUN')
 (DEST/'restart.json').write_text(json.dumps(receipt,indent=2)+'\n');print(json.dumps(receipt))
if __name__=='__main__':main()
