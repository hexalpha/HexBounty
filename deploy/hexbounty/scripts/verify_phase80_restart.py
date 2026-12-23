#!/usr/bin/env python3
"""Read-only historical comparison and candidate-only restart evidence verification."""
import hashlib,json,subprocess,time,sys,sqlite3
from pathlib import Path
from accept_phase58 import session,request,BASE
DEST=Path(__file__).resolve().parents[3]/'docs/phase80-evidence'
def sql(query):
 p=subprocess.run(['docker','--context','rootless','exec','hexbounty-phase47-db','sh','-c','psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "$1"','psql',query],capture_output=True,check=True,text=True)
 return json.loads(p.stdout)
def main():
 records=json.loads((DEST/'pipeline.json').read_text())['assessments'];baseline=json.loads((Path.home()/'.local/share/hexbounty/kali-mcp/evidence/phase80-baseline.json').read_text());receipt={}
 for key,table in [('reports','hex_workspace_reports'),('runs','hex_workspace_runs')]:
  rows=sql('SELECT coalesce(json_agg(t ORDER BY id),\'[]\'::json) FROM '+table+' t');current={r['id']:r for r in rows};old=baseline[key]
  assert all(current.get(r['id'])==r for r in old),(key,'historical record changed')
  receipt[key]={'baselineRowsUnchanged':len(old),'currentRows':len(rows)}
 c=session()
 def login():assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path);assert code==200,(path,code);return json.loads(raw)['data']
 login();before={r['runId']:call('/runs/'+r['runId']+'/lab') for r in records}
 subprocess.run(['systemctl','--user','restart','hexbounty-kali-host-agent'],check=True)
 subprocess.run(['docker','--context','rootless','compose','--env-file','deploy/hexbounty/.env','-f','deploy/hexbounty/compose.phase47.yml','-f','deploy/hexbounty/compose.phase80.yml','restart','app'],check=True,capture_output=True)
 deadline=time.monotonic()+60
 while request(c,'/api/v1/info')[0]!=200:
  assert time.monotonic()<deadline;time.sleep(.5)
 login();ops=0;exports=0
 for r in records:
  rid=r['runId'];after=call('/runs/'+rid+'/lab');a={o['id']:(o['status'],o.get('result',{}).get('evidenceChecksum')) for o in before[rid]['operations']};b={o['id']:(o['status'],o.get('result',{}).get('evidenceChecksum')) for o in after['operations']};assert a==b;ops+=len(a)
  for op in r['operations']:
   full=call('/runs/'+rid+'/lab/operations/'+op['id']);assert full['status']==op['status'];assert full['result']['evidenceChecksum']==op['result']['evidenceChecksum']
  if r.get('browserArtifact'):
   item=r['browserArtifact'];code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+rid+'/web/artifacts/'+item['id']);assert code==200 and hashlib.sha256(raw).hexdigest()==item['sha256']
  if r.get('harExportSha256'):
   code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+rid+'/web/har');assert code==200 and hashlib.sha256(raw).hexdigest()==r['harExportSha256']
  for fmt,info in r.get('exports',{}).items():
   code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+r['reportId']+'/export/'+fmt);assert code==200 and hashlib.sha256(raw).hexdigest()==info['sha256'];exports+=1
 audit=[json.loads(l) for l in (Path.home()/'.config/hexbounty/kali-host-agent/audit.jsonl').read_text().splitlines()]
 ids=[o['id']for r in records for o in r['operations']];assert all(sum(e.get('action')=='lab.started'and e.get('operationId')==oid for e in audit)==1 for oid in ids)
 receipt.update(operationsPreserved=ops,reportExportsByteIdentical=exports,duplicateDispatches=0,privatePNGAndHARPreserved=True,remote='NOT RUN')
 (DEST/'restart.json').write_text(json.dumps(receipt,indent=2)+'\n');print(json.dumps(receipt))
if __name__=='__main__':main()
