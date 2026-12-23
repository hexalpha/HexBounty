#!/usr/bin/env python3
"""Read-only post-restart V11 record, receipt, export and boundary verification."""
import hashlib,json,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT/'deploy/hexbounty/scripts'),str(ROOT/'deploy/kali-v10')]
from accept_phase58 import session,request,BASE
from verify_phase80_restart import sql
from host_rpc import rpc
DEST=ROOT/'docs/phase110-evidence'
def main():
 end=time.monotonic()+60
 while True:
  d=json.loads(subprocess.check_output(['docker','--context','rootless','inspect','hexbounty-phase47-app-phase48']))[0]
  if d['State'].get('Health',{}).get('Status')=='healthy':break
  assert time.monotonic()<end;time.sleep(1)
 c=session();assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path,data=None):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path,data);assert code==200,(path,code);return json.loads(raw)['data']
 rows={k:sql("SELECT coalesce(json_agg(t ORDER BY id),'[]'::json) FROM "+t+' t')for k,t in [('reports','hex_workspace_reports'),('runs','hex_workspace_runs')]};result={'database':{}}
 for name in ['v10-recovery-baseline.json','v11-baseline.json','v11-pre-restart.json']:
  old=json.loads((Path.home()/'.local/share/hexbounty/kali-mcp/evidence'/name).read_text());counts={}
  for key in rows:
   index={r['id']:r for r in rows[key]};assert all(index.get(r['id'])==r for r in old[key]),(name,key);counts[key]=len(old[key])
  result['database'][name]=counts
 result['database']['current']={k:len(v)for k,v in rows.items()};result['exports']=[]
 for name in ['pipeline.json','pty.json']:
  record=json.loads((DEST/name).read_text())
  for fmt,info in record['exports'].items():
   code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+record['reportId']+'/export/'+fmt);assert code==200 and hashlib.sha256(raw).hexdigest()==info['sha256'];result['exports'].append({'reportId':record['reportId'],'format':fmt,**info})
  if name=='pty.json':
   live=call('/runs/'+record['runId']+'/operator-terminal',{'action':'read','sessionId':record['sessionId']});assert live['sha256']==record['receipt']['sha256'];result['ptySha256']=live['sha256']
  else:
   op=call('/runs/'+record['runId']+'/lab/operations/'+record['operation']['id']);assert op['evidenceIntegrityValid']and op['result']['evidenceChecksum']==record['operation']['result']['evidenceChecksum'];result['evidenceId']=op['result']['evidenceId']
   audit=[json.loads(l)for l in (Path.home()/'.config/hexbounty/kali-host-agent/audit.jsonl').read_text().splitlines()];assert sum(e.get('action')=='lab.started'and e.get('operationId')==op['id']for e in audit)==1;result['operationDispatches']=1
   history=call('/runs/'+record['runId']+'/operator-terminal',{'action':'control-center','operation':'status'})['history'];old=json.loads((DEST/'history-before-restart.json').read_text());assert all(r in history for r in old);result['controlReceiptsPreserved']=len(old)
 result['mcp']=rpc('host_status',{})[1];assert not result['mcp']['isRoot'];assert rpc('host_status',{},token_override='invalid-v11-token')[0]==403
 before=json.loads((DEST/'deployment-before.json').read_text());after={'id':d['Id'],'image':d['Image'],'user':d['Config']['User'],'security':{k:d['HostConfig'].get(k)for k in ['Privileged','CapAdd','CapDrop','SecurityOpt','ReadonlyRootfs','Memory','NanoCpus','PidsLimit','UsernsMode']},'mounts':[{'destination':m['Destination'],'rw':m['RW']}for m in d['Mounts']]};assert all(before[k]==after[k]for k in ['user','security','mounts']);result['deployment']={**after,'health':'healthy','boundariesUnchanged':True}
 result['inventory']={k:v for k,v in rpc('capabilities_discover',{'limit':1})[1].items()if k!='tools'}
 (DEST/'restart-verification.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'database':result['database'],'exports':len(result['exports']),'controlReceipts':result['controlReceiptsPreserved'],'health':'healthy'}))
if __name__=='__main__':main()
