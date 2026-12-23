#!/usr/bin/env python3
"""Bounded recovery acceptance: metadata, retained evidence, authenticated local PTY.
No model planning, security scan, external target, or arbitrary AI command dispatch.
"""
import hashlib,json,subprocess,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'deploy/hexbounty/scripts'),str(ROOT/'deploy/kali-v10')]
from accept_phase58 import session,request,BASE
from verify_phase80_restart import sql
from host_rpc import rpc
DEST=ROOT/'docs/phase100-evidence/recovery-tests'
PRIVATE=Path.home()/'.local/share/hexbounty/kali-mcp/evidence/v10-recovery-baseline.json'
def rows():return {k:sql("SELECT coalesce(json_agg(t ORDER BY id),'[]'::json) FROM "+table+' t')for k,table in [('reports','hex_workspace_reports'),('runs','hex_workspace_runs')]}
def main():
 current=rows();out={'remote':'NOT RUN'}
 if not PRIVATE.exists():
  import os
  fd=os.open(PRIVATE,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
  with os.fdopen(fd,'w')as f:json.dump(current,f)
 baselines=[PRIVATE,Path.home()/'.local/share/hexbounty/kali-mcp/evidence/phase90-baseline.json',Path.home()/'.local/share/hexbounty/kali-mcp/evidence/phase80-baseline.json']
 out['database']={}
 for b in baselines:
  old=json.loads(b.read_text());counts={}
  for key in current:
   index={r['id']:r for r in current[key]};assert all(index.get(r['id'])==r for r in old[key]),(b.name,key,'changed')
   counts[key]=len(old[key])
  out['database'][b.name]=counts
 out['database']['currentCounts']={k:len(v)for k,v in current.items()}
 c=session();assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path,data=None,codes=(200,)):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path,data);assert code in codes,(path,code);return json.loads(raw)['data']
 out['exports']=[];out['operations']=[]
 for source in [DEST.parent/'pipeline.json',DEST.parent/'operator-pipeline.json',DEST/'operator-recovery.json']:
  if not source.exists():continue
  record=json.loads(source.read_text());rid=record['runId']
  if record.get('sessionId'):
   receipt=call('/runs/'+rid+'/operator-terminal',{'action':'read','sessionId':record['sessionId']})
   assert receipt['sha256']==record['receipt']['sha256'] and receipt['session']['exitCode']==0
  for fmt,info in record['exports'].items():
   code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+record['reportId']+'/export/'+fmt);digest=hashlib.sha256(raw).hexdigest();assert code==200 and digest==info['sha256'];out['exports'].append({'reportId':record['reportId'],'format':fmt,'sha256':digest})
  for op in record.get('operations',[]):
   live=call('/runs/'+rid+'/lab/operations/'+op['id']);assert live['result']['evidenceChecksum']==op['result']['evidenceChecksum'] and live['evidenceIntegrityValid'];out['operations'].append({'id':op['id'],'evidenceId':live['result']['evidenceId'],'checksum':live['result']['evidenceChecksum']})
 if '--pty' in sys.argv:
  run=call('/runs',{'program':'V10 recovery benign operator PTY acceptance','target':'127.0.0.1','allowedAssets':['127.0.0.1'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'Explicit operator local metadata command only; no target testing.'},(201,));path='/runs/'+run['id']+'/operator-terminal'
  s=call(path,{'action':'create','consent':True,'timeoutSeconds':30,'cols':90,'rows':25});args={'sessionId':s['id']}
  call(path,{**args,'action':'input','data':'id; uname -s; printf "RECOVERY_PTY_OK\\n"; exit 0\n','nonce':'recovery-benign-pty'})
  deadline=time.monotonic()+15
  while True:
   receipt=call(path,{**args,'action':'read'})
   if receipt['session']['status']!='running':break
   assert time.monotonic()<deadline;time.sleep(.1)
  assert receipt['session']['exitCode']==0 and 'RECOVERY_PTY_OK'in receipt['output'];report=call(path,{**args,'action':'report'},(200,201))
  result={'runId':run['id'],'sessionId':s['id'],'reportId':report['id'],'receipt':receipt,'exports':{}}
  folder=DEST/run['id'];folder.mkdir(exist_ok=True)
  for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
   code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+report['id']+'/export/'+fmt);assert code==200;(folder/('report.'+ext)).write_bytes(raw);result['exports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
  (DEST/'operator-recovery.json').write_text(json.dumps(result,indent=2)+'\n');out['operatorPTY']=result
 out['mcpStatus']=rpc('host_status',{})[1];assert out['mcpStatus']['effectiveUid']==1000 and not out['mcpStatus']['isRoot']
 out['invalidMCPTokenStatus']=rpc('host_status',{},token_override='invalid-recovery-token')[0];assert out['invalidMCPTokenStatus']==403
 assert rpc('operator_terminal',{'identity':{'tenant':'isolated','runId':'recovery','ownerId':1},'action':'list'},operator=True)[0]==200
 out['aiTokenOperatorStatus']=rpc('operator_terminal',{'identity':{'tenant':'isolated','runId':'recovery','ownerId':1},'action':'list'},operator=True,token_override=(Path.home()/'.config/hexbounty/kali-host-agent/token').read_text().strip())[0];assert out['aiTokenOperatorStatus']==403
 (DEST/('integrity-post.json'if '--post'in sys.argv else'integrity-pre.json')).write_text(json.dumps(out,indent=2)+'\n');print(json.dumps({'database':out['database'],'exportsVerified':len(out['exports']),'operationsVerified':len(out['operations']),'mcp':out['mcpStatus'],'ptyReport':out.get('operatorPTY',{}).get('reportId')}))
if __name__=='__main__':main()
