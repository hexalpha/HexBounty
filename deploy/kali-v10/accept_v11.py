#!/usr/bin/env python3
"""Local metadata-only V11 acceptance; no security probes or external targets."""
import hashlib,json,sys,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'deploy/hexbounty/scripts'))
from accept_phase58 import session,request,BASE
DEST=ROOT/'docs/phase110-evidence'
def main():
 c=session();assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path,data=None,codes=(200,)):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path,data,timeout=120);assert code in codes,(path,code,raw[:150]);return json.loads(raw)['data']
 record={};sid=None
 try:
  run=call('/runs',{'program':'V11 authorized local identity acceptance','target':'127.0.0.1','allowedAssets':['127.0.0.1'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'Operator explicitly authorizes one reviewed identity profile only. Local metadata acceptance; no target traffic.'},(201,));rid=run['id'];root='/runs/'+rid+'/lab';record['runId']=rid
  sid=call(root+'/scope',{'platform':'LOCAL_LAB','targetIp':'127.0.0.1','ports':[1],'initialAuthorization':True,'executionMode':'AUTONOMOUS','startsAt':time.time()-1,'expiresAt':time.time()+300,'methods':['lab_cli'],'paths':['/'],'maxOperations':1,'toolDefaults':{'lab_cli':{'profileId':'identity'}}},(201,))['scopeId'];record['scopeId']=sid
  call(root+'/plan',{'objective':'Use lab_cli exactly once with the identity profile to record the dedicated worker identity. Do not select any other tool. This is local metadata only.','maxTasks':1,'mode':'automatic'},(202,));deadline=time.monotonic()+180
  while True:
   state=call(root)
   if any(p.get('data',{}).get('proposalError')for p in state.get('plans',[])):raise AssertionError('planning rejected; no automatic retry')
   if state['automation']['status']in ['failed','cancelled']:raise AssertionError('workflow failed; no automatic retry')
   if state.get('latestReportId')and state['automation']['status']=='complete':break
   assert time.monotonic()<deadline;time.sleep(.4)
  assert len(state['operations'])==1
  op=call(root+'/operations/'+state['operations'][0]['id']);actual=json.loads(op['result']['stdout']);assert actual['executionUid']==996 and actual['dedicatedAccount'] and op['evidenceIntegrityValid'];record.update(operation=op,plans=state['plans'])
  call(root+'/operations/'+op['id']+'/verify',{});call(root+'/operations/'+op['id']+'/review',{'disposition':'confirmed_observation','severity':'info','confidence':'high','note':'Analyst checked dedicated worker UID 996 and completed identity receipt; informational execution observation only.'})
  report=call(root+'/report/draft',{},(200,201));record['reportId']=report['id'];record['exports']={}
  for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
   code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+report['id']+'/export/'+fmt);assert code==200;(DEST/('identity-report.'+ext)).write_bytes(raw);record['exports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
  center='/runs/'+rid+'/operator-terminal';snapshot=call(center,{'action':'control-center','operation':'status'});assert len(snapshot['applications'])==6
  record['controlCenter']={}
  for app in ['cli','sqlmap','burp']:
   receipt=call(center,{'action':'control-center','operation':'test','application':app});record['controlCenter'][app]=receipt
  assert record['controlCenter']['cli']['status']=='passed'and record['controlCenter']['cli']['result']['executionUid']==996
  assert record['controlCenter']['sqlmap']['status']=='passed'
  record['history']=call(center,{'action':'control-center','operation':'status'})['history'];assert len(record['history'])==3
  print(json.dumps({'runId':rid,'reportId':report['id'],'evidenceId':op['result']['evidenceId'],'controlCenter':{k:v['status']for k,v in record['controlCenter'].items()}}))
 finally:
  if sid:record['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':sid})['revoked']
  (DEST/'pipeline.json').write_text(json.dumps(record,indent=2)+'\n')
if __name__=='__main__':main()
