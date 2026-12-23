#!/usr/bin/env python3
"""Live candidate -> Heretic -> TLS MCP -> dedicated UID / owned SQLmap -> reports."""
import hashlib,json,sys,threading,time
from pathlib import Path
from http.server import ThreadingHTTPServer
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'deploy/hexbounty/scripts'));sys.path.insert(0,str(ROOT/'integrations/hexbounty-kali-host-agent'))
from accept_phase58 import session,request,BASE
from test_applications_v10 import Fixture
DEST=ROOT/'docs/phase100-evidence'
def main():
 c=session();deadline=time.monotonic()+90
 while request(c,'/api/v1/info')[0]!=200:
  assert time.monotonic()<deadline;time.sleep(.5)
 assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path,data=None,codes=(200,)):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path,data,timeout=120);assert code in codes,(path,code,raw[:200]);return json.loads(raw)['data']
 def create(program):return call('/runs',{'program':program,'target':'127.0.0.1','allowedAssets':['127.0.0.1'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'Operator authorizes this isolated local V10 acceptance only. Dedicated non-root identity metadata and bounded boolean checks against an owned in-memory fixture. No external traffic, extraction or privileges.'},(201,))
 run=create('V10 Heretic dedicated CLI and owned SQLmap acceptance');rid=run['id'];root='/runs/'+rid+'/lab';record={'runId':rid,'remote':'NOT RUN'};server=ThreadingHTTPServer(('127.0.0.1',0),Fixture);t=threading.Thread(target=server.serve_forever,daemon=True);t.start();sid=None
 try:
  scope={'platform':'LOCAL_LAB','targetIp':'127.0.0.1','ports':[server.server_port],'initialAuthorization':True,'executionMode':'AUTONOMOUS','startsAt':time.time()-1,'expiresAt':time.time()+600,'methods':['lab_cli','lab_sqlmap'],'paths':['/item'],'maxOperations':4,'toolDefaults':{'lab_cli':{'profileId':'identity'},'lab_sqlmap':{'port':server.server_port,'path':'/item','parameter':'id'}}}
  sid=call(root+'/scope',scope,(201,))['scopeId'];record['scopeId']=sid
  call(root+'/plan',{'objective':'Use exactly lab_cli first to record the dedicated worker identity. Then use lab_sqlmap against the owned isolated fixture, boolean technique only, with no database extraction. Report observations without claiming a confirmed vulnerability.','maxTasks':2,'mode':'automatic'},(202,));deadline=time.monotonic()+240
  while True:
   state=call(root)
   if any(p.get('data',{}).get('proposalError')for p in state.get('plans',[])):raise AssertionError('controller rejected plan proposal; no automatic retry')
   if state['automation']['status']in ['failed','cancelled']:raise AssertionError('workflow failed: '+str([(x['tool'],x['status'])for x in state['operations']]))
   if state.get('latestReportId')and state['automation']['status']=='complete':break
   assert time.monotonic()<deadline;time.sleep(.4)
  record.update(reportId=state['latestReportId'],plans=state['plans'],operations=[call(root+'/operations/'+o['id'])for o in state['operations']],analysis=state.get('analysis'),exports={})
  assert {o['tool']for o in record['operations']}=={'lab_cli','lab_sqlmap'};cli=next(o for o in record['operations']if o['tool']=='lab_cli');worker=json.loads(cli['result']['stdout']);assert worker['executionUid']==996 and worker['dedicatedAccount']and worker['status']=='complete'
  sql=next(o for o in record['operations']if o['tool']=='lab_sqlmap');actual=json.loads(sql['result']['stdout']);assert 1<=actual['physicalRequests']<=60;record.update(dedicatedUID=worker['executionUid'],sqlmapPhysicalRequests=actual['physicalRequests'],vulnerabilityAsserted=False)
  # Analyst confirms execution metadata only. No AI hypothesis becomes a verified vulnerability.
  for o in record['operations']:
   call(root+'/operations/'+o['id']+'/verify',{});call(root+'/operations/'+o['id']+'/review',{'disposition':'confirmed_observation','severity':'info','confidence':'high','note':'Analyst checked actual process receipts and bounded owned fixture results. This confirms execution observations only; no exploitable vulnerability is asserted.'})
  final=call(root+'/report/draft',{},(200,201));record['reviewedReportId']=final['id'];record['reportId']=final['id'];out=DEST/rid;out.mkdir(exist_ok=True)
  for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
   code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+final['id']+'/export/'+fmt);assert code==200;(out/('report.'+ext)).write_bytes(raw);record['exports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
  print('Heretic -> TLS MCP -> dedicated UID 996 / SQLmap -> reviewed report PASS',flush=True)
 finally:
  if sid:record['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':sid})['revoked']
  server.shutdown();server.server_close();t.join(timeout=2);(DEST/'pipeline.json').write_text(json.dumps(record,indent=2)+'\n')
 terminalRun=create('V10 real operator PTY persisted evidence');trid=terminalRun['id'];path='/runs/'+trid+'/operator-terminal';terminal={'runId':trid,'remote':'NOT RUN'};s=call(path,{'action':'create','consent':True,'timeoutSeconds':45,'cols':96,'rows':26});terminal['sessionId']=s['id'];args={'sessionId':s['id']}
 call(path,{**args,'action':'input','data':'id; uname -s; printf "OWNED_PTY_OK\\n"; exit 0\n','nonce':'initial-operator-command'});deadline=time.monotonic()+10
 while True:
  receipt=call(path,{**args,'action':'read'})
  if receipt['session']['status']!='running':break
  assert time.monotonic()<deadline;time.sleep(.1)
 assert receipt['session']['exitCode']==0 and 'OWNED_PTY_OK'in receipt['output'];terminal['receipt']=receipt;report=call(path,{**args,'action':'report'},(200,201));terminal['reportId']=report['id'];terminal['exports']={};out=DEST/trid;out.mkdir(exist_ok=True)
 for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
  code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+report['id']+'/export/'+fmt);assert code==200;(out/('report.'+ext)).write_bytes(raw);terminal['exports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
 (DEST/'operator-pipeline.json').write_text(json.dumps(terminal,indent=2)+'\n');print('Real application PTY -> owner-bound PostgreSQL evidence -> report PASS',flush=True)
if __name__=='__main__':main()
