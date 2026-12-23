#!/usr/bin/env python3
"""Actual owned-loopback website/browser/training acceptance; never a public lab."""
import concurrent.futures
import hashlib
import json
import os
import signal
from pathlib import Path
import sys
import tempfile
import time
from accept_phase58 import request,session,BASE
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'integrations/hexbounty-kali-host-agent'))
from web_fixture import WebsiteFixture
DEST=Path(os.environ.get('HEXB_ACCEPTANCE_EVIDENCE_DIR',str(Path(__file__).resolve().parents[3]/'docs/phase80-evidence')))

def main():
 signal.signal(signal.SIGTERM,lambda *_:(_ for _ in ()).throw(SystemExit(143)))
 DEST.mkdir(parents=True,exist_ok=True);client=session();deadline=time.monotonic()+60
 while request(client,'/api/v1/info')[0]!=200:
  assert time.monotonic()<deadline;time.sleep(.5)
 assert request(client,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path,data=None,codes=(200,)):
  code,_,raw=request(client,'/api/v1/hex/workspace'+path,data,timeout=90);assert code in codes,(path,code,raw[:500]);body=json.loads(raw);return body.get('data',body)
 resume_cancel=os.environ.get('HEXB_ACCEPTANCE_RESUME_CANCEL')=='1'
 records=json.loads((DEST/'progress.json').read_text())[:3] if resume_cancel else []
 def save(): (DEST/'progress.json').write_text(json.dumps(records,indent=2)+'\n')
 def create(fixture,label,workflow='ASSESSMENT',mode='MANUAL',change=None):
  run=call('/runs',{'program':'V8 '+label,'target':'127.0.0.1','allowedAssets':['127.0.0.1'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'I own these isolated fixtures and authorize only bounded website, offline browser and reviewed local training checks. No external scan, provider or unrelated account is authorized.'},(201,));root='/runs/'+run['id']+'/lab';scope=fixture.scope(workflow);scope['executionMode']=mode
  if change:change(scope)
  lease=call(root+'/scope',scope,(201,));record={'label':label,'runId':run['id'],'scopeId':lease['scopeId'],'ports':scope['ports'],'target':scope['webConfig']['url'],'mode':mode,'workflow':workflow,'harnessExecutionId':os.environ.get('HEXB_HARNESS_EXECUTION_ID'),'operations':[]};records.append(record);save();return root,scope,record
 def pace(root):
  while (wait:=call(root).get('nextStartAt',0)-time.time())>0:time.sleep(min(wait+.1,1))
 def launch(root,tool):
  pace(root);op=call(root+'/operations',{'tool':tool},(201,));return call(root+'/operations/'+op['id']+'/launch',{})
 def wait_report(root,record,automatic=True):
  deadline=time.monotonic()+360
  while True:
   state=call(root)
   if automatic:
    assert state['automation']['status']not in ['failed','cancelled'],state
    assert not any(p['status']=='failed' for p in state['plans']),state
   if state.get('latestReportId') and not any(p['status']=='running' for p in state['plans']) and not any(op['status']=='running' for op in state['operations']):break
   assert time.monotonic()<deadline,('assessment deadline',state);time.sleep(.4)
  record['reportId']=state['latestReportId'];record['plans']=state['plans'];record['web']=state['web'];record['operations']=[call(root+'/operations/'+op['id']) for op in state['operations']];return state
 def exports(record):
  result={};folder=DEST/record['runId'];folder.mkdir(exist_ok=True)
  for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
   code,_,raw=request(client,'/api/v1/hex/workspace/reports/'+record['reportId']+'/export/'+fmt);assert code==200 and b'Website' in raw
   (folder/('report.'+ext)).write_bytes(raw);result[fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
  record['exports']=result
 with tempfile.TemporaryDirectory(prefix='hex80-owned-') as folder:
  tls_dir=Path(folder)/'tls';tls_dir.mkdir();tls=WebsiteFixture(tls_dir,tls=True);http=WebsiteFixture(folder)
  try:
   if not resume_cancel:
    def configure(scope):
     scope['methods']+=['lab_curl','lab_openssl'];port=tls.server.server_port;scope['toolDefaults'].update(lab_curl={'port':port,'scheme':'https','path':'/'},lab_openssl={'port':port});scope['webConfig']['maxRequests']=30
    root,scope,record=create(tls,'real HTTPS website + private session + HAR','ASSESSMENT','AUTONOMOUS',configure)
    try:
     call('/runs/'+record['runId']+'/web/inputs',{'sessionHeaders':{'Cookie':'owned-v8-private-session-never-model-context'},'har':{'log':{'entries':[{'request':{'method':'GET','url':tls.url+'secure/','headers':[{'name':'Authorization','value':'discard-this-private-har-value'}]}}]}}})
     started=time.monotonic();pending=call(root+'/plan',{'objective':'Use exactly four initial tools in order: lab_web, lab_browser, lab_curl, lab_openssl. Inspect the owned HTTPS website, capture permitted offline DOM screenshot and TLS evidence. The imported lab_replay may follow. Never execute target JavaScript.','maxTasks':4,'mode':'automatic'},(202,));record['initialPlanId']=pending['planId'];state=wait_report(root,record);record['assessmentSeconds']=round(time.monotonic()-started,3)
     tools={op['tool'] for op in record['operations']};assert {'lab_web','lab_browser','lab_curl','lab_openssl','lab_replay'}<=tools,tools
     assert state['web']['artifacts'] and state['web']['pages'] and state['web']['findings'];assert state['web']['requestBudget']['used']<=30
     assert any(item['tool']=='lab_openssl' for item in state['web']['kaliObservations']),state['web']
     assert 'owned-v8-private-session-never-model-context'not in json.dumps(state) and 'discard-this-private-har-value'not in json.dumps(state)
     finding=next(item for item in state['web']['findings'] if item['category']=='misconfiguration' and item['verificationStatus']=='POTENTIAL');review={'findingId':finding['id'],'status':'UNDER_REVIEW','note':'Analyst inspected the actual owned fixture response and recorded contextual review.','positiveEvidenceIds':finding['evidence'][:1],'negativeEvidenceIds':[]}
     call('/runs/'+record['runId']+'/web/findings/review',review);call('/runs/'+record['runId']+'/web/findings/review',{**review,'status':'FALSE_POSITIVE'});call(root+'/report/draft',{},(200,201));state=wait_report(root,record);record['falsePositiveReviewed']=finding['id']
     artifact=state['web']['artifacts'][0];code,_,raw=request(client,'/api/v1/hex/workspace/runs/'+record['runId']+'/web/artifacts/'+artifact['id']);assert code==200 and raw.startswith(b'\x89PNG') and hashlib.sha256(raw).hexdigest()==artifact['sha256'];(DEST/'owned-browser.png').write_bytes(raw);record['browserArtifact']=artifact
     code,_,raw=request(client,'/api/v1/hex/workspace/runs/'+record['runId']+'/web/har');assert code==200 and 'owned-v8-private-session'not in raw.decode() and 'discard-this'not in raw.decode();(DEST/'sanitized.har').write_bytes(raw);record['harExportSha256']=hashlib.sha256(raw).hexdigest();exports(record)
     print('Website pipeline passed: '+record['runId'],flush=True)
    finally:record['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':record['scopeId']})['revoked'];save()
    root,scope,record=create(http,'genuine owned role-parameter educational challenge','TRAINING','AUTONOMOUS')
    try:
     pending=call(root+'/plan',{'objective':'Use lab_web and lab_browser first to map the owned educational site and record offline DOM evidence. Then use lab_train to verify the reviewed parameter-role-v1 objective using actual positive and negative controls. Do not guess or submit any flag.','maxTasks':2,'mode':'automatic'},(202,));record['initialPlanId']=pending['planId'];state=wait_report(root,record);assert any(item['verified'] for item in state['web']['completion']),state['web'];assert any(f['verificationStatus']=='VERIFIED' and f['category']=='idor' for f in state['web']['findings']);assert {'lab_web','lab_browser','lab_train'}<={op['tool']for op in record['operations']};exports(record);print('Owned lab objective verified: '+record['runId'],flush=True)
    finally:record['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':record['scopeId']})['revoked'];save()
    http.server.secure_training=True
    root,scope,record=create(http,'secure control does not claim solved','TRAINING')
    try:
     record['operations']=[launch(root,'lab_train')];before_hint=len(call(root)['operations']);hint=call('/runs/'+record['runId']+'/web/hint',{});assert hint['executionAuthorized']is False and hint['hint']['summary'];assert len(call(root)['operations'])==before_hint;record['learningHint']=hint;call(root+'/report/draft',{},(200,201));state=wait_report(root,record,False);assert not any(item['verified']for item in state['web']['completion']);assert not state['web']['findings'];exports(record);print('Secure control remained inconclusive',flush=True)
     # Same user, wrong assessment: screenshot must still be denied.
     first=records[0];code,_,_=request(client,'/api/v1/hex/workspace/runs/'+record['runId']+'/web/artifacts/'+first['browserArtifact']['id']);assert code==404;record['crossRunArtifactDenied']=code
    finally:record['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':record['scopeId']})['revoked'];save()
   root,scope,record=create(http,'controlled cancellation',change=lambda s:s['webConfig'].update(url=http.url+'slow',maxPages=1))
   try:
    pace(root);before=len(http.server.requests);op=call(root+'/operations',{'tool':'lab_web'},(201,))
    with concurrent.futures.ThreadPoolExecutor(max_workers=1)as pool:
     task=pool.submit(call,root+'/operations/'+op['id']+'/launch',{});deadline=time.monotonic()+8
     while len(http.server.requests)==before:
      assert time.monotonic()<deadline;time.sleep(.02)
     call(root+'/operations/'+op['id']+'/cancel',{},(202,));output=task.result(timeout=10);assert output['status']=='cancelled',output;record['operations']=[output]
    assert len(http.server.requests)==before+1;record['cancelledWithoutDuplicate']=True;print('Cancellation passed',flush=True)
   finally:record['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':record['scopeId']})['revoked'];save()
  finally:http.close();tls.close()
 audit=[json.loads(line) for line in (Path.home()/'.config/hexbounty/kali-host-agent/audit.jsonl').read_text().splitlines()]
 for record in records:
  counts={op['id']:sum(e.get('action')=='lab.started'and e.get('operationId')==op['id']for e in audit)for op in record['operations']};assert all(n==1 for n in counts.values()),counts;record['dispatchCounts']=counts
 (DEST/'pipeline.json').write_text(json.dumps({'environment':'owned-loopback-only','remote':'NOT RUN','assessments':records},indent=2)+'\n');print(json.dumps({'assessments':len(records),'reports':[r.get('reportId')for r in records if r.get('reportId')],'exports':sum(len(r.get('exports',{}))for r in records),'duplicateDispatches':0,'remote':'NOT RUN'}),flush=True)
if __name__=='__main__':main()
