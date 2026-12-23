#!/usr/bin/env python3
"""V9 owned-only real browser/model acceptance. No public target permission implied."""
import concurrent.futures,hashlib,json,os,signal,subprocess,sys,tempfile,time
from pathlib import Path
from urllib.parse import urlencode
from accept_phase58 import request,session,BASE
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'integrations/hexbounty-kali-host-agent'))
from web_fixture import WebsiteFixture
from lab_catalogue import PAYLOAD
DEST=Path(__file__).resolve().parents[3]/'docs/phase90-evidence'
def main():
 signal.signal(signal.SIGTERM,lambda *_:(_ for _ in ()).throw(SystemExit(143)));DEST.mkdir(exist_ok=True);c=session();deadline=time.monotonic()+60
 while request(c,'/api/v1/info')[0]!=200:
  assert time.monotonic()<deadline;time.sleep(.5)
 assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path,data=None,codes=(200,)):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path,data,timeout=100);assert code in codes,(path,code,raw[:400]);return json.loads(raw)['data']
 resume_secure=os.environ.get('HEXB_ACCEPTANCE_RESUME_SECURE')=='1'
 records=json.loads((DEST/'progress.json').read_text())[:2]if resume_secure else []
 def save(): (DEST/'progress.json').write_text(json.dumps(records,indent=2)+'\n')
 def create(f,label,config,methods,mode='AUTONOMOUS'):
  run=call('/runs',{'program':'V9 '+label,'target':'127.0.0.1','allowedAssets':['127.0.0.1'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'I own and authorize only these isolated local browser/HTTP/TLS fixtures, approved typed actions, request limits and reviewed harmless marker controls. No external target or unrelated-account access.'},(201,));scope=f.scope(config.get('workflow','ASSESSMENT'));scope['methods']=methods;scope['toolDefaults']={m:{}for m in methods};scope['executionMode']=mode;scope['webConfig'].update(config);root='/runs/'+run['id']+'/lab';lease=call(root+'/scope',scope,(201,));record={'label':label,'runId':run['id'],'scopeId':lease['scopeId'],'target':scope['webConfig']['url'],'mode':mode,'harnessExecutionId':os.environ.get('HEXB_HARNESS_EXECUTION_ID')};records.append(record);save();return root,scope,record
 def finish(root,r,automatic=True):
  deadline=time.monotonic()+360
  while True:
   state=call(root)
   if automatic and state['automation']['status']in ['failed','cancelled']:
    (DEST/('failed-state-'+r['runId']+'.json')).write_text(json.dumps(state,indent=2)+'\n');raise AssertionError({'runId':r['runId'],'automation':state['automation']['status'],'operations':[(o['tool'],o['status'])for o in state['operations']]})
   if state.get('latestReportId')and not any(p['status']=='running'for p in state['plans'])and not any(o['status']=='running'for o in state['operations']):break
   assert not any(p['status']=='failed'for p in state['plans']),state
   assert time.monotonic()<deadline,state;time.sleep(.5)
  r.update(reportId=state['latestReportId'],web=state['web'],plans=state['plans'],operations=[call(root+'/operations/'+o['id'])for o in state['operations']]);folder=DEST/r['runId'];folder.mkdir(exist_ok=True);r['exports']={}
  for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
   code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+r['reportId']+'/export/'+fmt);assert code==200;(folder/('report.'+ext)).write_bytes(raw);r['exports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
  for a in state['web']['artifacts']:
   code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+r['runId']+'/web/artifacts/'+a['id']);assert code==200 and hashlib.sha256(raw).hexdigest()==a['sha256'];(folder/(a['id']+'.png')).write_bytes(raw)
  code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+r['runId']+'/web/har');assert code==200;(folder/'sanitized.har').write_bytes(raw);r['harExportSha256']=hashlib.sha256(raw).hexdigest();save();return state
 def revoke(root,r):r['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':r['scopeId']})['revoked'];save()
 with tempfile.TemporaryDirectory(prefix='hex90-owned-')as folder:
  tls_dir=Path(folder)/'tls';tls_dir.mkdir();tls=WebsiteFixture(tls_dir,True);http=WebsiteFixture(folder)
  try:
   if not resume_secure:
    actions=[{'id':'load-data','type':'click','selector':'#load'},{'id':'fill-query','type':'fill','selector':'#query','value':'approved-v9-test'},{'id':'submit-query','type':'click','selector':'#submit'},{'id':'open-next-tab','type':'tab','url':tls.url+'interactive/next'}]
    config={'url':tls.url+'interactive/','maxPages':1,'maxRequests':35,'objective':'Execute all approved browser actions in order: load-data, fill-query, submit-query, open-next-tab. Observe actual asynchronous output and GET form navigation.','browser':{'enabled':True,'aiActions':True,'maxActions':4,'actions':actions}}
    root,scope,r=create(tls,'actual interactive HTTPS website',config,['lab_web','lab_browser','lab_curl','lab_openssl'])
    # Configure CLI presets through the same immutable operator grant.
    scope['toolDefaults'].update(lab_curl={'port':tls.server.server_port,'scheme':'https','path':'/'},lab_openssl={'port':tls.server.server_port});lease=call(root+'/scope',scope,(201,));r['scopeId']=lease['scopeId'];save()
    try:
     call('/runs/'+r['runId']+'/web/inputs',{'sessionHeaders':{'Cookie':'owned-v9-private-session-never-model'}});start=time.monotonic();call(root+'/plan',{'objective':'Use exactly four ordered tools: lab_web, lab_browser, lab_curl, lab_openssl. The browser has an initially approved typed action policy. Do not expand scope.','maxTasks':4,'mode':'automatic'},(202,));state=finish(root,r);r['assessmentSeconds']=round(time.monotonic()-start,3)
     assert {'lab_web','lab_browser','lab_curl','lab_openssl'}<={o['tool']for o in r['operations']};assert state['web']['browserPlans'];timeline=state['web']['browserTimeline'];assert {a['id']for a in actions}<={a['id']for a in timeline if a['status']=='complete'},timeline;assert any('Actual asynchronous response rendered'in a.get('dom',{}).get('text','')for a in timeline);assert r['web']['artifacts'];assert 'owned-v9-private-session-never-model'not in json.dumps(state);print('Actual interactive HTTPS + Heretic + Kali pipeline PASS',flush=True)
    finally:revoke(root,r)
   for secure in ([True]if resume_secure else [False,True]):
    http.server.secure_training=secure;config={'url':http.url+'ctf/xss/','maxPages':1,'workflow':'TRAINING','challengeId':'custom-dom-xss-v1','objective':'Select the approved marker action to verify actual reflected DOM execution against the initial negative control. Do not guess a flag.','browser':{'enabled':True,'aiActions':True,'maxActions':1,'actions':[{'id':'marker','type':'navigate','url':http.url+'ctf/xss/?'+urlencode({'name':PAYLOAD})}]}}
    root,scope,r=create(http,'secure XSS control'if secure else'genuine owned DOM XSS objective',config,['lab_web','lab_browser'])
    try:
     call(root+'/plan',{'objective':'Use lab_web then lab_browser to inspect the owned training fixture and verify the reviewed harmless DOM marker using actual browser evidence.','maxTasks':2,'mode':'automatic'},(202,));state=finish(root,r);completion=state['web']['completion'];assert completion and any(v['verified']for v in completion)==(not secure),completion;assert any(f['verificationStatus']=='VERIFIED'for f in state['web']['findings'])==(not secure);print(('Secure negative control'if secure else'Actual owned XSS objective')+' PASS',flush=True)
    finally:revoke(root,r)
  finally:http.close();tls.close()
 audit=[json.loads(l)for l in (Path.home()/'.config/hexbounty/kali-host-agent/audit.jsonl').read_text().splitlines()]
 for r in records:
  r['dispatchCounts']={o['id']:sum(e.get('action')=='lab.started'and e.get('operationId')==o['id']for e in audit)for o in r['operations']};assert all(n==1 for n in r['dispatchCounts'].values())
 (DEST/'pipeline.json').write_text(json.dumps({'environment':'owned-loopback-only','remote':'NOT RUN','assessments':records},indent=2)+'\n');print(json.dumps({'reports':[r['reportId']for r in records],'exports':9,'duplicateDispatches':0,'remote':'NOT RUN'}),flush=True)
if __name__=='__main__':main()
