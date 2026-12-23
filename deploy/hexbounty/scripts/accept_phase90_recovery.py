#!/usr/bin/env python3
"""Owned pause/drain/restart/resume, private browser state and cancellation."""
import concurrent.futures,hashlib,json,subprocess,sys,tempfile,time,signal
from pathlib import Path
from accept_phase58 import session,request,BASE
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'integrations/hexbounty-kali-host-agent'))
from web_fixture import WebsiteFixture
DEST=Path(__file__).resolve().parents[3]/'docs/phase90-evidence'
def main():
 signal.signal(signal.SIGTERM,lambda *_:(_ for _ in ()).throw(SystemExit(143)))
 c=session()
 def login():assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path,data=None,codes=(200,)):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path,data,timeout=100);assert code in codes,(path,code,raw[:200]);return json.loads(raw)['data']
 def ready():
  end=time.monotonic()+60
  while request(c,'/api/v1/info')[0]!=200:
   assert time.monotonic()<end;time.sleep(.5)
  login()
 ready();record={}
 if '--cancellation-only' not in sys.argv:
  with tempfile.TemporaryDirectory(prefix='hex90-recovery-')as folder:
   fixture=WebsiteFixture(folder);root=None;sid=None
   try:
    run=call('/runs',{'program':'V9 owned browser restart and session recovery','target':'127.0.0.1','allowedAssets':['127.0.0.1'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'Owned loopback fixture only: authorize bounded browser/HTTP, pause/drain, candidate-only restart, explicit resume and private browser state verification. No external scan.'},(201,));record['runId']=run['id'];root='/runs/'+run['id']+'/lab';scope=fixture.scope();scope['executionMode']='AUTONOMOUS';scope['methods']=['lab_browser','lab_web'];scope['toolDefaults']={'lab_browser':{},'lab_web':{}};scope['webConfig'].update(url=fixture.url+'interactive/',maxPages=1,objective='On the first browser decision select ONLY load. After observing its actual response, select observe from the remaining actions. Never repeat a completed action.',browser={'enabled':True,'aiActions':True,'maxActions':2,'actions':[{'id':'load','type':'click','selector':'#load'},{'id':'observe','type':'snapshot'}]});sid=call(root+'/scope',scope,(201,))['scopeId'];record['scopeId']=sid
    call(root+'/plan',{'objective':'Use exactly two ordered tools: lab_browser first, then lab_web. Respect pause/drain and do not repeat any completed step.','maxTasks':2,'mode':'automatic'},(202,));deadline=time.monotonic()+120
    while True:
     state=call(root)
     if any(o['tool']=='lab_browser'and o['status']=='running'for o in state['operations']):break
     assert state['automation']['status']not in ['failed','cancelled','complete'];assert time.monotonic()<deadline;time.sleep(.1)
    call(root+'/assessment',{'action':'pause'});record['pausedWhileBrowserActive']=True;deadline=time.monotonic()+30
    while True:
     state=call(root)
     if not any(o['status']=='running'for o in state['operations']):break
     assert time.monotonic()<deadline;time.sleep(.2)
    assert state['automation']['status']=='paused';complete=[o for o in state['operations']if o['status']=='complete'];assert len(complete)==1;record['completedBeforeRestart']=complete[0]['id'];before=call(root+'/operations/'+complete[0]['id']);checksum=before['result']['evidenceChecksum'];record['actualBrowserPlanningRounds']=len(state['web'].get('browserPlans',[]));record['actualAdaptiveReplan']=record['actualBrowserPlanningRounds']>1
    subprocess.run(['systemctl','--user','restart','hexbounty-kali-host-agent'],check=True)
    subprocess.run(['docker','--context','rootless','compose','--env-file','deploy/hexbounty/.env','-f','deploy/hexbounty/compose.phase47.yml','-f','deploy/hexbounty/compose.phase90.yml','restart','app'],capture_output=True,check=True);ready();state=call(root);assert state['automation']['status']=='paused';assert len([o for o in state['operations']if o['status']=='complete'])==1;assert call(root+'/operations/'+complete[0]['id'])['result']['evidenceChecksum']==checksum;record['restartDidNotRedispatch']=True
    call(root+'/assessment',{'action':'resume'});deadline=time.monotonic()+90
    while True:
     state=call(root)
     if state['automation']['status']=='complete':break
     assert state['automation']['status']not in ['failed','cancelled'];assert time.monotonic()<deadline;time.sleep(.3)
    record['resumedToCompletion']=True;record['intermediateReportId']=state.get('latestReportId')
    # Explicit operator approval of an already scoped new batch, not model authority.
    while (delay:=call(root).get('nextStartAt',0)-time.time())>0:time.sleep(min(delay+.05,1))
    op=call(root+'/operations',{'tool':'lab_browser','browserActionIds':['observe']},(201,));call(root+'/operations/'+op['id']+'/approve',{'fingerprint':op['fingerprint']});resumed=call(root+'/operations/'+op['id']+'/execute',{});assert resumed['status']=='complete',resumed;browser=next(o['data']for o in resumed['result']['web']['observations']if o['kind']=='web_browser');assert 'owned-session'in browser['dom']['storage']['sessionStorageKeys'];assert 'private-browser-state'not in json.dumps(resumed);record['privateSessionRestored']=True
    report=call(root+'/report/draft',{},(200,201));state=call(root);record.update(reportId=report['id'],operations=[call(root+'/operations/'+o['id'])for o in state['operations']],web=state['web'],exports={});out=DEST/run['id'];out.mkdir(exist_ok=True)
    for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
     code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+record['reportId']+'/export/'+fmt);assert code==200;(out/('report.'+ext)).write_bytes(raw);record['exports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
    print('Pause, drain, restart, resume and private browser state PASS',flush=True)
   finally:
    if root and sid:record['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':sid})['revoked']
    fixture.close();(DEST/'recovery.json').write_text(json.dumps(record,indent=2)+'\n')
 with tempfile.TemporaryDirectory(prefix='hex90-cancel-')as folder:
  fixture=WebsiteFixture(folder);sid=None;root=None;cancel={}
  try:
   run=call('/runs',{'program':'V9 controlled interactive browser cancellation','target':'127.0.0.1','allowedAssets':['127.0.0.1'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'Authorize one owned slow loopback GET and cancellation. No external traffic or retry.'},(201,));root='/runs/'+run['id']+'/lab';scope=fixture.scope();scope['methods']=['lab_browser'];scope['toolDefaults']={'lab_browser':{}};scope['webConfig'].update(url=fixture.url+'slow',maxPages=1,browser={'enabled':True,'aiActions':False,'maxActions':1,'actions':[{'id':'observe','type':'snapshot'}]});sid=call(root+'/scope',scope,(201,))['scopeId'];cancel.update(runId=run['id'],scopeId=sid)
   while (delay:=call(root).get('nextStartAt',0)-time.time())>0:time.sleep(min(delay+.05,1))
   op=call(root+'/operations',{'tool':'lab_browser'},(201,))
   with concurrent.futures.ThreadPoolExecutor(max_workers=1)as pool:
    future=pool.submit(call,root+'/operations/'+op['id']+'/launch',{});deadline=time.monotonic()+8
    while not fixture.server.requests:assert time.monotonic()<deadline;time.sleep(.02)
    call(root+'/operations/'+op['id']+'/cancel',{},(202,));result=future.result(timeout=10);assert result['status']=='cancelled';cancel['operation']=call(root+'/operations/'+op['id']);assert len(fixture.server.requests)==1
   code,_,raw=request(c,'/api/v1/hex/workspace'+root+'/operations/'+op['id']+'/launch',{});assert code==200 and json.loads(raw)['data']['status']=='cancelled';assert len(fixture.server.requests)==1;cancel.update(physicalRequests=1,relaunchHTTPStatus=code,relaunchReturnsTerminalReceipt=True,duplicateDispatches=0);print('Interactive cancellation and replay denial PASS',flush=True)
  finally:
   if root and sid:cancel['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':sid})['revoked']
   fixture.close();(DEST/'cancellation.json').write_text(json.dumps(cancel,indent=2)+'\n')
if __name__=='__main__':main()
