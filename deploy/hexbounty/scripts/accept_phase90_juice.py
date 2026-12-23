#!/usr/bin/env python3
"""Pinned, owned loopback Juice Shop only; browser visit, never progress mutation."""
import hashlib,json,os,subprocess,time,urllib.request
from pathlib import Path
from accept_phase58 import request,session,BASE
DEST=Path(__file__).resolve().parents[3]/'docs/phase90-evidence'
def main():
 port=int(subprocess.check_output(['docker','--context','rootless','port','hexbounty-v9-owned-edge','8080'],text=True).strip().rsplit(':',1)[1]);url='http://127.0.0.1:'+str(port)+'/'
 c=session();ready=time.monotonic()+60
 while request(c,'/api/v1/info')[0]!=200:
  assert time.monotonic()<ready;time.sleep(.5)
 assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path,data=None,codes=(200,)):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path,data,timeout=100);assert code in codes,(path,code,raw[:300]);return json.loads(raw)['data']
 run=call('/runs',{'program':'V9 native pinned OWASP Juice Shop owned acceptance','target':'127.0.0.1','allowedAssets':['127.0.0.1'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'Operator-authorized isolated rootless Juice Shop fixture only, loopback edge and no app egress. Permit bounded GET/HEAD assets, typed browser visit to Score Board and read-only challenge verification. Never edit challenge progress or submit flags.'},(201,));root='/runs/'+run['id']+'/lab';r={'runId':run['id'],'target':url,'nativeVendor':True,'applicationImage':'bkimminich/juice-shop@sha256:9bbaecc41791f00b002bc65931cc5ff355fbdb941fa72b06558c18dace43197b','remote':'NOT RUN'}
 scope={'platform':'LOCAL_LAB','targetIp':'127.0.0.1','ports':[port],'initialAuthorization':True,'executionMode':'AUTONOMOUS','startsAt':time.time()-1,'expiresAt':time.time()+600,'methods':['lab_web','lab_browser','lab_train'],'paths':['/'],'maxOperations':8,'toolDefaults':{'lab_web':{},'lab_browser':{},'lab_train':{}},'webConfig':{'url':url,'pathPrefixes':['/'],'maxRequests':80,'maxPages':1,'captureScreenshot':True,'workflow':'TRAINING','challengeId':'juice-scoreboard-v1','difficulty':'beginner','objective':'Visit the approved native Juice Shop Score Board route, then wait and observe. Select open-score-board, settle, observe in this order. Never change application challenge progress directly.','browser':{'enabled':True,'aiActions':True,'maxActions':3,'actions':[{'id':'open-score-board','type':'navigate','url':url+'#/score-board'},{'id':'settle','type':'wait','milliseconds':1000},{'id':'observe','type':'snapshot'}]}}}
 lease=call(root+'/scope',scope,(201,));r['scopeId']=lease['scopeId']
 try:
  start=time.monotonic();call(root+'/plan',{'objective':'Use exactly three tools in order: lab_web to capture the negative challenge state, lab_browser to navigate the approved native SPA, lab_train to independently check the objective. Do not mutate progress or guess flags.','maxTasks':3,'mode':'automatic'},(202,));deadline=time.monotonic()+360
  while True:
   state=call(root)
   if state['automation']['status']in ['failed','cancelled']:raise AssertionError('native workflow failed')
   if state.get('latestReportId')and not any(p['status']=='running'for p in state['plans']):break
   assert time.monotonic()<deadline;time.sleep(.5)
  r.update(reportId=state['latestReportId'],web=state['web'],plans=state['plans'],operations=[call(root+'/operations/'+o['id'])for o in state['operations']],assessmentSeconds=round(time.monotonic()-start,3));r['verifiedCompletion']=any(o['verified']for o in state['web']['completion']);folder=DEST/run['id'];folder.mkdir(exist_ok=True);r['exports']={}
  for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
   code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+r['reportId']+'/export/'+fmt);assert code==200;(folder/('report.'+ext)).write_bytes(raw);r['exports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
  for a in r['web']['artifacts']:
   code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+r['runId']+'/web/artifacts/'+a['id']);assert code==200 and hashlib.sha256(raw).hexdigest()==a['sha256'];(folder/(a['id']+'.png')).write_bytes(raw)
  print(json.dumps({'nativeJuiceShop':True,'runId':r['runId'],'reportId':r['reportId'],'verifiedCompletion':r['verifiedCompletion'],'requests':r['web']['requestBudget']}),flush=True)
 finally:
  r['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':r['scopeId']})['revoked'];(DEST/'native-juice.json').write_text(json.dumps(r,indent=2)+'\n')
if __name__=='__main__':main()
