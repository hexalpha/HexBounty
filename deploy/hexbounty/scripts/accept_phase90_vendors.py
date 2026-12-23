#!/usr/bin/env python3
"""Native owned DVWA/WebGoat, private test sessions and reviewed controls only."""
import hashlib,json,sys,time,os
from pathlib import Path
from urllib.parse import urlencode
from accept_phase58 import request,session,BASE
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'integrations/hexbounty-kali-host-agent'))
from lab_catalogue import PAYLOAD
DEST=Path(__file__).resolve().parents[3]/'docs/phase90-evidence'
def main():
 private=Path.home()/'.local/share/hexbounty/phase90-labs/sessions.json';assert private.stat().st_mode&0o077==0;inputs=json.loads(private.read_text());c=session();ready=time.monotonic()+60
 while request(c,'/api/v1/info')[0]!=200:
  assert time.monotonic()<ready;time.sleep(.5)
 assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path,data=None,codes=(200,)):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path,data,timeout=100);assert code in codes,(path,code,raw[:200]);return json.loads(raw)['data']
 resume=os.environ.get('HEXB_VENDOR_RESUME')=='1'
 records=json.loads((DEST/'native-vendor-progress.json').read_text())[:1]if resume else []
 def save(): (DEST/'native-vendor-progress.json').write_text(json.dumps(records,indent=2)+'\n')
 for family,secure in ([('dvwa',True),('webgoat',False)]if resume else [('dvwa',False),('dvwa',True),('webgoat',False)]):
  port=inputs[family+'Port'];origin='http://127.0.0.1:'+str(port);label='native DVWA '+('Impossible protected control'if secure else'low harmless reflected marker')if family=='dvwa'else'native WebGoat HTTP Basics assignment'
  run=call('/runs',{'program':'V9 '+label,'target':'127.0.0.1','allowedAssets':['127.0.0.1'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'Authorized owned isolated rootless fixture only. Permit reviewed harmless local marker or exact non-secret lesson POST, private test-account session, bounded browser and independent status checks. No other accounts, external targets, progress editing, brute force or destructive tests.'},(201,));root='/runs/'+run['id']+'/lab'
  if family=='dvwa':
   entry=origin+'/vulnerabilities/xss_r/';methods=['lab_web','lab_browser'];options={};cookie=inputs['dvwaCookie']+'; security='+('impossible'if secure else'low');challenge='dvwa-reflected-xss-v1';policy={'enabled':True,'aiActions':True,'maxActions':1,'actions':[{'id':'marker','type':'navigate','url':entry+'?'+urlencode({'name':PAYLOAD})}]};objective='Use the approved marker action to test actual DOM execution, with the initial document as negative control. An escaped result must remain unsolved.'
  else:
   entry=origin+'/WebGoat/HttpBasics.lesson';methods=['lab_web','lab_browser','lab_train'];options={'lesson':'HttpBasics','assignment':inputs['webgoatAssignment']};cookie=inputs['webgoatCookie'];challenge='webgoat-lesson-v1';policy={'enabled':True,'aiActions':True,'maxActions':2,'postRequests':[{'path':'/WebGoat/HttpBasics/attack1','fields':{'person':'hexbounty-owned-test'}}],'actions':[{'id':'submit-owned-name','type':'post','url':origin+'/WebGoat/HttpBasics/attack1'},{'id':'observe','type':'snapshot'}]};objective='Select submit-owned-name then observe. The exact benign person field is initially approved. Verify the selected assignment with the independent status adapter; never edit progress.'
  scope={'platform':'LOCAL_LAB','targetIp':'127.0.0.1','ports':[port],'initialAuthorization':True,'executionMode':'AUTONOMOUS','startsAt':time.time()-1,'expiresAt':time.time()+600,'methods':methods,'paths':['/'],'maxOperations':8,'toolDefaults':{m:{}for m in methods},'webConfig':{'url':entry,'pathPrefixes':['/WebGoat/']if family=='webgoat'else['/vulnerabilities/xss_r/'],'maxRequests':80,'maxPages':1,'captureScreenshot':True,'workflow':'TRAINING','challengeId':challenge,'labOptions':options,'difficulty':'beginner'if family=='webgoat'else'intermediate','objective':objective,'browser':policy}}
  lease=call(root+'/scope',scope,(201,));record={'family':family,'secureControl':secure,'runId':run['id'],'scopeId':lease['scopeId'],'target':entry,'operations':[],'remote':'NOT RUN'};records.append(record);save()
  try:
   call('/runs/'+run['id']+'/web/inputs',{'sessionHeaders':{'Cookie':cookie}});start=time.monotonic();call(root+'/plan',{'objective':('Use exactly lab_web then lab_browser for the reviewed owned DVWA controls.'if family=='dvwa'else'Use exactly lab_web, then lab_browser, then lab_train for the owned WebGoat HTTP Basics assignment. Never alter progress directly.'),'maxTasks':len(methods),'mode':'automatic'},(202,));deadline=time.monotonic()+300
   while True:
    state=call(root)
    if state['automation']['status']in ['failed','cancelled']:
     (DEST/('vendor-failure-'+run['id']+'.json')).write_text(json.dumps(state,indent=2)+'\n');raise AssertionError('native '+family+' execution failed')
    if any(o['status']=='running'for o in state['operations'])and state['web']['artifacts']:
     a=state['web']['artifacts'][-1];code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+run['id']+'/web/artifacts/'+a['id']);assert code==200 and hashlib.sha256(raw).hexdigest()==a['sha256'];record['livePreviewDuringExecution']={'artifactId':a['id'],'sha256':a['sha256']}
    if state['automation']['status']=='complete'and not any(o['status']=='running'for o in state['operations']):
     if not state.get('latestReportId'):call(root+'/report/draft',{},(200,201));state=call(root)
     if state.get('latestReportId'):break
    assert time.monotonic()<deadline;time.sleep(.5)
   completion=state['web']['completion'];assert completion and any(o['verified']for o in completion)==(not secure),completion
   record.update(reportId=state['latestReportId'],web=state['web'],plans=state['plans'],operations=[call(root+'/operations/'+o['id'])for o in state['operations']],assessmentSeconds=round(time.monotonic()-start,3),verifiedCompletion=not secure,exports={});folder=DEST/run['id'];folder.mkdir(exist_ok=True)
   for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
    code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+record['reportId']+'/export/'+fmt);assert code==200;(folder/('report.'+ext)).write_bytes(raw);record['exports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
   for a in state['web']['artifacts']:
    code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+run['id']+'/web/artifacts/'+a['id']);assert code==200 and hashlib.sha256(raw).hexdigest()==a['sha256'];(folder/(a['id']+'.png')).write_bytes(raw)
   code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+run['id']+'/web/har');assert code==200;(folder/'sanitized.har').write_bytes(raw);record['harExportSha256']=hashlib.sha256(raw).hexdigest();print(json.dumps({'family':family,'secureControl':secure,'verified':not secure,'runId':run['id'],'reportId':record['reportId'],'livePreviewObserved':bool(record.get('livePreviewDuringExecution'))}),flush=True)
  finally:record['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':record['scopeId']})['revoked'];save()
 (DEST/'native-vendors.json').write_text(json.dumps({'assessments':records,'remote':'NOT RUN'},indent=2)+'\n')
if __name__=='__main__':main()
