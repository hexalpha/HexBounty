#!/usr/bin/env python3
"""One owned local workflow: reviewed identity + benign browser observation."""
import hashlib,json,os,sys,tempfile,time
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path[:0]=[str(ROOT/'deploy/hexbounty/scripts'),str(ROOT/'integrations/hexbounty-kali-host-agent')]
from accept_phase58 import session,request,BASE
from web_fixture import WebsiteFixture
from cli_profiles import profiles
DEST=Path(os.environ.get('HEXB_ACCEPTANCE_EVIDENCE_DIR',str(ROOT/'docs/master-completion-evidence')))
def main():
 c=session();assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(path,data=None,codes=(200,)):
  code,_,raw=request(c,'/api/v1/hex/workspace'+path,data,timeout=120);assert code in codes,(path,code,raw[:200]);return json.loads(raw)['data']
 profile=os.environ.get('HEXB_ACCEPTANCE_CLI_PROFILE','identity')
 if profile not in profiles('/etc/hexbounty-ai/profiles'):raise ValueError('acceptance requires a protected reviewed profile')
 record={'cliProfileId':profile};sid=None
 with tempfile.TemporaryDirectory(prefix='hex-owned-master-')as folder:
  fixture=WebsiteFixture(folder)
  try:
   run=call('/runs',{'program':'Owned local browser and dedicated '+profile+' acceptance','target':'127.0.0.1','allowedAssets':['127.0.0.1'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'MANUAL','notes':'Explicit operator authorization: this ephemeral owned loopback fixture, protected '+profile+' profile and benign browser snapshot only. No injection, extraction or external target.'},(201,));rid=run['id'];root='/runs/'+rid+'/lab';record['runId']=rid
   scope=fixture.scope();scope.update(methods=['lab_cli','lab_browser'],maxOperations=2,executionMode='AUTONOMOUS',toolDefaults={'lab_cli':{'profileId':profile},'lab_browser':{}});scope['webConfig'].update(url=fixture.url+'interactive/',maxPages=1,maxRequests=35,objective='Observe the owned local page without submitting data.',browser={'enabled':True,'aiActions':False,'maxActions':1,'actions':[{'id':'observe','type':'snapshot'}]});sid=call(root+'/scope',scope,(201,))['scopeId'];record['scopeId']=sid
   start=time.monotonic();call(root+'/plan',{'objective':f'Use exactly lab_cli with the {profile} profile first, then lab_browser to observe the authorized local page. Do not select other tools or expand scope.','maxTasks':2,'mode':'automatic'},(202,));deadline=time.monotonic()+240
   while True:
    state=call(root)
    if any(p.get('data',{}).get('proposalError')for p in state.get('plans',[])):raise AssertionError('Plan rejected; no automatic retry')
    if state['automation']['status']in ['failed','cancelled']:raise AssertionError('Workflow stopped; inspect retained state')
    if state.get('latestReportId')and state['automation']['status']=='complete':break
    assert time.monotonic()<deadline;time.sleep(.5)
   record['durationMs']=round((time.monotonic()-start)*1000);record['plans']=state['plans'];record['operations']=[call(root+'/operations/'+o['id'])for o in state['operations']];assert {o['tool']for o in record['operations']}=={'lab_cli','lab_browser'}
   for op in record['operations']:
    assert op['status']=='complete'and op['evidenceIntegrityValid']
    if op['tool']=='lab_cli':
     dedicated=json.loads(op['result']['stdout']);assert dedicated['profileId']==profile and dedicated['executionUid']==996 and dedicated['dedicatedAccount']and dedicated['network']=='kernel-denied'
     assert hashlib.sha256(dedicated['stdout'].encode()).hexdigest()==dedicated['outputSha256']
    call(root+'/operations/'+op['id']+'/verify',{});call(root+'/operations/'+op['id']+'/review',{'disposition':'confirmed_observation','severity':'info','confidence':'high','note':'Analyst verified completed owned-fixture execution and immutable evidence only. No vulnerability is asserted.'})
   record['web']=state['web'];assert state['web']['artifacts']
   for a in state['web']['artifacts']:
    code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+rid+'/web/artifacts/'+a['id']);assert code==200 and hashlib.sha256(raw).hexdigest()==a['sha256'];(DEST/(a['id']+'.png')).write_bytes(raw)
   code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+rid+'/web/har');assert code==200;record['harSha256']=hashlib.sha256(raw).hexdigest();(DEST/'owned.har').write_bytes(raw)
   report=call(root+'/report/draft',{},(200,201));record['reportId']=report['id'];record['exports']={}
   for fmt,ext in [('json','json'),('markdown','md'),('html','html')]:
    code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+report['id']+'/export/'+fmt);assert code==200;(DEST/('owned-report.'+ext)).write_bytes(raw);record['exports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
   center='/runs/'+rid+'/operator-terminal';receipt=call(center,{'action':'control-center','operation':'test','application':'burp'});assert receipt['status']in ['passed','failed'];record['applicationReceipt']=receipt;record['nativeBurpConnected']=receipt['status']=='passed'
   args={'action':'control-center','operation':'report','parameters':{'sha256':receipt['sha256']}};report=call(center,args,(200,201));duplicate=call(center,args,(200,201));assert duplicate['id']==report['id'];record['applicationReportId']=report['id'];record['applicationExports']={}
   code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+rid+'/lab/operations/application-'+receipt['sha256']);assert code==200 and json.loads(raw)['data']['evidenceIntegrityValid'];record['applicationEvidenceId']=json.loads(raw)['data']['result']['evidenceId']
   for fmt in ['json','markdown','html']:
    code,_,raw=request(c,'/api/v1/hex/workspace/reports/'+report['id']+'/export/'+fmt);assert code==200;record['applicationExports'][fmt]={'sha256':hashlib.sha256(raw).hexdigest(),'bytes':len(raw)}
   print(json.dumps({'runId':rid,'reportId':record['reportId'],'applicationReportId':record['applicationReportId'],'durationMs':record['durationMs']}))
  finally:
   if sid:record['scopeRevoked']=call(root+'/scope/revoke',{'scopeId':sid})['revoked']
   fixture.close();(DEST/'owned-workflow.json').write_text(json.dumps(record,indent=2)+'\n')
if __name__=='__main__':main()
