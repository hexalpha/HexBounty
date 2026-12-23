"""Real HTTPS -> authenticated MCP -> worker/capability/native PTY acceptance."""
import base64,hashlib,json,sqlite3,subprocess,time,uuid
from pathlib import Path
from live_client import call,raw,save,wait,login,D,ROOT
fixture=json.loads((Path.home()/'.local/share/hexbounty/kali-execution/fixture/state.json').read_text());result={}
def record():save('runtime-acceptance.json',result)
def run(title,methods,mode='AUTONOMOUS',profile=None,intensity='HIGH'):
 r=call('/runs',{'program':title,'target':'127.0.0.1','allowedAssets':['127.0.0.1'],'excludedAssets':[],'authorizationConfirmed':True,'mode':'read-only','autonomyMode':'FULLY_AUTOMATIC'if mode=='AUTONOMOUS'else'MANUAL','notes':'Owned host loopback only; reviewed fixed methods, no external traffic.','work':{'targetType':'LAB','intensity':intensity,'objective':title,'isolatedLab':True}},(201,));rid=r['id'];defaults={m:({'profileId':profile}if m=='lab_cli'else{})for m in methods};call('/runs/'+rid+'/work/scope',{'platform':'LOCAL_LAB','targetIp':'127.0.0.1','ports':[fixture['port']],'paths':['/'],'methods':methods,'maxOperations':4,'executionMode':mode,'initialAuthorization':True,'toolDefaults':defaults},(201,));return rid

def operator(rid,action,operation=None,parameters=None,**args):return call('/runs/'+rid+'/operator-terminal',{'action':action,**({'operation':operation}if operation else{}),**({'parameters':parameters}if parameters is not None else{}),**args})
def native(rid,operation,**args):return operator(rid,'native',operation,**args)
def nwait(rid,sid,test,seconds=15):
 until=time.monotonic()+seconds
 while True:
  r=native(rid,'read',sessionId=sid);r['decodedOutput']=base64.b64decode(r['outputBase64']).decode(errors='replace')
  if test(r):return r
  assert time.monotonic()<until,'Native HTTPS condition timed out';time.sleep(.05)

def send(rid,sid,data):return native(rid,'input',sessionId=sid,data=data,nonce=uuid.uuid4().hex)
def plan(rid,objective):
 call('/runs/'+rid+'/lab/plan',{'objective':objective,'mode':'automatic','maxTasks':1,'dependencyMode':'sequential'},(202,))
 def finished(s):
  if s.get('plans')and s['plans'][-1]['status']=='failed':raise AssertionError(('actual planning failure',s['plans'][-1]))
  if(s.get('automation')or{}).get('status')=='failed':raise AssertionError(('actual execution failure',s.get('operations')))
  return(s.get('automation')or{}).get('status')=='complete'and s.get('latestReportId')
 return wait('/runs/'+rid+'/lab',finished,180)
try:
 broker=run('MCP Heretic approved loopback capability',['lab_privileged']);root='/runs/'+broker+'/lab';proposed=operator(broker,'privileged','propose',{});result['brokerRunId']=broker;result['proposal']=proposed;record()
 code,_=raw('/api/v1/hex/workspace/runs/'+broker+'/operator-terminal',{'action':'privileged','operation':'execute','parameters':{'operationId':proposed['id']}});assert code==400;result['unapprovedMCPExecutionDenied']=code
 approved=operator(broker,'privileged','approve',{'operationId':proposed['id'],'fingerprint':proposed['fingerprint'],'confirmation':'approve-loopback-icmp-v1'});assert approved['status']=='approved';done=plan(broker,'Use lab_privileged once to perform only the separately approved single-packet loopback diagnostic. Retain the actual broker UID/capability receipt and prepare a draft report. No other operation or target.');op=next(o for o in done['operations']if o['tool']=='lab_privileged');full=call(root+'/operations/'+op['id']);assert full['status']=='complete'and full['evidenceIntegrityValid'];actual=full['result']['privileged'];assert actual['executionUid']not in [0,996,1000]and actual['capNetRaw']and actual['packetsSent']==actual['packetsReceived']==1;result['broker']={'runId':broker,'operation':full,'reportId':done['latestReportId'],'plan':done['plans'][-1]};record()
 cli=run('Heretic dedicated UID996 identity evidence',['lab_cli'],profile='identity',intensity='NORMAL');done=plan(cli,'Use lab_cli exactly once with the initially approved identity profile. Record the dedicated worker UID and fixed command result, then generate an evidence-backed draft report.');op=call('/runs/'+cli+'/lab/operations/'+done['operations'][0]['id']);assert op['status']=='complete'and op['evidenceIntegrityValid'];assert op['result']['workerUid']==996 and op['result']['clientUid']==1000;result['worker']={'runId':cli,'operation':op,'reportId':done['latestReportId'],'plan':done['plans'][-1]};record()
 # Actual backend rejects unselected privileged methods before a broker grant.
 code,_=raw('/api/v1/hex/workspace/runs/'+cli+'/operator-terminal',{'action':'privileged','operation':'propose','parameters':{}});assert code==400;result['scopeWithoutPrivilegedMethodDenied']=code
 # Pending grants can be revoked. A fresh approved lease also expires naturally.
 expire=run('Owned capability revocation and expiry',['lab_privileged'],mode='MANUAL');p=operator(expire,'privileged','propose',{});operator(expire,'privileged','approve',{'operationId':p['id'],'fingerprint':p['fingerprint'],'confirmation':'approve-loopback-icmp-v1'});operator(expire,'privileged','cancel',{'operationId':p['id']});code,_=raw('/api/v1/hex/workspace/runs/'+expire+'/operator-terminal',{'action':'privileged','operation':'execute','parameters':{'operationId':p['id']}});assert code==400;result['revokedExecutionDenied']=code
 p=operator(expire,'privileged','propose',{});operator(expire,'privileged','approve',{'operationId':p['id'],'fingerprint':p['fingerprint'],'confirmation':'approve-loopback-icmp-v1'});result['expiryLease']={'runId':expire,'operationId':p['id'],'expiresAt':p['expiresAt']};record()
 # Real native PTY, sensitive input over verified HTTPS; no transcript persisted.
 s=native(cli,'create',consent=True,shell='bash',cwd=str(ROOT),cols=95,rows=25,timeoutSeconds=180);sid=s['id'];nwait(cli,sid,lambda r:r['decodedOutput'].endswith('hex-host> '));send(cli,sid,"printf '\\033[31mHTTPS_NATIVE_OK\\033[0m\\n'; printf '終端✓\\n'; id -u\n");r=nwait(cli,sid,lambda r:'\r\n1000\r\n'in r['decodedOutput']);assert '終端✓'in r['decodedOutput'];assert r['session']['executionUid']==1000
 send(cli,sid,"python3 -c 'import getpass; getpass.getpass(\"Owned HTTPS private fixture:\"); print(\"HTTPS_PRIVATE_DONE\")'\n");nwait(cli,sid,lambda r:r['session']['inputHidden']and r['decodedOutput'].endswith('Owned HTTPS private fixture:'));secret='owned-https-'+uuid.uuid4().hex;send(cli,sid,secret+'\n');r=nwait(cli,sid,lambda r:'\r\nHTTPS_PRIVATE_DONE\r\n'in r['decodedOutput']);assert secret not in r['decodedOutput'];nwait(cli,sid,lambda r:r['decodedOutput'].endswith('hex-host> '));result['nativeProtectedInput']={'sessionId':sid,'uid':1000,'unicodeAndANSI':True,'secretNotEchoed':True,'httpsVerified':True};record()
 # A native shell survives the main MCP service restart, with no input replay.
 send(cli,sid,"printf 'MCP_CONTINUITY_BEGIN\\n'; sleep 4; printf 'MCP_CONTINUITY_END\\n'\n");nwait(cli,sid,lambda r:'\r\nMCP_CONTINUITY_BEGIN\r\n'in r['decodedOutput']);before=s['process']['pid'];worker_before=subprocess.check_output(['systemctl','show','hexbounty-ai-worker','-p','MainPID','-p','InvocationID'],text=True);subprocess.run(['systemctl','--user','restart','hexbounty-kali-host-agent'],check=True)
 deadline=time.monotonic()+20
 while True:
  try:r=native(cli,'read',sessionId=sid);break
  except (AssertionError,OSError):assert time.monotonic()<deadline;time.sleep(.2)
 r=nwait(cli,sid,lambda r:'\r\nMCP_CONTINUITY_END\r\n'in r['decodedOutput']);assert r['session']['process']['pid']==before;assert worker_before==subprocess.check_output(['systemctl','show','hexbounty-ai-worker','-p','MainPID','-p','InvocationID'],text=True);send(cli,sid,'exit 0\n');ended=nwait(cli,sid,lambda r:r['session']['status']!='running');assert ended['session']['exitCode']==0
 report=native(cli,'report',sessionId=sid,consent=True);result['nativeProtectedInput'].update(metadataReportId=report['id'],samePidAcrossMCPRestart=True,workerUnchanged=True)
 metadata=json.loads((Path.home()/'.local/share/hexbounty/native-operator/state/sessions.sqlite').read_bytes().decode(errors='ignore'))if False else (Path.home()/'.local/share/hexbounty/native-operator/state/sessions.sqlite').read_bytes();assert secret.encode()not in metadata;result['nativeProtectedInput']['secretAbsentFromMetadataDB']=True;record()
 # Reconnect reads do not issue another command, and completed worker receipt is replayable.
 sys_path=ROOT/'integrations/hexbounty-kali-host-agent';import sys;sys.path.insert(0,str(sys_path));import cli_bridge
 old=result['worker']['operation']['result']['dedicatedWorker'];replay=cli_bridge.execute(old['profileId'],old['executionId']);assert replay['replayed']and replay['outputSha256']==old['outputSha256'];result['workerReplayPreserved']=True
 # Wait only for the already-issued approval to expire, never renew it silently.
 while time.time()<=p['expiresAt']+.1:time.sleep(.2)
 code,_=raw('/api/v1/hex/workspace/runs/'+expire+'/operator-terminal',{'action':'privileged','operation':'execute','parameters':{'operationId':p['id']}});assert code==400;result['expiredExecutionDenied']=code;record()
 print(json.dumps({'hereticMCPBroker':'PASS','brokerUid':actual['executionUid'],'hereticUID996':'PASS','nativeHTTPS':'PASS','MCPReconnect':'PASS','revokedAndExpiredDenied':'PASS','workerUnchanged':True}))
finally:record()
