"""Resume live acceptance from persisted successful operations; no repeat dispatch."""
import base64,fcntl,json,subprocess,time,uuid
from pathlib import Path
from live_client import call,raw,save,ROOT
lock=(Path.home()/'.local/share/hexbounty/kali-execution/acceptance.lock').open('a');fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
p=ROOT/'docs/kali-execution/runtime-acceptance.json'
if p.exists():p.rename(p.with_name('runtime-acceptance-superseded-'+str(time.time_ns())+'.json'))
result={}
def record():save('runtime-acceptance.json',result)
def operator(rid,action,op,**kw):return call('/runs/'+rid+'/operator-terminal',{'action':action,'operation':op,**kw},codes=(200,201))
def n(op,**kw):return operator(cli,'native',op,**kw)
def wait(sid,test,seconds=15):
 until=time.monotonic()+seconds
 while True:
  r=n('read',sessionId=sid);r['text']=base64.b64decode(r['outputBase64']).decode(errors='replace')
  if test(r):return r
  assert time.monotonic()<until,'Native condition timed out';time.sleep(.1)
def send(sid,text):return n('input',sessionId=sid,data=text,nonce=uuid.uuid4().hex)
try:
 broker='676be9bd269f847c572d4199b3c6e316';cli='82e97c51e006f8a9ac9a6424900104ab'
 for key,rid,tool in [('broker',broker,'lab_privileged'),('worker',cli,'lab_cli')]:
  state=call('/runs/'+rid+'/lab');assert state['automation']['status']=='complete';op=next(o for o in state['operations']if o['tool']==tool);assert op['status']=='complete'and op['evidenceIntegrityValid'];result[key]={'runId':rid,'operation':op,'reportId':state['latestReportId'],'plan':state['plans'][-1]};record()
 actual=result['broker']['operation']['result']['privileged'];assert actual['packetsSent']==actual['packetsReceived']==1 and actual['capNetRaw']and actual['executionUid']not in [0,996,1000];assert result['worker']['operation']['result']['workerUid']==996
 # An existing approval expired naturally. Read/execute cannot revive it.
 expired='669697a5a654881d5b9d1ef950ad4d54';lease=call('/runs/'+expired+'/lab')['scope']['toolDefaults']['lab_privileged']['approvalId'];code,_=raw('/api/v1/hex/workspace/runs/'+expired+'/operator-terminal',{'action':'privileged','operation':'execute','parameters':{'operationId':lease}});assert code==400;result['expiredExecutionDenied']=code
 code,_=raw('/api/v1/hex/workspace/runs/'+cli+'/operator-terminal',{'action':'privileged','operation':'propose','parameters':{}});assert code==400;result['scopeWithoutPrivilegedMethodDenied']=code
 s=n('create',consent=True,shell='bash',cwd=str(ROOT),cols=95,rows=25,timeoutSeconds=180);sid=s['id'];wait(sid,lambda r:r['text'].endswith('hex-host> '))
 send(sid,"printf '\\nHTTPS_NATIVE_OK\\n'; printf '終端✓\\n'; id -u\n");r=wait(sid,lambda r:'\r\n1000\r\n'in r['text']);assert'終端✓'in r['text']
 send(sid,"python3 -c 'import getpass; getpass.getpass(\"Owned HTTPS private fixture:\"); print(\"HTTPS_PRIVATE_DONE\")'\n");wait(sid,lambda r:r['session']['inputHidden']);secret='owned-https-'+uuid.uuid4().hex;send(sid,secret+'\n');r=wait(sid,lambda r:'\r\nHTTPS_PRIVATE_DONE\r\n'in r['text']);assert secret not in r['text'];wait(sid,lambda r:r['text'].endswith('hex-host> '))
 result['nativeProtectedInput']={'sessionId':sid,'uid':1000,'unicode':True,'secretNotEchoed':True,'httpsVerified':True};record()
 # Only this intentionally created native session remains active; no worker restart.
 send(sid,"printf '\\nMCP_CONTINUITY_BEGIN\\n'; sleep 4; printf '\\nMCP_CONTINUITY_END\\n'\n");wait(sid,lambda r:'\r\nMCP_CONTINUITY_BEGIN\r\n'in r['text']);worker_before=subprocess.check_output(['systemctl','show','hexbounty-ai-worker','-p','MainPID','-p','InvocationID'],text=True);subprocess.run(['systemctl','--user','restart','hexbounty-kali-host-agent'],check=True)
 until=time.monotonic()+15
 while True:
  try:r=n('read',sessionId=sid);break
  except (AssertionError,OSError):assert time.monotonic()<until;time.sleep(.2)
 r=wait(sid,lambda r:'\r\nMCP_CONTINUITY_END\r\n'in r['text']);assert r['session']['process']['pid']==s['process']['pid'];assert worker_before==subprocess.check_output(['systemctl','show','hexbounty-ai-worker','-p','MainPID','-p','InvocationID'],text=True)
 send(sid,'exit 0\n');ended=wait(sid,lambda r:r['session']['status']!='running');assert ended['session']['exitCode']==0
 report=n('report',sessionId=sid,consent=True);result['nativeProtectedInput'].update(metadataReportId=report['id'],samePidAcrossMCPRestart=True,workerUnchanged=True)
 assert secret.encode()not in(Path.home()/'.local/share/hexbounty/native-operator/state/sessions.sqlite').read_bytes();result['nativeProtectedInput']['secretAbsentFromMetadataDB']=True
 import sys;sys.path.insert(0,str(ROOT/'integrations/hexbounty-kali-host-agent'));import cli_bridge
 old=result['worker']['operation']['result']['dedicatedWorker'];replay=cli_bridge.execute(old['profileId'],old['executionId']);assert replay['replayed']and replay['outputSha256']==old['outputSha256'];result['workerReplayPreserved']=True
 # Completed capability replay uses the same receipt; no new packet.
 brokerid=result['broker']['operation']['result']['approvedCapabilityReference'];replay=operator(broker,'privileged','result',parameters={'operationId':brokerid});assert replay['status']=='complete'and replay['result']['evidenceChecksum']==actual['evidenceChecksum'];result['brokerDurableReceiptPreserved']=True
 record();print(json.dumps({'nativeHTTPS':'PASS','MCPReconnect':'PASS','HereticBroker':'PASS','HereticWorker996':'PASS','receiptReplay':'PASS','metadataReport':report['id']}))
finally:record()
