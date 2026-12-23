#!/usr/bin/env python3
"""Operator acceptance evidence only. Never unloads Burp or elevates privileges."""
import argparse,copy,hashlib,http.client,json,os,re,sqlite3,stat,subprocess,sys,time,uuid
from pathlib import Path
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
ROOT=Path(__file__).resolve().parents[2]
sys.path[:0]=[str(ROOT/'deploy/hexbounty/scripts'),str(ROOT/'deploy/kali-v10'),str(ROOT/'integrations/hexbounty-kali-host-agent'),str(ROOT/'integrations/hexbounty-burp-bridge')]
from accept_phase58 import session,request,BASE
from host_rpc import rpc
from cli_bridge import execute
from preflight import running_burp_pids
DEST=Path(os.environ.get('HEXB_ACCEPTANCE_EVIDENCE_DIR',ROOT/'docs/operator-closure-evidence')).resolve()
PRIVATE=Path.home()/'.local/share/hexbounty/operator-closure'
STATE=DEST/'state.json'
def save(name,value):
 import tempfile
 with tempfile.NamedTemporaryFile(dir=DEST,delete=False,mode='w')as f:f.write(json.dumps(value,indent=2)+'\n');temporary=f.name
 os.replace(temporary,DEST/name)
def api_client():
 c=session();assert request(c,'/api/v1/auth/dev-auto-login',{}, {'Origin':BASE,'Sec-Fetch-Site':'same-origin'})[0]==200
 def call(args):
  state=json.loads(STATE.read_text());code,_,raw=request(c,'/api/v1/hex/workspace/runs/'+state['runId']+'/operator-terminal',args)
  assert code==200,('operator endpoint',code);return json.loads(raw)['data']
 return call

def worker_state():
 raw=subprocess.check_output(['systemctl','show','hexbounty-ai-worker','-p','MainPID','-p','InvocationID','-p','ExecMainStartTimestampMonotonic','-p','ActiveState'],text=True)
 r=dict(line.split('=',1)for line in raw.splitlines());r['bootId']=Path('/proc/sys/kernel/random/boot_id').read_text().strip();r['socket']={}
 for name in ['/run/hexbounty-ai','/run/hexbounty-ai/runner.sock']:
  try:
   s=os.lstat(name);r['socket'][name]={'uid':s.st_uid,'gid':s.st_gid,'mode':stat.S_IMODE(s.st_mode),'inode':s.st_ino}
  except FileNotFoundError:r['socket'][name]=None
 return r

def worker_restart_valid(before,after,receipt):
 sock=after['socket'].get('/run/hexbounty-ai/runner.sock')or{};directory=after['socket'].get('/run/hexbounty-ai')or{}
 return (before['bootId']==after['bootId'] and before['InvocationID']!=after['InvocationID']
  and after['ActiveState']=='active' and before['ExecMainStartTimestampMonotonic']!=after['ExecMainStartTimestampMonotonic']
  and sock.get('uid')==996
  and sock.get('gid')==1000
  and sock.get('mode')==0o660
  and directory.get('mode')==0o750
  and receipt.get('executionUid')==996 and receipt.get('dedicatedAccount')is True
  and receipt.get('status')=='complete' and receipt.get('outputSha256')==hashlib.sha256(receipt.get('stdout','').encode()).hexdigest())

def burp_identity():
 pids=running_burp_pids()
 if len(pids)!=1:return None
 node=Path('/proc')/str(pids[0]);fields=(node/'stat').read_text().split(') ',1)[1].split()
 return {'pid':pids[0],'startTicks':fields[19],'bootId':Path('/proc/sys/kernel/random/boot_id').read_text().strip()}

def bridge_threads(identity):
 if identity is None:return None
 runtime=Path('/proc')/str(identity['pid'])/'exe'
 jcmd=runtime.resolve().with_name('jcmd')
 r=subprocess.run([str(jcmd),str(identity['pid']),'Thread.print'],capture_output=True,text=True,timeout=8)
 if r.returncode:return None
 return sum(line.startswith('"hexbounty-burp-bridge"')for line in r.stdout.splitlines())

def native(method,path,body=None,invalid=False):
 config=Path.home()/'.local/share/hexbounty/phase100-apps/burp.properties';s=config.lstat()
 assert not config.is_symlink()and s.st_uid==os.getuid()and stat.S_IMODE(s.st_mode)==0o600
 cfg=dict(x.split('=',1)for x in config.read_text().splitlines()if '='in x and not x.startswith('#'))
 assert int(cfg['port'])==8556 and cfg['origin']=='http://127.0.0.1:18771'
 c=http.client.HTTPConnection('127.0.0.1',8556,timeout=2)
 try:
  c.request(method,path,body,{'Authorization':'Bearer '+('invalid-closure-token'if invalid else cfg['token']),'Content-Type':'text/plain'})
  r=c.getresponse();raw=r.read(16385);assert len(raw)<=16384;return {'httpStatus':r.status,'body':json.loads(raw)}
 finally:c.close()

def fixture():
 state=json.loads(STATE.read_text());body=(state['marker']+'\n').encode();log=PRIVATE/'fixture.jsonl'
 class Handler(BaseHTTPRequestHandler):
  def log_message(self,*_):pass
  def do_GET(self):
   if self.path!=state['path']:self.send_error(404);return
   self.send_response(200);self.send_header('Content-Type','text/plain');self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(body);self.wfile.flush()
   row={'at':time.time(),'method':'GET','path':state['path'],'status':200,'responseSha256':hashlib.sha256(body).hexdigest(),'operatorRepeaterMarker':self.headers.get('X-HexBounty-Closure')=='repeater'}
   fd=os.open(log,os.O_APPEND|os.O_CREAT|os.O_WRONLY,0o600)
   with os.fdopen(fd,'w')as f:f.write(json.dumps(row)+'\n')
 ThreadingHTTPServer(('127.0.0.1',18771),Handler).serve_forever()

def prepare():
 DEST.mkdir(exist_ok=True);PRIVATE.mkdir(mode=0o700,exist_ok=True)
 if STATE.exists():raise ValueError('existing attempt retained; inspect state instead of overwriting')
 # No existing assessment/terminal may be interrupted by the requested restart.
 for file,query in [('registry.sqlite',"SELECT count(*) FROM operations WHERE status='running'"),('terminals/terminal.sqlite','SELECT body FROM sessions')]:
  db=sqlite3.connect('file:'+str(Path.home()/'.config/hexbounty/kali-host-agent/labs'/file)+'?mode=ro',uri=True);rows=db.execute(query).fetchall();db.close()
  assert rows[0][0]==0 if file=='registry.sqlite'else all(json.loads(r[0]).get('status')!='running'for r in rows)
 nonce=uuid.uuid4().hex[:12];state={'runId':json.loads((ROOT/'docs/final-unified-evidence/owned-workflow.json').read_text())['runId'],'nonce':nonce,'marker':'HEXB_OPERATOR_CLOSURE_'+nonce,'path':'/closure-'+nonce,'workerBefore':worker_state(),'burpBefore':burp_identity(),'preparedAt':time.time()};state['url']='http://127.0.0.1:18771'+state['path'];save('state.json',state)
 call=api_client();state['workerReceiptBefore']=call({'action':'control-center','operation':'test','application':'cli'});assert state['workerReceiptBefore']['status']=='passed'and state['workerReceiptBefore']['result']['executionUid']==996
 state['pty']=call({'action':'create','consent':True,'timeoutSeconds':600,'cols':90,'rows':25});save('state.json',state)
 call({'action':'input','sessionId':state['pty']['id'],'data':"printf 'HEXB_CLOSURE_BEFORE\\n'; id\n",'nonce':'closure-before-'+nonce});time.sleep(.2);state['ptyBefore']=call({'action':'read','sessionId':state['pty']['id']});assert 'HEXB_CLOSURE_BEFORE'in state['ptyBefore']['output'];state['bridgeThreadsBefore']=bridge_threads(state['burpBefore']);save('state.json',state)
 print(json.dumps({'prepared':True,'fixtureUrl':state['url'],'expectedBody':state['marker'],'ptyId':state['pty']['id'],'workerInvocation':state['workerBefore']['InvocationID']}),flush=True)

def lifecycle_valid(before,closed,recovered):
 return (before is not None and closed.get('identity')==before and recovered.get('identity')==before
  and closed.get('threads')==0 and recovered.get('httpStatus')==200 and recovered.get('invalidTokenStatus')==403)

def native_attempt(state,result,identity,status,threads,invalid_status):
 # Start a separately recorded attempt. Never reinterpret a past JVM restart as
 # an extension lifecycle event, or discard the completed worker evidence.
 assert identity is not None and threads is not None and threads>0
 assert status.get('httpStatus')==200 and status['body'].get('connected')is True
 assert status['body'].get('scopeOrigin')=='http://127.0.0.1:18771' and invalid_status==403
 assert result.get('workerRestart')=='PASS'
 state=copy.deepcopy(state);result=copy.deepcopy(result)
 state['nativeAttemptBaseline']={'previousIdentity':state['burpBefore'],'identity':identity,'authenticatedStatus':status,'bridgeThreads':threads,'at':time.time()}
 state['burpBefore']=identity
 for key in ['nativeHistory','handoff','unloadEvidence','reloadEvidence','fixtureRequests']:
  result.pop(key,None)
 result.update(history='BLOCKED',repeaterHandoff='BLOCKED',repeaterResponse='BLOCKED',unloadReload='BLOCKED',observations=[])
 return state,result

def begin_native():
 source=ROOT/'docs/operator-closure-evidence'
 assert DEST!=source and not STATE.exists(),'use a fresh evidence directory; existing attempts are immutable'
 state=json.loads((source/'state.json').read_text());result=json.loads((source/'acceptance.json').read_text())
 identity=burp_identity();status=native('GET','/status')
 state,result=native_attempt(state,result,identity,status,bridge_threads(identity),native('GET','/status',invalid=True)['httpStatus'])
 assert burp_identity()==identity,'JVM changed during authenticated baseline capture'
 DEST.mkdir(parents=True,exist_ok=True)
 save('state.json',state);save('acceptance.json',result)
 print(json.dumps({'newNativeAttempt':True,'identity':identity,'previousIdentity':state['nativeAttemptBaseline']['previousIdentity'],'workerRestart':result['workerRestart']}))

def watch(seconds,native_only=False):
 assert 1<=seconds<=600
 state=json.loads(STATE.read_text());call=None if native_only else api_client();result=json.loads((DEST/'acceptance.json').read_text())if native_only else{'workerRestart':'BLOCKED','history':'BLOCKED','repeaterHandoff':'BLOCKED','repeaterResponse':'BLOCKED','unloadReload':'BLOCKED','observations':[]}
 if native_only:
  assert burp_identity()==state['burpBefore'],'same Burp JVM required; do not substitute a JVM restart for extension reload'
  save('acceptance-before-native-resume.json',result)
 start=time.monotonic();closed=result.get('unloadEvidence');last=None;verified_restart=native_only;sent_handoff=result.get('repeaterHandoff')=='PASS'
 try:
  while time.monotonic()-start<seconds:
   identity=burp_identity()
   if native_only:assert identity==state['burpBefore'],'JVM changed during native attempt; lifecycle acceptance refused'
   try:
    status=native('GET','/status');frame={'state':'AUTHENTICATED'if status['httpStatus']==200 else'UNAVAILABLE','identity':identity,'origin':status['body'].get('scopeOrigin')}
    if status['httpStatus']==200:
     history=native('GET','/history');hits=[r for r in history['body'].get('history',[])if r.get('url')==state['url']and r.get('status')==200]
     if hits:
      result['history']='PASS';result['nativeHistory']=history
      if not sent_handoff:
       handoff=native('POST','/repeater',state['url']);result['handoff']=handoff
       if handoff['httpStatus']==200 and handoff['body'].get('handedToRepeater')and handoff['body'].get('networkRequestSent')is False:
        sent_handoff=True;result['repeaterHandoff']='PASS';print('REPEATER_HANDOFF_READY: add X-HexBounty-Closure: repeater and Send once',flush=True)
     if closed and result['unloadReload']!='PASS':
      recovered={'identity':identity,'httpStatus':status['httpStatus'],'invalidTokenStatus':native('GET','/status',invalid=True)['httpStatus']}
      if lifecycle_valid(state['burpBefore'],closed,recovered):result['unloadReload']='PASS';result['reloadEvidence']=recovered;print('NATIVE_UNLOAD_RELOAD_VERIFIED',flush=True)
   except ConnectionRefusedError:
    frame={'state':'NO_LISTENER','identity':identity}
    if closed is None and identity==state['burpBefore']:
     threads=bridge_threads(identity)
     if threads==0:closed={'identity':identity,'threads':threads,'at':time.time()};result['unloadEvidence']=closed;print('UNLOAD_OBSERVED: listener closed; zero bridge threads in same JVM',flush=True)
   except (OSError,ValueError,AssertionError):frame={'state':'UNAVAILABLE','identity':identity}
   if frame!=last:
    last=frame;result['observations'].append({'elapsed':round(time.monotonic()-start,3),**frame});print(json.dumps(result['observations'][-1]),flush=True)
   if not verified_restart:
    after=worker_state()
    if after['InvocationID']!=state['workerBefore']['InvocationID']and after['ActiveState']=='active':
     receipt=call({'action':'control-center','operation':'test','application':'cli'})
     if receipt['status']=='passed'and worker_restart_valid(state['workerBefore'],after,receipt['result']):
      result['workerRestart']='PASS';result['workerAfter']=after;result['workerReceiptAfter']=receipt;result['mcpAfter']=rpc('host_status',{})[1];assert not result['mcpAfter']['isRoot'];assert rpc('host_status',{},token_override='invalid-operator-closure-token')[0]==403
      old=state['workerReceiptBefore']['result'];replay=execute(old['profileId'],old['executionId']);assert replay['replayed']and replay['outputSha256']==old['outputSha256'];result['workerLedgerReplay']=replay
      call({'action':'resize','sessionId':state['pty']['id'],'cols':96,'rows':26});call({'action':'input','sessionId':state['pty']['id'],'data':"printf 'HEXB_CLOSURE_AFTER\\n'\n",'nonce':'closure-after-'+state['nonce']});time.sleep(.2);pty=call({'action':'read','sessionId':state['pty']['id']});assert pty['session']['process']==state['ptyBefore']['session']['process']and all(marker in pty['output']for marker in ['HEXB_CLOSURE_BEFORE','HEXB_CLOSURE_AFTER']);result['ptyRecovery']=pty;verified_restart=True;print('AUTHENTICATED_WORKER_RESTART_AND_PTY_CONTINUITY_VERIFIED',flush=True)
   log=PRIVATE/'fixture.jsonl'
   if log.exists():
    rows=[json.loads(x)for x in log.read_text().splitlines(keepends=True)if x.endswith('\n')]
    if native_only and 'nativeAttemptBaseline'in state:rows=[r for r in rows if r['at']>=state['nativeAttemptBaseline']['at']]
    result['fixtureRequests']=rows
    expected=hashlib.sha256((state['marker']+'\n').encode()).hexdigest()
    if sent_handoff and any(r['path']==state['path']and r['operatorRepeaterMarker']and r['status']==200 and r['responseSha256']==expected for r in rows):result['repeaterResponse']='PASS'
   save('acceptance.json',result)
   if all(result[k]=='PASS'for k in ['workerRestart','history','repeaterHandoff','repeaterResponse','unloadReload']):break
   time.sleep(.5)
 finally:
  if not native_only:
   try:
    call({'action':'input','sessionId':state['pty']['id'],'data':'exit 0\n','nonce':'closure-exit-'+state['nonce']})
    deadline=time.monotonic()+5
    while True:
     result['ptyFinal']=call({'action':'read','sessionId':state['pty']['id']})
     if result['ptyFinal']['session']['status']!='running' or time.monotonic()>deadline:break
     time.sleep(.1)
   except (AssertionError,OSError):result['ptyFinalization']='session already ended; retained receipt requires review'
  result['durationSeconds']=round(time.monotonic()-start,3);save('acceptance.json',result)
 print(json.dumps({k:v for k,v in result.items()if isinstance(v,str)}),flush=True)
if __name__=='__main__':
 parser=argparse.ArgumentParser();parser.add_argument('mode',choices=['prepare','fixture','watch','begin-native']);parser.add_argument('--seconds',type=int,default=300);parser.add_argument('--native-only',action='store_true');args=parser.parse_args()
 if args.mode=='prepare':prepare()
 elif args.mode=='fixture':fixture()
 elif args.mode=='begin-native':begin_native()
 else:watch(args.seconds,args.native_only)
