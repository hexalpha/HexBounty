"""Operator-only bounded host PTYs; separate credential, never an AI tool."""
import base64,contextlib,fcntl,hashlib,json,os,pty,select,signal,sqlite3,struct,subprocess,termios,threading,time,uuid
from pathlib import Path
import execution,lab,process_state
LIMIT=262144
class Terminals:
 def __init__(self,root,audit):
  self.root=Path(root);self.root.mkdir(mode=0o700,exist_ok=True);self.audit=audit;self.lock=threading.RLock();self.active={}
  self.path=self.root/'terminal.sqlite'
  fd=os.open(self.path,os.O_CREAT|os.O_RDWR,0o600);os.close(fd)
  with self.db()as db:
   db.executescript('CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY, owner TEXT, body TEXT, output BLOB);CREATE TABLE IF NOT EXISTS inputs(session TEXT, nonce TEXT, digest TEXT, PRIMARY KEY(session,nonce));')
   for sid,encoded in db.execute('SELECT id,body FROM sessions').fetchall():
    body=json.loads(encoded)
    if body['status']=='running':body.update(status='interrupted',terminationReason='agent_restart_unknown_no_replay');db.execute('UPDATE sessions SET body=? WHERE id=?',(json.dumps(body),sid))
 @contextlib.contextmanager
 def db(self):
  db=sqlite3.connect(self.path,timeout=5)
  try:
   with db:yield db
  finally:db.close()
 def session(self,key,sid):
  if not isinstance(sid,str)or not lab.ID.fullmatch(sid):raise ValueError('invalid session')
  with self.db()as db:row=db.execute('SELECT body,output FROM sessions WHERE id=? AND owner=?',(sid,key)).fetchone()
  if not row:raise ValueError('session not found')
  return json.loads(row[0]),bytes(row[1])
 def call(self,args):
  lab.exact(args,['identity','action'],['sessionId','data','nonce','cols','rows','timeoutSeconds','consent','cwd','shell','offset','application','operation','parameters'])
  key=lab.identity(args['identity']);action=args['action']
  if action=='privileged':
   import privileged_client
   return privileged_client.operator(getattr(self,'lab',None),args)
  if action=='native':
   import native_operator_client
   forwarded={k:v for k,v in args.items()if k not in ['action','operation','application','parameters']};forwarded['action']=args.get('operation');result=native_operator_client.call(forwarded)
   result.pop('output',None) # Browser native streams use bounded base64 bytes, not a duplicate plaintext copy.
   return result
  if action=='control-center':
   import application_control
   return application_control.call(self,key,args)
  if action=='applications':
   from application_bridges import Bridges
   return {'applications':Bridges().status()}
  if action=='bridge':
   from application_bridges import Bridges
   name=args.get('application');operation=args.get('operation');parameters=args.get('parameters',{})
   if name not in ['metasploit','zap','burp']or operation not in ['health','search','info','options','passive-status']:raise ValueError('only non-sensitive read-only application interfaces are exposed here')
   if not isinstance(parameters,dict):raise ValueError('structured application parameters required')
   return Bridges().call(name,operation,parameters)
  if action=='list':
   with self.db()as db:rows=db.execute('SELECT body FROM sessions WHERE owner=? ORDER BY rowid DESC LIMIT 40',(key,)).fetchall()
   return {'sessions':[json.loads(r[0])for r in rows],'role':'operator','aiAccess':False,'network':'denied; scoped networking uses typed lab adapters'}
  if action=='create':
   if args.get('consent')is not True or os.geteuid()==0:raise ValueError('explicit operator terminal consent and non-root account required')
   ttl=args.get('timeoutSeconds',300)
   if type(ttl)is not int or not 5<=ttl<=600:raise ValueError('invalid lifetime')
   if args.get('cwd')not in [None,'session']:raise ValueError('initial cwd is private session workspace; use shell cd within confined paths')
   with self.lock:
    if len(self.active)>=4:raise ValueError('terminal concurrency budget exhausted')
    sid=uuid.uuid4().hex;workspace=self.root/sid;workspace.mkdir(mode=0o700)
    master,slave=pty.openpty();self.resize(master,args.get('cols',100),args.get('rows',28))
    wrapper=Path(__file__).with_name('terminal_child.py');execution.protected('/usr/bin/python3')
    try:p=subprocess.Popen(['/usr/bin/python3',str(wrapper),str(workspace)],stdin=slave,stdout=slave,stderr=slave,start_new_session=True,close_fds=True,env={'PATH':'/usr/bin:/bin','LANG':'C.UTF-8'})
    finally:os.close(slave)
    body={'id':sid,'role':'operator','ownerId':args['identity']['ownerId'],'runId':args['identity']['runId'],'cwd':str(workspace),'status':'running','createdAt':time.time(),'expiresAt':time.time()+ttl,'process':process_state.receipt(p.pid),'parentPid':os.getpid(),'exitCode':None,'terminationReason':None,'bytes':0,'shell':'/usr/bin/bash','network':'denied','filesystem':'runtime read/private workspace write'}
    with self.db()as db:db.execute('INSERT INTO sessions VALUES(?,?,?,?)',(sid,key,json.dumps(body),b''))
    stop=threading.Event();self.active[sid]=(p,master,stop);threading.Thread(target=self.pump,args=(sid,body,p,master,stop),daemon=True).start()
   self.audit({'action':'terminal.created','sessionId':sid,'identityHash':key,'process':body['process'],'parentPid':os.getpid()});return body
  body,raw=self.session(key,args.get('sessionId'));sid=body['id']
  active=self.active.get(sid)
  hidden=False
  if active:
   try:
    flags=termios.tcgetattr(active[1])[3];hidden=bool(flags&termios.ICANON)and not bool(flags&termios.ECHO)
   except termios.error:pass
  body['inputHidden']=hidden
  if action=='read':return {'session':body,'output':execution.redact(raw.decode(errors='replace')),'sha256':hashlib.sha256(raw).hexdigest(),'ptyStreamsMerged':True}
  with self.lock:
   active=self.active.get(sid)
   if action=='cancel':
    if active:
     active[2].set();self.audit({'action':'terminal.cancel_requested','sessionId':sid,'identityHash':key,'terminationOrigin':'operator_request','process':body['process']})
    return {'id':sid,'status':body['status'],'cancellationRequested':bool(active)}
   if not active or body['status']!='running':raise ValueError('terminal is not running; no automatic replay')
   if action=='resize':self.resize(active[1],args.get('cols'),args.get('rows'));return {'resized':True}
   if action=='input':
    data=args.get('data');nonce=args.get('nonce')
    if not isinstance(data,str)or not 1<=len(data.encode())<=2048 or not isinstance(nonce,str)or not lab.ID.fullmatch(nonce):raise ValueError('bounded input and unique nonce required')
    if hidden and data not in ['\x03','\x04']:raise ValueError('Authentication input is disabled in the bounded terminal; use the protected native operator PTY')
    digest=hashlib.sha256(data.encode()).hexdigest()
    with self.db()as db:
     prior=db.execute('SELECT digest FROM inputs WHERE session=? AND nonce=?',(sid,nonce)).fetchone()
     if prior:
      if prior[0]!=digest:raise ValueError('input nonce conflict')
      return {'accepted':False,'duplicateSuppressed':True}
     if db.execute('SELECT count(*) FROM inputs WHERE session=?',(sid,)).fetchone()[0]>=100:raise ValueError('terminal input budget exhausted')
     db.execute('INSERT INTO inputs VALUES(?,?,?)',(sid,nonce,digest))
    # Persist claim before dispatch. Uncertain writes cannot be automatically replayed.
    os.write(active[1],data.encode());self.audit({'action':'terminal.input','sessionId':sid,'inputSha256':digest,'nonce':nonce});return {'accepted':True}
  raise ValueError('unsupported operator terminal action')
 @staticmethod
 def resize(fd,cols,rows):
  if type(cols)is not int or type(rows)is not int or not 20<=cols<=300 or not 5<=rows<=100:raise ValueError('invalid terminal size')
  fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack('HHHH',rows,cols,0,0))
 def pump(self,sid,body,p,master,stop):
  raw=b'';reason='process_exit'
  try:
   while True:
    if stop.is_set()or time.time()>body['expiresAt']or len(raw)>=LIMIT:
     reason='cancelled'if stop.is_set()else'timeout'if time.time()>body['expiresAt']else'output_limit';os.killpg(p.pid,signal.SIGTERM)
     try:p.wait(timeout=2)
     except subprocess.TimeoutExpired:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=2)
    if select.select([master],[],[],.05)[0]:
     try:chunk=os.read(master,8192)
     except OSError:chunk=b''
     raw=(raw+chunk)[:LIMIT]
     with self.db()as db:db.execute('UPDATE sessions SET output=? WHERE id=?',(raw,sid))
    if p.poll()is not None:
     while len(raw)<LIMIT and select.select([master],[],[],0)[0]:
      try:chunk=os.read(master,min(8192,LIMIT-len(raw)))
      except OSError:break
      if not chunk:break
      raw+=chunk
     break
  except (OSError,RuntimeError)as exc:reason='supervisor_error';stop.set()
  finally:
   if p.poll()is None:
    try:os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=2)
    except (OSError,subprocess.TimeoutExpired):pass
   os.close(master);body.update(status='cancelled'if reason=='cancelled'else'timeout'if reason=='timeout'else'complete'if p.returncode==0 else'failed',exitCode=p.returncode,terminationReason=reason,bytes=len(raw),finishedAt=time.time(),outputSha256=hashlib.sha256(raw).hexdigest())
   with self.db()as db:db.execute('UPDATE sessions SET body=?,output=? WHERE id=?',(json.dumps(body),raw,sid))
   with self.lock:self.active.pop(sid,None)
   self.audit({'action':'terminal.finished','sessionId':sid,'exitCode':p.returncode,'terminationReason':reason,'process':body['process'],'outputSha256':body['outputSha256']})


def operator_dispatch(manager,message):
 if not isinstance(message,dict)or message.get('jsonrpc')!='2.0':raise ValueError('invalid protocol')
 method=message.get('method');rid=message.get('id')
 if method=='initialize':result={'protocolVersion':'2025-06-18','capabilities':{'tools':{}},'serverInfo':{'name':'hexbounty-operator-terminal','version':'10.0'}}
 elif method=='notifications/initialized':return None
 elif method=='tools/list':result={'tools':[{'name':'operator_terminal','description':'Human operator PTY only. Never exposed to the model.','inputSchema':{'type':'object'}}]}
 elif method=='tools/call'and message.get('params',{}).get('name')=='operator_terminal':result={'content':[{'type':'text','text':json.dumps(manager.call(message['params'].get('arguments',{})))}],'isError':False}
 else:raise ValueError('operator gateway accepts only operator terminal requests')
 return {'jsonrpc':'2.0','id':rid,'result':result}
