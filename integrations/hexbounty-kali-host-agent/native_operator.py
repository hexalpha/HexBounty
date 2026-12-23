"""Human-only native host PTY. Commands/input/transcripts are never persisted.

This separate OS-user service deliberately does not inherit the AI agent jail.
The MCP/worker services retain their existing NoNewPrivileges and kernel guards.
"""
import argparse, base64, collections, contextlib, fcntl, hashlib, hmac, json, os, pty, re, select, signal, socket, sqlite3, stat, struct, subprocess, termios, threading, time, uuid
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingUnixStreamServer

MAX_BUFFER=65536

def private(path):
 p=Path(path);s=p.lstat()
 if p.is_symlink()or not stat.S_ISREG(s.st_mode)or s.st_uid!=os.geteuid()or stat.S_IMODE(s.st_mode)!=0o600:raise ValueError('private operator configuration required')
 return p

def actor(value,allowed):
 if not isinstance(value,dict)or set(value)!={'tenant','ownerId','runId'}or type(value['ownerId'])is not int or not all(isinstance(value[k],str)and re.fullmatch(r'[A-Za-z0-9_-]{1,100}',value[k])for k in ['tenant','runId']):raise ValueError('invalid identity')
 if not any(value['tenant']==v['tenant']and value['ownerId']==v['ownerId']for v in allowed):raise ValueError('operator OS identity is not mapped to this account')
 return hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()

def process(pid):
 fields=(Path('/proc')/str(pid)/'stat').read_text().rsplit(')',1)[1].split()
 return {'pid':pid,'startTicks':fields[19],'bootId':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'processGroup':int(fields[2]),'uid':os.geteuid()}

def nnpriv():
 return int(next(s.split(':',1)[1]for s in Path('/proc/self/status').read_text().splitlines()if s.startswith('NoNewPrivs:')))

def session_processes(sid):
 rows=[]
 for item in Path('/proc').glob('[0-9]*'):
  try:
   fields=(item/'stat').read_text().rsplit(')',1)[1].split()
   if int(fields[3])!=sid or fields[0]=='Z':continue
   status=dict(line.split(':',1)for line in(item/'status').read_text().splitlines()if ':'in line);uids=list(map(int,status['Uid'].split()));cwd=None
   try:cwd=os.readlink(item/'cwd')
   except OSError:pass
   rows.append({'pid':int(item.name),'processGroup':int(fields[2]),'name':status['Name'].strip(),'realUid':uids[0],'effectiveUid':uids[1],'cwd':cwd,'privilegeCategory':'operator-sudo-child'if uids[1]==0 else'operator-user'})
   if len(rows)>=32:break
  except (OSError,ValueError,IndexError,KeyError):pass
 return rows

class Manager:
 def __init__(self,root,allowed):
  if os.geteuid()==0:raise ValueError('native operator service must not be root')
  self.root=Path(root);self.root.mkdir(mode=0o700,parents=True,exist_ok=True);self.allowed=allowed;self.started=time.time();self.lock=threading.RLock();self.active={};self.buffers={};self.claims={};self.database=self.root/'sessions.sqlite'
  with self.db()as db:
   db.execute('CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,owner TEXT,metadata TEXT)')
   for sid,raw in db.execute('SELECT id,metadata FROM sessions').fetchall():
    body=json.loads(raw)
    if body['status']=='running':body.update(status='interrupted',terminationReason='operator_service_restart_no_replay',inputHidden=False);db.execute('UPDATE sessions SET metadata=? WHERE id=?',(json.dumps(body),sid))
 @contextlib.contextmanager
 def db(self):
  db=sqlite3.connect(self.database,timeout=5)
  try:
   with db:yield db
  finally:db.close()
  os.chmod(self.database,0o600)
 def metadata(self,key,sid):
  if not isinstance(sid,str)or not re.fullmatch('[a-f0-9]{32}',sid):raise ValueError('invalid session')
  with self.db()as db:r=db.execute('SELECT metadata FROM sessions WHERE id=? AND owner=?',(sid,key)).fetchone()
  if not r:raise ValueError('session not found for operator')
  return json.loads(r[0])
 def update(self,body):
  # Only a fixed metadata schema is written. No command, input hash or output.
  with self.db()as db:db.execute('UPDATE sessions SET metadata=? WHERE id=?',(json.dumps(body),body['id']))
 def call(self,args):
  if not isinstance(args,dict)or set(args)-{'identity','action','sessionId','data','nonce','cols','rows','timeoutSeconds','consent','cwd','shell','offset','operation','parameters'}:raise ValueError('unsupported operator fields')
  key=actor(args.get('identity'),self.allowed);action=args.get('action')
  if action=='capability-transport':
   if set(args)!={'identity','action','operation','parameters'}:raise ValueError('fixed capability transport fields required')
   schemas={'status':set(),'propose':{'capability','targetIp','interface'},'approve':{'operationId','fingerprint','confirmation'},'execute':{'operationId'},'result':{'operationId'},'cancel':{'operationId'}}
   operation=args['operation'];parameters=args['parameters']
   if operation not in schemas or not isinstance(parameters,dict)or set(parameters)!=schemas[operation]:raise ValueError('fixed capability transport operation required')
   import privileged_client
   return privileged_client.request(args['identity'],operation,**parameters)
  if 'operation'in args or 'parameters'in args:raise ValueError('capability fields require the fixed internal transport')
  if action=='status':return {'available':True,'executionUid':os.geteuid(),'noNewPrivileges':nnpriv(),'role':'human-operator-only','sudo':'OS policy; authentication is entered directly into the PTY','persistentTranscript':False,'maximumSessions':4,'shells':['bash','zsh'],'privilegeCategory':'operator-user'}
  if action=='list':
   with self.db()as db:rows=db.execute('SELECT metadata FROM sessions WHERE owner=? ORDER BY rowid DESC LIMIT 40',(key,)).fetchall()
   return {'sessions':[json.loads(r[0])for r in rows],'executionUid':os.geteuid(),'persistentTranscript':False}
  if action=='create':return self.create(key,args)
  body=self.metadata(key,args.get('sessionId'));sid=body['id']
  with self.lock:
   active=self.active.get(sid);buffer,start=self.buffers.get(sid,(b'',0))
   hidden=False
   if active:
    try:
     flags=termios.tcgetattr(active[1])[3];hidden=bool(flags&termios.ICANON)and not bool(flags&termios.ECHO)
    except termios.error:pass
   body['inputHidden']=hidden;body['bytes']=start+len(buffer)
   if action=='read':
    body['processes']=session_processes(body['process']['pid'])if active else[]
    try:body['foregroundProcessGroup']=os.tcgetpgrp(active[1])if active else None
    except OSError:body['foregroundProcessGroup']=None
    offset=args.get('offset',0)
    if type(offset)is not int or offset<0:raise ValueError('invalid offset')
    relative=max(0,offset-start);raw=buffer[relative:]
    return {'session':body,'output':raw.decode(errors='replace'),'outputBase64':base64.b64encode(raw).decode(),'startOffset':start,'offset':start+len(buffer),'gap':offset<start,'transcriptUnavailable':sid not in self.buffers,'transcriptLostAfterServiceRestart':sid not in self.buffers and body['createdAt']<self.started,'ptyStreamsMerged':True,'persistentTranscript':False}
   if action=='cancel':
    if active:active[2].set()
    return {'cancellationRequested':bool(active),'sessionId':sid}
   if not active or body['status']!='running':raise ValueError('session ended; no input replay')
   if action=='resize':self.resize(active[1],args.get('cols'),args.get('rows'));return {'resized':True}
   if action=='input':
    data=args.get('data');nonce=args.get('nonce')
    if not isinstance(data,str)or not 1<=len(data.encode())<=4096 or not isinstance(nonce,str)or not re.fullmatch('[A-Za-z0-9_-]{8,100}',nonce):raise ValueError('bounded input and unique nonce required')
    # Nonces only, in memory. Passwords and their hashes are never logged/stored.
    seen=self.claims[sid]
    if nonce in seen:return {'accepted':False,'duplicateSuppressed':True,'inputHidden':hidden}
    seen.append(nonce);os.write(active[1],data.encode());return {'accepted':True,'inputHidden':hidden}
  raise ValueError('unsupported operator action')
 def create(self,key,args):
  if args.get('consent')is not True or nnpriv()!=0:raise ValueError('explicit native-shell consent and separate unrestricted OS-user service required')
  ttl=args.get('timeoutSeconds',3600);shell=args.get('shell','bash')
  if type(ttl)is not int or not 5<=ttl<=28800 or shell not in ['bash','zsh']:raise ValueError('invalid shell/lifetime')
  executable=Path('/usr/bin')/shell;s=executable.resolve(strict=True).stat()
  if s.st_uid!=0 or s.st_mode&0o022:raise ValueError('protected system shell required')
  cwd=args.get('cwd',str(Path.home()))
  if not isinstance(cwd,str)or not cwd.startswith('/')or len(cwd)>1024 or '\x00'in cwd or not Path(cwd).is_dir()or not os.access(cwd,os.X_OK):raise ValueError('accessible absolute initial directory required')
  with self.lock:
   if len(self.active)>=4:raise ValueError('native terminal session budget reached')
   for old in list(self.buffers):
    if len(self.buffers)<32:break
    if old not in self.active:self.buffers.pop(old,None)
   sid=uuid.uuid4().hex;master,slave=pty.openpty();self.resize(master,args.get('cols',100),args.get('rows',28))
   env={'PATH':'/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin','HOME':str(Path.home()),'USER':os.environ.get('USER','hex'),'LOGNAME':os.environ.get('USER','hex'),'TERM':'xterm-256color','LANG':'C.UTF-8','HISTFILE':'/dev/null','SAVEHIST':'0','PS1':'hex-host> '}
   try:p=subprocess.Popen(['/usr/bin/python3',str(Path(__file__).with_name('native_operator_child.py')),shell,cwd],stdin=slave,stdout=slave,stderr=slave,start_new_session=True,close_fds=True,env=env)
   finally:os.close(slave)
   body={'id':sid,'ownerId':args['identity']['ownerId'],'runId':args['identity']['runId'],'role':'human-operator','privilegeCategory':'operator-user','executionUid':os.geteuid(),'cwd':str(Path(cwd).resolve()),'shell':str(executable),'process':process(p.pid),'status':'running','createdAt':time.time(),'expiresAt':time.time()+ttl,'exitCode':None,'terminationReason':None,'bytes':0,'inputHidden':False,'persistentTranscript':False}
   with self.db()as db:db.execute('INSERT INTO sessions VALUES(?,?,?)',(sid,key,json.dumps(body)))
   stop=threading.Event();self.active[sid]=(p,master,stop);self.buffers[sid]=(b'',0);self.claims[sid]=collections.deque(maxlen=4096);threading.Thread(target=self.pump,args=(sid,body,p,master,stop),daemon=True).start();return body
 @staticmethod
 def resize(fd,cols,rows):
  if type(cols)is not int or type(rows)is not int or not 20<=cols<=300 or not 5<=rows<=100:raise ValueError('invalid terminal dimensions')
  fcntl.ioctl(fd,termios.TIOCSWINSZ,struct.pack('HHHH',rows,cols,0,0))
 def pump(self,sid,body,p,master,stop):
  reason='process_exit'
  try:
   while True:
    if stop.is_set()or time.time()>body['expiresAt']:
     reason='cancelled'if stop.is_set()else'timeout'
     if p.poll()is None:os.kill(p.pid,signal.SIGTERM)
    if select.select([master],[],[],.05)[0]:
     try:chunk=os.read(master,8192)
     except OSError:chunk=b''
     if chunk:
      with self.lock:
       raw,start=self.buffers[sid];raw+=chunk
       if len(raw)>MAX_BUFFER:start+=len(raw)-MAX_BUFFER;raw=raw[-MAX_BUFFER:]
       self.buffers[sid]=(raw,start);body['bytes']+=len(chunk)
    if p.poll()is not None:break
   # Drain final bytes without putting a transcript on disk.
   while select.select([master],[],[],0)[0]:
    try:chunk=os.read(master,8192)
    except OSError:break
    if not chunk:break
    with self.lock:
     raw,start=self.buffers[sid];raw+=chunk;drop=max(0,len(raw)-MAX_BUFFER);self.buffers[sid]=(raw[drop:],start+drop);body['bytes']+=len(chunk)
   body.update(status='needs_review'if p.returncode==125 else'complete'if reason=='process_exit'and p.returncode==0 else'failed'if reason=='process_exit'else reason,exitCode=p.returncode,terminationReason=reason,finishedAt=time.time(),inputHidden=False);self.update(body)
  finally:
   os.close(master)
   with self.lock:self.active.pop(sid,None);self.claims.pop(sid,None)

class Handler(BaseHTTPRequestHandler):
 def log_message(self,*_):pass
 def do_POST(self):
  try:
   _,uid,_=struct.unpack('3i',self.connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
   if uid!=self.server.operator_uid or not hmac.compare_digest(self.headers.get('Authorization',''),'Bearer '+self.server.token):self.send_error(403);return
   n=int(self.headers.get('Content-Length','0'))
   if self.path!='/operator/session'or self.headers.get('Transfer-Encoding')or self.headers.get('Content-Type')!='application/json'or not 0<n<=16384:raise ValueError('request denied')
   self.connection.settimeout(10);value=json.loads(self.rfile.read(n));result=self.server.manager.call(value);raw=json.dumps(result).encode();self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
  except (OSError,ValueError,TypeError,KeyError):self.send_error(400,'operator request denied')

def main():
 p=argparse.ArgumentParser();p.add_argument('--config',required=True);args=p.parse_args();cfg=json.loads(private(args.config).read_text());assert cfg['operatorUid']==os.geteuid()!=0
 token=private(cfg['tokenFile']).read_text().strip();path=Path(cfg['socket']);path.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
 if path.exists():
  with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)as probe:
   try:probe.connect(str(path));raise ValueError('native operator listener already exists')
   except ConnectionRefusedError:pass
  s=path.lstat()
  if not stat.S_ISSOCK(s.st_mode)or s.st_uid!=os.geteuid():raise ValueError('untrusted stale operator socket')
  path.unlink()
 os.umask(0o077);server=ThreadingUnixStreamServer(str(path),Handler);server.daemon_threads=True;server.operator_uid=cfg['operatorUid'];server.token=token;server.manager=Manager(cfg['stateDir'],cfg['allowedIdentities']);os.chmod(path,0o600);server.serve_forever()
if __name__=='__main__':main()
