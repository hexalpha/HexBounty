#!/usr/bin/python3
"""One reviewed capability: one ICMP echo on host loopback.

No shell, arbitrary executable, payload, packet capture, destination, OS mutation,
credential read, setuid helper, or root process. Socket activation + SO_PEERCRED;
operator approval is separate from model-facing execution. State claims are durable.
"""
import argparse,contextlib,hashlib,json,os,re,select,socket,sqlite3,stat,struct,threading,time,uuid
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from socketserver import ThreadingUnixStreamServer
CAPABILITY='loopback-icmp-v1'

def kernel_identity():
 fields=dict(line.split(':',1)for line in Path('/proc/self/status').read_text().splitlines()if':'in line)
 return {'executionUid':os.geteuid(),'effectiveCapabilities':fields['CapEff'].strip(),'noNewPrivileges':int(fields['NoNewPrivs']),'capNetRaw':bool(int(fields['CapEff'],16)&(1<<13))}

def checksum(raw):
 if len(raw)%2:raw+=b'\0'
 total=sum(struct.unpack('!'+str(len(raw)//2)+'H',raw));total=(total&0xffff)+(total>>16);total=(total&0xffff)+(total>>16);return(~total)&0xffff

def raw_probe(stop):
 who=kernel_identity()
 if who['executionUid']==0 or int(who['effectiveCapabilities'],16)!=(1<<13)or who['noNewPrivileges']!=1:raise PermissionError('non-root CAP_NET_RAW service required')
 started=time.time();tag=b'HEXB_LOOPBACK_V1:'+os.urandom(16);identifier=int.from_bytes(os.urandom(2),'big');header=struct.pack('!BBHHH',8,0,0,identifier,1);packet=struct.pack('!BBHHH',8,0,checksum(header+tag),identifier,1)+tag
 with socket.socket(socket.AF_INET,socket.SOCK_RAW,socket.IPPROTO_ICMP)as stream:
  stream.setsockopt(socket.SOL_SOCKET,socket.SO_BINDTODEVICE,b'lo\0');stream.setblocking(False)
  if stop.is_set():return {'status':'cancelled','packetsSent':0,'packetsReceived':0,**who}
  stream.sendto(packet,('127.0.0.1',0));until=time.monotonic()+2
  while time.monotonic()<until:
   if stop.is_set():return {'status':'cancelled','packetsSent':1,'packetsReceived':0,**who}
   if not select.select([stream],[],[],.025)[0]:continue
   raw,peer=stream.recvfrom(2048)
   if peer[0]!='127.0.0.1'or len(raw)<28:continue
   offset=(raw[0]&15)*4
   if len(raw)<offset+8:continue
   kind,code,_,got_id,sequence=struct.unpack('!BBHHH',raw[offset:offset+8])
   if(kind,code,got_id,sequence)==(0,0,identifier,1)and raw[offset+8:]==tag and checksum(raw[offset:])==0:
    return {'status':'complete','packetsSent':1,'packetsReceived':1,'replySha256':hashlib.sha256(raw).hexdigest(),'durationMs':round((time.time()-started)*1000),**who}
 return {'status':'timeout','packetsSent':1,'packetsReceived':0,**who}

class Broker:
 def __init__(self,state,policy,executor=raw_probe):
  if os.geteuid()==0:raise ValueError('broker must run as a separate non-root capability service')
  self.root=Path(state);self.root.mkdir(mode=0o700,parents=True,exist_ok=True);self.policy=policy;self.executor=executor;self.lock=threading.RLock();self.active={};self.slots=threading.BoundedSemaphore(1)
  with self.db()as db:
   db.execute('CREATE TABLE IF NOT EXISTS operations(id TEXT PRIMARY KEY,owner TEXT,body TEXT,status TEXT,result TEXT)');db.execute('CREATE TABLE IF NOT EXISTS audit(sequence INTEGER PRIMARY KEY,at REAL,operation TEXT,action TEXT,peer_uid INTEGER)')
   db.execute("UPDATE operations SET status='needs_review' WHERE status='running'")
 @contextlib.contextmanager
 def db(self):
  db=sqlite3.connect(self.root/'ledger.sqlite',timeout=5)
  try:
   with db:yield db
  finally:db.close()
 def identity(self,value,peer):
  if peer!=self.policy['operatorUid']:raise PermissionError('OS peer denied')
  if not isinstance(value,dict)or set(value)!={'tenant','ownerId','runId'}or type(value['ownerId'])is not int or not all(isinstance(value[k],str)and re.fullmatch('[A-Za-z0-9_-]{1,100}',value[k])for k in ['tenant','runId']):raise ValueError('invalid application identity')
  if not any(v['tenant']==value['tenant']and v['ownerId']==value['ownerId']for v in self.policy['allowedIdentities']):raise PermissionError('unmapped operator identity')
  return hashlib.sha256(json.dumps(value,sort_keys=True).encode()).hexdigest()
 def audit(self,db,oid,action,peer):db.execute('INSERT INTO audit(at,operation,action,peer_uid)VALUES(?,?,?,?)',(time.time(),oid,action,peer))
 def call(self,request,peer):
  if not isinstance(request,dict)or set(request)-{'identity','action','capability','targetIp','interface','operationId','fingerprint','confirmation'}:raise ValueError('unsupported privileged fields')
  owner=self.identity(request.get('identity'),peer);action=request.get('action')
  schemas={'status':{'identity','action'},'propose':{'identity','action','capability','targetIp','interface'},'approve':{'identity','action','operationId','fingerprint','confirmation'},'result':{'identity','action','operationId'},'cancel':{'identity','action','operationId'},'execute':{'identity','action','operationId'}}
  if action not in schemas or set(request)!=schemas[action]:raise ValueError('typed privileged request schema denied')
  if action=='status':return {'installed':True,'available':kernel_identity()['capNetRaw']and CAPABILITY in self.policy.get('capabilities',[]),'privilegeCategory':'approved-capability-broker','capabilities':[{'id':CAPABILITY,'targetIp':'127.0.0.1','interface':'lo','packets':1,'timeoutSeconds':2,'approvalTTLSeconds':60,'requiresSeparateOperatorApproval':True}],'process':kernel_identity(),'genericRootExecution':False}
  if action not in ['result','cancel']and CAPABILITY not in self.policy.get('capabilities',[]):raise PermissionError('capability disabled by administrator')
  if action=='propose':
   if set(request)!={'identity','action','capability','targetIp','interface'}or request['capability']!=CAPABILITY or request['targetIp']!='127.0.0.1'or request['interface']!='lo':raise ValueError('only the reviewed single-packet loopback diagnostic is supported')
   oid=uuid.uuid4().hex;body={'id':oid,'identity':request['identity'],'capability':CAPABILITY,'targetIp':'127.0.0.1','interface':'lo','packets':1,'timeoutSeconds':2,'privilegeCategory':'approved-capability-broker','executable':'/usr/bin/python3','implementation':'/opt/hexbounty-privileged/broker.py','createdAt':time.time(),'expiresAt':time.time()+60,'expiresMonotonic':time.monotonic()+60,'bootId':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),'operatorUid':peer};body['fingerprint']=hashlib.sha256(json.dumps(body,sort_keys=True).encode()).hexdigest()
   with self.db()as db:
    recent=db.execute("SELECT count(*) FROM audit WHERE at>? AND action='proposed'",(time.time()-60,)).fetchone()
    if recent[0]>=12:raise ValueError('privileged proposal rate limit')
    db.execute('INSERT INTO operations VALUES(?,?,?,?,NULL)',(oid,owner,json.dumps(body),'proposed'));self.audit(db,oid,'proposed',peer)
   return {**body,'status':'proposed'}
  oid=request.get('operationId')
  if not isinstance(oid,str)or not re.fullmatch('[a-f0-9]{32}',oid):raise ValueError('invalid privileged operation ID')
  with self.db()as db:
   row=db.execute('SELECT body,status,result FROM operations WHERE id=? AND owner=?',(oid,owner)).fetchone()
  if not row:raise PermissionError('privileged operation not owned')
  body=json.loads(row[0]);status=row[1]
  if action=='result':return {**body,'status':status,'result':json.loads(row[2])if row[2]else None}
  if action=='cancel':
   with self.lock:
    if oid in self.active:self.active[oid].set()
    with self.db()as db:db.execute("UPDATE operations SET status='revoked' WHERE id=? AND owner=? AND status IN ('proposed','approved')",(oid,owner));self.audit(db,oid,'cancel_requested',peer)
   return {'operationId':oid,'cancellationRequested':True}
  if action=='execute'and status in ['complete','failed','cancelled','timeout','needs_review']:
   return {**body,'status':status,'result':json.loads(row[2])if row[2]else None,'replayed':True}
  if body['bootId']!=Path('/proc/sys/kernel/random/boot_id').read_text().strip()or body['expiresMonotonic']<time.monotonic():raise PermissionError('privileged approval expired')
  if action=='approve':
   if set(request)!={'identity','action','operationId','fingerprint','confirmation'}or request['fingerprint']!=body['fingerprint']or request['confirmation']!='approve-loopback-icmp-v1':raise PermissionError('exact separate operator approval required')
   with self.db()as db:
    changed=db.execute("UPDATE operations SET status='approved' WHERE id=? AND owner=? AND status='proposed'",(oid,owner)).rowcount
    if changed!=1:raise PermissionError('approval is not pending')
    self.audit(db,oid,'approved',peer)
   return {**body,'status':'approved'}
  if action!='execute'or set(request)!={'identity','action','operationId'}:raise ValueError('unsupported privileged action')
  if status in ['complete','failed','cancelled','timeout','needs_review']:
   return {**body,'status':status,'result':json.loads(row[2])if row[2]else None,'replayed':True}
  if not self.slots.acquire(False):raise ValueError('privileged execution slot unavailable')
  stop=threading.Event()
  try:
   with self.lock:
    with self.db()as db:
     if body['expiresMonotonic']<time.monotonic():raise PermissionError('privileged approval expired before dispatch')
     changed=db.execute("UPDATE operations SET status='running' WHERE id=? AND owner=? AND status='approved'",(oid,owner)).rowcount
     if changed!=1:raise PermissionError('a live single-use operator approval is required')
     self.audit(db,oid,'started',peer)
    self.active[oid]=stop
   started=time.time()
   try:result=self.executor(stop)
   except (OSError,ValueError)as exc:result={'status':'failed','failureClass':type(exc).__name__,'diagnostic':'Capability unavailable or fixed loopback diagnostic denied','packetsSent':0,'packetsReceived':0,**kernel_identity()}
   result.update(operationId=oid,identity=body['identity'],capability=CAPABILITY,privilegeCategory='approved-capability-broker',targetIp='127.0.0.1',interface='lo',approvedFingerprint=body['fingerprint'],operatorUid=peer,startedAt=started,finishedAt=time.time(),toolVersion='HexBounty single-packet loopback diagnostic v1',exitCode=0 if result['status']=='complete'else 1)
   result['evidenceChecksum']=hashlib.sha256(json.dumps(result,sort_keys=True,separators=(',',':')).encode()).hexdigest()
   with self.db()as db:db.execute('UPDATE operations SET status=?,result=? WHERE id=?',(result['status'],json.dumps(result),oid));self.audit(db,oid,'finished',peer)
   return {**body,'status':result['status'],'result':result}
  finally:
   with self.lock:self.active.pop(oid,None)
   self.slots.release()

class Handler(BaseHTTPRequestHandler):
 def log_message(self,*_):pass
 def do_POST(self):
  try:
   _,uid,_=struct.unpack('3i',self.connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12));n=int(self.headers.get('Content-Length','0'))
   if self.path!='/capability'or self.headers.get('Transfer-Encoding')or self.headers.get('Content-Type')!='application/json'or not 0<n<=8192:raise ValueError('invalid privileged request')
   self.connection.settimeout(5);result=self.server.broker.call(json.loads(self.rfile.read(n)),uid);raw=json.dumps(result).encode();self.send_response(200);self.send_header('Content-Type','application/json');self.send_header('Cache-Control','no-store');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
  except PermissionError:self.send_error(403,'privileged operation denied')
  except (OSError,ValueError,TypeError,KeyError):self.send_error(400,'privileged request denied')

def main():
 p=argparse.ArgumentParser();p.add_argument('--policy',required=True);p.add_argument('--state',required=True);args=p.parse_args()
 if os.geteuid()==0 or os.environ.get('LISTEN_PID')!=str(os.getpid())or os.environ.get('LISTEN_FDS')!='1':raise ValueError('non-root systemd socket activation required')
 policy=json.loads(Path(args.policy).read_text());server=ThreadingUnixStreamServer('/run/hexbounty-privileged/broker.sock',Handler,bind_and_activate=False);server.socket.close();server.socket=socket.socket(fileno=3);server.server_address='/run/hexbounty-privileged/broker.sock';server.daemon_threads=True;server.broker=Broker(args.state,policy);server.serve_forever()
if __name__=='__main__':main()
