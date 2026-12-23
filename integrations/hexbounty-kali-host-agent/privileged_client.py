"""Fixed protected socket; model-facing callers may execute an approved ID only."""
import http.client,json,os,socket,stat,struct,time
from pathlib import Path
SOCKET=Path('/run/hexbounty-privileged/broker.sock')
def request(identity,action,**fields):
 # A single-user systemd namespace cannot authenticate host root ownership:
 # unmapped owners all appear as overflow UID 65534. Use the already private,
 # authenticated OS-user service to perform these exact checks on the host.
 mappings=[tuple(map(int,line.split()))for line in Path('/proc/self/uid_map').read_text().splitlines()]
 if not any(inside==0 and outside==0 and count>0 for inside,outside,count in mappings):
  import native_operator_client
  result=native_operator_client.call({'identity':identity,'action':'capability-transport','operation':action,'parameters':fields})
  result['namespaceTransport']='authenticated host-namespace relay; no overflow-UID trust'
  return result
 if not SOCKET.exists():
  if action=='status':return {'installed':False,'available':False,'capabilities':[],'genericRootExecution':False,'diagnostic':'Administrator installation of the reviewed capability broker is required'}
  raise ValueError('reviewed privileged capability broker is not installed')
 for directory in [SOCKET.parent,Path('/run')]:
  s=directory.lstat()
  if not stat.S_ISDIR(s.st_mode)or s.st_uid!=0 or s.st_mode&0o022:raise ValueError('privileged socket parent is not protected')
 s=SOCKET.lstat()
 if not stat.S_ISSOCK(s.st_mode)or s.st_uid!=os.geteuid()or stat.S_IMODE(s.st_mode)!=0o600:raise ValueError('privileged socket permission mismatch')
 stream=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);stream.settimeout(5);stream.connect(str(SOCKET));pid,uid,_=struct.unpack('3i',stream.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
 # systemd owns the activated listening socket; its creator credentials remain
 # PID 1 / UID 0 even though the request handler runs as a DynamicUser.
 if uid!=0 or pid!=1:stream.close();raise ValueError('privileged socket activator identity mismatch')
 c=http.client.HTTPConnection('localhost',timeout=5);c.sock=stream
 try:
  c.request('POST','/capability',json.dumps({'identity':identity,'action':action,**fields}),{'Content-Type':'application/json'});r=c.getresponse();raw=r.read(65537)
  if r.status!=200 or len(raw)>65536:raise ValueError('privileged operation denied or unavailable')
  result=json.loads(raw);result['socketActivator']={'pid':pid,'uid':uid,'handlerRunsAsRoot':False};return result
 finally:c.close()

def ready(identity,oid):
 try:
  result=request(identity,'result',operationId=oid)
  return result['status']=='approved'and result['expiresMonotonic']>time.monotonic()
 except (OSError,ValueError,KeyError):return False

def operator(registry,args):
 identity=args['identity'];action=args.get('operation');parameters=args.get('parameters',{})
 if not isinstance(parameters,dict):raise ValueError('structured privileged parameters required')
 schemas={'status':set(),'propose':set(),'approve':{'operationId','fingerprint','confirmation'},'execute':{'operationId'},'result':{'operationId'},'cancel':{'operationId'}}
 if action not in schemas or set(parameters)!=schemas[action]:raise ValueError('operator capability control fields invalid')
 if action in ['propose','approve','execute']:
  import lab
  if registry is None:raise ValueError('scoped lab engine is required')
  key=lab.identity(identity)
  with registry.db()as db:scope=registry._scope(db,key)
  if scope.get('platform')!='LOCAL_LAB'or scope['targetIp']!='127.0.0.1'or'lab_privileged'not in scope.get('methods',[]):raise ValueError('this reviewed capability requires the preauthorized owned loopback method')
 if action=='propose':return request(identity,'propose',capability='loopback-icmp-v1',targetIp='127.0.0.1',interface='lo')
 result=request(identity,action,**parameters)
 if action=='approve':
  import lab
  if result.get('status')!='approved'or result.get('identity')!=identity:raise ValueError('privileged approval identity mismatch')
  key=lab.identity(identity)
  with registry.db()as db:
   scope=registry._scope(db,key)
   if'lab_privileged'not in scope.get('methods',[])or scope['targetIp']!='127.0.0.1':raise ValueError('scope changed before capability binding')
   scope.pop('scopeId',None);scope['privilegedIdentity']=identity;scope['toolDefaults']={**scope.get('toolDefaults',{}),'lab_privileged':{'approvalId':result['id']}}
   db.execute('UPDATE scopes SET body=? WHERE id=(SELECT scope_id FROM bindings WHERE key=?)',(json.dumps(scope),key))
 return result
