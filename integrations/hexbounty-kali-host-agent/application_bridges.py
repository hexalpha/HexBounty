"""Read-only official application interfaces. Fixed private operator configuration."""
import hashlib,http.client,ipaddress,json,os,ssl,urllib.parse
from pathlib import Path
import execution
CONFIG=Path.home()/'.config/hexbounty/kali-host-agent/applications.json'
class Bridges:
 def __init__(self,path=CONFIG):self.path=Path(path)
 def config(self,name):
  if not self.path.exists():raise ValueError('application is not configured')
  s=self.path.stat()
  if self.path.is_symlink()or s.st_uid!=os.geteuid()or s.st_mode&0o077:raise ValueError('application configuration must be private')
  cfg=json.loads(self.path.read_text()).get(name)
  if not cfg:raise ValueError('application is not configured')
  parsed=urllib.parse.urlsplit(cfg['url'])
  if parsed.scheme not in ['http','https']or parsed.hostname!='127.0.0.1'or parsed.username or parsed.query or parsed.fragment or parsed.path not in ['','/']:raise ValueError('application must use exact loopback origin')
  return cfg,parsed
 def request(self,name,path,body=None,headers=None):
  cfg,u=self.config(name);headers=dict(headers or{})
  if name=='burp':headers['Authorization']='Bearer '+cfg['token']
  if name=='zap':headers['X-ZAP-API-Key']=cfg['token']
  context=ssl.create_default_context(cafile=cfg.get('caFile'))if u.scheme=='https'else None
  c=http.client.HTTPSConnection(u.hostname,u.port,timeout=15,context=context)if context else http.client.HTTPConnection(u.hostname,u.port,timeout=15)
  try:c.request('POST'if body is not None else'GET',path,body=body,headers=headers);r=c.getresponse();raw=r.read(524289)
  finally:c.close()
  if r.status!=200 or len(raw)>524288:raise ValueError('application response rejected')
  return raw
 def call(self,name,action,params=None):
  params=params or{}
  if name=='metasploit':
   import msgpack
   allowed={'health':'core.version','jobs':'job.list','sessions':'session.list','workspaces':'db.workspaces','hosts':'db.hosts','services':'db.services','search':'module.search','info':'module.info','options':'module.options'}
   if action not in allowed:raise ValueError('module execution/payload/console methods disabled')
   cfg,_=self.config(name)
   def rpc(method,*args):
    reply=msgpack.unpackb(self.request(name,'/api/',msgpack.packb([method,*args],use_bin_type=True),{'Content-Type':'binary/message-pack'}),raw=False,strict_map_key=False)
    def normalize(v):
     if isinstance(v,bytes):return v.decode('utf-8',errors='replace')
     if isinstance(v,dict):return {normalize(k):normalize(x)for k,x in v.items()}
     if isinstance(v,list):return [normalize(x)for x in v]
     return v
    reply=normalize(reply)
    if isinstance(reply,dict) and reply.get('error'):raise ValueError('framework method unavailable or database disconnected')
    return reply
   auth=rpc('auth.login',cfg['username'],cfg['password']);token=auth['token']
   try:
    if action=='search':
     query=params.get('query','type:auxiliary name:http_version')
     if not isinstance(query,str)or len(query)>100:raise ValueError('invalid module query')
     result=rpc(allowed[action],token,query)
    elif action in ['info','options']:
     kind=params.get('type','auxiliary');module=params.get('module','scanner/http/http_version')
     if kind not in ['auxiliary','exploit','post']or not isinstance(module,str)or len(module)>150 or not __import__('re').fullmatch(r'[a-zA-Z0-9_/-]+',module):raise ValueError('invalid module name')
     result=rpc(allowed[action],token,kind,module)
    elif action in ['hosts','services']:result=rpc(allowed[action],token,{})
    else:result=rpc(allowed[action],token)
   finally:
    try:rpc('auth.logout',token)
    except (OSError,ValueError):pass
   # Do not expose active session tokens/credentials or raw session metadata to model.
   if action=='sessions':result={'sessionCount':len(result),'sessionTypes':[v.get('type')for v in result.values()if isinstance(v,dict)]}
  elif name=='zap':
   paths={'health':'/JSON/core/view/version/','sites':'/JSON/core/view/sites/','passive-status':'/JSON/pscan/view/recordsToScan/','spider-status':'/JSON/spider/view/status/','alerts':'/JSON/alert/view/alerts/'}
   if action not in paths or params:raise ValueError('read-only ZAP action required; active scanning disabled')
   # No arbitrary ZAP URL, sendRequest, active scan, script or session-control endpoint.
   result=json.loads(self.request(name,paths[action]))
   if action=='alerts':
    # Raw ZAP alerts may include credentials and unrelated sites. Import only through run scope filtering.
    result={'alertCount':len(result.get('alerts',[])),'importRequired':True}
  elif name=='burp':
   if action not in ['health','history']or params:raise ValueError('read-only Burp bridge action required')
   result=json.loads(self.request(name,'/status'if action=='health'else'/history'))
  else:raise ValueError('unsupported application bridge')
  raw=json.dumps(result,default=str);return {'application':name,'action':action,'interface':'API/RPC','result':json.loads(execution.redact(raw)),'evidenceSha256':hashlib.sha256(raw.encode()).hexdigest(),'vulnerabilityAsserted':False}
 def status(self):
  result=[]
  for name in ['metasploit','burp','zap']:
   try:result.append(self.call(name,'health'))
   except (ValueError,OSError,KeyError,ImportError):result.append({'application':name,'status':'not connected or unavailable','tested':False})
  return result
