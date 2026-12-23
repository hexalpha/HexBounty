"""Operator-only application diagnostics. No application lifecycle changes or target traffic."""
import hashlib,hmac,json,os,re,shutil,time
from pathlib import Path
from application_bridges import Bridges
_metadata_cache={}
def metadata(binary):
 cached=_metadata_cache.get(binary)
 if cached and time.monotonic()-cached[0]<60:return cached[1]
 import registry
 value=registry.details(binary);_metadata_cache[binary]=(time.monotonic(),value);return value
CATALOG={
 'burp':('Burp Suite','burpsuite',['Authenticated Montoya metadata','Manual Repeater in Burp']),
 'metasploit':('Metasploit','msfconsole',['Read-only RPC framework and module metadata']),
 'zap':('OWASP ZAP','zaproxy',['Read-only API status and passive metadata']),
 'sqlmap':('SQLmap','sqlmap',['Reviewed version profile','Owned-fixture boolean adapter']),
 'cli':('Kali CLI','id',['Ten reviewed metadata profiles','Dedicated UID 996 worker']),
 'browser':('Playwright browser','chromium',['Scoped browser adapter','Persisted frames and HAR'])}
def snapshot():
 bridge=Bridges();entries=[]
 for name,(label,binary,features)in CATALOG.items():
  path=shutil.which(binary);configured=False
  info=metadata(binary)
  if name in ['burp','metasploit','zap']:
   try:bridge.config(name);configured=True
   except (ValueError,OSError,KeyError):pass
  entries.append({'id':name,'name':label,'installed':bool(path),'path':path,'version':info.get('version'),'configured':configured,'connection':'not tested','capabilities':features,'restartSupported':False,'diagnostic':'Test connection for a fresh receipt.'if configured or name in ['cli','sqlmap']else'Operator configuration or scoped workflow required.'})
 return entries
def test(name):
 if name in ['burp','metasploit','zap']:return Bridges().call(name,'health')
 if name in ['cli','sqlmap']:
  import cli_bridge,uuid
  return cli_bridge.execute('identity'if name=='cli'else'sqlmap-version','control-'+uuid.uuid4().hex)
 raise ValueError('browser requires its existing scoped run workflow; no unscoped browser launch')
def call(manager,key,args):
 action=args.get('operation','status')
 with manager.db()as db:db.execute('CREATE TABLE IF NOT EXISTS application_checks(owner TEXT,body TEXT)')
 if action=='receipt':
  digest=args.get('parameters',{}).get('sha256','')
  if not isinstance(digest,str)or not re.fullmatch('[a-f0-9]{64}',digest):raise ValueError('invalid receipt reference')
  with manager.db()as db:rows=db.execute('SELECT body FROM application_checks WHERE owner=?',(key,)).fetchall()
  for row in rows:
   receipt=json.loads(row[0])
   if receipt.get('sha256')!=digest:continue
   payload={k:v for k,v in receipt.items()if k!='sha256'}
   actual=hashlib.sha256(json.dumps(payload,sort_keys=True).encode()).hexdigest()
   if not hmac.compare_digest(actual,digest):raise ValueError('receipt integrity failed')
   return receipt
  raise ValueError('receipt not found for this owner and run')
 if action=='status':
  with manager.db()as db:history=[json.loads(r[0])for r in db.execute('SELECT body FROM application_checks WHERE owner=? ORDER BY rowid DESC LIMIT 40',(key,))]
  return {'applications':snapshot(),'history':history,'host':{'effectiveUid':os.geteuid(),'transport':'operator-mcp'},'automaticRetry':False,'processControlEnabled':False}
 if action!='test'or args.get('application')not in CATALOG:raise ValueError('unsupported application control action')
 name=args['application'];receipt={'application':name,'testedAt':time.time(),'status':'failed'}
 try:
  result=test(name)
  if name in ['cli','sqlmap']:
   passed=result.get('status')=='complete' and type(result.get('exitCode'))is int and result['exitCode']==0
  else:
   passed=result.get('status')not in ['failed','blocked','timeout','error'] and result.get('exitCode',0)==0
  receipt.update(status='passed'if passed else'failed',result=result)
 except (ValueError,OSError,KeyError,ImportError):receipt['diagnostic']='Connection unavailable, authentication rejected or adapter not configured; inspect protected operator configuration.'
 receipt['sha256']=hashlib.sha256(json.dumps(receipt,sort_keys=True).encode()).hexdigest()
 with manager.db()as db:db.execute('INSERT INTO application_checks VALUES(?,?)',(key,json.dumps(receipt)))
 manager.audit({'action':'application.connection_test','identityHash':key,'application':name,'status':receipt['status'],'sha256':receipt['sha256']})
 return receipt
