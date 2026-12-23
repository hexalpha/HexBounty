"""Owned-loopback boolean-only SQLmap; exact-path mediator, request ledger and cap."""
import hashlib,http.client,json,os,sqlite3,subprocess,sys,tempfile,threading,time,urllib.parse
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
import execution,scope as policy
class Mediator(ThreadingHTTPServer):
 daemon_threads=True
 def __init__(self,scope,port,path,param,revalidate):
  super().__init__(('127.0.0.1',0),Handler);self.scope=scope;self.port=port;self.path=path;self.param=param;self.lock=threading.Lock();self.receipts=[];self.maximum=60;self.last=0;self.revalidate=revalidate
class Handler(BaseHTTPRequestHandler):
 def log_message(self,*_):pass
 def do_GET(self):
  s=self.server
  try:
   policy.validate(s.scope);s.revalidate();u=urllib.parse.urlsplit(self.path)
   if u.scheme!='http'or u.hostname!='127.0.0.1'or u.port!=s.port or u.path!=s.path or u.username or u.fragment:raise ValueError('out of scope')
   q=urllib.parse.parse_qsl(u.query,keep_blank_values=True)
   if len(q)!=1 or q[0][0]!=s.param or len(q[0][1])>1500:raise ValueError('only selected parameter allowed')
   with s.lock:
    if len(s.receipts)>=s.maximum:raise ValueError('request limit')
    time.sleep(max(0,.15-(time.monotonic()-s.last)));s.last=time.monotonic();entry={'sequence':len(s.receipts)+1,'requestSha256':hashlib.sha256(self.path.encode()).hexdigest(),'path':u.path,'parameter':s.param};s.receipts.append(entry)
   c=http.client.HTTPConnection('127.0.0.1',s.port,timeout=2)
   try:c.request('GET',u.path+'?'+u.query,headers={'User-Agent':'HexBounty-owned-SQLmap-validation'});r=c.getresponse();raw=r.read(65537)
   finally:c.close()
   if len(raw)>65536 or r.status in [301,302,303,307,308]:raise ValueError('redirect/response refused')
   entry.update(status=r.status,responseSha256=hashlib.sha256(raw).hexdigest());self.send_response(r.status);self.send_header('Content-Type','text/html');self.send_header('Content-Length',str(len(raw)));self.end_headers();self.wfile.write(raw)
  except (OSError,ValueError):self.send_error(403,'scope or request budget denied')
 do_POST=lambda self:self.send_error(403)
 def do_CONNECT(self):self.send_error(403)
def execute(scope,port,path,param,revalidate=lambda:None):
 if scope['platform']!='LOCAL_LAB'or scope['targetIp']!='127.0.0.1'or 'lab_sqlmap'not in scope['methods']or port not in scope['ports']or path not in scope['paths']or not __import__('re').fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,29}',param):raise ValueError('explicit owned local SQLmap scope required')
 server=Mediator(scope,port,path,param,revalidate);thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
 try:
  with tempfile.TemporaryDirectory(prefix='hex-sqlmap-')as folder:
   url=f'http://127.0.0.1:{port}{path}?{param}=1';proxy='http://127.0.0.1:'+str(server.server_port)
   args=['/usr/bin/python3',str(Path(__file__).with_name('sqlmap_guard.py')),str(server.server_port),folder,'--',url,param]
   result=execution.run(args,threading.Event(),timeout=24,output_limit=32768)
   # SQLmap's text is an observation; it cannot establish an independently confirmed finding.
   return {'tool':'sqlmap','technique':'boolean-only','requestLimit':60,'physicalRequests':len(server.receipts),'requests':server.receipts,'result':result,'vulnerabilityAsserted':False,'verification':'analyst_required','dataExtractionEnabled':False,'networkGuard':'exact local mediator; no redirects/other methods'}
 finally:server.shutdown();server.server_close();thread.join(timeout=2)
def main():
 if len(sys.argv)!=6:raise ValueError('fixed SQLmap runner arguments required')
 with sqlite3.connect(sys.argv[1])as db:r=db.execute('SELECT body FROM scopes WHERE id=?',(sys.argv[2],)).fetchone()
 if not r:raise ValueError('scope missing')
 def revalidate():
  with sqlite3.connect(sys.argv[1])as db:
   binding=db.execute('SELECT s.body,s.key FROM scopes s JOIN bindings b ON s.id=b.scope_id WHERE s.id=?',(sys.argv[2],)).fetchone()
   if not binding:raise ValueError('scope revoked/replaced')
   authority=db.execute('SELECT body FROM automation WHERE key=?',(binding[1],)).fetchone()
   if authority and json.loads(authority[0]).get('status')in ['cancelled','failed']:raise ValueError('assessment cancelled')
   policy.validate(json.loads(binding[0]))
 print(json.dumps(execute(json.loads(r[0]),int(sys.argv[3]),sys.argv[4],sys.argv[5],revalidate)))
if __name__=='__main__':main()
