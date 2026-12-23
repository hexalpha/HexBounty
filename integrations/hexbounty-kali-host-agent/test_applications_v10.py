import http.client,json,sqlite3,tempfile,threading,time,unittest
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
from pathlib import Path
from sqlmap_runner import execute,Mediator
class Fixture(BaseHTTPRequestHandler):
 def log_message(self,*_):pass
 def do_GET(self):
  from urllib.parse import urlsplit,parse_qs
  q=parse_qs(urlsplit(self.path).query).get('id',['1'])[0]
  # Owned in-memory read-only boolean fixture; no accounts or private records.
  db=sqlite3.connect(':memory:');db.execute('CREATE TABLE items(id INTEGER,name TEXT)');db.execute("INSERT INTO items VALUES(1,'owned-benign-row')")
  try:rows=db.execute('SELECT name FROM items WHERE id='+q).fetchall();body='OWNED RESULT '+str(rows)
  except sqlite3.Error:body='OWNED INPUT ERROR'
  finally:db.close()
  data=('<html><title>Owned SQL fixture</title><body>'+body+'</body></html>').encode();self.send_response(200);self.send_header('Content-Type','text/html');self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
class ApplicationTests(unittest.TestCase):
 def setUp(self):
  self.server=ThreadingHTTPServer(('127.0.0.1',0),Fixture);self.t=threading.Thread(target=self.server.serve_forever,daemon=True);self.t.start();self.port=self.server.server_port;self.scope={'platform':'LOCAL_LAB','targetIp':'127.0.0.1','ports':[self.port],'methods':['lab_sqlmap'],'paths':['/item'],'declaration':'Operator authorizes owned isolated SQL fixture only','providerRulesConfirmed':True,'startsAt':time.time()-1,'expiresAt':time.time()+90,'maxOperations':2,'targetDomain':'','vpnInterface':'lo'}
 def tearDown(self):self.server.shutdown();self.server.server_close();self.t.join(timeout=2)
 def test_actual_sqlmap_owned_boolean_only_and_bounded(self):
  r=execute(self.scope,self.port,'/item','id');self.assertGreater(r['physicalRequests'],0,r);self.assertLessEqual(r['physicalRequests'],60);self.assertFalse(r['vulnerabilityAsserted']);self.assertIn('sqlmap',r['result']['stdout'].lower());self.assertTrue(all(x.get('path')=='/item'for x in r['requests']));self.assertNotIn('--dump',str(r));Path('/tmp/hexb100-sqlmap-receipt.json').write_text(json.dumps(r,indent=2))
 def test_sqlmap_mediator_rejects_external_redirect_post_and_revoke(self):
  state={'revoked':False}
  def check():
   if state['revoked']:raise ValueError('revoked')
  s=Mediator(self.scope,self.port,'/item','id',check);t=threading.Thread(target=s.serve_forever,daemon=True);t.start()
  try:
   for url,method in [('http://192.0.2.1/item?id=1','GET'),(f'http://127.0.0.1:{self.port}/other?id=1','GET'),(f'http://127.0.0.1:{self.port}/item?id=1','POST')]:
    c=http.client.HTTPConnection('127.0.0.1',s.server_port,timeout=2);c.request(method,url);r=c.getresponse();self.assertEqual(r.status,403);r.read();c.close()
   state['revoked']=True;c=http.client.HTTPConnection('127.0.0.1',s.server_port,timeout=2);c.request('GET',f'http://127.0.0.1:{self.port}/item?id=1');self.assertEqual(c.getresponse().status,403);c.close();self.assertEqual(len(s.receipts),0)
  finally:s.shutdown();s.server_close();t.join(timeout=2)
if __name__=='__main__':unittest.main()
