import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import lab
import web_scope
from web_engine import Client,sanitize_import
from web_fixture import WebsiteFixture

class WebsiteTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.fixture=WebsiteFixture(self.temp.name);self.addCleanup(self.fixture.close);self.events=[];self.engine=lab.Registry(Path(self.temp.name)/'registry.sqlite',self.events.append);self.key=lab.identity({'tenant':'owned-web','runId':'website','ownerId':1});self.registered=self.engine.register(self.key,self.fixture.scope())
 def run_tool(self,tool):
  op=self.engine.propose(self.key,{'tool':tool});return self.engine.dispatch_authorized(self.key,{'operationId':op['id']})
 def test_url_scope_and_restricted_platforms(self):
  for value in ['file:///etc/passwd','https://u:p@example.com/','https://tryhackme.com/room/test','https://portswigger.net/web-security','http://127.0.0.1/a/%2e%2e/b','http://127.0.0.1//evil']:
   with self.subTest(value=value),self.assertRaises(ValueError):web_scope.normalize(value)
  with self.assertRaises(ValueError):web_scope.in_scope('http://outside.invalid/',self.registered['scope']['webConfig'])
 def test_exact_leaf_path_scope_does_not_authorize_prefix_siblings(self):
  scope=self.fixture.scope();scope['webConfig'].update(url=self.fixture.url+'owned-leaf',pathPrefixes=['/owned-leaf']);registered=self.engine.register(self.key,scope);config=registered['scope']['webConfig']
  self.assertEqual(web_scope.in_scope(self.fixture.url+'owned-leaf?view=1',config),self.fixture.url+'owned-leaf?view=1')
  before=len(self.fixture.server.requests)
  for url in [self.fixture.url+'owned-leaf-more',self.fixture.url+'owned-leaf/child',self.fixture.url+'other',self.fixture.url+'owned-leaf/%2e%2e/other','http://127.0.0.1:1/owned-leaf']:
   with self.subTest(url=url),self.assertRaises(ValueError):web_scope.in_scope(url,config)
  self.assertEqual(len(self.fixture.server.requests),before)
  result=self.run_tool('lab_web');self.assertEqual(result['status'],'complete');self.assertTrue(all(r['url']==self.fixture.url+'owned-leaf'for r in result['result']['web']['requests']))
 def test_root_path_is_exact_and_does_not_trigger_crawl_or_sidecars(self):
  scope=self.fixture.scope();scope['webConfig'].update(pathPrefixes=['/'],maxPages=8);registered=self.engine.register(self.key,scope);config=registered['scope']['webConfig']
  self.assertEqual(web_scope.in_scope(self.fixture.url,config),self.fixture.url)
  for path in ['robots.txt','sitemap.xml','secure/','app.js','api/openapi.json']:
   with self.subTest(path=path),self.assertRaises(ValueError):web_scope.in_scope(self.fixture.url+path,config)
  operation=self.run_tool('lab_web');self.assertEqual(operation['status'],'complete',operation)
  requests=operation['result']['web']['requests'];self.assertEqual([r['url']for r in requests],[self.fixture.url])
  self.assertEqual(self.fixture.server.requests,[{'path':'/','cookieSupplied':False}])
 def test_explicit_directory_path_authorizes_only_its_descendants(self):
  scope=self.fixture.scope();scope['webConfig'].update(url=self.fixture.url+'api/openapi.json',pathPrefixes=['/api/']);registered=self.engine.register(self.key,scope);config=registered['scope']['webConfig']
  self.assertEqual(web_scope.in_scope(self.fixture.url+'api/items',config),self.fixture.url+'api/items')
  for path in ['api','apix/items','robots.txt','secure/']:
   with self.subTest(path=path),self.assertRaises(ValueError):web_scope.in_scope(self.fixture.url+path,config)
 def test_real_crawl_indicators_and_prompt_injection_do_not_expand_scope(self):
  op=self.run_tool('lab_web');self.assertEqual(op['status'],'complete',op);self.assertTrue(lab.complete_evidence(op['result']));web=op['result']['web'];self.assertTrue(web['findings']);self.assertTrue(all(f['verificationStatus']=='POTENTIAL' for f in web['findings']));self.assertLessEqual(web['requestCount'],6);self.assertTrue(all(r['url'].startswith(self.fixture.url) for r in web['requests']));self.assertNotIn('private-fixture-cookie',json.dumps(web));self.assertTrue(self.engine.status(self.key)['web']['findings'])
 def test_secure_control_has_no_missing_header_cookie_or_csrf_indicator(self):
  scope=self.fixture.scope();scope['webConfig'].update(url=self.fixture.url+'secure/',pathPrefixes=['/secure/']);self.engine.register(self.key,scope);web=self.run_tool('lab_web')['result']['web'];self.assertEqual(web['findings'],[],web)
 def test_har_import_is_scoped_redacted_and_replayed(self):
  payload={'sessionHeaders':{'Cookie':'operator-private-session'},'har':{'log':{'entries':[{'request':{'url':self.fixture.url,'method':'GET','headers':[{'name':'Authorization','value':'never-persist-this'}],'cookies':[{'name':'secret','value':'never-persist-this'}]}}]}}}
  imported=self.engine.web_import(self.key,payload);self.assertEqual(imported['sanitizedRequests'],1);op=self.run_tool('lab_replay');self.assertEqual(op['status'],'complete',op);self.assertNotIn('operator-private-session',json.dumps(op));self.assertNotIn('never-persist-this',json.dumps(op));self.assertTrue(self.fixture.server.requests[-1]['cookieSupplied'])
  with self.assertRaises(ValueError):self.engine.web_import(self.key,payload)
 def test_replay_rejects_mutations_foreign_urls_and_query_credentials(self):
  for item in [{'method':'POST','url':self.fixture.url},{'method':'GET','url':'http://outside.invalid/'},{'method':'GET','url':self.fixture.url+'?access_token=private'}]:
   with self.subTest(item=item),self.assertRaises(ValueError):sanitize_import({'requests':[item]},self.registered['scope']['webConfig'])
 def test_real_browser_offline_screenshot_and_owner_boundary(self):
  op=self.run_tool('lab_browser');self.assertEqual(op['status'],'complete',op);web=op['result']['web'];self.assertTrue(web['artifacts']);artifact=web['artifacts'][0];body=self.engine.web_artifact(self.key,artifact['id']);self.assertEqual(body['sha256'],artifact['sha256'])
  with self.assertRaises(ValueError):self.engine.web_artifact('foreign-owner',artifact['id'])
  self.assertTrue(any(o['kind']=='web_browser' and o['data']['policy']['ipSocketsDenied'] for o in web['observations']))
 def test_review_requires_actual_controls_and_staged_transition(self):
  web=self.run_tool('lab_web')['result']['web'];finding=web['findings'][0];payload={'findingId':finding['id'],'status':'VERIFIED','note':'Operator checked the actual response evidence.','positiveEvidenceIds':[finding['evidence'][0]],'negativeEvidenceIds':[]}
  with self.assertRaises(ValueError):self.engine.web_review(self.key,payload)
  self.engine.web_review(self.key,{**payload,'status':'UNDER_REVIEW'});self.engine.web_review(self.key,payload);self.assertEqual(next(f for f in self.engine.status(self.key)['web']['findings'] if f['id']==finding['id'])['verificationStatus'],'VERIFIED')
 def test_shared_request_budget_and_expiry(self):
  scope=self.fixture.scope();scope['webConfig']['maxRequests']=1;registered=self.engine.register(self.key,scope);client=Client(self.engine.path,registered['scopeId']);client.fetch(self.fixture.url)
  with self.assertRaises(ValueError):client.fetch(self.fixture.url)
  self.engine.revoke(self.key,{'scopeId':registered['scopeId']})
  with self.assertRaises(ValueError):client.fetch(self.fixture.url)
 def test_genuine_owned_training_positive_negative_and_secure_failure(self):
  self.engine.register(self.key,self.fixture.scope('TRAINING'));op=self.run_tool('lab_train');self.assertEqual(op['status'],'complete',op);completion=op['result']['web']['observations'][0];self.assertTrue(completion['verified']);self.assertEqual(op['result']['web']['findings'][0]['verificationStatus'],'VERIFIED')
  time.sleep(1.1);self.fixture.server.secure_training=True;self.engine.register(self.key,self.fixture.scope('TRAINING'));failed=self.run_tool('lab_train');self.assertFalse(failed['result']['web']['observations'][0]['verified']);self.assertFalse(failed['result']['web']['findings'])
 def test_live_cancellation_does_not_rerun_request(self):
  scope=self.fixture.scope();scope['webConfig'].update(url=self.fixture.url+'slow',pathPrefixes=['/slow'],maxPages=1);self.engine.register(self.key,scope);op=self.engine.propose(self.key,{'tool':'lab_web'});out=[];worker=threading.Thread(target=lambda:out.append(self.engine.dispatch_authorized(self.key,{'operationId':op['id']})));worker.start();deadline=time.monotonic()+5
  while not self.fixture.server.requests:
   self.assertLess(time.monotonic(),deadline);time.sleep(.02)
  self.engine.cancel(self.key,op['id']);worker.join(5);self.assertFalse(worker.is_alive());self.assertEqual(out[0]['status'],'cancelled');self.assertEqual(len(self.fixture.server.requests),1)
 def test_offline_browser_kernel_blocks_ip_sockets(self):
  import subprocess,sys
  source="import browser_guard,socket,json;browser_guard.apply();out=[]\nfor family,kind in [(socket.AF_INET,socket.SOCK_STREAM),(socket.AF_INET,socket.SOCK_DGRAM),(socket.AF_INET6,socket.SOCK_STREAM)]:\n try:socket.socket(family,kind);out.append(False)\n except PermissionError:out.append(True)\nprint(json.dumps(out))"
  result=subprocess.run([sys.executable,'-c',source],capture_output=True,text=True,timeout=5,cwd=Path(lab.__file__).parent)
  self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(json.loads(result.stdout),[True,True,True])
 def test_unreachable_service_is_not_success_or_vulnerability(self):
  import socket
  with socket.socket() as sock:sock.bind(('127.0.0.1',0));port=sock.getsockname()[1]
  scope=self.fixture.scope();scope['ports']=[port];scope['webConfig']['url']='http://127.0.0.1:'+str(port)+'/'
  self.engine.register(self.key,scope);op=self.run_tool('lab_web');self.assertEqual(op['status'],'failed',op);self.assertEqual(op['result']['web']['findings'],[]);self.assertEqual(op['result']['web']['requests'][0]['errorType'],'ConnectionRefusedError')
 def test_browser_cancel_cleans_its_owned_process_group(self):
  import os
  import process_state
  op=self.engine.propose(self.key,{'tool':'lab_browser'});box=[];worker=threading.Thread(target=lambda:box.append(self.engine.dispatch_authorized(self.key,{'operationId':op['id']})));worker.start();deadline=time.monotonic()+8;receipts=[]
  while not receipts:
   with self.engine.db() as db:row=db.execute('SELECT body FROM process_receipts WHERE operation_id=?',(op['id'],)).fetchone()
   if row:
    parent=json.loads(row[0]);group=parent['processGroup']
    for path in Path('/proc').glob('[0-9]*/stat'):
     try:
      fields=path.read_text().rsplit(')',1)[1].split()
      if path.parent.stat().st_uid==os.getuid() and int(fields[2])==group and 'chromium'in (path.parent/'comm').read_text():receipts.append(process_state.receipt(int(path.parent.name)))
     except (OSError,ValueError,IndexError):pass
   self.assertLess(time.monotonic(),deadline,'browser lifecycle not observed before timeout');time.sleep(.005)
  self.engine.cancel(self.key,op['id']);worker.join(5);self.assertFalse(worker.is_alive());self.assertEqual(box[0]['status'],'cancelled')
  deadline=time.monotonic()+3
  while any(process_state.inspect(receipt)['state']=='alive' for receipt in receipts):
   self.assertLess(time.monotonic(),deadline,'owned browser process survived cancellation');time.sleep(.02)
 def test_replacing_scope_clears_old_private_session(self):
  self.engine.web_import(self.key,{'sessionHeaders':{'Cookie':'private-old-session'}})
  self.engine.register(self.key,self.fixture.scope())
  with self.engine.db() as db:headers=db.execute('SELECT headers FROM web_inputs WHERE scope_id=?',(self.registered['scopeId'],)).fetchone()[0]
  self.assertEqual(json.loads(headers),{})
 def test_cli_cannot_bypass_website_origin_or_shared_budget(self):
  scope=self.fixture.scope();scope['methods']+=['lab_curl'];scope['webConfig']['maxRequests']=1
  registered=self.engine.register(self.key,scope);port=self.fixture.server.server_port
  with self.assertRaises(ValueError):self.engine.propose(self.key,{'tool':'lab_curl','port':port,'scheme':'https','path':'/'})
  Client(self.engine.path,registered['scopeId']).fetch(self.fixture.url)
  op=self.engine.propose(self.key,{'tool':'lab_curl','port':port,'scheme':'http','path':'/'})
  with self.assertRaisesRegex(ValueError,'budget'):self.engine.dispatch_authorized(self.key,{'operationId':op['id']})
  self.assertEqual(len(self.fixture.server.requests),1)

 def test_http_client_closes_database_connections(self):
  import sqlite3
  client=Client(self.engine.path,self.registered['scopeId'])
  with client.db() as db:self.assertEqual(db.execute('SELECT 1').fetchone()[0],1)
  with self.assertRaises(sqlite3.ProgrammingError):db.execute('SELECT 1')
