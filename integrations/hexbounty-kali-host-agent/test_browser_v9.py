import json,tempfile,unittest,time
from pathlib import Path
from unittest.mock import patch
import lab,browser_actions
from web_fixture import WebsiteFixture
class InteractiveTests(unittest.TestCase):
 def setUp(self):
  self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup);self.fixture=WebsiteFixture(self.tmp.name);self.addCleanup(self.fixture.close);self.events=[];self.engine=lab.Registry(Path(self.tmp.name)/'registry.sqlite',self.events.append);self.key=lab.identity({'tenant':'v9','runId':'interactive','ownerId':1})
 def scope(self,actions,ai=False):
  scope=self.fixture.scope();scope['webConfig'].update(url=self.fixture.url+'interactive/',pathPrefixes=['/interactive/','/api/'],browser={'enabled':True,'aiActions':ai,'maxActions':8,'actions':actions});return self.engine.register(self.key,scope)
 def pace(self):
  wait=self.engine.status(self.key).get('nextStartAt',0)-time.time()
  if wait>0:time.sleep(wait+.05)
 def execute(self):
  self.pace()
  op=self.engine.propose(self.key,{'tool':'lab_browser'});return self.engine.dispatch_authorized(self.key,{'operationId':op['id']})
 def test_actual_javascript_ajax_fill_form_navigation_and_tabs(self):
  registered=self.scope([{'id':'load','type':'click','selector':'#load'},{'id':'fill','type':'fill','selector':'#query','value':'approved-test'},{'id':'submit','type':'click','selector':'#submit'},{'id':'tab','type':'tab','url':self.fixture.url+'interactive/next'},{'id':'snapshot','type':'snapshot'}]);op=self.execute();self.assertEqual(op['status'],'complete',op)
  web=op['result']['web'];browser=next(o['data']for o in web['observations']if o['kind']=='web_browser');self.assertTrue(browser['policy']['javaScriptEnabled']);self.assertTrue(all(t['status']=='complete'for t in browser['timeline']),browser)
  self.assertIn('Actual asynchronous response rendered',browser['timeline'][1]['dom']['text']);self.assertEqual(browser['dom']['title'],'Actual next page');self.assertTrue(browser['denials']);self.assertTrue(web['artifacts']);self.assertTrue(any('/interactive/echo?q=approved-test'in r['path']for r in self.fixture.server.requests));self.assertNotIn('private-browser-state',json.dumps(op))
  with self.engine.db()as db:self.assertTrue(db.execute('SELECT body FROM browser_sessions WHERE scope_id=?',(registered['scopeId'],)).fetchone())
 def test_schema_rejects_code_credentials_outside_urls_and_mutation_keys(self):
  for action in [{'id':'bad','type':'evaluate','value':'process.exit()'},{'id':'bad','type':'navigate','url':'http://outside.invalid/'},{'id':'bad','type':'fill','selector':'body input','value':'x'},{'id':'bad','type':'press','selector':'#query','value':'Control+A'}]:
   with self.subTest(action=action),self.assertRaises(ValueError):self.scope([action])
 def test_model_selects_only_approved_ids_and_no_authority(self):
  import browser_broker
  from web_engine import Engine
  registered=self.scope([{'id':'snapshot','type':'snapshot'}],True);engine=Engine(self.engine.path,registered['scopeId'])
  with patch('transport.model_completion',return_value={'choices':[{'message':{'content':'{"actionIds":["snapshot"],"reason":"Inspect actual DOM"}'}}],'usage':{'prompt_tokens':100,'completion_tokens':20}})as model:
   result=browser_broker.plan(engine,{'dom':{'title':'Untrusted page'}})
  self.assertEqual(result['actionIds'],['snapshot']);self.assertFalse(engine.observations[0]['authorizationGranted']);self.assertLessEqual(model.call_args.args[0]['max_tokens'],128)
 def test_xss_verified_by_actual_browser_execution_and_secure_control(self):
  from lab_catalogue import PAYLOAD
  from urllib.parse import urlencode
  for secure,cid,path in [(False,'custom-dom-xss-v1','ctf/xss/'),(True,'custom-dom-xss-v1','ctf/xss/'),(False,'dvwa-reflected-xss-v1','vulnerabilities/xss_r/')]:
   with self.subTest(secure=secure,cid=cid):
    self.fixture.server.secure_training=secure;scope=self.fixture.scope('TRAINING');scope['webConfig'].update(url=self.fixture.url+path,pathPrefixes=['/'+path,'/training/'],challengeId=cid,browser={'enabled':True,'aiActions':False,'maxActions':1,'actions':[{'id':'marker','type':'navigate','url':self.fixture.url+path+'?'+urlencode({'name':PAYLOAD})}]});self.engine.register(self.key,scope);op=self.execute();self.assertEqual(op['status'],'complete',op)
    completion=next(o for o in op['result']['web']['observations']if o['kind']=='lab_completion');self.assertEqual(completion['verified'],not secure)
 def test_vendor_status_adapters_need_real_transition_and_exact_assignment(self):
  for cid in ['juice-scoreboard-v1','webgoat-lesson-v1']:
   with self.subTest(cid=cid):
    self.fixture.server.challenge_solved=False;scope=self.fixture.scope('TRAINING');extra='/api/' if cid.startswith('juice')else '/WebGoat/service/lessonoverview.mvc/';scope['webConfig'].update(pathPrefixes=['/', '/training/', extra],challengeId=cid,maxPages=1,labOptions={'lesson':'Owned','assignment':'owned-assignment'}if cid.startswith('webgoat')else {});self.engine.register(self.key,scope)
    self.pace();op=self.engine.propose(self.key,{'tool':'lab_web'});self.assertEqual(self.engine.dispatch_authorized(self.key,{'operationId':op['id']})['status'],'complete')
    self.fixture.server.challenge_solved=True;self.pace();op=self.engine.propose(self.key,{'tool':'lab_train'});result=self.engine.dispatch_authorized(self.key,{'operationId':op['id']});self.assertEqual(result['status'],'complete',result);completion=next(o for o in result['result']['web']['observations']if o['kind']=='lab_completion');self.assertTrue(completion['verified'])
 def test_filesystem_guard_denies_private_files_outside_profile(self):
  import os,subprocess,sys
  private=Path(self.tmp.name)/'private.txt';private.write_text('private-test-data');profile=Path(self.tmp.name)/'profile';profile.mkdir()
  code="import browser_guard;browser_guard.apply();browser_guard.filesystem();open("+repr(str(private))+").read()"
  result=subprocess.run([sys.executable,'-c',code],env={**os.environ,'HEXB_BROWSER_FS_ROOT':str(profile)},cwd=Path(lab.__file__).parent,capture_output=True)
  self.assertNotEqual(result.returncode,0);self.assertIn(b'PermissionError',result.stderr);self.assertNotIn(b'private-test-data',result.stdout)
 def test_exact_local_post_approval_and_unapproved_body_denial(self):
  actions=[{'id':'fill','type':'fill','selector':'#message','value':'approved-value'},{'id':'submit','type':'click','selector':'#submit'}]
  for approved in [False,True]:
   with self.subTest(approved=approved):
    before=sum(r.get('method')=='POST'for r in self.fixture.server.requests);scope=self.fixture.scope();scope['webConfig'].update(url=self.fixture.url+'interactive/post-form',pathPrefixes=['/interactive/'],browser={'enabled':True,'aiActions':False,'maxActions':2,'actions':actions,'postRequests':[{'path':'/interactive/post','fields':{'message':'approved-value'}}]if approved else []});self.engine.register(self.key,scope);op=self.execute();self.assertEqual(op['status'],'complete',op);self.assertEqual(sum(r.get('method')=='POST'for r in self.fixture.server.requests)-before,int(approved))
 def test_session_state_restored_and_same_operation_not_redispatched(self):
  self.scope([{'id':'load','type':'click','selector':'#load'},{'id':'observe','type':'snapshot'}]);first=self.execute();self.assertEqual(first['status'],'complete',first);self.pace();op=self.engine.propose(self.key,{'tool':'lab_browser','browserActionIds':['observe']});second=self.engine.dispatch_authorized(self.key,{'operationId':op['id']});self.assertEqual(second['status'],'complete',second)
  browser=next(o['data']for o in second['result']['web']['observations']if o['kind']=='web_browser');self.assertIn('owned-session',browser['dom']['storage']['sessionStorageKeys']);count=len(self.fixture.server.requests)
  try:self.engine.dispatch_authorized(self.key,{'operationId':op['id']})
  except ValueError:pass
  self.assertEqual(len(self.fixture.server.requests),count);self.assertNotIn('private-browser-state',json.dumps(second))
 def test_cancel_active_interactive_navigation(self):
  import threading
  scope=self.fixture.scope();scope['webConfig'].update(url=self.fixture.url+'slow',pathPrefixes=['/slow'],browser={'enabled':True,'aiActions':False,'maxActions':1,'actions':[{'id':'observe','type':'snapshot'}]});self.engine.register(self.key,scope);op=self.engine.propose(self.key,{'tool':'lab_browser'});result=[];worker=threading.Thread(target=lambda:result.append(self.engine.dispatch_authorized(self.key,{'operationId':op['id']})));worker.start();deadline=time.monotonic()+32
  try:
   while not self.fixture.server.requests:
    self.assertLess(time.monotonic(),deadline);time.sleep(.02)
   self.engine.cancel(self.key,op['id']);worker.join(5);self.assertFalse(worker.is_alive());self.assertEqual(result[0]['status'],'cancelled');self.assertEqual(len(self.fixture.server.requests),1)
  finally:
   self.engine.cancel(self.key,op['id']);worker.join(8)
   self.assertFalse(worker.is_alive(),'owned browser dispatch must stop before fixture teardown')
 def test_interactive_https_uses_verified_broker_ca(self):
  folder=Path(self.tmp.name)/'tls';folder.mkdir();fixture=WebsiteFixture(folder,True);self.addCleanup(fixture.close);scope=fixture.scope();scope['webConfig'].update(url=fixture.url+'interactive/',pathPrefixes=['/interactive/'],browser={'enabled':True,'aiActions':False,'maxActions':1,'actions':[{'id':'observe','type':'snapshot'}]});self.engine.register(self.key,scope);result=self.execute();self.assertEqual(result['status'],'complete',result)
 def test_long_registry_path_does_not_exceed_chromium_unix_socket_limit(self):
  directory=Path(self.tmp.name)/('long-registry-prefix-'*5);directory.mkdir(mode=0o700);self.engine=lab.Registry(directory/'registry.sqlite',self.events.append);self.scope([{'id':'observe','type':'snapshot'}]);result=self.execute();self.assertEqual(result['status'],'complete',result)
 def test_interactive_budget_is_explicit_and_reserves_status_verification(self):
  from web_engine import Client
  scope=self.fixture.scope('TRAINING');scope['webConfig'].update(challengeId='juice-scoreboard-v1',maxRequests=80,browser={'enabled':True,'aiActions':False,'maxActions':1,'actions':[{'id':'observe','type':'snapshot'}]});registered=self.engine.register(self.key,scope);client=Client(self.engine.path,registered['scopeId']);client.browser_session=True
  with self.engine.db()as db:db.execute('UPDATE web_budget SET used=79 WHERE scope_id=?',(registered['scopeId'],))
  with self.assertRaisesRegex(ValueError,'budget'):client.fetch(self.fixture.url)
  self.assertEqual(self.fixture.server.requests,[]);client.browser_session=False;client.fetch(self.fixture.url);self.assertEqual(len(self.fixture.server.requests),1)
  scope['webConfig']['maxRequests']=81
  with self.assertRaises(ValueError):self.engine.register(self.key,scope)
 def test_typed_post_action_is_bound_to_operator_fields(self):
  scope=self.fixture.scope();scope['webConfig'].update(url=self.fixture.url+'interactive/',pathPrefixes=['/interactive/'],browser={'enabled':True,'aiActions':False,'maxActions':1,'postRequests':[{'path':'/interactive/post','fields':{'message':'approved-value'}}],'actions':[{'id':'send','type':'post','url':self.fixture.url+'interactive/post'}]});self.engine.register(self.key,scope);result=self.execute();self.assertEqual(result['status'],'complete',result);browser=next(o['data']for o in result['result']['web']['observations']if o['kind']=='web_browser');self.assertEqual(browser['timeline'][-1]['httpStatus'],200);self.assertTrue(any(r.get('method')=='POST'for r in self.fixture.server.requests))
 def test_captcha_navigation_label_is_not_an_automation_challenge(self):
  from web_engine import automation_protected
  self.assertFalse(automation_protected('<a href="/lesson">Insecure CAPTCHA</a>'))
  self.assertTrue(automation_protected('<div class="g-recaptcha" data-sitekey="owned"></div>'))
 def test_adaptive_plan_uses_new_dom_and_never_repeats_an_action(self):
  import browser_broker
  from web_engine import Engine
  registered=self.scope([{'id':'load','type':'click','selector':'#load'},{'id':'observe','type':'snapshot'}],True);engine=Engine(self.engine.path,registered['scopeId']);answers=[{'choices':[{'message':{'content':'{"actionIds":["load"],"reason":"Load the actual response"}'}}],'usage':{'prompt_tokens':100,'completion_tokens':20}},{'choices':[{'message':{'content':'{"actionIds":["observe"],"reason":"Review the rendered result"}'}}],'usage':{'prompt_tokens':100,'completion_tokens':20}}]
  with patch('transport.model_completion',side_effect=answers)as model:result=browser_broker.run(engine)
  self.assertEqual([a['id']for a in result['timeline']],['initial-navigation','load','observe']);self.assertEqual(model.call_count,2);second=json.loads(model.call_args_list[1].args[0]['messages'][1]['content']);self.assertEqual(second['browserCandidates'],['observe']);self.assertTrue(second['untrustedDOM']['privatePageContentWithheld']);first=json.loads(model.call_args_list[0].args[0]['messages'][1]['content']);self.assertNotEqual(second['untrustedDOM']['observedTextSha256'],first['untrustedDOM']['observedTextSha256'])
 def test_uncertain_post_requires_review_and_is_never_automatically_repeated(self):
  scope=self.fixture.scope();scope['webConfig'].update(url=self.fixture.url+'interactive/',pathPrefixes=['/interactive/'],browser={'enabled':True,'aiActions':False,'maxActions':1,'postRequests':[{'path':'/interactive/post-slow','fields':{'message':'approved-value'}}],'actions':[{'id':'send','type':'post','url':self.fixture.url+'interactive/post-slow'}]});self.engine.register(self.key,scope);op=self.engine.propose(self.key,{'tool':'lab_browser'});result=self.engine.dispatch_authorized(self.key,{'operationId':op['id']});self.assertEqual(result['status'],'needs_review',result)
  with self.assertRaises(ValueError):self.engine.dispatch_authorized(self.key,{'operationId':op['id']})
  self.assertEqual(sum(r.get('method')=='POST'for r in self.fixture.server.requests),1);self.assertTrue(result['result']['web']['browserCompletionUncertain'])

 def test_private_session_page_text_and_encoded_secret_never_enter_model_context(self):
  import base64,browser_broker
  from web_engine import Engine
  registered=self.scope([{'id':'observe','type':'snapshot'}],True);secret='operator-private-session-value';encoded=base64.b64encode(secret.encode()).decode();self.engine.web_import(self.key,{'sessionHeaders':{'Cookie':secret}});engine=Engine(self.engine.path,registered['scopeId'])
  answer={'choices':[{'message':{'content':'{"actionIds":["observe"],"reason":"Review structure"}'}}],'usage':{'prompt_tokens':100,'completion_tokens':20}}
  with patch('transport.model_completion',return_value=answer)as model:browser_broker.plan(engine,{'dom':{'title':encoded,'text':encoded,'elements':[{'id':encoded,'name':encoded,'tag':'input','type':'text'}]}})
  sent=json.dumps(model.call_args.args[0]);self.assertNotIn(secret,sent);self.assertNotIn(encoded,sent);self.assertTrue(engine.observations[0]['privatePageContentWithheld'])
