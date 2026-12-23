import http.server
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import lab

def retain_result(name,result):
    folder=os.environ.get('HEXB_LAB_HOST_EVIDENCE_DIR')
    if folder:
        p=Path(folder);p.mkdir(mode=0o700,parents=True,exist_ok=True)
        out=p/(name+'.json');out.write_text(json.dumps({'environment':'isolated-owned-loopback-not-online','tool':name,'operation':result},indent=2)+'\n');out.chmod(0o600)

class LabTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.audit=[];self.engine=lab.Registry(Path(self.tmp.name)/'lab.sqlite',self.audit.append,local_fixture=True)
        self.who={'tenant':'isolated-a','runId':'run-a','ownerId':1};self.key=lab.identity(self.who)
        self.scope={'platform':'isolated-fixture','machine':'Owned loopback fixture','targetIp':'127.0.0.1','ports':[8080],'expiresAt':time.time()+300,'vpnInterface':'lo','permissionReference':'operator:isolated-test-only','aiAuthorized':True,'assignmentConfirmed':True}
        self.engine.register(self.key,self.scope)
    def proposal(self,tool='lab_curl',**args):return self.engine.propose(self.key,{'tool':tool,**args})
    def approve(self,p):self.engine.approve(self.key,{'operationId':p['id'],'fingerprint':p['fingerprint']})
    def test_exact_scope_flags_template_expiry_and_tenant_denial(self):
        for args in [{'tool':'sh'},{'tool':'lab_curl','port':443},{'tool':'lab_curl','url':'http://elsewhere/'},{'tool':'lab_nmap','ports':[8080,22]},{'tool':'lab_nmap','scripts':['default']},{'tool':'lab_nuclei','templateId':'external-template'},{'tool':'lab_openssl','scheme':'http'}]:
            with self.subTest(args=args),self.assertRaises(ValueError):self.engine.propose(self.key,args)
        p=self.proposal()
        with self.assertRaises(ValueError):self.engine.execute(self.key,{'operationId':p['id']})
        with self.assertRaises(ValueError):self.engine.approve(self.key,{'operationId':p['id'],'fingerprint':'stale'})
        with self.assertRaises(ValueError):self.engine.approve(lab.identity({'tenant':'other','runId':'run-a','ownerId':1}),{'operationId':p['id'],'fingerprint':p['fingerprint']})
        with patch('lab.time.time',return_value=self.scope['expiresAt']+1),self.assertRaises(ValueError):self.proposal()
    def test_production_rejects_loopback_and_missing_ai_authorization(self):
        prod=lab.Registry(Path(self.tmp.name)/'prod.sqlite',self.audit.append)
        with self.assertRaises(ValueError):prod.register(self.key,{**self.scope,'platform':'htb','vpnInterface':'tun0'})
        for change in [{'aiAuthorized':False},{'assignmentConfirmed':False},{'targetIp':'192.168.1.0/24'},{'expiresAt':time.time()+20000},{'ports':[True]}]:
            with self.assertRaises((ValueError,TypeError)):self.engine.register(self.key,{**self.scope,**change})
    def test_replay_and_restart_never_redispatch(self):
        p=self.proposal();self.approve(p)
        result={'stdout':'HTTP/1.1 200 OK\r\n','stderr':'','exitCode':0,'status':'complete'}
        with patch('lab.execution.run',return_value=result) as runner:
            first=self.engine.execute(self.key,{'operationId':p['id']});again=self.engine.execute(self.key,{'operationId':p['id']})
            self.assertEqual(runner.call_count,1);self.assertTrue(again['replayed']);self.assertEqual(first['status'],'complete')
        p2=self.proposal();self.approve(p2)
        with self.engine.db() as db:db.execute("UPDATE operations SET status='running' WHERE id=?",(p2['id'],))
        restored=lab.Registry(self.engine.path,self.audit.append,local_fixture=True)
        with patch('lab.execution.run') as runner:
            r=restored.execute(self.key,{'operationId':p2['id']});self.assertEqual(r['status'],'needs_review');runner.assert_not_called()
    def test_replaced_scope_invalidates_approvals_and_budgets(self):
        p=self.proposal();self.approve(p);self.engine.register(self.key,self.scope)
        with self.assertRaises(ValueError):self.engine.execute(self.key,{'operationId':p['id']})
        for _ in range(3):
            pid=self.engine.plan(self.key,'begin',{})['planId'];self.engine.plan(self.key,'finish',{'planId':pid,'data':{},'status':'failed'})
        with self.assertRaises(ValueError):self.engine.plan(self.key,'begin',{})
    def test_redirect_and_secret_redaction(self):
        from execution import redact
        text='HTTP/1.1 302 Found\r\nLocation: http://outside.invalid/\r\nSet-Cookie: secret\r\npassword=not-public'
        self.assertEqual(lab.observations('lab_curl',text,self.scope)[0]['kind'],'redirect_blocked')
        redacted=redact(text);self.assertNotIn('not-public',redacted);self.assertNotIn('Set-Cookie: secret',redacted)
    def test_template_hash_and_vpn_route_are_fail_closed(self):
        with patch.object(lab,'TEMPLATE_HASH','bad'),self.assertRaises(ValueError):self.proposal('lab_nuclei')
        p=self.proposal();self.approve(p)
        with patch.object(self.engine,'connection',return_value={'connected':False,'reason':'VPN disconnected'}),patch('lab.execution.run') as runner:
            with self.assertRaises(ValueError):self.engine.execute(self.key,{'operationId':p['id']})
            runner.assert_not_called()
    def test_real_loopback_http_and_bounded_nmap(self):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_HEAD(self):self.send_response(200);self.send_header('X-Fixture','owned-loopback');self.end_headers()
            def do_GET(self):self.send_response(200);self.end_headers();self.wfile.write(b'Owned isolated fixture, not an online lab')
            def log_message(self,*args):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        port=server.server_port;self.engine.register(self.key,{**self.scope,'ports':[port]})
        for tool in ['lab_curl','lab_nmap','lab_nuclei']:
            time.sleep(1.05)
            p=self.proposal(tool);self.approve(p)
            r=self.engine.execute(self.key,{'operationId':p['id']})
            retain_result(tool,r)
            self.assertEqual(r['status'],'complete',(tool,r['result']['stderr']))
            self.assertTrue(r['result']['observations'],(tool,r['result']))
            verified=self.engine.verify(self.key,{'operationId':p['id']});self.assertFalse(verified['vulnerabilityAsserted'])
        self.assertEqual(len(self.engine.status(self.key)['operations']),3)

if __name__=='__main__':unittest.main()

class ProcessLifecycleTests(unittest.TestCase):
    def test_real_cancellation_and_expiry_on_owned_loopback_only(self):
        class Slow(http.server.BaseHTTPRequestHandler):
            def do_HEAD(self):
                time.sleep(2)
                try:self.send_response(200);self.end_headers()
                except OSError:pass
            def log_message(self,*args):pass
        server=http.server.ThreadingHTTPServer(('127.0.0.1',0),Slow)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        self.addCleanup(server.server_close);self.addCleanup(server.shutdown)
        with tempfile.TemporaryDirectory() as folder:
            audit=[];engine=lab.Registry(Path(folder)/'lab.sqlite',audit.append,local_fixture=True);who={'tenant':'owned','runId':'lifecycle','ownerId':1};key=lab.identity(who)
            scope={'platform':'isolated-fixture','machine':'Owned slow HTTP fixture','targetIp':'127.0.0.1','ports':[server.server_port],'expiresAt':time.time()+60,'vpnInterface':'lo','permissionReference':'operator:owned-local-fixture','aiAuthorized':True,'assignmentConfirmed':True}
            engine.register(key,scope);p=engine.propose(key,{'tool':'lab_curl'});engine.approve(key,{'operationId':p['id'],'fingerprint':p['fingerprint']})
            result=[];thread=threading.Thread(target=lambda:result.append(engine.execute(key,{'operationId':p['id']})));thread.start()
            for _ in range(100):
                with engine.lock:active=p['id'] in engine.active
                if active:break
                time.sleep(.01)
            engine.cancel(key,p['id']);thread.join(3);self.assertFalse(thread.is_alive());self.assertEqual(result[0]['status'],'cancelled')
            time.sleep(1.05)
            engine.register(key,{**scope,'expiresAt':time.time()+.25});p=engine.propose(key,{'tool':'lab_curl'});engine.approve(key,{'operationId':p['id'],'fingerprint':p['fingerprint']})
            r=engine.execute(key,{'operationId':p['id']});self.assertEqual(r['status'],'failed');self.assertIn('lab session expired',r['result']['stderr'])

class TLSInspectionTests(unittest.TestCase):
    def test_real_openssl_records_untrusted_certificate_without_bypass(self):
        import ssl
        import subprocess
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)
            subprocess.run(['/usr/bin/openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-keyout',str(p/'key'),'-out',str(p/'cert'),'-subj','/CN=Owned loopback TLS fixture','-addext','subjectAltName=IP:127.0.0.1'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True)
            server=http.server.ThreadingHTTPServer(('127.0.0.1',0),http.server.BaseHTTPRequestHandler)
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(p/'cert',p/'key');server.socket=ctx.wrap_socket(server.socket,server_side=True)
            threading.Thread(target=server.serve_forever,daemon=True).start()
            try:
                engine=lab.Registry(p/'lab.sqlite',lambda record:None,local_fixture=True);key=lab.identity({'tenant':'tls-owned','runId':'run','ownerId':1})
                engine.register(key,{'platform':'isolated-fixture','machine':'Owned TLS fixture','targetIp':'127.0.0.1','ports':[server.server_port],'expiresAt':time.time()+60,'vpnInterface':'lo','permissionReference':'operator:owned-test-fixture','aiAuthorized':True,'assignmentConfirmed':True})
                op=engine.propose(key,{'tool':'lab_openssl','port':server.server_port});engine.approve(key,{'operationId':op['id'],'fingerprint':op['fingerprint']})
                result=engine.execute(key,{'operationId':op['id']})
                retain_result('lab_openssl',result)
                self.assertEqual(result['status'],'failed');self.assertNotEqual(result['result']['exitCode'],0)
                self.assertIn('self-signed',result['result']['stderr'])
                self.assertTrue(result['result']['evidenceId']);self.assertIn('-verify_return_error',op['argv'])
                with self.assertRaises(ValueError):engine.verify(key,{'operationId':op['id']})
            finally:server.shutdown();server.server_close()

class DurableBudgetTests(unittest.TestCase):
    def test_rate_budget_survives_restart_and_does_not_dispatch(self):
        with tempfile.TemporaryDirectory() as folder:
            engine=lab.Registry(Path(folder)/'lab.sqlite',lambda entry:None,local_fixture=True)
            key=lab.identity({'tenant':'owned','runId':'budget','ownerId':1})
            engine.register(key,{'platform':'isolated-fixture','machine':'Owned fixture','targetIp':'127.0.0.1','ports':[8080],'expiresAt':time.time()+60,'vpnInterface':'lo','permissionReference':'operator:owned-fixture','aiAuthorized':True,'assignmentConfirmed':True})
            p=engine.propose(key,{'tool':'lab_curl'});engine.approve(key,{'operationId':p['id'],'fingerprint':p['fingerprint']})
            with patch('lab.execution.run',return_value={'status':'complete','stdout':'HTTP/1.1 200 OK','stderr':'','exitCode':0}):engine.execute(key,{'operationId':p['id']})
            restored=lab.Registry(engine.path,lambda entry:None,local_fixture=True)
            p=restored.propose(key,{'tool':'lab_curl'});restored.approve(key,{'operationId':p['id'],'fingerprint':p['fingerprint']})
            with patch('lab.execution.run') as process:
                with self.assertRaises(ValueError):restored.execute(key,{'operationId':p['id']})
                process.assert_not_called()

class CancellationIsolationTests(unittest.TestCase):
    def test_public_operation_id_is_not_a_cancellation_capability(self):
        with tempfile.TemporaryDirectory() as folder:
            engine=lab.Registry(Path(folder)/'lab.sqlite',lambda entry:None,local_fixture=True)
            first=threading.Event();second=threading.Event()
            engine.active={'public-operation-a':first,'public-operation-b':second}
            engine.requests={'private-nonce-a':first,'private-nonce-b':second}
            engine.cancel_request('public-operation-b')
            self.assertFalse(first.is_set());self.assertFalse(second.is_set())
            engine.cancel_request('private-nonce-a')
            self.assertTrue(first.is_set());self.assertFalse(second.is_set())

class DuplicateInFlightTests(unittest.TestCase):
    def test_denied_retry_does_not_remove_active_cancellation(self):
        with tempfile.TemporaryDirectory() as folder:
            engine=lab.Registry(Path(folder)/'lab.sqlite',lambda entry:None,local_fixture=True);key=lab.identity({'tenant':'owned','runId':'retry','ownerId':1})
            engine.register(key,{'platform':'isolated-fixture','machine':'Owned fixture','targetIp':'127.0.0.1','ports':[8080],'expiresAt':time.time()+60,'vpnInterface':'lo','permissionReference':'operator:owned-fixture','aiAuthorized':True,'assignmentConfirmed':True})
            op=engine.propose(key,{'tool':'lab_curl'});engine.approve(key,{'operationId':op['id'],'fingerprint':op['fingerprint']})
            ready=threading.Event();done=[]
            def fake(argv,stop,**kw):
                ready.set();stop.wait(2);return {'status':'cancelled','stdout':'','stderr':'cancelled','exitCode':-1}
            with patch('lab.execution.run',side_effect=fake):
                worker=threading.Thread(target=lambda:done.append(engine.execute(key,{'operationId':op['id']},'private-first')));worker.start();self.assertTrue(ready.wait(1))
                with self.assertRaises(ValueError):engine.execute(key,{'operationId':op['id']},'private-retry')
                with engine.lock:self.assertIn(op['id'],engine.active);self.assertIn('private-first',engine.requests)
                engine.cancel(key,op['id']);worker.join(2);self.assertFalse(worker.is_alive());self.assertEqual(done[0]['status'],'cancelled')

class BoundedRunnerTests(unittest.TestCase):
    def test_no_new_privileges_timeout_and_output_limit(self):
        import execution
        status=execution.run(['/usr/bin/cat','/proc/self/status'],threading.Event())
        self.assertEqual(status['exitCode'],0);self.assertIn('NoNewPrivs:\t1',status['stdout'])
        self.assertIn('CapEff:\t0000000000000000',status['stdout'])
        timeout=execution.run(['/usr/bin/sleep','2'],threading.Event(),timeout=.02)
        self.assertEqual(timeout['status'],'timeout');self.assertNotEqual(timeout['exitCode'],0)
        output=execution.run(['/usr/bin/yes'],threading.Event(),output_limit=1024)
        self.assertEqual(output['status'],'output limit exceeded');self.assertLessEqual(len(output['stdout']),1024)

class ExpiredPlanPersistenceTests(unittest.TestCase):
    def test_expiry_blocks_new_work_but_preserves_reserved_plan_outcome(self):
        with tempfile.TemporaryDirectory() as folder:
            e=lab.Registry(Path(folder)/'db.sqlite',lambda record:None,local_fixture=True);k=lab.identity({'tenant':'owned','runId':'expire-plan','ownerId':1});expiry=time.time()+60
            e.register(k,{'platform':'isolated-fixture','machine':'Owned fixture','targetIp':'127.0.0.1','ports':[8080],'expiresAt':expiry,'vpnInterface':'lo','permissionReference':'operator:owned-fixture','aiAuthorized':True,'assignmentConfirmed':True})
            plan=e.plan(k,'begin',{})
            with patch('lab.time.time',return_value=expiry+1):
                self.assertTrue(e.plan(k,'finish',{'planId':plan['planId'],'data':{'error':'lease expired while planning'},'status':'failed'})['recorded'])
                with self.assertRaises(ValueError):e.plan(k,'begin',{})
            self.assertEqual(e.status(k)['plans'][0]['status'],'failed')


class ClosedStreamExitTests(unittest.TestCase):
    def test_stream_eof_does_not_kill_process_before_exit(self):
        import execution
        result=execution.run(['/usr/bin/python3','-c','import os,time;os.close(1);os.close(2);time.sleep(.15)'],threading.Event())
        self.assertEqual(result['exitCode'],0);self.assertEqual(result['terminationReason'],'process_exit')
        self.assertGreaterEqual(result['durationMs'],140)
    def test_closed_stream_process_still_obeys_deadline(self):
        import execution
        result=execution.run(['/usr/bin/python3','-c','import os,time;os.close(1);os.close(2);time.sleep(2)'],threading.Event(),timeout=.1)
        self.assertEqual(result['status'],'timeout');self.assertEqual(result['terminationOrigin'],'runner_policy');self.assertEqual(result['terminationSignal'],9)


class MultiServiceReconTests(unittest.TestCase):
    def test_http_metadata_collects_three_independently_addressable_owned_services(self):
        servers=[]
        for marker in ("fixture-one", "fixture-two", "fixture-three"):
            class Handler(http.server.BaseHTTPRequestHandler):
                def do_HEAD(self):
                    self.send_response(200)
                    self.send_header("X-Owned-Fixture", self.server.marker)
                    self.end_headers()
                def log_message(self, *_args):
                    pass
                def handle_error(self, *_args):
                    pass
            server=http.server.ThreadingHTTPServer(("127.0.0.1",0),Handler)
            server.marker=marker
            threading.Thread(target=server.serve_forever,daemon=True).start()
            servers.append(server)
        for server in servers:
            self.addCleanup(server.server_close)
            self.addCleanup(server.shutdown)

        with tempfile.TemporaryDirectory() as folder:
            audit=[]
            engine=lab.Registry(Path(folder)/"multi-service.sqlite",audit.append,local_fixture=True)
            key=lab.identity({"tenant":"owned","runId":"three-services","ownerId":1})
            ports=[server.server_port for server in servers]
            scope={"platform":"isolated-fixture","machine":"Three owned loopback HTTP services","targetIp":"127.0.0.1","ports":ports,"expiresAt":time.time()+120,"vpnInterface":"lo","permissionReference":"operator:three-owned-loopback-services","aiAuthorized":True,"assignmentConfirmed":True}
            engine.register(key,scope)
            observed={}
            for port in ports:
                if observed:
                    time.sleep(1.05)
                proposal=engine.propose(key,{"tool":"lab_curl","port":port,"scheme":"http","path":"/"})
                engine.approve(key,{"operationId":proposal["id"],"fingerprint":proposal["fingerprint"]})
                result=engine.execute(key,{"operationId":proposal["id"]})
                retain_result("phase2-owned-service-"+str(port),result)
                self.assertEqual(result["status"],"complete",result.get("result",{}).get("stderr"))
                self.assertTrue(lab.complete_evidence(result["result"]))
                responses=[item for item in result["result"]["observations"] if item["kind"]=="http_response"]
                self.assertTrue(responses,result["result"]["stdout"])
                observed[port]=responses[0]["status"]
            self.assertEqual(observed,{port:200 for port in ports})
            operations=engine.status(key)["operations"]
            self.assertEqual(len(operations),3)
            self.assertEqual({operation["result"]["invocation"]["arguments"]["port"] for operation in operations},set(ports))
            self.assertEqual({operation["targetIp"] for operation in operations},{"127.0.0.1"})
