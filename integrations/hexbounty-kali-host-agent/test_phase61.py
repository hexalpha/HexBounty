import copy
import fcntl
import hashlib
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import adapters
import analysis
import artifacts
import execution
import lab
import owned_fixture

class CompleteAssessmentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder=tempfile.TemporaryDirectory();cls.fixture=owned_fixture.OwnedFixtures(cls.folder.name)
    @classmethod
    def tearDownClass(cls):cls.fixture.close();cls.folder.cleanup()
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.events=[];self.engine=lab.Registry(Path(self.temp.name)/'registry.sqlite',self.events.append)
        self.key=lab.identity({'tenant':'phase61-isolated','runId':'owned','ownerId':1})
        self.scope=self.fixture.scope();self.scope['methods'].append('lab_httpx');self.engine.register(self.key,self.scope)
    def execute(self,args):
        op=self.engine.propose(self.key,args);self.engine.approve(self.key,{'operationId':op['id'],'fingerprint':op['fingerprint']})
        result=self.engine.execute(self.key,{'operationId':op['id']})
        self.assertEqual(result['status'],'complete',{'operation':result,'proxyRequests':self.fixture.passive.count,'proxyPaths':self.fixture.passive.paths});self.assertTrue(lab.complete_evidence(result['result']))
        folder=os.environ.get('HEXB_PHASE61_HOST_EVIDENCE_DIR')
        if folder:
            dest=Path(folder);dest.mkdir(parents=True,exist_ok=True);(dest/(args['tool']+'.json')).write_text(json.dumps({'environment':'owned-loopback-controlled-fixtures-not-remote','operation':result},indent=2)+'\n')
        return result
    def test_real_httpx_is_pinned_and_never_follows_redirect(self):
        result=self.execute({'tool':'lab_httpx','port':self.fixture.http.server_port})
        self.assertTrue(any(x['kind']=='http_response' and x['status']==200 for x in result['result']['observations']))
        self.assertTrue(any(x['kind']=='technology' for x in result['result']['observations']))
        self.assertEqual(result['result']['toolVersion'],'v1.9.0')
        self.assertEqual(result['result']['invocation']['argv'][0],str(artifacts.HTTPX))
    def test_real_controlled_dns_and_verified_tls(self):
        dns=self.execute({'tool':'lab_dig','port':self.fixture.dns.server_address[1]})
        self.assertTrue(any(x['kind']=='dns_record' and x['value']=='127.0.0.1' for x in dns['result']['observations']))
        time.sleep(1.05)
        tls=self.execute({'tool':'lab_openssl','port':self.fixture.https.server_port})
        self.assertTrue(any(x['kind']=='tls_certificate' and x['trustVerified'] for x in tls['result']['observations']))
    def test_real_subfinder_uses_owned_nonforwarding_source(self):
        result=self.execute({'tool':'lab_subfinder'})
        self.assertTrue(self.fixture.passive.count>0)
        discovered=result['result']['observations'];self.assertTrue(discovered)
        self.assertTrue(all(x['name'].endswith('.fixture.test') and not x['activeScopeExpanded'] for x in discovered))
        self.assertNotIn('outside.invalid',str(discovered))
    def test_dns_change_stops_active_command(self):
        op=self.engine.propose(self.key,{'tool':'lab_curl','port':self.fixture.http.server_port,'path':'/slow'})
        self.engine.approve(self.key,{'operationId':op['id'],'fingerprint':op['fingerprint']})
        result=[];worker=threading.Thread(target=lambda:result.append(self.engine.execute(self.key,{'operationId':op['id']})))
        worker.start();time.sleep(.3);self.fixture.dns.address='127.0.0.2'
        try:
            worker.join(6);self.assertFalse(worker.is_alive());self.assertNotEqual(result[0]['status'],'complete')
        finally:self.fixture.dns.address='127.0.0.1';worker.join(6)
    def test_duplicate_replanning_and_finding_integrity(self):
        args={'tool':'lab_curl','port':self.fixture.http.server_port,'reuseExisting':True}
        result=self.execute(args)
        duplicate=self.engine.propose(self.key,args);self.assertEqual(duplicate['id'],result['id']);self.assertTrue(duplicate['reused'])
        replay=self.engine.execute(self.key,{'operationId':duplicate['id']});self.assertTrue(replay['replayed'])
        finding=self.engine.status(self.key)['analysis']['findings'][0]
        review={'findingId':finding['id'],'disposition':'false_positive','severity':'info','confidence':'high','note':'Observed fixture response is informational, not an exploitable vulnerability.'}
        self.engine.review_finding(self.key,review)
        with self.assertRaises(ValueError):self.engine.review_finding('other-tenant',review)
        self.assertEqual(self.engine.status(self.key)['analysis']['findings'][0]['disposition'],'false_positive')
        with self.engine.db() as db:
            altered=copy.deepcopy(result['result']);altered['stdout']='changed'
            db.execute('UPDATE operations SET result=? WHERE id=?',(json.dumps(altered),result['id']))
        self.assertFalse(self.engine.status(self.key)['analysis']['findings'])
        with self.assertRaises(ValueError):self.engine.review_finding(self.key,review)
    def test_sealed_artifact_rejects_tampering_and_replacement(self):
        path=Path(self.temp.name)/'approved';body=b'approved fixture bytes';path.write_bytes(body);path.chmod(0o500)
        with patch.object(artifacts,'HTTPX',path),patch.object(artifacts,'SHA256',hashlib.sha256(body).hexdigest()):
            with artifacts.executable(path) as (_,fds):
                self.assertTrue(fcntl.fcntl(fds[0],fcntl.F_GET_SEALS)&fcntl.F_SEAL_WRITE)
                with self.assertRaises(OSError):os.write(fds[0],b'changed')
                path.chmod(0o700);path.write_bytes(b'replaced');path.chmod(0o500)
                self.assertEqual(os.pread(fds[0],len(body),0),body)
            with self.assertRaises(ValueError):artifacts.content(path)
    def test_nested_secrets_and_malformed_outputs(self):
        text=json.dumps({'headers':{'set-cookie':'private-session','Authorization':'Bearer private-value'},'nested':[{'api_key':'private-key'}]})
        cleaned=execution.redact(text);self.assertNotIn('private-',cleaned);json.loads(cleaned)
        for tool in ['lab_httpx','lab_subfinder','lab_nuclei']:
            self.assertEqual(analysis.observe(tool,'not valid json',self.scope),[])
        bad='['*1100+'{"Authorization":"Bearer hidden-value"}'+']'*1100
        self.assertNotIn('hidden-value',execution.redact(bad))
    def test_expired_plan_recovery_does_not_redispatch(self):
        pid=self.engine.plan(self.key,'begin',{})['planId']
        with self.engine.db() as db:db.execute('UPDATE plans SET created=? WHERE id=?',(time.time()-271,pid))
        self.assertEqual(self.engine.status(self.key)['plans'][0]['status'],'interrupted')
        self.assertFalse(self.engine.status(self.key)['operations'])

    def test_actual_bounded_concurrency_rejects_third_job(self):
        jobs=[];threads=[];self.fixture.http.hold.clear()
        try:
            for mode in ['headers','response']:
                op=self.engine.propose(self.key,{'tool':'lab_curl','port':self.fixture.http.server_port,'path':'/hold','mode':mode})
                self.engine.approve(self.key,{'operationId':op['id'],'fingerprint':op['fingerprint']})
                worker=threading.Thread(target=lambda oid=op['id']:jobs.append(self.engine.execute(self.key,{'operationId':oid})))
                threads.append(worker);worker.start();time.sleep(1.1)
            deadline=time.monotonic()+3
            while len(self.engine.active)!=2:
                self.assertLess(time.monotonic(),deadline);time.sleep(.05)
            third=self.engine.propose(self.key,{'tool':'lab_dig','port':self.fixture.dns.server_address[1]})
            self.engine.approve(self.key,{'operationId':third['id'],'fingerprint':third['fingerprint']})
            with self.assertRaisesRegex(ValueError,'concurrency'):self.engine.execute(self.key,{'operationId':third['id']})
        finally:
            self.fixture.http.hold.set()
            for worker in threads:worker.join(10)
        self.assertEqual(len(jobs),2);self.assertTrue(all(result['status']=='complete' for result in jobs))
        self.assertEqual(sum(event.get('action')=='lab.started' for event in self.events),2)

    def test_untrusted_tls_is_not_a_verified_observation(self):
        scope=copy.deepcopy(self.scope);scope.pop('tlsCaPem');scope.pop('passiveProxyPort')
        self.engine.register(self.key,scope)
        op=self.engine.propose(self.key,{'tool':'lab_openssl','port':self.fixture.https.server_port});self.engine.approve(self.key,{'operationId':op['id'],'fingerprint':op['fingerprint']})
        result=self.engine.execute(self.key,{'operationId':op['id']})
        self.assertEqual(result['status'],'failed');self.assertNotEqual(result['result']['exitCode'],0)
        self.assertFalse(any(item.get('trustVerified') for item in result['result']['observations']))
        with self.assertRaises(ValueError):self.engine.verify(self.key,{'operationId':op['id']})

    def test_unapproved_passive_and_httpx_outputs_are_not_findings(self):
        invalid=[('lab_subfinder',{'host':'outside.invalid','input':'fixture.test','source':'crtsh'}),('lab_subfinder',{'host':'api.fixture.test','input':'fixture.test','source':'unreviewed'}),('lab_httpx',{'url':'http://outside.invalid/','status_code':200}),('lab_httpx',{'url':'http://127.0.0.1:22/','status_code':200})]
        for tool,result in invalid:self.assertEqual(analysis.observe(tool,json.dumps(result),self.scope),[])

    def test_kernel_guard_denies_sql_udp_and_unix_bypass(self):
        import socket,subprocess
        listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(1)
        port=listener.getsockname()[1]
        code='''import socket,netguard
netguard.apply(PORT)
denied=0
for family,kind in [(socket.AF_INET,socket.SOCK_DGRAM),(socket.AF_UNIX,socket.SOCK_STREAM)]:
 try:socket.socket(family,kind)
 except PermissionError:denied+=1
sock=socket.socket()
try:sock.connect(('127.0.0.1',5432))
except PermissionError:denied+=1
sock.close()
sock=socket.create_connection(('127.0.0.1',PORT),timeout=2);sock.close()
assert denied==3
print('sql, udp, unix blocked; approved proxy allowed')
'''.replace('PORT',str(port))
        try:
            result=subprocess.run(['/usr/bin/python3','-c',code],capture_output=True,timeout=5,env={'PATH':'/usr/bin:/bin','LANG':'C','PYTHONPATH':str(Path(__file__).parent)})
            self.assertEqual(result.returncode,0,result.stderr.decode());self.assertIn('blocked',result.stdout.decode())
        finally:listener.close()
