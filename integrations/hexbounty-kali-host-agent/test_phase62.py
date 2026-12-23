import json
import os
from pathlib import Path
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
import execution
import lab
import passive_mediator
import process_state


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.events=[];self.registry=lab.Registry(Path(self.tmp.name)/'ledger.sqlite',self.events.append,local_fixture=True)
        self.key=lab.identity({'tenant':'isolated62','runId':'recovery','ownerId':1})
        self.scope={'platform':'isolated-fixture','machine':'Owned fixture','targetIp':'127.0.0.1','ports':[8080],'expiresAt':time.time()+300,'vpnInterface':'lo','permissionReference':'operator:isolated-owned-only','aiAuthorized':True,'assignmentConfirmed':True}
        self.registry.register(self.key,self.scope)
        self.op=self.registry.propose(self.key,{'tool':'lab_curl'});self.registry.approve(self.key,{'operationId':self.op['id'],'fingerprint':self.op['fingerprint']})
        with self.registry.db() as db:db.execute("UPDATE operations SET status='running',result=? WHERE id=?",(json.dumps({'stdout':'retained partial evidence','stderr':''}),self.op['id']))
        self.registry=lab.Registry(self.registry.path,self.events.append,local_fixture=True)
    def recover(self,action='close_unknown',key=None):return self.registry.recover(key or self.key,{'operationId':self.op['id'],'action':action,'note':'Owned fixture interrupted; retained output is incomplete and outcome remains unknown.'})
    def test_legacy_closure_preserves_unknown_output_and_requires_fresh_approval(self):
        before=self.registry._call('lab_result',{'identity':{'tenant':'isolated62','runId':'recovery','ownerId':1},'operationId':self.op['id']})
        self.assertEqual(self.recover('inspect')['recovery']['process']['state'],'unknown')
        for args in [{'tool':'lab_curl'},{'tool':'lab_curl','reuseExisting':True}]:
            with self.assertRaises(ValueError):self.registry.propose(self.key,args)
        with self.assertRaises(ValueError):self.recover(key='other-tenant')
        with patch('lab.execution.run') as runner:
            closed=self.recover();self.assertEqual(closed['status'],'interrupted');self.assertFalse(closed['recovery']['automaticRedispatchAllowed'])
            self.assertEqual(self.recover(),closed)
            replay=self.registry.execute(self.key,{'operationId':self.op['id']});self.assertTrue(replay['replayed']);runner.assert_not_called()
        after=self.registry._call('lab_result',{'identity':{'tenant':'isolated62','runId':'recovery','ownerId':1},'operationId':self.op['id']})
        self.assertEqual(before['result'],after['result']);self.assertFalse(after['recovery']['evidenceIntegrityValid']);self.assertTrue(after['recovery']['approvalExpired'])
        for args in [{'tool':'lab_curl'},{'tool':'lab_curl','reuseExisting':True},{'tool':'lab_curl','retryOf':'wrong'}]:
            with self.assertRaises(ValueError):self.registry.propose(self.key,args)
        fresh=self.registry.propose(self.key,{'tool':'lab_curl','retryOf':self.op['id']});self.assertNotEqual(fresh['id'],self.op['id']);self.assertEqual(fresh['status'],'proposed')
        duplicate=self.registry.propose(self.key,{'tool':'lab_curl','retryOf':self.op['id']});self.assertEqual(duplicate['id'],fresh['id']);self.assertTrue(duplicate['reused'])
        with self.assertRaises(ValueError):self.registry.execute(self.key,{'operationId':fresh['id']})
        self.assertTrue(any(e['action']=='lab.recovery.close_unknown' for e in self.events))
    def test_live_process_blocks_closure_and_pid_reuse_is_not_live_identity(self):
        with subprocess.Popen(['/usr/bin/sleep','10']) as child:
            saved=process_state.receipt(child.pid)
            try:
                with self.registry.db() as db:db.execute('INSERT INTO process_receipts VALUES(?,?)',(self.op['id'],json.dumps(saved)))
                self.assertEqual(self.recover('inspect')['recovery']['process']['state'],'alive')
                with self.assertRaises(ValueError):self.recover()
                replaced={**saved,'startTicks':'not-the-same-process'};self.assertEqual(process_state.inspect(replaced)['state'],'gone')
            finally:child.terminate();child.wait()
        self.assertEqual(self.recover()['recovery']['process']['state'],'gone')
    def test_real_runner_persists_receipt_and_never_interprets_shell(self):
        saved=[];result=execution.run(['/usr/bin/id'],threading.Event(),on_started=saved.append)
        self.assertEqual(result['exitCode'],0);self.assertEqual(len(saved),1);self.assertEqual(saved[0]['uid'],os.geteuid())
        self.assertEqual(process_state.inspect(saved[0])['state'],'gone')
    def test_recovery_after_revoked_scope_does_not_grant_execution(self):
        scope_id=self.registry.status(self.key)['scope']['scopeId'];self.registry.revoke(self.key,{'scopeId':scope_id})
        self.assertEqual(self.recover()['status'],'interrupted')
        with self.assertRaises(ValueError):self.registry.propose(self.key,{'tool':'lab_curl'})


class MediatorPolicyTests(unittest.TestCase):
    def test_exact_query_rejects_scope_smuggling_and_non_read_methods(self):
        allowed='/?q=%25.fixture.test&output=json'
        self.assertTrue(passive_mediator.permitted_query('GET',allowed,'fixture.test'))
        for path in ['/?q=%25.fixture.test.evil.invalid&output=json','/?q=%25.evilfixture.test&output=json','/?q=%25.fixture.test&output=json&q=%25.outside.invalid','https://crt.sh'+allowed,'/search?q=%25.fixture.test&output=json',allowed+'&extra=outside.invalid',allowed+'#fragment']:
            self.assertFalse(passive_mediator.permitted_query('GET',path,'fixture.test'),path)
        self.assertFalse(passive_mediator.permitted_query('POST',allowed,'fixture.test'))
    def test_discovery_is_deduplicated_and_never_expands_active_scope(self):
        import analysis
        out='\n'.join(json.dumps({'host':name,'source':'crtsh','input':'fixture.test'}) for name in ['api.fixture.test','fixture.test.evil.invalid','outside.invalid','*.fixture.test'])
        found=analysis.observe('lab_subfinder',out,{'targetDomain':'fixture.test','targetIp':'127.0.0.1'})
        self.assertTrue(found);self.assertTrue(all(f['name'].endswith('.fixture.test') and not f['activeScopeExpanded'] for f in found))

class MediatorWireTests(unittest.TestCase):
    def test_real_tls_mediator_denies_foreign_root_without_upstream(self):
        import http.client
        import ssl
        import owned_fixture
        with tempfile.TemporaryDirectory() as folder:
            fixture=owned_fixture.OwnedFixtures(folder)
            try:
                context=ssl.create_default_context(cadata=fixture.ca)
                def query(path):
                    conn=http.client.HTTPSConnection('127.0.0.1',fixture.passive.server_port,context=context,timeout=5)
                    conn.set_tunnel('crt.sh',443)
                    try:
                        conn.request('GET',path);response=conn.getresponse();return response.status,response.read()
                    finally:conn.close()
                status,body=query('/?q=%25.fixture.test.evil.invalid&output=json');self.assertEqual(status,403);self.assertEqual(body,b'[]')
                status,body=query('/?q=%25.fixture.test&output=json');self.assertEqual(status,200);self.assertIn(b'api.fixture.test',body)
                self.assertEqual(len(fixture.passive.denials),1);self.assertEqual(fixture.passive.count,2)
            finally:fixture.close()
