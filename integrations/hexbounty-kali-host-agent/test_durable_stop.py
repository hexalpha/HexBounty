import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import lab
import owned_fixture


class DurableStopTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.fixture=owned_fixture.OwnedFixtures(self.temp.name);self.addCleanup(self.fixture.close)
        self.events=[]
        self.engine=lab.Registry(Path(self.temp.name)/'registry.sqlite',self.events.append)
        self.other=lab.Registry(self.engine.path,self.events.append)
        self.key=lab.identity({'tenant':'owned','runId':'durable-stop','ownerId':1})
        scope=self.fixture.scope();scope.update(initialAuthorization=True,executionMode='MANUAL')
        self.engine.register(self.key,scope)

    def operation(self):
        op=self.engine.propose(self.key,{'tool':'lab_curl','port':self.fixture.http.server_port,'path':'/hold'})
        self.engine.approve(self.key,{'operationId':op['id'],'fingerprint':op['fingerprint']})
        return op

    def test_other_instance_stop_kills_real_runner_and_preserves_evidence(self):
        self.stop_running(False)

    def test_other_instance_emergency_stop_cancels_real_runner(self):
        self.stop_running(True)

    def stop_running(self,whole_assessment):
        op=self.operation();result=[]
        thread=threading.Thread(target=lambda:result.append(self.engine.execute(self.key,{'operationId':op['id']})))
        thread.start()
        try:
            deadline=time.monotonic()+4
            while '/hold' not in self.fixture.http.requests:
                self.assertLess(time.monotonic(),deadline);time.sleep(.01)
            self.assertFalse(self.other.active)
            started=time.monotonic()
            if whole_assessment:
                self.other.assessment_control(self.key,{'action':'cancel'})
            else:
                self.other.cancel(self.key,op['id'])
            thread.join(3)
            self.assertFalse(thread.is_alive())
            self.assertLess(time.monotonic()-started,3)
            self.assertEqual(result[0]['status'],'cancelled')
            self.assertTrue(lab.complete_evidence(result[0]['result']))
            self.assertTrue(self.engine.execute(self.key,{'operationId':op['id']})['replayed'])
            self.assertEqual(self.fixture.http.requests,['/hold'])
            with self.engine.db()as db:
                self.assertEqual(db.execute('SELECT cancel_requested FROM operations WHERE id=?',(op['id'],)).fetchone(),(1,))
            import os
            if os.environ.get('HEXB_LAB_HOST_EVIDENCE_DIR'):
                p=Path(os.environ['HEXB_LAB_HOST_EVIDENCE_DIR'])/('durable-stop-assessment.json' if whole_assessment else 'durable-stop-operation.json');p.parent.mkdir(parents=True,exist_ok=True)
                p.write_text(json.dumps({'environment':'owned-loopback','elapsedSeconds':time.monotonic()-started,'operation':result[0]},indent=2)+'\n');p.chmod(0o600)
        finally:
            self.fixture.http.hold.set();thread.join(4)

    def late_result(self,change,expected):
        op=self.operation();entered=threading.Event();release=threading.Event();results=[]
        def runner(*args,**kwargs):
            entered.set();self.assertTrue(release.wait(4))
            return {'stdout':'HTTP/1.1 200 OK\r\n','stderr':'','exitCode':0,'status':'complete','durationMs':1}
        with patch('lab.execution.run',side_effect=runner):
            thread=threading.Thread(target=lambda:results.append(self.engine.execute(self.key,{'operationId':op['id']})))
            thread.start()
            try:
                self.assertTrue(entered.wait(3));change(op);release.set();thread.join(4)
                self.assertFalse(thread.is_alive());self.assertEqual(results[0]['status'],expected)
                self.assertTrue(lab.complete_evidence(results[0]['result']))
            finally:release.set();thread.join(4)
        with self.engine.db()as db:
            self.assertEqual(db.execute('SELECT status FROM operations WHERE id=?',(op['id'],)).fetchone(),(expected,))

    def test_late_completion_cannot_replace_recovery_state(self):
        self.late_result(lambda op:lab.Registry(self.engine.path,self.events.append),'needs_review')

    def test_durable_stop_wins_over_late_success_receipt(self):
        self.late_result(lambda op:self.other.cancel(self.key,op['id']),'cancelled')

    def test_stop_is_owner_bound(self):
        op=self.operation()
        with self.assertRaises(ValueError):self.other.cancel('foreign',op['id'])
        with self.engine.db()as db:
            self.assertEqual(db.execute('SELECT cancel_requested FROM operations WHERE id=?',(op['id'],)).fetchone(),(0,))

    def test_existing_ledger_migrates_without_changing_saved_operations(self):
        op=self.operation()
        with self.engine.db()as db:
            db.execute('ALTER TABLE operations DROP COLUMN cancel_requested')
        restored=lab.Registry(self.engine.path,self.events.append)
        with restored.db()as db:
            row=db.execute('SELECT status,cancel_requested,body FROM operations WHERE id=?',(op['id'],)).fetchone()
        self.assertEqual(row[:2],('approved',0))
        self.assertEqual(json.loads(row[2])['fingerprint'],op['fingerprint'])
