"""Operator delegation tests: owned fixtures, no external target or provider."""
import json
import hashlib
from pathlib import Path
import tempfile
import threading
import time
import unittest
import lab
import owned_fixture

class DelegationTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.fixture=owned_fixture.OwnedFixtures(self.temp.name);self.addCleanup(self.fixture.close)
        self.events=[];self.engine=lab.Registry(Path(self.temp.name)/'registry.sqlite',self.events.append)
        self.key=lab.identity({'tenant':'isolated70','runId':'delegation','ownerId':1})
    def register(self,mode):
        scope=self.fixture.scope();scope.update(initialAuthorization=True,executionMode=mode);return self.engine.register(self.key,scope)
    def control(self,action,plan='',fingerprint='',key=None):return self.engine.assessment_control(key or self.key,{'action':action,'planId':plan,'fingerprint':fingerprint})
    def plan(self,ops):
        pid=self.engine.plan(self.key,'begin',{})['planId'];self.engine.plan(self.key,'finish',{'planId':pid,'status':'complete','data':{'proposals':ops}});return self.control('bind_plan',pid)
    def propose(self,path='/'):return self.engine.propose(self.key,{'tool':'lab_curl','port':self.fixture.http.server_port,'path':path})
    def test_manual_launch_requires_initial_operator_authority(self):
        self.engine.register(self.key,self.fixture.scope());op=self.propose()
        with self.assertRaises(ValueError):self.engine.dispatch_authorized(self.key,{'operationId':op['id']})
        self.register('MANUAL');op=self.propose();result=self.engine.dispatch_authorized(self.key,{'operationId':op['id']});self.assertEqual(result['status'],'complete')
        self.assertTrue(self.engine.dispatch_authorized(self.key,{'operationId':op['id']})['replayed'])
    def test_autonomous_bound_steps_need_no_command_confirmations(self):
        self.register('AUTONOMOUS');op=self.propose();state=self.plan([op]);self.assertEqual(state['status'],'running')
        other=self.propose('/slow')
        with self.assertRaises(ValueError):self.engine.dispatch_authorized(self.key,{'operationId':other['id']})
        result=self.engine.dispatch_authorized(self.key,{'operationId':op['id']});self.assertTrue(lab.complete_evidence(result['result']))
        self.assertEqual(self.control('finish')['status'],'complete');self.assertEqual(sum(e['action']=='lab.started' for e in self.events),1)
        self.assertTrue(any(e.get('origin')=='initial_autonomous_authorization' for e in self.events))
    def test_assisted_exact_plan_approval_and_tenant_isolation(self):
        self.register('ASSISTED');op=self.propose();state=self.plan([op]);pid=state['planId']
        with self.assertRaises(ValueError):self.engine.dispatch_authorized(self.key,{'operationId':op['id']})
        with self.assertRaises(ValueError):self.control('approve_plan',pid,'wrong')
        with self.assertRaises(ValueError):self.control('approve_plan',pid,state['planFingerprint'],key='foreign')
        self.control('approve_plan',pid,state['planFingerprint']);self.assertEqual(self.engine.dispatch_authorized(self.key,{'operationId':op['id']})['status'],'complete')
    def test_pause_resume_and_restart_never_replay_unknown_work(self):
        self.register('AUTONOMOUS');op=self.propose();self.plan([op]);self.control('pause')
        with self.assertRaises(ValueError):self.engine.dispatch_authorized(self.key,{'operationId':op['id']})
        self.control('resume')
        with self.engine.db() as db:db.execute("UPDATE operations SET status='running' WHERE id=?",(op['id'],))
        self.engine=lab.Registry(self.engine.path,self.events.append)
        self.assertEqual(self.engine.automation_state(self.key)['status'],'paused')
        with self.assertRaises(ValueError):self.control('resume')
        self.assertEqual(sum(e['action']=='lab.started' for e in self.events),0)
    def test_revocation_cancels_authority_and_active_execution(self):
        scope=self.register('AUTONOMOUS');op=self.propose('/slow');self.plan([op]);box=[]
        worker=threading.Thread(target=lambda:box.append(self.engine.dispatch_authorized(self.key,{'operationId':op['id']})));worker.start()
        deadline=time.monotonic()+3
        while op['id'] not in self.engine.active:
            self.assertLess(time.monotonic(),deadline);time.sleep(.01)
        self.engine.revoke(self.key,{'scopeId':scope['scopeId']});worker.join(5);self.assertFalse(worker.is_alive());self.assertEqual(box[0]['status'],'cancelled');self.assertEqual(self.engine.automation_state(self.key)['status'],'cancelled')
        with self.assertRaises(ValueError):self.control('resume')
    def test_conflicting_restrictions_and_invalid_expiry_fail_closed(self):
        for change in [{'aiAuthorized':False},{'executionMode':'ROOT'},{'expiresAt':0},{'initialAuthorization':False}]:
            with self.subTest(change=change),self.assertRaises(ValueError):self.engine.register(self.key,{**self.fixture.scope(),'initialAuthorization':True,'executionMode':'AUTONOMOUS',**change})
    def test_optional_window_is_bounded_and_explicit_empty_paths_rejected(self):
        scope=self.fixture.scope();scope.update(initialAuthorization=True,executionMode='MANUAL');scope.pop('expiresAt');scope.pop('startsAt')
        registered=self.engine.register(self.key,scope);self.assertLessEqual(registered['scope']['expiresAt'],time.time()+3600)
        with self.assertRaises(ValueError):self.engine.register(self.key,{**scope,'paths':[]})

    def test_empty_assessment_cannot_finish_and_cancel_blocks_manual_launch(self):
        self.register('MANUAL');op=self.propose()
        with self.assertRaises(ValueError):self.control('finish')
        self.control('cancel')
        with self.assertRaises(ValueError):self.engine.dispatch_authorized(self.key,{'operationId':op['id']})
        self.assertEqual(sum(e['action']=='lab.started' for e in self.events),0)

    def test_assessment_cancel_stops_manual_active_process(self):
        self.register('MANUAL');op=self.propose('/slow');box=[]
        worker=threading.Thread(target=lambda:box.append(self.engine.dispatch_authorized(self.key,{'operationId':op['id']})));worker.start()
        deadline=time.monotonic()+3
        while op['id'] not in self.engine.active:
            self.assertLess(time.monotonic(),deadline);time.sleep(.01)
        self.control('cancel');worker.join(5)
        self.assertFalse(worker.is_alive());self.assertEqual(box[0]['status'],'cancelled')

    def test_late_model_completion_cannot_reactivate_cancelled_authority(self):
        self.register('AUTONOMOUS');op=self.propose();pid=self.engine.plan(self.key,'begin',{})['planId']
        self.control('cancel')
        self.engine.plan(self.key,'finish',{'planId':pid,'status':'complete','data':{'proposals':[op]}})
        with self.assertRaises(ValueError):self.control('bind_plan',pid)
        with self.assertRaises(ValueError):self.engine.dispatch_authorized(self.key,{'operationId':op['id']})
        self.assertEqual(self.engine.automation_state(self.key)['status'],'cancelled')
        self.assertEqual(sum(e['action']=='lab.started' for e in self.events),0)

    def test_stale_controller_cannot_fail_replacement_scope_or_override_cancellation(self):
        self.register('AUTONOMOUS');op=self.propose();old=self.plan([op]);self.control('cancel');self.control('fail',old['planId']);self.assertEqual(self.engine.automation_state(self.key)['status'],'cancelled')
        self.register('AUTONOMOUS')
        with self.assertRaises(ValueError):self.control('fail',old['planId'])
        self.assertEqual(self.engine.automation_state(self.key)['status'],'ready')

    def test_definite_read_only_failure_allows_only_unattempted_alternative(self):
        self.register('AUTONOMOUS');op=self.propose();state=self.plan([op])
        with self.engine.db()as db:db.execute("UPDATE operations SET status='failed',result=? WHERE id=?",(json.dumps((lambda body:{**body,'evidenceChecksum':hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest()})({'exitCode':7,'terminationReason':'process_exit'})),op['id']))
        self.control('fail',state['planId']);recovered=self.control('recover_alternative',state['planId']);self.assertEqual(recovered['status'],'ready');self.assertTrue(recovered['alternativeRecovery'])
        other=self.propose('/slow')
        with self.assertRaises(ValueError):self.plan([other])
        self.assertFalse(any(e['action']=='lab.started'for e in self.events))

    def test_failed_read_only_plan_can_replan_unstarted_sibling(self):
        self.register('AUTONOMOUS');failed=self.propose();pending=self.propose('/slow');state=self.plan([failed,pending])
        body={'exitCode':7,'terminationReason':'process_exit'}
        receipt={**body,'evidenceChecksum':hashlib.sha256(json.dumps(body,sort_keys=True,separators=(',',':')).encode()).hexdigest()}
        with self.engine.db()as db:db.execute("UPDATE operations SET status='failed',result=? WHERE id=?",(json.dumps(receipt),failed['id']))
        self.control('fail',state['planId']);self.control('recover_alternative',state['planId'])
        # A pending command is not claimed as attempted and does not need invented evidence.
        with self.assertRaises(ValueError):self.plan([failed])
        self.assertFalse(any(e['action']=='lab.started'for e in self.events))

    def test_planning_budget_tracks_approved_operations_instead_of_three_rounds(self):
        self.register('AUTONOMOUS')
        with self.engine.db()as db:limit=self.engine._scope(db,self.key)['maxOperations']
        for _ in range(limit):
            pid=self.engine.plan(self.key,'begin',{})['planId']
            self.engine.plan(self.key,'finish',{'planId':pid,'status':'complete','data':{}})
        with self.assertRaisesRegex(ValueError,'budget exhausted'):self.engine.plan(self.key,'begin',{})

    def test_recovery_and_raw_execute_cannot_bypass_pause_or_uncertain_outcome(self):
        self.register('AUTONOMOUS');op=self.propose();state=self.plan([op]);self.control('pause')
        with self.engine.db()as db:db.execute("UPDATE operations SET status='approved',approved_until=? WHERE id=?",(time.time()+20,op['id']))
        with self.assertRaises(ValueError):self.engine.execute(self.key,{'operationId':op['id']})
        self.control('resume')
        with self.engine.db()as db:db.execute("UPDATE operations SET status='interrupted',result=? WHERE id=?",(json.dumps({'exitCode':1,'terminationReason':'process_exit'}),op['id']))
        self.control('fail',state['planId'])
        with self.assertRaises(ValueError):self.control('recover_alternative',state['planId'])
        self.assertFalse(any(e['action']=='lab.started'for e in self.events))
