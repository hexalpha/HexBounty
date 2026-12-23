import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

import lab
import owned_fixture
import recon_report


class CheckpointTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.fixture=owned_fixture.OwnedFixtures(self.temp.name);self.addCleanup(self.fixture.close)
        self.events=[]
        self.engine=lab.Registry(Path(self.temp.name)/'registry.sqlite',self.events.append)
        self.key=lab.identity({'tenant':'owned','runId':'checkpoint','ownerId':1})
        self.scope=self.fixture.scope();self.scope['requireReconnaissanceReport']=True
        self.engine.register(self.key,self.scope)

    def approved(self,tool):
        args={'tool':tool}
        if tool=='lab_curl':args.update(port=self.fixture.http.server_port,path='/')
        op=self.engine.propose(self.key,args)
        self.engine.approve(self.key,{'operationId':op['id'],'fingerprint':op['fingerprint']})
        return op

    def passive_receipt(self,output):
        op=self.approved('lab_subfinder')
        result={'stdout':output,'stderr':'','status':'complete','exitCode':0,'durationMs':1}
        with patch('lab.execution.run',return_value=result):
            self.engine.execute(self.key,{'operationId':op['id']})
        return op

    def checkpoint(self):
        with self.engine.db()as db:
            return recon_report.checkpoint(db,self.key,self.engine._scope(db,self.key))

    def test_missing_report_blocks_even_exact_approved_execution(self):
        op=self.approved('lab_curl')
        with patch('lab.execution.run')as runner,self.assertRaisesRegex(ValueError,'Reconnaissance checkpoint'):
            self.engine.execute(self.key,{'operationId':op['id']})
        runner.assert_not_called()
        self.assertEqual(self.checkpoint()['status'],'pending')

    def test_malformed_successful_output_cannot_unlock_scanning(self):
        self.passive_receipt('{}')
        self.assertEqual(self.checkpoint()['status'],'invalid')
        op=self.approved('lab_curl')
        with patch('lab.execution.run')as runner,self.assertRaises(ValueError):
            self.engine.execute(self.key,{'operationId':op['id']})
        runner.assert_not_called()

    def test_deduplication_report_tampering_and_scope_replacement(self):
        item={'host':'api.fixture.test','source':'crtsh','input':'fixture.test'}
        self.passive_receipt(json.dumps(item)+'\n'+json.dumps(item))
        checkpoint=self.checkpoint();self.assertEqual(checkpoint['status'],'ready')
        self.assertEqual(len(checkpoint['report']['candidates']),1)
        self.assertFalse(checkpoint['report']['candidates'][0]['activeScopeExpanded'])
        with self.engine.db()as db:
            db.execute("UPDATE reconnaissance_reports SET body=?",(json.dumps({**checkpoint['report'],'targetIp':'outside.invalid'}),))
        self.assertEqual(self.checkpoint()['status'],'invalid')
        self.engine.register(self.key,self.scope)
        self.assertEqual(self.checkpoint()['status'],'pending')

    def test_real_passive_report_survives_restart_and_unlocks_exact_scan(self):
        passive=self.approved('lab_subfinder')
        done=self.engine.execute(self.key,{'operationId':passive['id']})
        self.assertEqual(done['status'],'complete',done)
        checkpoint=self.checkpoint();self.assertEqual(checkpoint['status'],'ready',checkpoint)
        self.assertTrue(checkpoint['report']['sources'])
        self.engine=lab.Registry(self.engine.path,self.events.append)
        self.assertEqual(self.checkpoint()['report']['sha256'],checkpoint['report']['sha256'])
        time.sleep(1.1)
        op=self.approved('lab_curl')
        scanned=self.engine.execute(self.key,{'operationId':op['id']})
        self.assertEqual(scanned['status'],'complete',scanned)
        import os
        if os.environ.get('HEXB_LAB_HOST_EVIDENCE_DIR'):
            p=Path(os.environ['HEXB_LAB_HOST_EVIDENCE_DIR'])/'reconnaissance-checkpoint.json'
            p.parent.mkdir(parents=True,exist_ok=True)
            p.write_text(json.dumps({'environment':'owned-nonforwarding-loopback','checkpoint':checkpoint,'scan':scanned},indent=2)+'\n');p.chmod(0o600)

    def test_invalid_requirement_is_rejected_at_registration(self):
        for change in [{'requireReconnaissanceReport':'true'},{'methods':['lab_curl']},{'passiveSourcesConfirmed':False}]:
            with self.subTest(change=change),self.assertRaises(ValueError):
                self.engine.register(self.key,{**self.scope,**change})

    def test_delegated_completion_requires_valid_report(self):
        self.engine.register(self.key,{**self.scope,'initialAuthorization':True,'executionMode':'AUTONOMOUS'})
        op=self.passive_receipt('{}')
        plan=self.engine.plan(self.key,'begin',{})['planId']
        self.engine.plan(self.key,'finish',{'planId':plan,'status':'complete','data':{'proposals':[op]}})
        self.engine.assessment_control(self.key,{'action':'bind_plan','planId':plan})
        with self.assertRaisesRegex(ValueError,'Reconnaissance checkpoint'):
            self.engine.assessment_control(self.key,{'action':'finish','planId':plan})
        self.assertEqual(self.engine.automation_state(self.key)['status'],'running')
