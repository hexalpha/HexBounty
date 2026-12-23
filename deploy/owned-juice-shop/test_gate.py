import copy
import datetime as dt
import json
from pathlib import Path
import unittest
from gate import validate

class GateTests(unittest.TestCase):
    def setUp(self):
        self.now=dt.datetime(2026,11,9,tzinfo=dt.timezone.utc)
        self.data=json.loads(Path(__file__).with_name('authorization.example.json').read_text())
        self.data.update(policy_reviewed_at=self.now.isoformat(),provider_account_reference='account-reference',resource_reference='dedicated-instance',ownership_evidence_reference='ownership-record',operator_approval_reference='signed-approval',deployment_authorized=True,testing_authorized=True,notification_required=False,target_ip='10.20.30.40',tester_source_cidr='10.20.30.41/32',starts_at=self.now.isoformat(),expires_at=(self.now+dt.timedelta(hours=1)).isoformat())
    def test_valid_and_immutable(self):
        before=copy.deepcopy(self.data)
        self.assertFalse(validate(self.data,'testing',self.now)['network_testing_performed'])
        self.assertEqual(before,self.data)
    def test_blank_blocked(self):
        with self.assertRaises(ValueError):validate(json.loads(Path(__file__).with_name('authorization.example.json').read_text()),'deployment',self.now)
    def test_testing_separate(self):
        self.data['testing_authorized']=False
        validate(self.data,'deployment',self.now)
        with self.assertRaises(ValueError):validate(self.data,'testing',self.now)
    def test_rejected_changes(self):
        changes={'deployment_authorized':False,'notification_required':None,'target_ip':'8.8.8.8','tester_source_cidr':'10.20.30.0/24','target_domain':'https://example.org/path','ports':[80,443],'operations':['shell'],'includes_c2':True,'includes_stress_or_destructive_testing':True,'provider':'htb','ownership_evidence_reference':'','expires_at':self.now.isoformat(),'starts_at':(self.now+dt.timedelta(minutes=1)).isoformat(),'policy_reviewed_at':(self.now-dt.timedelta(days=8)).isoformat()}
        for key,value in changes.items():
            with self.subTest(key=key):
                data=copy.deepcopy(self.data);data[key]=value
                with self.assertRaises(ValueError):validate(data,'testing',self.now)
    def test_notification_evidence(self):
        self.data['notification_required']=True
        with self.assertRaises(ValueError):validate(self.data,'deployment',self.now)
    def test_unknown_fields(self):
        self.data['shell']='id'
        with self.assertRaises(ValueError):validate(self.data,'testing',self.now)
    def test_long_lease(self):
        self.data['expires_at']=(self.now+dt.timedelta(hours=5)).isoformat()
        with self.assertRaises(ValueError):validate(self.data,'testing',self.now)

if __name__=='__main__':unittest.main()

class AdditionalGateTests(unittest.TestCase):
    setUp=GateTests.setUp
    def test_unknown_phase_cannot_bypass_testing_authorization(self):
        self.data['testing_authorized']=False
        with self.assertRaises(ValueError):validate(self.data,'not-a-phase',self.now)
    def test_exact_domain_labels_and_reviewed_lightsail(self):
        for name in ['a..example.com','a.-bad.example','a.'+'x'*64+'.com','1.2.3.4']:
            with self.subTest(name=name),self.assertRaises(ValueError):validate({**self.data,'target_domain':name},'testing',self.now)
        valid={**self.data,'provider':'aws-lightsail','target_domain':'owned-lab.example.com'}
        self.assertEqual(validate(valid,'testing',self.now)['authorization_record'],'valid-for-testing')
