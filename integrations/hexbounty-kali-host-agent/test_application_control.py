import json,tempfile,unittest
from unittest.mock import patch
from terminal_gateway import Terminals
from application_control import call
class ControlTests(unittest.TestCase):
 def setUp(self):self.temp=tempfile.TemporaryDirectory();self.manager=Terminals(self.temp.name,lambda e:None)
 def tearDown(self):self.temp.cleanup()
 def test_receipts_are_owner_bound_and_durable(self):
  with patch('application_control.test',return_value={'executionUid':996,'status':'complete','exitCode':0}):r=call(self.manager,'owner-a',{'operation':'test','application':'cli'})
  self.assertEqual(r['status'],'passed');self.assertEqual(len(r['sha256']),64)
  self.assertEqual(call(self.manager,'owner-b',{'operation':'status'})['history'],[])
  restarted=Terminals(self.temp.name,lambda e:None)
  self.assertEqual(call(restarted,'owner-a',{'operation':'status'})['history'][0]['sha256'],r['sha256'])
 def test_failure_does_not_expose_secret_or_retry(self):
  with patch('application_control.test',side_effect=ValueError('secret-token'))as test:
   r=call(self.manager,'a',{'operation':'test','application':'burp'})
   self.assertEqual(test.call_count,1)
  self.assertEqual(r['status'],'failed');self.assertNotIn('secret-token',json.dumps(r))
 def test_unknown_action_or_application_rejected(self):
  for args in [{'operation':'restart','application':'cli'},{'operation':'test','application':'shell'}]:
   with self.assertRaises(ValueError):call(self.manager,'a',args)

 def test_receipt_lookup_rejects_foreign_owner_and_tampering(self):
  with patch('application_control.test',return_value={'executionUid':996,'status':'complete','exitCode':0}):r=call(self.manager,'owner-a',{'operation':'test','application':'cli'})
  args={'operation':'receipt','parameters':{'sha256':r['sha256']}}
  self.assertEqual(call(self.manager,'owner-a',args),r)
  with self.assertRaises(ValueError):call(self.manager,'owner-b',args)
  altered={**r,'status':'failed'}
  with self.manager.db()as db:db.execute('UPDATE application_checks SET body=?',(json.dumps(altered),))
  with self.assertRaises(ValueError):call(self.manager,'owner-a',args)

 def test_failed_worker_result_is_not_a_passed_health_check(self):
  for result in [
   {'status':'failed','exitCode':1},
   {'status':'failed','exitCode':0},
   {'status':'blocked'},
   {'executionUid':996},
   {'status':'complete','exitCode':False},
   {'status':'complete','exitCode':2},
  ]:
   with self.subTest(result=result),patch('application_control.test',return_value=result):
    receipt=call(self.manager,'owner-a',{'operation':'test','application':'sqlmap'})
    self.assertEqual(receipt['status'],'failed')
    self.assertEqual(receipt['result'],result)
