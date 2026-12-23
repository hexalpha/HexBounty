import json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import lab,privileged_client
from web_fixture import WebsiteFixture
WHO={'tenant':'cap-test','ownerId':7,'runId':'owned'}
class PrivilegedIntegrationTests(unittest.TestCase):
 def test_native_service_credentials_ignore_disposable_home(self):
  import os,pwd,subprocess,sys
  code="import native_operator_client as c; print(c.CONFIG)"
  result=subprocess.check_output([sys.executable,'-c',code],env={**os.environ,'HOME':'/tmp/disposable-owned-fixture'},text=True).strip()
  self.assertEqual(result,str(Path(pwd.getpwuid(os.geteuid()).pw_dir)/'.config/hexbounty/native-operator/config.json'))

 def test_unmapped_root_uses_authenticated_relay_instead_of_overflow_uid(self):
  import native_operator_client
  with patch('privileged_client.Path.read_text',return_value='1000 1000 1\n'),patch.object(native_operator_client,'call',return_value={'status':'approved'})as relay:
   result=privileged_client.request(WHO,'execute',operationId='a'*32)
  self.assertEqual(result['status'],'approved');self.assertIn('no overflow-UID trust',result['namespaceTransport']);self.assertEqual(relay.call_args.args[0],{'identity':WHO,'action':'capability-transport','operation':'execute','parameters':{'operationId':'a'*32}})
 def test_host_relay_never_accepts_arbitrary_command_or_foreign_actor(self):
  from native_operator import Manager
  manager=Manager(Path(self.temp.name)/'native',[{'tenant':'cap-test','ownerId':7}])
  with self.assertRaises(ValueError):manager.call({'identity':WHO,'action':'capability-transport','operation':'execute','parameters':{'operationId':'a'*32,'argv':['sudo','id']}})
  with self.assertRaises(ValueError):manager.call({'identity':{**WHO,'ownerId':8},'action':'capability-transport','operation':'status','parameters':{}})
  with patch('privileged_client.request',return_value={'available':True})as request:
   self.assertTrue(manager.call({'identity':WHO,'action':'capability-transport','operation':'status','parameters':{}})['available'])
  request.assert_called_once_with(WHO,'status')
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.fixture=WebsiteFixture(self.temp.name);self.addCleanup(self.fixture.close);self.registry=lab.Registry(Path(self.temp.name)/'registry.sqlite',lambda e:None);self.key=lab.identity(WHO)
 def register(self,methods):
  scope=self.fixture.scope();scope['methods']=methods;scope['toolDefaults']={m:{}for m in methods};return self.registry.register(self.key,scope)
 def test_no_automatic_grant_or_target_widening(self):
  self.register(['lab_web'])
  with self.assertRaises(ValueError):privileged_client.operator(self.registry,{'identity':WHO,'operation':'propose','parameters':{}})
  self.register(['lab_privileged'])
  with self.assertRaises(ValueError):self.registry.propose(self.key,{'tool':'lab_privileged'})
  with self.assertRaises(ValueError):privileged_client.operator(self.registry,{'identity':WHO,'operation':'approve','parameters':{'operationId':'a'*32,'argv':['sudo','id']}})
 def test_only_server_approved_owned_receipt_can_bind_fixed_preset(self):
  before=self.register(['lab_privileged'])['scope'];oid='a'*32;response={'id':oid,'status':'approved','identity':WHO}
  with patch.object(privileged_client,'request',return_value=response):privileged_client.operator(self.registry,{'identity':WHO,'operation':'approve','parameters':{'operationId':oid,'fingerprint':'hash','confirmation':'approve-loopback-icmp-v1'}})
  with self.registry.db()as db:after=self.registry._scope(db,self.key)
  self.assertEqual(before['targetIp'],after['targetIp']);self.assertEqual(before['methods'],after['methods']);self.assertEqual(before['expiresAt'],after['expiresAt']);self.assertEqual(after['toolDefaults']['lab_privileged'],{'approvalId':oid});self.assertEqual(after['privilegedIdentity'],WHO)
  with patch.object(privileged_client,'ready',return_value=True):op=self.registry.propose(self.key,{'tool':'lab_privileged','approvalId':oid});self.assertIn('privileged_adapter.py',op['argv'][1]);self.assertEqual(json.loads(op['argv'][2]),{'identity':WHO,'operationId':oid})
  with patch.object(privileged_client,'ready',return_value=True),self.assertRaises(ValueError):self.registry.propose(self.key,{'tool':'lab_privileged','approvalId':'b'*32})
 def test_foreign_approval_identity_is_rejected(self):
  self.register(['lab_privileged'])
  with patch.object(privileged_client,'request',return_value={'id':'a'*32,'status':'approved','identity':{**WHO,'ownerId':8}}),self.assertRaises(ValueError):privileged_client.operator(self.registry,{'identity':WHO,'operation':'approve','parameters':{'operationId':'a'*32,'fingerprint':'hash','confirmation':'approve-loopback-icmp-v1'}})
