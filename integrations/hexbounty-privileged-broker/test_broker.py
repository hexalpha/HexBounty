import hashlib,json,os,socket,tempfile,threading,time,unittest,uuid
from unittest.mock import Mock,patch
from pathlib import Path
from broker import Broker,raw_probe
WHO={'tenant':'priv-test','ownerId':7,'runId':'owned'}
class BrokerBoundaryTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.calls=0
  def executor(stop):self.calls+=1;return {'status':'complete','executionUid':os.geteuid(),'capNetRaw':False,'contractFixtureOnly':True,'packetsSent':0,'packetsReceived':0}
  self.execute=executor;self.policy={'operatorUid':os.geteuid(),'capabilities':['loopback-icmp-v1'],'allowedIdentities':[{'tenant':'priv-test','ownerId':7}]};self.broker=Broker(self.temp.name,self.policy,executor)
 def call(self,action,**args):return self.broker.call({'identity':WHO,'action':action,**args},os.geteuid())
 def propose(self):return self.call('propose',capability='loopback-icmp-v1',targetIp='127.0.0.1',interface='lo')
 def approve(self,p):return self.call('approve',operationId=p['id'],fingerprint=p['fingerprint'],confirmation='approve-loopback-icmp-v1')
 def test_unauthorized_peer_account_tenant_and_generic_root_requests_denied(self):
  for who,peer in [(WHO,os.geteuid()+1),({**WHO,'ownerId':8},os.geteuid()),({**WHO,'tenant':'foreign'},os.geteuid())]:
   with self.subTest(identity=who,peer=peer),self.assertRaises(PermissionError):self.broker.call({'identity':who,'action':'status'},peer)
  for extra in [{'argv':['sudo','id']},{'executable':'/bin/sh'},{'targetIp':'8.8.8.8'},{'interface':'eth0'}]:
   with self.subTest(extra=extra),self.assertRaises(ValueError):self.call('status',**extra)
  for changes in [{'targetIp':'8.8.8.8'},{'interface':'eth0'},{'capability':'root-shell'}]:
   with self.subTest(changes=changes),self.assertRaises(ValueError):self.call('propose',**{'capability':'loopback-icmp-v1','targetIp':'127.0.0.1','interface':'lo',**changes})
  self.assertEqual(self.calls,0)
 def test_exact_separate_approval_claim_receipt_and_no_duplicate_dispatch(self):
  p=self.propose()
  with self.assertRaises(PermissionError):self.call('execute',operationId=p['id'])
  with self.assertRaises(PermissionError):self.call('approve',operationId=p['id'],fingerprint='wrong',confirmation='approve-loopback-icmp-v1')
  self.approve(p);r=self.call('execute',operationId=p['id']);again=self.call('execute',operationId=p['id']);self.assertTrue(again['replayed']);self.assertEqual(self.calls,1);self.assertFalse(r['result']['capNetRaw']);payload={k:v for k,v in r['result'].items()if k!='evidenceChecksum'};self.assertEqual(hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':')).encode()).hexdigest(),r['result']['evidenceChecksum'])
 def test_expired_revoked_and_foreign_run_cannot_execute(self):
  p=self.propose();self.approve(p)
  with patch('broker.time.monotonic',return_value=p['expiresMonotonic']+1),self.assertRaises(PermissionError):self.call('execute',operationId=p['id'])
  self.call('cancel',operationId=p['id'])
  with self.assertRaises(PermissionError):self.call('execute',operationId=p['id'])
  with self.assertRaises(PermissionError):self.broker.call({'identity':{**WHO,'runId':'other'},'action':'result','operationId':p['id']},os.geteuid())
  self.assertEqual(self.calls,0)
 def test_uncertain_restart_preserves_claim_and_never_reexecutes(self):
  p=self.propose();self.approve(p)
  with self.broker.db()as db:db.execute("UPDATE operations SET status='running' WHERE id=?",(p['id'],))
  restarted=Broker(self.temp.name,self.policy,self.execute);r=restarted.call({'identity':WHO,'action':'execute','operationId':p['id']},os.geteuid());self.assertEqual(r['status'],'needs_review');self.assertTrue(r['replayed']);self.assertEqual(self.calls,0)
 def test_administrator_policy_revocation_blocks_an_approved_operation(self):
  p=self.propose();self.approve(p);self.policy['capabilities']=[]
  with self.assertRaises(PermissionError):self.call('execute',operationId=p['id'])
  self.assertFalse(self.call('status')['available']);self.assertEqual(self.calls,0)
 def test_unprivileged_contract_is_never_native_capability_success(self):
  with self.assertRaises(PermissionError):raw_probe(threading.Event())
