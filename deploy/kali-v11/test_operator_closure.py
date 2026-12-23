import copy,hashlib,unittest
from operator_closure import lifecycle_valid,worker_restart_valid,native_attempt
class AcceptanceGuards(unittest.TestCase):
 def test_new_native_attempt_requires_authenticated_baseline_and_resets_native_verdicts(self):
  old={'pid':10,'startTicks':'20','bootId':'boot'};current={**old,'pid':11,'startTicks':'30'}
  state={'burpBefore':old};result={'workerRestart':'PASS','history':'PASS','unloadReload':'PASS','unloadEvidence':{'identity':old},'ptyFinal':{'preserved':True}}
  status={'httpStatus':200,'body':{'connected':True,'scopeOrigin':'http://127.0.0.1:18771'}}
  fresh,evidence=native_attempt(state,result,current,status,1,403)
  self.assertEqual(state['burpBefore'],old);self.assertEqual(result['history'],'PASS')
  self.assertEqual(fresh['burpBefore'],current);self.assertEqual(fresh['nativeAttemptBaseline']['previousIdentity'],old)
  self.assertEqual(evidence['workerRestart'],'PASS');self.assertEqual(evidence['ptyFinal'],result['ptyFinal'])
  self.assertEqual(evidence['history'],'BLOCKED');self.assertEqual(evidence['unloadReload'],'BLOCKED');self.assertNotIn('unloadEvidence',evidence)
  for identity,observed,threads,invalid in [(None,status,1,403),(current,status,0,403),(current,status,1,200),(current,{'httpStatus':403},1,403)]:
   with self.assertRaises(AssertionError):native_attempt(state,result,identity,observed,threads,invalid)
 def test_jvm_restart_or_missing_thread_cleanup_cannot_pass_extension_lifecycle(self):
  before={'pid':10,'startTicks':'20','bootId':'boot'};closed={'identity':before,'threads':0};after={'identity':before,'httpStatus':200,'invalidTokenStatus':403}
  self.assertTrue(lifecycle_valid(before,closed,after))
  self.assertFalse(lifecycle_valid(before,{**closed,'threads':1},after))
  self.assertFalse(lifecycle_valid(before,closed,{**after,'identity':{**before,'pid':11}}))
  self.assertFalse(lifecycle_valid(before,closed,{**after,'identity':{**before,'startTicks':'21'}}))
  self.assertFalse(lifecycle_valid(before,closed,{**after,'invalidTokenStatus':200}))
 def test_pid_change_alone_cannot_pass_worker_restart(self):
  before={'bootId':'boot','InvocationID':'first','ExecMainStartTimestampMonotonic':'1'}
  after={**before,'ActiveState':'active','MainPID':'99','socket':{'/run/hexbounty-ai/runner.sock':{'uid':996,'gid':1000,'mode':0o660},'/run/hexbounty-ai':{'mode':0o750}}}
  receipt={'executionUid':996,'dedicatedAccount':True,'status':'complete','stdout':'ok','outputSha256':hashlib.sha256(b'ok').hexdigest()}
  self.assertFalse(worker_restart_valid(before,after,receipt))
  after.update(InvocationID='second',ExecMainStartTimestampMonotonic='2');self.assertTrue(worker_restart_valid(before,after,receipt))
  self.assertFalse(worker_restart_valid(before,after,{**receipt,'executionUid':0}))
  self.assertFalse(worker_restart_valid(before,after,{**receipt,'stdout':'changed'}))
  missing=copy.deepcopy(after);missing['socket']['/run/hexbounty-ai/runner.sock']=None;self.assertFalse(worker_restart_valid(before,missing,receipt))
 def test_writable_socket_cannot_pass_restart_identity_validation(self):
  before={'bootId':'boot','InvocationID':'first','ExecMainStartTimestampMonotonic':'1'}
  after={**before,'InvocationID':'second','ExecMainStartTimestampMonotonic':'2','ActiveState':'active','socket':{'/run/hexbounty-ai/runner.sock':{'uid':996,'gid':1000,'mode':0o666},'/run/hexbounty-ai':{'mode':0o750}}}
  receipt={'executionUid':996,'dedicatedAccount':True,'status':'complete','stdout':'ok','outputSha256':hashlib.sha256(b'ok').hexdigest()}
  self.assertFalse(worker_restart_valid(before,after,receipt))
