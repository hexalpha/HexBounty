import json,os,re,tempfile,time,unittest,uuid
from pathlib import Path
from native_operator import Manager
WHO={'tenant':'native-test','ownerId':7,'runId':'owned'}
class NativeOperatorTests(unittest.TestCase):
 def setUp(self):
  self.temp=tempfile.TemporaryDirectory();self.manager=Manager(self.temp.name,[{'tenant':'native-test','ownerId':7}])
 def tearDown(self):
  for sid in list(self.manager.active):self.call('cancel',sessionId=sid)
  until=time.monotonic()+5
  while self.manager.active and time.monotonic()<until:time.sleep(.03)
  self.temp.cleanup()
 def call(self,action,**kwargs):return self.manager.call({'identity':WHO,'action':action,**kwargs})
 def send(self,sid,data):return self.call('input',sessionId=sid,data=data,nonce=uuid.uuid4().hex)
 def read(self,sid,predicate=lambda x:True,timeout=10):
  until=time.monotonic()+timeout
  while True:
   r=self.call('read',sessionId=sid)
   if predicate(r):return r
   if time.monotonic()>until:self.fail(str(r))
   time.sleep(.03)
 def test_actual_bash_keyboard_resize_directory_and_exit(self):
  s=self.call('create',consent=True,cwd=self.temp.name);sid=s['id'];self.read(sid,lambda r:'hex-host>'in r['output']);self.call('resize',sessionId=sid,cols=88,rows=23);self.send(sid,"printf 'ACTUAL_NATIVE\n'; pwd; stty size; id -u; exit 7\n");r=self.read(sid,lambda r:r['session']['status']!='running');self.assertIn('ACTUAL_NATIVE',r['output']);self.assertIn(self.temp.name,r['output']);self.assertIn('23 88',r['output']);self.assertEqual(r['session']['exitCode'],7);self.assertEqual(s['executionUid'],os.geteuid());self.assertFalse(s['persistentTranscript'])
 def test_hidden_input_never_written_to_database_or_history(self):
  s=self.call('create',consent=True,cwd=self.temp.name);sid=s['id'];self.read(sid,lambda r:'hex-host>'in r['output']);self.send(sid,"python3 -c 'import getpass; getpass.getpass(\"Owned protected input:\"); print(\"PROTECTED_DONE\")'\n");self.read(sid,lambda r:r['session']['inputHidden']);secret='owned-fixture-'+uuid.uuid4().hex;self.send(sid,secret+'\n');r=self.read(sid,lambda r:'\r\nPROTECTED_DONE\r\n'in r['output']);self.assertNotIn(secret,r['output']);self.send(sid,'exit\n');self.read(sid,lambda r:r['session']['status']!='running')
  for f in Path(self.temp.name).rglob('*'):
   if f.is_file():self.assertNotIn(secret.encode(),f.read_bytes())
 def test_actor_isolation_consent_and_no_arbitrary_api_command(self):
  with self.assertRaises(ValueError):self.call('create',consent=False)
  with self.assertRaises(ValueError):self.manager.call({'identity':{**WHO,'ownerId':8},'action':'create','consent':True})
  with self.assertRaises(ValueError):self.call('create',consent=True,argv=['sudo','id'])
  with self.assertRaises(ValueError):self.call('create',consent=True,shell='/tmp/shell')
 def test_ctrl_c_background_cleanup_and_nonce_replay(self):
  sid=self.call('create',consent=True,cwd=self.temp.name)['id'];self.read(sid,lambda r:'hex-host>'in r['output']);self.send(sid,'sleep 120 & echo OWNED_CHILD=$!; wait\n');r=self.read(sid,lambda r:bool(re.search(r'OWNED_CHILD=(\d+)',r['output'])));pid=int(re.search(r'OWNED_CHILD=(\d+)',r['output']).group(1));self.send(sid,'\x03');self.send(sid,"printf 'AFTER_INTERRUPT\n'\n");self.read(sid,lambda r:'AFTER_INTERRUPT\r\n'in r['output']);nonce=uuid.uuid4().hex;a={'sessionId':sid,'nonce':nonce,'data':'echo NONCE_ONCE\n'};self.call('input',**a);self.assertTrue(self.call('input',**a)['duplicateSuppressed']);self.call('cancel',sessionId=sid);self.read(sid,lambda r:r['session']['status']!='running');p=Path('/proc')/str(pid)/'stat';self.assertTrue(not p.exists()or p.read_text().rsplit(')',1)[1].split()[0]=='Z')
 def test_restart_retains_metadata_but_not_transcript_and_never_replays(self):
  sid=self.call('create',consent=True,cwd=self.temp.name)['id'];self.send(sid,'echo EPHEMERAL_OWNED; exit\n');self.read(sid,lambda r:r['session']['status']!='running');again=Manager(self.temp.name,[{'tenant':'native-test','ownerId':7}]);r=again.call({'identity':WHO,'action':'read','sessionId':sid});self.assertEqual(r['output'],'');self.assertTrue(r['transcriptLostAfterServiceRestart']);self.assertEqual(r['session']['status'],'complete')
