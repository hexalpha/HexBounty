import json,os,tempfile,time,unittest
from pathlib import Path
from terminal_gateway import Terminals
from cli_profiles import run_profile
WHO={'tenant':'isolated','runId':'test-v10','ownerId':1}
class TerminalTests(unittest.TestCase):
 def setUp(self):self.folder=tempfile.TemporaryDirectory(prefix='hex-terminal-test-');self.events=[];self.manager=Terminals(self.folder.name,self.events.append)
 def tearDown(self):
  for sid in list(self.manager.active):self.manager.call({'identity':WHO,'action':'cancel','sessionId':sid})
  deadline=time.time()+5
  while self.manager.active and time.time()<deadline:time.sleep(.025)
  self.folder.cleanup()
 def call(self,action,**args):return self.manager.call({'identity':WHO,'action':action,**args})
 def read(self,sid,needle=None,terminal=False):
  deadline=time.time()+8
  while True:
   r=self.call('read',sessionId=sid)
   if (needle is None or needle in r['output'])and(not terminal or r['session']['status']!='running'):return r
   if time.time()>deadline:self.fail(str(r))
   time.sleep(.04)
 def test_real_pty_input_resize_reconnect_nonce_and_exit(self):
  s=self.call('create',consent=True);sid=s['id'];self.read(sid,'hex-operator>')
  self.call('resize',sessionId=sid,cols=88,rows=24)
  data="read -p 'owned-input:' answer; printf '\\nVALUE=%s\\n' \"$answer\"\n"
  self.call('input',sessionId=sid,data=data,nonce='first');self.read(sid,'owned-input:');self.call('input',sessionId=sid,data='benign\n',nonce='second');self.read(sid,'VALUE=benign')
  self.assertTrue(self.call('input',sessionId=sid,data='benign\n',nonce='second')['duplicateSuppressed'])
  self.assertEqual(self.call('list')['sessions'][0]['id'],sid)
  self.call('input',sessionId=sid,data='stty size; id; exit 7\n',nonce='last');r=self.read(sid,'24 88',True);self.assertEqual(r['session']['exitCode'],7);self.assertIn('uid=',r['output']);self.assertTrue(any(e['action']=='terminal.finished'for e in self.events))
 def test_isolation_and_kernel_network_private_files(self):
  s=self.call('create',consent=True);sid=s['id'];self.read(sid,'hex-operator>')
  with self.assertRaises(ValueError):self.manager.call({'identity':{**WHO,'ownerId':2},'action':'read','sessionId':sid})
  self.call('input',sessionId=sid,data="curl --max-time 1 http://127.0.0.1:1/; cat /path/to/hexbounty-state/kali-host-agent/token; exit\n",nonce='deny');r=self.read(sid,'denied',True);self.assertNotIn('HTTP/1.',r['output'])
 def test_cancel_cleans_background_jobs_and_terminal_history_survives_restart(self):
  sid=self.call('create',consent=True)['id'];self.read(sid,'hex-operator>');self.call('input',sessionId=sid,data='sleep 120 & echo CHILD=$!; wait\n',nonce='sleep');r=self.read(sid,'CHILD=')
  import re
  # Prompt echo also contains CHILD=$!, use only the actual numeric receipt.
  deadline=time.time()+3
  while not re.search(r'CHILD=(\d+)',r['output']):r=self.read(sid);self.assertLess(time.time(),deadline)
  pid=int(re.search(r'CHILD=(\d+)',r['output']).group(1));self.call('cancel',sessionId=sid);r=self.read(sid,terminal=True);self.assertEqual(r['session']['status'],'cancelled')
  stat=Path('/proc')/str(pid)/'stat';self.assertTrue(not stat.exists()or stat.read_text().rsplit(')',1)[1].split()[0]=='Z')
  restarted=Terminals(self.folder.name,self.events.append);self.assertEqual(restarted.call({'identity':WHO,'action':'read','sessionId':sid})['sha256'],r['sha256'])
 def test_operator_consent_and_unknown_actions(self):
  with self.assertRaises(ValueError):self.call('create',consent=False)
  with self.assertRaises(ValueError):self.call('create',consent=True,cwd='/path/to/HexBounty')
 def test_timeout_and_concurrent_sessions_keep_distinct_output(self):
  a=self.call('create',consent=True,timeoutSeconds=5)['id'];b=self.call('create',consent=True,timeoutSeconds=20)['id'];self.read(a,'hex-operator>');self.read(b,'hex-operator>')
  self.call('input',sessionId=a,data='echo FIRST_ONLY; sleep 120\n',nonce='first');self.call('input',sessionId=b,data='echo SECOND_ONLY; exit\n',nonce='second')
  ra=self.read(a,terminal=True);rb=self.read(b,terminal=True);self.assertEqual(ra['session']['status'],'timeout');self.assertEqual(ra['session']['terminationReason'],'timeout');self.assertNotIn('SECOND_ONLY',ra['output']);self.assertNotIn('FIRST_ONLY',rb['output'])
 def test_null_redirection_preserves_private_file_denial(self):
  sid=self.call('create',consent=True)['id'];self.read(sid,'hex-operator>')
  private=Path(self.folder.name)/'outside-private.txt';private.write_text('PRIVATE_OUTSIDE_WORKSPACE')
  self.call('input',sessionId=sid,data="printf safe >/dev/null; echo NULL_WRITE_OK; cat "+str(private)+"; exit\n",nonce='null-check')
  r=self.read(sid,terminal=True);self.assertIn('NULL_WRITE_OK',r['output']);self.assertIn('Permission denied',r['output']);self.assertNotIn('PRIVATE_OUTSIDE_WORKSPACE',r['output'])
 def test_bounded_terminal_never_stores_a_password_input_hash(self):
  sid=self.call('create',consent=True)['id'];self.read(sid,'hex-operator>');self.call('input',sessionId=sid,data="python3 -c 'import getpass; getpass.getpass(\"Owned protected fixture:\")'\n",nonce='fixture-prompt')
  deadline=time.time()+5
  while True:
   r=self.call('read',sessionId=sid)
   if r['session'].get('inputHidden'):break
   self.assertLess(time.time(),deadline);time.sleep(.04)
  with self.assertRaises(ValueError):self.call('input',sessionId=sid,data='NONCREDENTIAL_SECRET_SENTINEL\n',nonce='must-not-store')
  with self.manager.db()as db:self.assertEqual(db.execute("SELECT count(*) FROM inputs WHERE nonce='must-not-store'").fetchone()[0],0)
  self.call('cancel',sessionId=sid)
 def test_actual_generic_profiles_are_shell_free_and_local(self):
  for name in ['identity','kernel','curl-version','openssl-version','sqlmap-version']:
   with self.subTest(profile=name):
    r=run_profile(name,self.folder.name);self.assertEqual(r['status'],'complete',r);self.assertEqual(r['executionUid'],os.geteuid());self.assertEqual(r['network'],'kernel-denied')
  with self.assertRaises(ValueError):run_profile('shell-generated-command',self.folder.name)
if __name__=='__main__':unittest.main()
