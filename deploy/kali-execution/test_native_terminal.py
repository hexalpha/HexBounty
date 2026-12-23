"""Real mapped-user PTY and OS sudo prompt; never enters a sudo password."""
import hashlib,json,re,sys,time,uuid
from pathlib import Path
ROOT=Path(__file__).resolve().parents[2];sys.path.insert(0,str(ROOT/'integrations/hexbounty-kali-host-agent'))
from native_operator_client import call
D=ROOT/'docs/kali-execution';who={'tenant':'phase47','ownerId':2,'runId':'native-terminal-acceptance'}
def action(name,**args):return call({'identity':who,'action':name,**args})
def send(sid,data):return action('input',sessionId=sid,data=data,nonce=uuid.uuid4().hex)
def wait(sid,test,seconds=12):
 until=time.monotonic()+seconds
 while True:
  r=action('read',sessionId=sid)
  if test(r):return r
  if time.monotonic()>until:raise AssertionError('Native PTY condition timed out')
  time.sleep(.04)
result={'transport':'actual private native service, not browser acceptance','sudoPasswordSubmitted':False};sid=None
try:
 s=action('create',consent=True,shell='bash',timeoutSeconds=60,cwd=str(ROOT));sid=s['id'];wait(sid,lambda r:'hex-host>'in r['output']);action('resize',sessionId=sid,cols=91,rows=27);send(sid,"printf '\\nOWNED_NATIVE_BEGIN\\n'; id -u; stty size; pwd; printf 'OWNED_NATIVE_END\\n'\n");r=wait(sid,lambda r:'\r\nOWNED_NATIVE_END\r\n'in r['output']);assert '\r\n1000\r\n'in r['output']and'27 91'in r['output'];result['nativeShell']={'uid':1000,'pid':s['process']['pid'],'sessionId':sid,'normalCommands':True,'directory':str(ROOT),'resize':'27 91','persistentTranscript':False}
 offset=r['offset'];send(sid,"printf '\\nSUDO_RESULT_BEGIN\\n'; sudo -n /usr/bin/id -u; printf 'SUDO_RESULT_END\\n'\n");r=wait(sid,lambda r:'\r\nSUDO_RESULT_END\r\n'in r['output']);sudo=r['output'][offset:]
 if re.search(r'SUDO_RESULT_BEGIN\r\n0\r\n',sudo):result['sudo']={'authenticatedReadOnlyRootUid':0,'passwordSubmitted':False,'mechanism':'existing OS policy/timestamp; no policy changed'}
 else:
  assert 'password is required'in sudo or'a terminal is required'in sudo,sudo;send(sid,'sudo -v\n');prompt=wait(sid,lambda r:r['session']['inputHidden']and'password'in r['output'].lower());result['sudo']={'nativePasswordPromptObserved':True,'canonicalEchoDisabled':True,'authenticatedElevation':'SKIP: no credential entered by agent','passwordSubmitted':False};send(sid,'\x03');wait(sid,lambda r:not r['session']['inputHidden'])
 # A generated fixture secret verifies tty privacy, not sudo authentication.
 send(sid,"python3 -c 'import getpass; getpass.getpass(\"Owned echo-off fixture:\"); print(\"OWNED_SECRET_HANDLED\")'\n");wait(sid,lambda r:r['session']['inputHidden']and r['output'].endswith('Owned echo-off fixture:'));secret='generated-owned-'+uuid.uuid4().hex;send(sid,secret+'\n');r=wait(sid,lambda r:'\r\nOWNED_SECRET_HANDLED\r\n'in r['output']);assert secret not in r['output'];result['echoOffFixture']={'secretNotEchoed':True,'actualTTYMode':True}
 send(sid,'exit 0\n');ended=wait(sid,lambda r:r['session']['status']!='running');assert ended['session']['status']=='complete';result['exit']={'status':ended['session']['status'],'code':ended['session']['exitCode']};sid=None
 database=Path.home()/'.local/share/hexbounty/native-operator/state/sessions.sqlite';assert secret.encode()not in database.read_bytes();result['echoOffFixture']['secretAbsentFromMetadataDatabase']=True
 print(json.dumps({'nativePTY':'PASS','operatorUid':1000,'resize':'PASS','sudo':result['sudo'],'echoOffPrivacy':'PASS'}))
finally:
 if sid:action('cancel',sessionId=sid)
 (D/'native-terminal-direct.json').write_text(json.dumps(result,indent=2)+'\n')
