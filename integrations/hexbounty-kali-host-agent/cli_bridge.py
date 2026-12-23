"""Fixed protected dedicated worker destination; never accepts caller URLs or argv."""
import http.client,json,os,pwd,socket,struct,sys,time,fcntl,uuid,stat,hashlib
from pathlib import Path
SOCKET='/run/hexbounty-ai/runner.sock'
def validate_peer(path,uid,expected,euid,egid,uid_map,gid_map,overflow_uid,overflow_gid):
 # Overflow IDs are ambiguous. Permit only the known single-identity rootless
 # sandbox, anchored by the fixed /run directory and non-writable endpoint chain.
 def single_map(raw,identity):
  return [list(map(int,line.split()))for line in raw.splitlines()]==[[identity,identity,1]]
 mapped=uid==overflow_uid and single_map(uid_map,euid) and single_map(gid_map,egid)
 if uid!=expected and not mapped:raise ValueError('dedicated worker identity mismatch')
 endpoint=Path(path)
 owners=[(endpoint.parent.parent,overflow_uid if mapped else 0),(endpoint.parent,overflow_uid if mapped else expected)]
 for node,owner in owners:
  st=node.lstat()
  if not stat.S_ISDIR(st.st_mode)or st.st_uid!=owner or st.st_mode&0o022:raise ValueError('worker socket directory is not protected')
 st=endpoint.lstat()
 if not stat.S_ISSOCK(st.st_mode)or st.st_uid!=(overflow_uid if mapped else expected)or st.st_gid!=egid or stat.S_IMODE(st.st_mode)!=0o660:raise ValueError('worker socket permissions mismatch')
 return 'SO_PEERCRED, fixed protected UDS, '+('verified single-identity namespace maps'if mapped else'direct dedicated UID')
def validate_receipt(result,expected,profile,execution_id):
 if (result.get('executionUid')!=expected or result.get('dedicatedAccount')is not True
     or result.get('profileId')!=profile or result.get('executionId')!=execution_id
     or not isinstance(result.get('stdout'),str)
     or result.get('outputSha256')!=hashlib.sha256(result['stdout'].encode()).hexdigest()):
  raise ValueError('dedicated worker receipt invalid or outcome uncertain; review required')
def execute(profile,execution_id):
 expected=pwd.getpwnam('hexbounty-ai').pw_uid
 if expected in [0,os.geteuid()]:raise ValueError('dedicated worker unavailable')
 s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM);s.settimeout(15);s.connect(SOCKET)
 pid,uid,_=struct.unpack('3i',s.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
 try:binding=validate_peer(SOCKET,uid,expected,os.geteuid(),os.getegid(),Path('/proc/self/uid_map').read_text(),Path('/proc/self/gid_map').read_text(),int(Path('/proc/sys/kernel/overflowuid').read_text()),int(Path('/proc/sys/kernel/overflowgid').read_text()))
 except (ValueError,OSError):s.close();raise
 c=http.client.HTTPConnection('localhost',timeout=15);c.sock=s;raw=json.dumps({'executionId':execution_id,'profileId':profile});c.request('POST','/execute',raw,{'Content-Type':'application/json'});r=c.getresponse();data=r.read(65537);c.close()
 if r.status!=200 or len(data)>65536:raise ValueError('worker rejected operation')
 result=json.loads(data)
 validate_receipt(result,expected,profile,execution_id)
 # Keep only execution metadata, never stdout/credentials, for inventory last-test state.
 try:
  root=Path.home()/'.config/hexbounty/kali-host-agent/labs'
  if root.is_dir():
   lock=root/'capability-tests.lock'
   with open(lock,'a')as lease:
    os.chmod(lock,0o600);fcntl.flock(lease,fcntl.LOCK_EX)
    cache=root/'capability-tests.json'
    previous=json.loads(cache.read_text())if cache.exists()else{}
    previous[result['executable']]={'status':result['status'],'exitCode':result['exitCode'],'profileId':profile,'testedAt':time.time(),'executionUid':expected,'outputSha256':result['outputSha256'],'validationState':'reviewed_profile_execution_tested'}
    temporary=root/('capability-tests-'+uuid.uuid4().hex+'.tmp');fd=os.open(temporary,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
    with os.fdopen(fd,'w')as f:json.dump(previous,f)
    os.replace(temporary,cache)
 except (OSError,ValueError,KeyError):
  result['inventoryCache']={'status':'unavailable','executionUnaffected':True}
 result['workerPeer']={'pid':pid,'namespaceUid':uid,'dedicatedHostUid':expected,'identityBinding':binding}
 return result
if __name__=='__main__':
 if len(sys.argv)!=3:raise SystemExit(125)
 try:print(json.dumps(execute(sys.argv[1],sys.argv[2])))
 except (ValueError,OSError,KeyError)as e:print(json.dumps({'status':'blocked','executed':False,'reason':str(e)}));raise SystemExit(125)
