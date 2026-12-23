import os,resource,sys
from pathlib import Path
from cli_profiles import profiles,protected
from terminal_guard import filesystem
import browser_guard
if len(sys.argv)!=3:raise SystemExit(125)
workspace=Path(sys.argv[1]).resolve(strict=True);profile=profiles(os.environ.get('HEXB_PROFILE_DIRECTORY')or None)[sys.argv[2]];binary=protected(profile['executable'])
resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_FSIZE,(1048576,1048576));resource.setrlimit(resource.RLIMIT_NOFILE,(128,128));resource.setrlimit(resource.RLIMIT_CPU,(8,8))
runtime_paths=[]
if profile['executable']=='/usr/bin/nikto':runtime_paths.append('/var/lib/nikto')
if binary in ['/opt/hexbounty-tools/gau-v2.2.4/gau','/opt/hexbounty-tools/waybackurls-v0.1.0/waybackurls']:
 runtime_paths.append(str(Path(binary).parent))
browser_guard.apply();filesystem(workspace,runtime_paths=runtime_paths);os.chdir(workspace)
os.execve(binary,[binary,*profile['arguments']],{'PATH':'/usr/bin:/bin','LANG':'C.UTF-8','GOMAXPROCS':'2','HOME':str(workspace),'TMPDIR':str(workspace)})
