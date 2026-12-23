import os,resource,sys
from pathlib import Path
import netguard
from terminal_guard import filesystem
if len(sys.argv)!=6 or sys.argv[3]!='--':raise SystemExit(125)
port=int(sys.argv[1]);workspace=Path(sys.argv[2]).resolve(strict=True);url=sys.argv[4];param=sys.argv[5]
resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_CPU,(20,20));resource.setrlimit(resource.RLIMIT_FSIZE,(4194304,4194304))
netguard.apply(port);filesystem(workspace);os.chdir(workspace)
args=['/usr/bin/sqlmap','-u',url,'-p',param,'--proxy','http://127.0.0.1:'+str(port),'--batch','--technique=B','--level=1','--risk=1','--threads=1','--timeout=2','--retries=0','--delay=.15','--disable-coloring','--skip-waf','--disable-precon','--output-dir',str(workspace)]
os.execve(args[0],args,{'PATH':'/usr/bin:/bin','HOME':str(workspace),'LANG':'C.UTF-8','TMPDIR':str(workspace)})
