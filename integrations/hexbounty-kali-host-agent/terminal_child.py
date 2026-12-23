"""Fixed operator PTY supervisor; inherited confinement, no model-generated command."""
import ctypes,fcntl,os,resource,signal,sys,termios,time
from pathlib import Path

def main():
 workspace=Path(sys.argv[1]).resolve(strict=True)
 if os.geteuid()==0 or len(sys.argv)!=2:raise ValueError('non-root private workspace required')
 # Race-safe parent-death notification survives shell children through this supervisor.
 parent=os.getppid();libc=ctypes.CDLL(None,use_errno=True)
 if libc.prctl(1,signal.SIGTERM,0,0,0)or os.getppid()!=parent:raise SystemExit(125)
 fcntl.ioctl(0,termios.TIOCSCTTY,0)
 resource.setrlimit(resource.RLIMIT_CORE,(0,0));resource.setrlimit(resource.RLIMIT_NOFILE,(128,128));resource.setrlimit(resource.RLIMIT_FSIZE,(16*1024*1024,16*1024*1024))
 import browser_guard
 browser_guard.apply()
 # Filesystem access is confined before invoking the actual host shell.
 from terminal_guard import filesystem
 filesystem(workspace)
 stopped=[0]
 def stop(sig,*_):stopped[0]=sig
 signal.signal(signal.SIGTERM,stop);signal.signal(signal.SIGINT,stop);signal.signal(signal.SIGHUP,stop)
 child=os.fork()
 if child==0:
  for sig in [signal.SIGTERM,signal.SIGINT,signal.SIGHUP]:signal.signal(sig,signal.SIG_DFL)
  os.chdir(workspace);os.execve('/usr/bin/bash',['bash','--noprofile','--norc','-i'],{'PATH':'/usr/bin:/bin:/usr/sbin','HOME':str(workspace),'TERM':'xterm-256color','LANG':'C.UTF-8','PS1':'hex-operator> ','HISTFILE':'/dev/null'})
 status=None
 while status is None and not stopped[0]:
  pid,value=os.waitpid(child,os.WNOHANG)
  if pid:status=value;break
  time.sleep(.025)
 # Signal every process in this unique live session, including shell-created job groups.
 def members():
  for p in Path('/proc').iterdir():
   if not p.name.isdigit()or int(p.name)==os.getpid():continue
   try:
    fields=(p/'stat').read_text().rsplit(')',1)[1].split()
    if int(fields[3])==os.getsid(0):yield int(p.name)
   except (OSError,ValueError,IndexError):pass
 for sig in [signal.SIGTERM,signal.SIGKILL]:
  for pid in members():
   try:os.kill(pid,sig)
   except ProcessLookupError:pass
  time.sleep(.1)
 if stopped[0]:return 128+stopped[0]
 return os.waitstatus_to_exitcode(status)
if __name__=='__main__':raise SystemExit(main())
