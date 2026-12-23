"""Native human shell supervisor. No AI tools or credential recording."""
import ctypes,fcntl,os,resource,signal,sys,termios,time
from pathlib import Path

def main():
 if os.geteuid()==0 or len(sys.argv)!=3 or sys.argv[1]not in ['bash','zsh']:raise ValueError('native operator OS-user shell required')
 parent=os.getppid();libc=ctypes.CDLL(None,use_errno=True)
 if libc.prctl(1,signal.SIGTERM,0,0,0)or os.getppid()!=parent:return 125
 fcntl.ioctl(0,termios.TIOCSCTTY,0);resource.setrlimit(resource.RLIMIT_CORE,(0,0));stopped=[0]
 def stop(sig,*_):stopped[0]=sig
 for sig in [signal.SIGTERM,signal.SIGINT,signal.SIGHUP]:signal.signal(sig,stop)
 child=os.fork()
 if child==0:
  for sig in [signal.SIGTERM,signal.SIGINT,signal.SIGHUP]:signal.signal(sig,signal.SIG_DFL)
  shell=sys.argv[1];os.chdir(sys.argv[2]);argv=['bash','--noprofile','--norc','-i']if shell=='bash'else['zsh','-f','-i'];os.execve('/usr/bin/'+shell,argv,os.environ.copy())
 result=None
 while result is None and not stopped[0]:
  pid,status=os.waitpid(child,os.WNOHANG)
  if pid:result=status;break
  time.sleep(.025)
 def members():
  for p in Path('/proc').glob('[0-9]*'):
   if int(p.name)==os.getpid():continue
   try:
    fields=(p/'stat').read_text().rsplit(')',1)[1].split()
    if int(fields[3])==os.getsid(0):yield int(p.name)
   except (OSError,ValueError,IndexError):pass
 for sig in [signal.SIGHUP,signal.SIGTERM,signal.SIGKILL]:
  for pid in members():
   try:os.kill(pid,sig)
   except (ProcessLookupError,PermissionError):pass
  time.sleep(.1)
 for pid in members():
  try:
   if (Path('/proc')/str(pid)/'stat').read_text().rsplit(')',1)[1].split()[0]!='Z':return 125
  except (OSError,IndexError):pass
 return 128+stopped[0]if stopped[0]else os.waitstatus_to_exitcode(result)
if __name__=='__main__':raise SystemExit(main())
