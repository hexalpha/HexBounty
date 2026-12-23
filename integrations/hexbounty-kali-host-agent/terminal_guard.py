"""Landlock filesystem policy: protected runtime read; private session write only."""
import ctypes,os
from pathlib import Path
from netguard import LIBC,Rules
class PathRule(ctypes.Structure):
 _pack_=1
 _fields_=[('access',ctypes.c_uint64),('parent',ctypes.c_int32)]
def filesystem(workspace,runtime_paths=()):
 abi=LIBC.syscall(444,0,0,1)
 if abi<4:raise ValueError('terminal filesystem confinement unavailable')
 rights=(1<<15)-1
 rules=Rules(rights,0);fd=LIBC.syscall(444,ctypes.byref(rules),ctypes.sizeof(rules),0)
 if fd<0:raise OSError(ctypes.get_errno(),'filesystem ruleset refused')
 try:
  entries=[('/usr',13),('/lib',13),('/lib64',13),('/etc',13),('/dev',13),('/proc',13),(str(workspace),rights)]
  import stat
  null=Path('/dev/null').lstat()
  if not stat.S_ISCHR(null.st_mode)or os.major(null.st_rdev)!=1 or os.minor(null.st_rdev)!=3:raise ValueError('unexpected null device')
  entries.append(('/dev/null',6))
  for runtime in runtime_paths:
   if runtime not in ['/var/lib/nikto','/opt/hexbounty-tools/gau-v2.2.4','/opt/hexbounty-tools/waybackurls-v0.1.0']:raise ValueError('unreviewed runtime directory')
   node=Path(runtime)
   if node.is_symlink()or node.stat().st_uid!=Path('/usr').stat().st_uid or node.stat().st_mode&0o022:raise ValueError('unprotected runtime directory')
   entries.append((runtime,13))
  for path,access in entries:
   if not Path(path).exists():continue
   parent=os.open(path,os.O_PATH|os.O_CLOEXEC)
   try:
    rule=PathRule(access,parent)
    if LIBC.syscall(445,fd,1,ctypes.byref(rule),0):raise OSError(ctypes.get_errno(),'filesystem rule refused')
   finally:os.close(parent)
  if LIBC.syscall(446,fd,0):raise OSError(ctypes.get_errno(),'filesystem restriction refused')
 finally:os.close(fd)
