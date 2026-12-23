"""Unprivileged, inherited TCP-port allowlist plus UDP/Unix-socket denial."""
import ctypes
import errno
import os
from pathlib import Path
import platform
import sys

LIBC=ctypes.CDLL(None,use_errno=True)

def supported():
    return platform.machine()=='x86_64' and LIBC.syscall(444,0,0,1)>=4

class Rules(ctypes.Structure):_fields_=[('fs',ctypes.c_uint64),('net',ctypes.c_uint64)]
class Port(ctypes.Structure):_fields_=[('access',ctypes.c_uint64),('port',ctypes.c_uint64)]
class Filter(ctypes.Structure):_fields_=[('code',ctypes.c_ushort),('jt',ctypes.c_ubyte),('jf',ctypes.c_ubyte),('k',ctypes.c_uint32)]
class Program(ctypes.Structure):_fields_=[('length',ctypes.c_ushort),('filters',ctypes.POINTER(Filter))]

def apply(port):
    if not supported() or type(port)is not int or not 1<=port<=65535:raise ValueError('network isolation unavailable')
    if LIBC.prctl(38,1,0,0,0):raise OSError(ctypes.get_errno(),'no_new_privs failed')
    rules=Rules(0,3);fd=LIBC.syscall(444,ctypes.byref(rules),ctypes.sizeof(rules),0)
    if fd<0:raise OSError(ctypes.get_errno(),'network ruleset unavailable')
    try:
        rule=Port(2,port)
        if LIBC.syscall(445,fd,2,ctypes.byref(rule),0) or LIBC.syscall(446,fd,0):raise OSError(ctypes.get_errno(),'network policy refused')
    finally:os.close(fd)
    # socket(AF_INET/6, SOCK_STREAM) only. Landlock restricts TCP connect to
    # the approved proxy port and denies TCP binds. No DNS UDP or Unix bypass.
    instructions=[(0x20,0,0,4),(0x15,1,0,0xc000003e),(0x06,0,0,0x80000000),
      (0x20,0,0,0),(0x15,0,7,41),(0x20,0,0,16),(0x15,1,0,2),
      (0x15,0,3,10),(0x20,0,0,24),(0x54,0,0,15),(0x15,1,0,1),
      (0x06,0,0,0x00050000|errno.EPERM),(0x06,0,0,0x7fff0000)]
    filters=(Filter*len(instructions))(*(Filter(*row) for row in instructions));program=Program(len(filters),filters)
    if LIBC.prctl(22,2,ctypes.byref(program),0,0):raise OSError(ctypes.get_errno(),'socket filter refused')

def main():
    if len(sys.argv)<4 or sys.argv[2]!='--' or sys.argv[3]!='/usr/bin/subfinder':raise ValueError('only the reviewed Subfinder adapter is accepted')
    port=int(sys.argv[1]);args=sys.argv[3:]
    expected='http://127.0.0.1:'+str(port)
    if '-proxy' not in args or args[args.index('-proxy')+1]!=expected:raise ValueError('approved local proxy required')
    apply(port);os.execve(args[0],args,dict(os.environ))

if __name__=='__main__':
    try:main()
    except (ValueError,OSError,IndexError):
        print('Network isolation unavailable: Subfinder execution blocked.',file=sys.stderr);raise SystemExit(125)
