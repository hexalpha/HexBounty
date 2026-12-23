"""Offline Chromium: inherited denial of every IP socket and TCP connection."""
import ctypes
import errno
import os
from pathlib import Path
import sys
import netguard

def apply():
    if not netguard.supported():raise ValueError('offline browser kernel isolation unavailable')
    libc=netguard.LIBC
    if libc.prctl(38,1,0,0,0):raise OSError('no_new_privs failed')
    rules=netguard.Rules(0,3);fd=libc.syscall(444,ctypes.byref(rules),ctypes.sizeof(rules),0)
    if fd<0:raise OSError('network deny rules unavailable')
    try:
        if libc.syscall(446,fd,0):raise OSError('network deny policy refused')
    finally:os.close(fd)
    # Browser IPC may use Unix sockets. No IP/packet/netlink sockets, including UDP.
    rows=[(0x20,0,0,4),(0x15,1,0,0xc000003e),(0x06,0,0,0x80000000),(0x20,0,0,0),(0x15,0,4,41),(0x20,0,0,16),(0x15,2,0,1),(0x06,0,0,0x00050000|errno.EPERM),(0x06,0,0,0x7fff0000),(0x06,0,0,0x7fff0000)]
    filters=(netguard.Filter*len(rows))(*(netguard.Filter(*r) for r in rows));program=netguard.Program(len(rows),filters)
    if libc.prctl(22,2,ctypes.byref(program),0,0):raise OSError('offline socket filter refused')

def filesystem():
    root=os.environ.get('HEXB_BROWSER_FS_ROOT')
    if not root or not Path(root).is_dir():raise ValueError('private browser profile required')
    # Deny host-home reads/writes; allow protected runtime libraries and one profile.
    libc=netguard.LIBC;handled=(1<<15)-1
    class Beneath(ctypes.Structure):
        _layout_='ms'
        _pack_=1
        _fields_=[('access',ctypes.c_uint64),('parent_fd',ctypes.c_int32)]
    rules=netguard.Rules(handled,0);fd=libc.syscall(444,ctypes.byref(rules),ctypes.sizeof(rules),0)
    if fd<0:raise OSError('browser filesystem isolation unavailable')
    paths=[('/usr',13),('/lib',13),('/lib64',13),('/etc',12),('/proc/self',12),('/proc/cpuinfo',4),('/proc/meminfo',4),('/proc/stat',4),('/proc/uptime',4),('/proc/sys/kernel/random/uuid',4),('/proc/sys/kernel/osrelease',4),('/proc/sys/vm/overcommit_memory',4),('/sys',12),(str(Path(__file__).parent),13),(str(Path(__file__).parents[2]/'frontend/node_modules'),13),(root,handled),('/dev/null',6),('/dev/urandom',4),('/dev/random',4)]
    try:
        for path,access in paths:
            if not Path(path).exists():continue
            directory=os.open(path,os.O_PATH|os.O_CLOEXEC)
            try:
                rule=Beneath(access,directory)
                if libc.syscall(445,fd,1,ctypes.byref(rule),0):raise OSError('browser filesystem rule rejected')
            finally:os.close(directory)
        if libc.syscall(446,fd,0):raise OSError('browser filesystem policy rejected')
    finally:os.close(fd)

def main():
    if sys.argv[1:] not in [[],['--interactive']]:raise ValueError('browser accepts only reviewed modes')
    import resource
    resource.setrlimit(resource.RLIMIT_CORE,(0,0))
    apply()
    if sys.argv[1:]:filesystem()
    name='interactive_browser.mjs' if sys.argv[1:] else 'web_browser.mjs'
    os.execve('/usr/bin/node',['/usr/bin/node',str(Path(__file__).with_name(name))],dict(os.environ))
if __name__=='__main__':main()
